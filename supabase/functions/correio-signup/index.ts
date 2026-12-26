import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.8";

// FAIL CLOSED: ativar apenas depois de revisar o impacto no Auth compartilhado.
const ORIGIN = "https://detiillimichel-max.github.io";
const HOSTNAME = "detiillimichel-max.github.io";
const ACTION = "correio_signup";
const headers = { "Content-Type":"application/json", "Cache-Control":"no-store", "Vary":"Origin" };
function reply(status:number,message:string,origin:string){
  return new Response(JSON.stringify({ok:status===200,message}),{status,headers:{...headers,...(origin===ORIGIN?{"Access-Control-Allow-Origin":ORIGIN}: {})}});
}
async function hash(value:string){
  const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("");
}
Deno.serve(async req=>{
  const origin=req.headers.get("origin")||"";
  if(origin!==ORIGIN)return reply(403,"Origem não autorizada.",origin);
  if(req.method==="OPTIONS")return new Response(null,{status:204,headers:{...headers,"Access-Control-Allow-Origin":ORIGIN,"Access-Control-Allow-Methods":"POST, OPTIONS","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type"}});
  if(req.method!=="POST")return reply(405,"Método inválido.",origin);
  if(Deno.env.get("CORREIO_SIGNUP_ENABLED")!=="true")return reply(503,"Cadastro seguro do Correio ainda não está ativado.",origin);
  const secret=Deno.env.get("CORREIO_TURNSTILE_SECRET");
  const salt=Deno.env.get("CORREIO_RATE_SALT");
  const url=Deno.env.get("SUPABASE_URL");
  const key=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if(!secret||!salt||!url||!key)return reply(503,"Cadastro temporariamente indisponível.",origin);
  try{
    const raw=await req.text(); if(new TextEncoder().encode(raw).length>8192)return reply(413,"Dados muito grandes.",origin);
    const body=JSON.parse(raw);
    const {nome,email,senha,captchaToken}=body;
    if(typeof nome!=="string"||!nome.trim()||nome.trim().length>40||typeof email!=="string"||email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())||typeof senha!=="string"||senha.length<6||new TextEncoder().encode(senha).length>72||typeof captchaToken!=="string"||!captchaToken||captchaToken.length>2048)return reply(400,"Dados inválidos.",origin);
    const verify=await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({secret,response:captchaToken})});
    if(!verify.ok)return reply(503,"Verificação indisponível. Tente novamente.",origin);
    const challenge=await verify.json();
    if(!challenge.success||challenge.hostname!==HOSTNAME||challenge.action!==ACTION)return reply(403,"Verificação de segurança inválida ou expirada.",origin);
    const normalizedEmail=email.trim().toLowerCase();
    const emailHash=await hash(salt+":"+normalizedEmail);
    const admin=createClient(url,key,{auth:{persistSession:false,autoRefreshToken:false}});
    const {data:allowed,error:limitError}=await admin.rpc("correio_signup_rate_limit",{p_email_hash:emailHash});
    if(limitError)return reply(503,"Cadastro temporariamente indisponível.",origin);
    if(allowed!==true)return reply(429,"Muitas tentativas. Aguarde antes de tentar novamente.",origin);
    // createUser não atualiza contas existentes; nunca confirmar ou redefinir contas pendentes.
    const {error}=await admin.auth.admin.createUser({email:normalizedEmail,password:senha,email_confirm:true,user_metadata:{nome:nome.trim()},app_metadata:{correio_signup:true}});
    if(error)return reply(400,"Não foi possível criar uma conta nova. Se já possui conta, use ENTRAR ou contate o administrador.",origin);
    return reply(200,"Conta criada.",origin);
  }catch{return reply(503,"Cadastro temporariamente indisponível.",origin);}
});
