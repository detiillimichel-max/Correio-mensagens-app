# Cadastro sem e-mail — Correio
Status: preparado, NÃO ativado. O Auth é compartilhado com OIO-TOC-CORE.
## Arquivos
- index.html: usa exclusivamente a Edge Function; sem fallback para signUp público.
- sw.js: troca de cache para atualizar o frontend.
- supabase/functions/correio-signup/index.ts: valida Turnstile, limita tentativas e cria somente contas novas.
- supabase/correio_signup_rate_limit.sql: SQL de preparação; não aplicado.
- supabase/config.toml: configuração da função.
## Antes de ativar
1. Auditar acesso de usuários autenticados sem comprovação de e-mail nos outros apps. O Auth compartilhado atribui o papel authenticated; não há isolamento por app apenas pelo Origin.
2. Não confirmar nem alterar contas existentes. O endpoint só chama createUser, não updateUserById.
3. Aplicar SQL somente após revisão; verificar permissões e RLS.
4. Criar widget Cloudflare Turnstile para detiillimichel-max.github.io. A chave pública vai na meta correio-turnstile-sitekey. A secreta fica no Supabase como CORREIO_TURNSTILE_SECRET.
5. Configurar CORREIO_RATE_SALT com valor aleatório privado e CORREIO_SIGNUP_ENABLED=true apenas após aprovação.
6. Testar em ambiente isolado: conta nova, conta existente, CAPTCHA inválido, limite, aprovação do membro, acesso cruzado.
7. Desativar: remover ou mudar CORREIO_SIGNUP_ENABLED; não alterar Confirm email global.
## Limitações
- E-mail auto-confirmado não prova posse da caixa postal. O Auth compartilhado pode permitir login nos demais apps que usam o mesmo usuário/senha e não validam autorização adicional.
- Limite global pode bloquear usuários legítimos durante abuso; não depende de IP não verificado.
- Foto continua local no aparelho.
