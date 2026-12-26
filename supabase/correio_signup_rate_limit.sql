-- Preparação somente; não aplicar antes da revisão do Auth compartilhado.
-- Limite global: 20 verificações válidas/15 min; por e-mail: 3/hora.
create table if not exists public.correio_signup_limits (
  scope text not null check (scope in ('global','email')),
  key text not null,
  window_start timestamptz not null,
  attempts integer not null check (attempts > 0),
  primary key(scope,key)
);
alter table public.correio_signup_limits enable row level security;
revoke all on table public.correio_signup_limits from public, anon, authenticated;
create or replace function public.correio_signup_rate_limit(p_email_hash text)
returns boolean language plpgsql security definer set search_path=pg_catalog,public as $$
declare g integer; e integer;
begin
  if p_email_hash is null or p_email_hash !~ '^[0-9a-f]{64}$' then return false; end if;
  insert into public.correio_signup_limits as l(scope,key,window_start,attempts)
  values('global','global',clock_timestamp(),1)
  on conflict(scope,key) do update set
    window_start=case when l.window_start<clock_timestamp()-interval '15 minutes' then clock_timestamp() else l.window_start end,
    attempts=case when l.window_start<clock_timestamp()-interval '15 minutes' then 1 else l.attempts+1 end
  returning attempts into g;
  if g>20 then return false; end if;
  insert into public.correio_signup_limits as l(scope,key,window_start,attempts)
  values('email',p_email_hash,clock_timestamp(),1)
  on conflict(scope,key) do update set
    window_start=case when l.window_start<clock_timestamp()-interval '1 hour' then clock_timestamp() else l.window_start end,
    attempts=case when l.window_start<clock_timestamp()-interval '1 hour' then 1 else l.attempts+1 end
  returning attempts into e;
  return e<=3;
end; $$;
revoke all on function public.correio_signup_rate_limit(text) from public, anon, authenticated;
grant execute on function public.correio_signup_rate_limit(text) to service_role;
-- Limpeza periódica recomendada para hashes inativos; não agendada automaticamente.
