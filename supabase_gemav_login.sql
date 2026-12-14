-- ======================================================================
-- GEMAV · acesso ao sistema do escritório
-- Projeto Supabase da GEMAV (sthqesvkxtfnvsvzluib)
--
-- Cria a lista de usuários da GEMAV e as duas funções que o sistema chama:
--   gedrem_login(nome, senha)                  -> entra no sistema
--   admin_reset_password(gestor, senha, alvo, nova) -> troca a senha
--
-- Importante: NENHUMA senha é definida aqui. No primeiro acesso de cada
-- perfil, a senha que a pessoa digitar na tela passa a ser a senha dele.
-- Por isso, abra o sistema e entre uma vez com cada um dos três perfis
-- logo depois de rodar este script, antes de publicar o endereço.
-- ======================================================================

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.gemav_usuarios (
  nome       text primary key,
  senha_hash text not null,
  token      text not null,
  criado_em  timestamptz not null default now(),
  trocado_em timestamptz not null default now()
);

alter table public.gemav_usuarios enable row level security;

-- Ninguém lê nem escreve esta tabela pela API: só as funções abaixo mexem
-- nela, e elas rodam com permissão própria (security definer).
drop policy if exists gemav_usuarios_fechada on public.gemav_usuarios;
create policy gemav_usuarios_fechada on public.gemav_usuarios
  for all using (false) with check (false);

revoke all on table public.gemav_usuarios from anon, authenticated;

-- ----------------------------------------------------------------------
-- Entrar no sistema
-- ----------------------------------------------------------------------
create or replace function public.gedrem_login(p_name text, p_password text)
returns table(ok boolean, token text)
language plpgsql
security definer
set search_path = public, extensions
as $$
declare u public.gemav_usuarios%rowtype;
begin
  if p_name is null or btrim(p_name) = '' then
    return query select false, ''::text; return;
  end if;
  -- senha curta demais nunca entra, nem para criar o perfil
  if p_password is null or length(p_password) < 6 then
    return query select false, ''::text; return;
  end if;

  select * into u from public.gemav_usuarios where nome = p_name;

  if not found then
    -- primeiro acesso deste perfil: a senha digitada vira a senha dele
    insert into public.gemav_usuarios(nome, senha_hash, token)
    values (p_name,
            extensions.crypt(p_password, extensions.gen_salt('bf')),
            encode(extensions.gen_random_bytes(24), 'hex'))
    returning * into u;
    return query select true, u.token; return;
  end if;

  if u.senha_hash = extensions.crypt(p_password, u.senha_hash) then
    return query select true, u.token; return;
  end if;

  return query select false, ''::text;
end;
$$;

-- ----------------------------------------------------------------------
-- Trocar a senha de um perfil (o Gestor confirma com a senha dele)
-- ----------------------------------------------------------------------
create or replace function public.admin_reset_password(
  p_admin_name text, p_admin_password text,
  p_target_name text, p_new_password text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare a public.gemav_usuarios%rowtype;
begin
  if p_new_password is null or length(p_new_password) < 6 then return false; end if;

  select * into a from public.gemav_usuarios where nome = p_admin_name;
  if not found then return false; end if;
  if a.senha_hash <> extensions.crypt(p_admin_password, a.senha_hash) then return false; end if;

  insert into public.gemav_usuarios(nome, senha_hash, token)
  values (p_target_name,
          extensions.crypt(p_new_password, extensions.gen_salt('bf')),
          encode(extensions.gen_random_bytes(24), 'hex'))
  on conflict (nome) do update
    set senha_hash = excluded.senha_hash,
        token      = excluded.token,
        trocado_em = now();
  return true;
end;
$$;

revoke all on function public.gedrem_login(text, text) from public;
revoke all on function public.admin_reset_password(text, text, text, text) from public;
grant execute on function public.gedrem_login(text, text) to anon, authenticated;
grant execute on function public.admin_reset_password(text, text, text, text) to anon, authenticated;

-- ----------------------------------------------------------------------
-- Pasta de documentos do sistema (ofícios, biblioteca, publicação do app)
-- ----------------------------------------------------------------------
insert into storage.buckets (id, name, public)
values ('gemav-docs', 'gemav-docs', true)
on conflict (id) do update set public = true;

drop policy if exists gemav_docs_ler    on storage.objects;
drop policy if exists gemav_docs_criar  on storage.objects;
drop policy if exists gemav_docs_trocar on storage.objects;
drop policy if exists gemav_docs_apagar on storage.objects;

create policy gemav_docs_ler    on storage.objects for select using (bucket_id = 'gemav-docs');
create policy gemav_docs_criar  on storage.objects for insert with check (bucket_id = 'gemav-docs');
create policy gemav_docs_trocar on storage.objects for update using (bucket_id = 'gemav-docs') with check (bucket_id = 'gemav-docs');
create policy gemav_docs_apagar on storage.objects for delete using (bucket_id = 'gemav-docs');
