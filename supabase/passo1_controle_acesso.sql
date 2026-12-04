-- =====================================================================
-- PASSO 1 — Controle de acesso do Planejador Financeiro
-- Não altera nada do que o app usa hoje (profiles / monthly_data).
-- Só cria as tabelas e funções novas e libera VITALÍCIO para todas as
-- contas que já existem. O bloqueio real só entra no Passo 3.
-- =====================================================================

-- 1) Quem tem acesso (por e-mail — vale mesmo antes da pessoa criar conta)
create table if not exists public.acessos (
  email          text primary key,
  vitalicio      boolean     not null default false,
  valido_ate     timestamptz,
  origem         text        not null default 'manual',  -- cliente_existente | manual | demo | codigo | hotmart
  observacao     text,
  criado_em      timestamptz not null default now(),
  atualizado_em  timestamptz not null default now()
);
alter table public.acessos enable row level security;  -- sem policies: só as funções abaixo leem/escrevem

-- 2) Códigos de acesso (uso único)
create table if not exists public.codigos_acesso (
  codigo           text primary key,
  vitalicio        boolean     not null default true,
  minutos          integer,
  observacao       text,
  criado_em        timestamptz not null default now(),
  usado_por_email  text,
  usado_em         timestamptz
);
alter table public.codigos_acesso enable row level security;

-- 3) Administradores (quem pode liberar acesso pelo painel)
create table if not exists public.admins (
  email text primary key
);
alter table public.admins enable row level security;

-- ---------------------------------------------------------------------
-- Funções de leitura do usuário logado
-- ---------------------------------------------------------------------
create or replace function public._meu_email()
returns text language sql stable set search_path = '' as $$
  select lower(coalesce(auth.jwt() ->> 'email', ''));
$$;

create or replace function public.tem_acesso()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.acessos a
    where a.email = public._meu_email()
      and (a.vitalicio or a.valido_ate > now())
  );
$$;

create or replace function public.meu_acesso()
returns json language sql stable security definer set search_path = '' as $$
  select json_build_object(
    'ativo',      coalesce(bool_or(a.vitalicio or a.valido_ate > now()), false),
    'vitalicio',  coalesce(bool_or(a.vitalicio), false),
    'valido_ate', max(a.valido_ate),
    'agora',      now()
  )
  from public.acessos a
  where a.email = public._meu_email();
$$;

-- ---------------------------------------------------------------------
-- Resgate de código pelo usuário
-- ---------------------------------------------------------------------
create or replace function public.resgatar_codigo(p_codigo text)
returns json language plpgsql security definer set search_path = '' as $$
declare
  v_email text := public._meu_email();
  v_cod   public.codigos_acesso;
begin
  if v_email = '' then
    return json_build_object('ok', false, 'erro', 'Faça login primeiro.');
  end if;

  update public.codigos_acesso
     set usado_por_email = v_email, usado_em = now()
   where codigo = upper(trim(p_codigo)) and usado_em is null
  returning * into v_cod;

  if v_cod.codigo is null then
    return json_build_object('ok', false, 'erro', 'Código inválido ou já utilizado.');
  end if;

  insert into public.acessos as a (email, vitalicio, valido_ate, origem, observacao)
  values (v_email, v_cod.vitalicio,
          case when v_cod.vitalicio then null else now() + make_interval(mins => coalesce(v_cod.minutos, 30)) end,
          'codigo', v_cod.codigo)
  on conflict (email) do update set
    vitalicio     = a.vitalicio or excluded.vitalicio,
    valido_ate    = case when a.vitalicio or excluded.vitalicio then null
                         else greatest(coalesce(a.valido_ate, now()), now()) + make_interval(mins => coalesce(v_cod.minutos, 30)) end,
    origem        = 'codigo',
    observacao    = v_cod.codigo,
    atualizado_em = now();

  return json_build_object('ok', true);
end;
$$;

-- ---------------------------------------------------------------------
-- Funções do painel admin (só funcionam para e-mails em public.admins)
-- ---------------------------------------------------------------------
create or replace function public.eh_admin()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.admins where email = public._meu_email());
$$;

-- p_minutos NULL + p_vitalicio true  => vitalício
-- p_minutos = 30  + p_vitalicio false => acesso por 30 minutos (demo)
create or replace function public.admin_liberar(p_email text, p_vitalicio boolean, p_minutos integer default null, p_obs text default null)
returns json language plpgsql security definer set search_path = '' as $$
declare v_email text := lower(trim(p_email));
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  if v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'E-mail inválido'; end if;
  if not p_vitalicio and coalesce(p_minutos, 0) <= 0 then raise exception 'Informe a duração em minutos'; end if;

  insert into public.acessos as a (email, vitalicio, valido_ate, origem, observacao)
  values (v_email, p_vitalicio,
          case when p_vitalicio then null else now() + make_interval(mins => p_minutos) end,
          case when p_vitalicio then 'manual' else 'demo' end, p_obs)
  on conflict (email) do update set
    vitalicio     = excluded.vitalicio,
    valido_ate    = excluded.valido_ate,
    origem        = excluded.origem,
    observacao    = coalesce(excluded.observacao, a.observacao),
    atualizado_em = now();
  return json_build_object('ok', true);
end;
$$;

create or replace function public.admin_revogar(p_email text)
returns json language plpgsql security definer set search_path = '' as $$
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  update public.acessos set vitalicio = false, valido_ate = now(), atualizado_em = now()
   where email = lower(trim(p_email));
  return json_build_object('ok', true);
end;
$$;

create or replace function public.admin_listar()
returns table (email text, vitalicio boolean, valido_ate timestamptz, ativo boolean, origem text,
               observacao text, tem_conta boolean, atualizado_em timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  return query
    select a.email, a.vitalicio, a.valido_ate, (a.vitalicio or a.valido_ate > now()), a.origem, a.observacao,
           exists (select 1 from auth.users u where lower(u.email) = a.email), a.atualizado_em
      from public.acessos a
     order by a.atualizado_em desc;
end;
$$;

-- Contas que se cadastraram mas não têm liberação (para você ver quem está esperando)
create or replace function public.admin_sem_acesso()
returns table (email text, criado_em timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  return query
    select lower(u.email)::text, u.created_at from auth.users u
     where not exists (select 1 from public.acessos a where a.email = lower(u.email))
     order by u.created_at desc;
end;
$$;

create or replace function public._novo_codigo()
returns text language sql volatile set search_path = '' as $$
  select 'PF-' || upper(substr(md5(gen_random_uuid()::text), 1, 5)) || '-' || upper(substr(md5(gen_random_uuid()::text), 1, 5));
$$;

create or replace function public.admin_gerar_codigos(p_qtd integer, p_vitalicio boolean default true, p_minutos integer default null, p_obs text default null)
returns setof text language plpgsql security definer set search_path = '' as $$
declare i int; c text;
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  if p_qtd < 1 or p_qtd > 200 then raise exception 'Quantidade entre 1 e 200'; end if;
  for i in 1..p_qtd loop
    loop
      c := public._novo_codigo();
      exit when not exists (select 1 from public.codigos_acesso where codigo = c);
    end loop;
    insert into public.codigos_acesso (codigo, vitalicio, minutos, observacao) values (c, p_vitalicio, p_minutos, p_obs);
    return next c;
  end loop;
end;
$$;

create or replace function public.admin_listar_codigos()
returns table (codigo text, vitalicio boolean, minutos integer, observacao text, criado_em timestamptz, usado_por_email text, usado_em timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  return query select c.codigo, c.vitalicio, c.minutos, c.observacao, c.criado_em, c.usado_por_email, c.usado_em
                 from public.codigos_acesso c order by c.criado_em desc, c.codigo;
end;
$$;

-- Ninguém sem login chama nada disso
revoke execute on function public.tem_acesso(), public.meu_acesso(), public.resgatar_codigo(text), public.eh_admin(),
  public.admin_liberar(text, boolean, integer, text), public.admin_revogar(text), public.admin_listar(),
  public.admin_sem_acesso(), public.admin_gerar_codigos(integer, boolean, integer, text), public.admin_listar_codigos(),
  public._novo_codigo()
  from public, anon;
grant execute on function public.tem_acesso(), public.meu_acesso(), public.resgatar_codigo(text), public.eh_admin(),
  public.admin_liberar(text, boolean, integer, text), public.admin_revogar(text), public.admin_listar(),
  public.admin_sem_acesso(), public.admin_gerar_codigos(integer, boolean, integer, text), public.admin_listar_codigos()
  to authenticated;


-- ---------------------------------------------------------------------
-- DEMO automática: 1x por e-mail, duração configurável (config.demo_minutos)
-- ---------------------------------------------------------------------
create table if not exists public.config_acesso (
  chave text primary key,
  valor text not null
);
alter table public.config_acesso enable row level security;
insert into public.config_acesso (chave, valor) values ('demo_minutos', '60') on conflict (chave) do nothing;

create or replace function public.iniciar_demo()
returns json language plpgsql security definer set search_path = '' as $$
declare
  v_email text := public._meu_email();
  v_min   int;
begin
  if v_email = '' then return json_build_object('ok', false, 'erro', 'Faça login primeiro.'); end if;
  if exists (select 1 from public.acessos where email = v_email) then
    return json_build_object('ok', false, 'erro', 'O período de teste deste e-mail já foi utilizado.');
  end if;
  select coalesce(nullif(valor, '')::int, 60) into v_min from public.config_acesso where chave = 'demo_minutos';
  insert into public.acessos (email, vitalicio, valido_ate, origem)
  values (v_email, false, now() + make_interval(mins => coalesce(v_min, 60)), 'demo');
  return json_build_object('ok', true, 'minutos', coalesce(v_min, 60));
end;
$$;

create or replace function public.admin_config_demo(p_minutos integer)
returns json language plpgsql security definer set search_path = '' as $$
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  if p_minutos < 1 or p_minutos > 43200 then raise exception 'Entre 1 minuto e 30 dias'; end if;
  insert into public.config_acesso (chave, valor) values ('demo_minutos', p_minutos::text)
  on conflict (chave) do update set valor = excluded.valor;
  return json_build_object('ok', true);
end;
$$;

create or replace function public.admin_ler_config()
returns json language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.eh_admin() then raise exception 'Sem permissão'; end if;
  return (select json_object_agg(chave, valor) from public.config_acesso);
end;
$$;

revoke execute on function public.iniciar_demo(), public.admin_config_demo(integer), public.admin_ler_config() from public, anon;
grant execute on function public.iniciar_demo(), public.admin_config_demo(integer), public.admin_ler_config() to authenticated;

-- ---------------------------------------------------------------------
-- DADOS INICIAIS
-- ---------------------------------------------------------------------
-- a) Todas as contas que já existem => VITALÍCIO
insert into public.acessos (email, vitalicio, origem)
select lower(email), true, 'cliente_existente' from auth.users where email is not null
on conflict (email) do update set vitalicio = true, valido_ate = null, atualizado_em = now();

-- b) Você como administrador (e vitalício)
insert into public.admins (email) values (lower('meuplanejadorpessoal@gmail.com')) on conflict do nothing;
insert into public.acessos (email, vitalicio, origem) values (lower('meuplanejadorpessoal@gmail.com'), true, 'manual')
on conflict (email) do update set vitalicio = true, valido_ate = null;

-- c) 23 códigos vitalícios
insert into public.codigos_acesso (codigo, vitalicio, observacao)
select distinct public._novo_codigo(), true, 'Lote inicial 23 vitalícios' from generate_series(1, 23);
