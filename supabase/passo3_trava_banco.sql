-- =====================================================================
-- PASSO 3 — Trava no banco: só quem tem acesso ativo lê/grava os dados
-- Aplicar DEPOIS de publicar o app novo e de conferir que todas as
-- contas existentes têm acesso ativo em public.acessos.
-- =====================================================================
drop policy if exists user_own_data on public.monthly_data;
drop policy if exists user_own_profile on public.profiles;

create policy user_own_data on public.monthly_data
  for all to authenticated
  using      ((select auth.uid()) = user_id and (select public.tem_acesso()))
  with check ((select auth.uid()) = user_id and (select public.tem_acesso()));

create policy user_own_profile on public.profiles
  for all to authenticated
  using      ((select auth.uid()) = id and (select public.tem_acesso()))
  with check ((select auth.uid()) = id and (select public.tem_acesso()));
