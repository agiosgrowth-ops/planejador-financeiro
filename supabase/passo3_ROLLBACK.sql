-- Volta as regras originais (sem exigir acesso ativo). Use só em emergência.
drop policy if exists user_own_data on public.monthly_data;
drop policy if exists user_own_profile on public.profiles;
create policy user_own_data on public.monthly_data for all to public using (auth.uid() = user_id);
create policy user_own_profile on public.profiles for all to public using (auth.uid() = id);
