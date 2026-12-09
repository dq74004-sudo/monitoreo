-- Atalaya: políticas RLS para Supabase (PostgreSQL)
-- Ejecutar DESPUÉS de schema.sql.
--
-- Modelo de roles:
--   Visitante = sin login (clave anon). Solo consulta.
--   Operador  = usuario de Supabase Auth con app_metadata.rol_usuario = 'Operador'.
--
-- IMPORTANTE: el rol se lee de app_metadata, NO de user_metadata.
-- user_metadata lo puede editar el propio usuario desde el navegador;
-- app_metadata solo se cambia con SQL / panel / service_role.

-- ---------------------------------------------------------------
-- Función auxiliar: ¿la sesión actual es Operador?
-- ---------------------------------------------------------------
create or replace function public.es_operador()
returns boolean
language sql
stable
set search_path = ''
as $$
  select coalesce((select auth.jwt() -> 'app_metadata' ->> 'rol_usuario'), '') = 'Operador';
$$;

-- ---------------------------------------------------------------
-- Permisos a nivel de tabla (segunda capa, además de RLS)
-- ---------------------------------------------------------------
revoke delete on public.zonas_vigiladas, public.alertas_detectadas, public.security_logs
  from anon, authenticated;

-- Los logs son de solo agregar: nadie los edita desde el cliente.
revoke update on public.security_logs from anon, authenticated;

-- En alertas, el Operador solo puede cambiar "revisado".
revoke update on public.alertas_detectadas from anon, authenticated;
grant  update (revisado) on public.alertas_detectadas to authenticated;

-- El Visitante (anon) no escribe en zonas ni en alertas.
revoke insert, update on public.zonas_vigiladas    from anon;
revoke insert, update on public.alertas_detectadas from anon;

-- ---------------------------------------------------------------
-- ZONAS_VIGILADAS
-- ---------------------------------------------------------------
drop policy if exists zonas_select_todos     on public.zonas_vigiladas;
drop policy if exists zonas_insert_operador  on public.zonas_vigiladas;
drop policy if exists zonas_update_operador  on public.zonas_vigiladas;

create policy zonas_select_todos
  on public.zonas_vigiladas for select
  to anon, authenticated
  using (true);

create policy zonas_insert_operador
  on public.zonas_vigiladas for insert
  to authenticated
  with check (public.es_operador());

create policy zonas_update_operador
  on public.zonas_vigiladas for update
  to authenticated
  using (public.es_operador())
  with check (public.es_operador());

-- ---------------------------------------------------------------
-- ALERTAS_DETECTADAS
-- ---------------------------------------------------------------
drop policy if exists alertas_select_todos     on public.alertas_detectadas;
drop policy if exists alertas_insert_operador  on public.alertas_detectadas;
drop policy if exists alertas_update_operador  on public.alertas_detectadas;

create policy alertas_select_todos
  on public.alertas_detectadas for select
  to anon, authenticated
  using (true);

-- Nota: si las alertas las genera el frontend de cualquier visitante al detectar
-- datos de USGS / Open-Meteo, este insert fallaría para Visitante. En ese caso
-- lo ideal es crearlas desde una Edge Function (service_role), no desde el cliente.
create policy alertas_insert_operador
  on public.alertas_detectadas for insert
  to authenticated
  with check (public.es_operador());

create policy alertas_update_operador
  on public.alertas_detectadas for update
  to authenticated
  using (public.es_operador())
  with check (public.es_operador());

-- ---------------------------------------------------------------
-- SECURITY_LOGS (auditoría)
-- ---------------------------------------------------------------
drop policy if exists logs_select_operador on public.security_logs;
drop policy if exists logs_insert_todos    on public.security_logs;

create policy logs_select_operador
  on public.security_logs for select
  to authenticated
  using (public.es_operador());

-- El Visitante también genera eventos (inputs inválidos), así que anon puede insertar,
-- pero solo como 'Visitante'. Así nadie puede falsificar logs a nombre de un Operador.
create policy logs_insert_todos
  on public.security_logs for insert
  to anon, authenticated
  with check (rol_usuario = 'Visitante' or public.es_operador());

-- ---------------------------------------------------------------
-- Cómo dar el rol Operador a un usuario (ejecutar una vez por usuario)
-- El usuario debe cerrar sesión y volver a entrar para que el JWT se actualice.
-- ---------------------------------------------------------------
-- update auth.users
--    set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb)
--                            || '{"rol_usuario": "Operador"}'::jsonb
--  where email = 'operador@ejemplo.com';
