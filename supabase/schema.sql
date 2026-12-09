-- Atalaya: esquema para Supabase (PostgreSQL)
-- No hace falta CREATE DATABASE: Supabase ya trae la base "postgres".

create table if not exists public.zonas_vigiladas (
  id_zonas      int generated always as identity primary key,
  nombre_zona   varchar(200) not null
                check (char_length(btrim(nombre_zona)) between 2 and 200),
  latitud       numeric(8,5) not null check (latitud between -90.0 and 90.0),
  longitud      numeric(9,5) not null check (longitud between -180.0 and 180.0),
  mag_minima    numeric(4,2) not null check (mag_minima between 0.0 and 10.0),
  tem_minima    numeric(5,2) not null check (tem_minima between -50.0 and 60.0),
  viento_maximo numeric(6,2) not null check (viento_maximo between 0.0 and 400.0),
  activo        boolean not null default true,
  creado_en     timestamptz not null default now()
);

create table if not exists public.alertas_detectadas (
  id_alertas    int generated always as identity primary key,
  id_zonas      int references public.zonas_vigiladas (id_zonas) on delete set null,
  tipo_amenaza  varchar(20) not null
                check (tipo_amenaza in ('sismo', 'terremoto', 'tormenta', 'huracan', 'temperatura')),
  valor_medido  numeric(8,2) not null,
  nivel_riesgo  varchar(20) not null
                check (nivel_riesgo in ('bajo', 'medio', 'alto', 'critico')),
  revisado      boolean not null default false,
  detectado_en  timestamptz not null default now()
);

create table if not exists public.security_logs (
  id_security     int generated always as identity primary key,
  rol_usuario     varchar(20) not null check (rol_usuario in ('Visitante', 'Operador')),
  tipo_evento     varchar(50) not null,
  detalle_bloqueo varchar(500) not null,
  fecha_evento    timestamptz not null default now()
);

-- Índices útiles para las consultas del panel
create index if not exists idx_alertas_zona      on public.alertas_detectadas (id_zonas);
create index if not exists idx_alertas_revisado  on public.alertas_detectadas (revisado, detectado_en desc);
create index if not exists idx_logs_fecha        on public.security_logs (fecha_evento desc);

-- Seguridad a nivel de fila (A01). Sin políticas, nadie con la clave anon puede leer ni escribir.
-- Ejecuta después policies.sql para dar acceso según el rol.
alter table public.zonas_vigiladas    enable row level security;
alter table public.alertas_detectadas enable row level security;
alter table public.security_logs      enable row level security;
