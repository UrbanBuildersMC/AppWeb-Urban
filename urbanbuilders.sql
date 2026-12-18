-- URBANBUILDERS / SUPABASE
-- Esquema desplegado en el proyecto yhbwrjfyvkfewnkqbbuh.
-- Ejecutar solo en una base nueva o tras revisar las tablas existentes.

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to anon, authenticated;

create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 email text,
 role text not null default 'user' check (role in ('user','admin')),
 created_at timestamptz not null default now()
);
create table if not exists public.ub_builds (
 id bigint primary key, name text not null, author text not null,
 img text not null, approved boolean not null default false,
 created_at timestamptz not null default now()
);
create table if not exists public.ub_servers (
 id bigint primary key, name text not null, ip text not null,
 img text, discord text, created_at timestamptz not null default now()
);
create table if not exists public.ub_tools (
 id text primary key, name text not null, url text not null,
 icon text, created_at timestamptz not null default now()
);
create table if not exists public.ub_announcements (
 id bigint primary key, title text not null, tag text not null default 'Novedad',
 body text not null, created_at timestamptz not null default now()
);
create table if not exists public.ub_players (
 id bigint generated always as identity primary key, nickname text not null,
 first_seen timestamptz not null default now(), last_seen timestamptz not null default now(),
 visits integer not null default 1
);
create table if not exists public.ub_visits (
 id bigint generated always as identity primary key,
 visited_at timestamptz not null default now(),
 day date generated always as ((visited_at at time zone 'utc')::date) stored
);
-- Compatibilidad si se migra desde la primera versión de la tabla de jugadores.
do $$ begin
 if not exists(select 1 from information_schema.columns where table_schema='public' and table_name='ub_players' and column_name='id') then
   alter table public.ub_players drop constraint if exists ub_players_pkey;
   alter table public.ub_players add column id bigint generated always as identity;
   alter table public.ub_players add primary key(id);
 end if;
end $$;

create index if not exists ub_builds_approved_created_idx on public.ub_builds(approved,created_at desc);
create index if not exists ub_visits_day_idx on public.ub_visits(day);

-- Función interna: solo comprueba el rol almacenado en profiles.
create or replace function private.is_ub_admin()
returns boolean language sql stable security definer set search_path=''
as $$ select exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.role='admin'); $$;
revoke all on function private.is_ub_admin() from public;
grant execute on function private.is_ub_admin() to anon,authenticated;

-- Crear perfil automáticamente al registrarse con Google.
create or replace function public.ub_new_profile()
returns trigger language plpgsql security definer set search_path=''
as $$ begin
 insert into public.profiles(id,email,role) values(new.id,new.email,'user')
 on conflict(id) do update set email=excluded.email;
 return new;
end; $$;
revoke all on function public.ub_new_profile() from public,anon,authenticated;
drop trigger if exists ub_auth_user_profile on auth.users;
create trigger ub_auth_user_profile after insert on auth.users for each row execute function public.ub_new_profile();

-- RLS: todas las tablas públicas quedan protegidas.
alter table public.profiles enable row level security;
alter table public.ub_builds enable row level security;
alter table public.ub_servers enable row level security;
alter table public.ub_tools enable row level security;
alter table public.ub_announcements enable row level security;
alter table public.ub_players enable row level security;
alter table public.ub_visits enable row level security;

-- Perfiles: el usuario ve su perfil; admins pueden consultar perfiles. No se puede autoasignar admin.
drop policy if exists "profile read own" on public.profiles;
create policy "profile read own" on public.profiles for select to authenticated using(id=(select auth.uid()) or private.is_ub_admin());
drop policy if exists "profile update own non role" on public.profiles;
create policy "profile update own non role" on public.profiles for update to authenticated using(id=(select auth.uid())) with check(id=(select auth.uid()) and role='user');

-- Construcciones: lectura pública solo aprobadas, envío pendiente público, moderación solo admin.
drop policy if exists "public read approved builds" on public.ub_builds;
drop policy if exists "public submit pending builds" on public.ub_builds;
drop policy if exists "admin manage builds" on public.ub_builds;
drop policy if exists "read approved builds or admin" on public.ub_builds;
drop policy if exists "submit pending builds" on public.ub_builds;
drop policy if exists "admin update builds" on public.ub_builds;
drop policy if exists "admin delete builds" on public.ub_builds;
create policy "read approved builds or admin" on public.ub_builds for select to anon,authenticated using(approved=true or private.is_ub_admin());
create policy "submit pending builds" on public.ub_builds for insert to anon,authenticated with check(approved=false or private.is_ub_admin());
create policy "admin update builds" on public.ub_builds for update to authenticated using(private.is_ub_admin()) with check(private.is_ub_admin());
create policy "admin delete builds" on public.ub_builds for delete to authenticated using(private.is_ub_admin());

-- Datos públicos administrables solo por administradores.
drop policy if exists "public read servers" on public.ub_servers;
create policy "public read servers" on public.ub_servers for select to anon,authenticated using(true);
drop policy if exists "admin manage servers" on public.ub_servers;
drop policy if exists "admin insert servers" on public.ub_servers;
create policy "admin insert servers" on public.ub_servers for insert to authenticated with check(private.is_ub_admin());
drop policy if exists "admin update servers" on public.ub_servers;
create policy "admin update servers" on public.ub_servers for update to authenticated using(private.is_ub_admin()) with check(private.is_ub_admin());
drop policy if exists "admin delete servers" on public.ub_servers;
create policy "admin delete servers" on public.ub_servers for delete to authenticated using(private.is_ub_admin());
drop policy if exists "public read tools" on public.ub_tools;
create policy "public read tools" on public.ub_tools for select to anon,authenticated using(true);
drop policy if exists "admin manage tools" on public.ub_tools;
drop policy if exists "admin insert tools" on public.ub_tools;
create policy "admin insert tools" on public.ub_tools for insert to authenticated with check(private.is_ub_admin());
drop policy if exists "admin update tools" on public.ub_tools;
create policy "admin update tools" on public.ub_tools for update to authenticated using(private.is_ub_admin()) with check(private.is_ub_admin());
drop policy if exists "admin delete tools" on public.ub_tools;
create policy "admin delete tools" on public.ub_tools for delete to authenticated using(private.is_ub_admin());
drop policy if exists "public read announcements" on public.ub_announcements;
create policy "public read announcements" on public.ub_announcements for select to anon,authenticated using(true);
drop policy if exists "admin manage announcements" on public.ub_announcements;
drop policy if exists "admin insert announcements" on public.ub_announcements;
create policy "admin insert announcements" on public.ub_announcements for insert to authenticated with check(private.is_ub_admin());
drop policy if exists "admin update announcements" on public.ub_announcements;
create policy "admin update announcements" on public.ub_announcements for update to authenticated using(private.is_ub_admin()) with check(private.is_ub_admin());
drop policy if exists "admin delete announcements" on public.ub_announcements;
create policy "admin delete announcements" on public.ub_announcements for delete to authenticated using(private.is_ub_admin());

-- Métricas: cualquiera puede registrar una visita; solo admin puede leerlas.
drop policy if exists "public register visits" on public.ub_visits;
create policy "public register visits" on public.ub_visits for insert to anon,authenticated with check(true);
drop policy if exists "admin read visits" on public.ub_visits;
create policy "admin read visits" on public.ub_visits for select to authenticated using(private.is_ub_admin());
-- Jugadores: no se permiten escrituras directas; el RPC validado gestiona el contador.
drop policy if exists "public register player activity" on public.ub_players;
drop policy if exists "public update player activity" on public.ub_players;
drop policy if exists "public insert player activity" on public.ub_players;
drop policy if exists "admin read players" on public.ub_players;
create policy "public insert player activity" on public.ub_players for insert to anon,authenticated with check (nickname ~ '^[A-Za-z0-9_]{3,16}$');
create policy "admin read players" on public.ub_players for select to authenticated using(private.is_ub_admin());
revoke insert,update,delete on public.ub_players from anon,authenticated;
grant insert on public.ub_players to anon,authenticated;
grant select on public.ub_players to authenticated;

-- Permisos explícitos del Data API (siempre combinados con RLS).
grant select on public.ub_builds,public.ub_servers,public.ub_tools,public.ub_announcements to anon,authenticated;
grant insert on public.ub_builds,public.ub_visits to anon,authenticated;
grant select,insert,update,delete on public.profiles,public.ub_builds,public.ub_servers,public.ub_tools,public.ub_announcements,public.ub_visits to authenticated;
grant usage,select on sequence public.ub_visits_id_seq to anon,authenticated;

-- Bucket público para servir imágenes aprobadas. Solo administradores pueden subir/modificar.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('ub-builds','ub-builds',true,10485760,array['image/png','image/jpeg','image/webp'])
on conflict(id) do update set public=true,file_size_limit=10485760,allowed_mime_types=array['image/png','image/jpeg','image/webp'];
drop policy if exists "public read ub build images" on storage.objects;
create policy "public read ub build images" on storage.objects for select to anon,authenticated using(bucket_id='ub-builds');
drop policy if exists "admin upload ub build images" on storage.objects;
create policy "admin upload ub build images" on storage.objects for insert to authenticated with check(bucket_id='ub-builds' and private.is_ub_admin());
drop policy if exists "admin update ub build images" on storage.objects;
create policy "admin update ub build images" on storage.objects for update to authenticated using(bucket_id='ub-builds' and private.is_ub_admin()) with check(bucket_id='ub-builds' and private.is_ub_admin());
drop policy if exists "admin delete ub build images" on storage.objects;
create policy "admin delete ub build images" on storage.objects for delete to authenticated using(bucket_id='ub-builds' and private.is_ub_admin());

-- Semillas de servidores y herramientas ya presentes en el HTML original.
insert into public.ub_servers(id,name,ip,img,discord) values
(1,'Builders Refuge','buildersrefuge.com','https://mc-heads.net/avatar/Notch/64','https://discord.com/invite/kWhUjZK3an') on conflict(id) do nothing;
insert into public.ub_tools(id,name,url,icon) values
('hue','Editor de paletas','https://1280px.github.io/hueblocks/','https://1280px.github.io/hueblocks/favicon.ico'),
('axiom','Axiom Assets','https://axiomassets.net/browse','https://axiomassets.net/favicon.ico'),
('tripo','Image to 3D','https://studio.tripo3d.ai/es','https://studio.tripo3d.ai/favicon.ico'),
('obj','ObjToSchem','https://objtoschematic.com/','https://objtoschematic.com/favicon.ico'),
('acad','Academy','https://docs.google.com/document/d/1-o4dyb0ahlnn4tDgWfoTvUEQ2yBKDx_9qnUFWMJXgY0/edit?tab=t.0#heading=h.v5w7wfo880n','logo.png')
on conflict(id) do nothing;

-- Tiempo real para contenido dinámico.
do $$ begin alter publication supabase_realtime add table public.ub_builds; exception when duplicate_object then null; when undefined_object then null; end $$;
do $$ begin alter publication supabase_realtime add table public.ub_servers; exception when duplicate_object then null; when undefined_object then null; end $$;
do $$ begin alter publication supabase_realtime add table public.ub_tools; exception when duplicate_object then null; when undefined_object then null; end $$;
do $$ begin alter publication supabase_realtime add table public.ub_announcements; exception when duplicate_object then null; when undefined_object then null; end $$;

-- Tras iniciar sesión con Google por primera vez, asigna el rol admin desde SQL Editor:
-- update public.profiles set role='admin' where email='TU_CORREO_GOOGLE';
