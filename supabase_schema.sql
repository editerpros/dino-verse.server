-- Run this in your Supabase SQL Editor to create the players table
create table if not exists public.players (
  id uuid primary key default gen_random_uuid(),
  username text not null,
  username_lower text not null unique,
  password_hash text,
  google_id text unique,
  high_score integer not null default 0,
  dino_level integer not null default 1,
  coins integer not null default 0,
  equipped_skin text not null default 'classic',
  profile_data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_players_high_score on public.players (high_score desc);
