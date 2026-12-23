-- Techels License Management Schema for Supabase (Hardened Edition)
-- Run this in your Supabase SQL Editor

create table if not exists public.licenses (
  id uuid primary key default gen_random_uuid(),
  license_key text unique not null,
  hwid text,
  tier text not null default 'PRO' check (tier in ('FREE', 'PRO')),
  is_active boolean not null default true,
  expires_at timestamptz,
  activated_at timestamptz,
  last_verified_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  constraint licenses_key_len_chk check (char_length(license_key) between 12 and 128),
  constraint licenses_hwid_len_chk check (hwid is null or char_length(hwid) <= 64)
);

-- Audit & Rate-Limiting table to stop brute-force & HWID-squatting attacks
create table if not exists public.license_activation_attempts (
  id bigserial primary key,
  hwid text not null,
  key_fingerprint text not null,
  succeeded boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_lic_attempts_hwid_time
  on public.license_activation_attempts (hwid, created_at desc);

create index if not exists idx_lic_attempts_time
  on public.license_activation_attempts (created_at desc);

-- Enable Row Level Security on all tables
alter table public.licenses enable row level security;
alter table public.license_activation_attempts enable row level security;

-- Deny all direct table access from anon/authenticated roles
drop policy if exists "No direct anon access" on public.licenses;
create policy "No direct anon access" on public.licenses
  for all using (false);

drop policy if exists "No direct anon access" on public.license_activation_attempts;
create policy "No direct anon access" on public.license_activation_attempts
  for all using (false);

-- RPC: Hardened activation & verification with rate-limiting and uniform error responses
create or replace function public.verify_or_activate_license(
  p_license_key text,
  p_hwid text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_lic public.licenses%rowtype;
  v_key text := trim(coalesce(p_license_key, ''));
  v_hwid text := upper(trim(coalesce(p_hwid, '')));
  v_fingerprint text;
  v_hwid_failures integer;
  v_global_failures integer;
begin
  -- 1. Strict input length & format validation
  if char_length(v_key) < 12 or char_length(v_key) > 128 then
    return jsonb_build_object(
      'valid', false,
      'message', 'Invalid license key or device identifier format.'
    );
  end if;

  if v_hwid !~ '^[A-Z0-9][A-Z0-9_-]{7,63}$' then
    return jsonb_build_object(
      'valid', false,
      'message', 'Invalid license key or device identifier format.'
    );
  end if;

  v_fingerprint := md5(v_key);

  -- 2. Per-HWID rate limit: max 5 failed attempts within 15 minutes
  select count(*) into v_hwid_failures
  from public.license_activation_attempts
  where hwid = v_hwid
    and succeeded = false
    and created_at > now() - interval '15 minutes';

  if v_hwid_failures >= 5 then
    return jsonb_build_object(
      'valid', false,
      'message', 'Too many failed attempts. Please wait 15 minutes before retrying.'
    );
  end if;

  -- 3. Global anti-rotation rate limit: max 30 failed attempts per minute across all HWIDs
  select count(*) into v_global_failures
  from public.license_activation_attempts
  where succeeded = false
    and created_at > now() - interval '1 minute';

  if v_global_failures >= 30 then
    return jsonb_build_object(
      'valid', false,
      'message', 'Activation service busy. Please wait a moment and try again.'
    );
  end if;

  -- Opportunistic cleanup of attempt logs older than 7 days
  delete from public.license_activation_attempts
  where created_at < now() - interval '7 days';

  -- 4. Lock row & validate license with uniform error messages to prevent enumeration
  select * into v_lic
  from public.licenses
  where license_key = v_key
  for update;

  if not found
     or not v_lic.is_active
     or (v_lic.expires_at is not null and v_lic.expires_at < now())
  then
    insert into public.license_activation_attempts (hwid, key_fingerprint, succeeded)
    values (v_hwid, v_fingerprint, false);

    return jsonb_build_object(
      'valid', false,
      'message', 'Invalid, expired, or inactive license key.'
    );
  end if;

  -- 5. Bind HWID on first activation or verify existing binding
  if v_lic.hwid is null or v_lic.hwid = '' then
    update public.licenses
    set hwid = v_hwid,
        activated_at = now(),
        last_verified_at = now()
    where id = v_lic.id;
  elsif upper(v_lic.hwid) <> v_hwid then
    insert into public.license_activation_attempts (hwid, key_fingerprint, succeeded)
    values (v_hwid, v_fingerprint, false);

    return jsonb_build_object(
      'valid', false,
      'message', 'License cannot be activated on this device.'
    );
  else
    update public.licenses
    set last_verified_at = now()
    where id = v_lic.id;
  end if;

  insert into public.license_activation_attempts (hwid, key_fingerprint, succeeded)
  values (v_hwid, v_fingerprint, true);

  return jsonb_build_object(
    'valid', true,
    'tier', v_lic.tier,
    'issued_at', extract(epoch from now())::bigint,
    'expires_at', case
      when v_lic.expires_at is not null then extract(epoch from v_lic.expires_at)::bigint
      else null
    end,
    'message', 'License verified successfully.'
  );
end;
$$;

revoke all on function public.verify_or_activate_license(text, text) from public;

-- HYBRID MODE (default): allows hardened RPC calls from client anon key AND Edge Function.
grant execute on function public.verify_or_activate_license(text, text) to anon, authenticated, service_role;

-- STRICT EDGE-FUNCTION-ONLY MODE (optional):
-- Once `supabase/functions/activate-license` is deployed with ED25519_PRIVATE_KEY_PKCS8_B64,
-- uncomment the line below so clients MUST go through the Ed25519-signing Edge Function:
-- revoke execute on function public.verify_or_activate_license(text, text) from anon, authenticated;
