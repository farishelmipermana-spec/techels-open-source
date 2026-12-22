-- Techels License Management Schema for Supabase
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
  created_at timestamptz not null default now()
);

-- Enable Row Level Security
alter table public.licenses enable row level security;

-- Deny direct table access from anon key; use RPC functions instead
create policy "No direct anon access" on public.licenses
  for all using (false);

-- RPC: Activate or verify a license key for a specific HWID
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
  v_hwid text := trim(coalesce(p_hwid, ''));
begin
  if v_key = '' or v_hwid = '' then
    return jsonb_build_object(
      'valid', false,
      'message', 'License key and HWID are required.'
    );
  end if;

  select * into v_lic
  from public.licenses
  where license_key = v_key
  for update;

  if not found then
    return jsonb_build_object(
      'valid', false,
      'message', 'License key not found.'
    );
  end if;

  if not v_lic.is_active then
    return jsonb_build_object(
      'valid', false,
      'message', 'License has been revoked or deactivated.'
    );
  end if;

  if v_lic.expires_at is not null and v_lic.expires_at < now() then
    return jsonb_build_object(
      'valid', false,
      'message', 'License has expired.'
    );
  end if;

  -- Bind HWID on first activation
  if v_lic.hwid is null or v_lic.hwid = '' then
    update public.licenses
    set hwid = v_hwid,
        activated_at = now(),
        last_verified_at = now()
    where id = v_lic.id;
  elsif v_lic.hwid <> v_hwid then
    return jsonb_build_object(
      'valid', false,
      'message', 'License is already bound to another device.'
    );
  else
    update public.licenses
    set last_verified_at = now()
    where id = v_lic.id;
  end if;

  return jsonb_build_object(
    'valid', true,
    'tier', v_lic.tier,
    'license_key', v_lic.license_key,
    'expires_at', extract(epoch from v_lic.expires_at)::bigint,
    'message', 'License verified successfully.'
  );
end;
$$;

revoke all on function public.verify_or_activate_license(text, text) from public;
grant execute on function public.verify_or_activate_license(text, text) to anon, authenticated;
