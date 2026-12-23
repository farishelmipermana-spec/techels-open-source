import { invoke } from '@tauri-apps/api/core';
import type { CommandResult, LicenseStatus, SystemSpecs, TweakStates } from './types';

const isTauri = (): boolean =>
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

const WEB_HWID_KEY = 'techels_web_hwid';
const WEB_LICENSE_KEY = 'techels_web_license';

function getWebHwid(): string {
  if (typeof window === 'undefined') return 'WEB-HWID-0000';
  let hwid = localStorage.getItem(WEB_HWID_KEY);
  if (!hwid) {
    const id =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID().toUpperCase()
        : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`.toUpperCase();
    hwid = `WEB-${id}`;
    localStorage.setItem(WEB_HWID_KEY, hwid);
  }
  return hwid;
}

async function activateViaSupabaseWeb(token: string): Promise<LicenseStatus> {
  const hwid = getWebHwid();
  const url = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.trim();
  const anonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)?.trim();

  if (!url || !anonKey) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid,
      license_key: null,
      expires_at: null,
      message: 'Supabase is not configured (set VITE_SUPABASE_URL & VITE_SUPABASE_ANON_KEY in .env)',
    };
  }

  const endpoint = `${url.replace(/\/+$/, '')}/rest/v1/rpc/verify_or_activate_license`;
  try {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: anonKey,
        Authorization: `Bearer ${anonKey}`,
      },
      body: JSON.stringify({
        p_license_key: token,
        p_hwid: hwid,
      }),
    });

    const body = (await resp.json().catch(() => ({}))) as {
      valid?: boolean;
      message?: string;
      tier?: string;
      expires_at?: number | null;
    };

    if (!resp.ok || !body.valid) {
      return {
        licensed: false,
        tier: 'UNLICENSED',
        hwid,
        license_key: null,
        expires_at: null,
        message: body.message || `Verification failed (HTTP ${resp.status})`,
      };
    }

    const status: LicenseStatus = {
      licensed: true,
      tier: body.tier || 'PRO',
      hwid,
      license_key: token,
      expires_at: body.expires_at ?? null,
      message: body.message || 'License activated',
    };
    localStorage.setItem(WEB_LICENSE_KEY, JSON.stringify(status));
    return status;
  } catch (err) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid,
      license_key: null,
      expires_at: null,
      message: `Network error contacting Supabase: ${String(err)}`,
    };
  }
}

export async function callBackend<T>(
  command: string,
  args?: Record<string, unknown>,
  fallback?: T
): Promise<T> {
  if (isTauri()) {
    try {
      return await invoke<T>(command, args);
    } catch (err) {
      if (fallback !== undefined) {
        return fallback;
      }
      throw err;
    }
  }
  if (command === 'activate_license') {
    const token = typeof args?.token === 'string' ? args.token.trim() : '';
    return (await activateViaSupabaseWeb(token)) as unknown as T;
  }
  if (command === 'get_license_status') {
    const saved = typeof window !== 'undefined' ? localStorage.getItem(WEB_LICENSE_KEY) : null;
    if (saved) {
      try {
        return JSON.parse(saved) as T;
      } catch {
        localStorage.removeItem(WEB_LICENSE_KEY);
      }
    }
    return { ...defaultLicenseStatus, hwid: getWebHwid() } as unknown as T;
  }
  if (command === 'deactivate_license') {
    if (typeof window !== 'undefined') {
      localStorage.removeItem(WEB_LICENSE_KEY);
    }
    return emptyResult('License deactivated') as unknown as T;
  }
  if (fallback !== undefined) {
    return fallback;
  }
  return {
    success: true,
    message: `[PREVIEW] ${command} executed`,
    output: `SIMULATED: ${command}(${JSON.stringify(args ?? {})})`,
  } as unknown as T;
}

export const defaultSpecs: SystemSpecs = {
  cpu: 'AMD RYZEN 7 7800X3D 8-CORE',
  gpu: 'NVIDIA GEFORCE RTX 4070 SUPER',
  ram_used_gb: 11.4,
  ram_total_gb: 32.0,
  windows_version: 'Windows 11 Pro (26100)',
  is_admin: true,
};

export const defaultTweaks: TweakStates = {
  hags: true,
  game_dvr_disabled: true,
  cpu_priority_optimal: true,
  fullscreen_opt_disabled: false,
  telemetry_disabled: true,
  background_uwp_disabled: false,
  auto_restart_disabled: true,
  nagle_disabled: false,
};

export const emptyResult = (msg: string): CommandResult => ({
  success: true,
  message: msg,
  output: msg,
});

export const defaultLicenseStatus: LicenseStatus = {
  licensed: false,
  tier: 'UNLICENSED',
  hwid: 'PREVIEW-HWID-0000-0000-0000',
  license_key: null,
  expires_at: null,
  message: 'Preview mode — activation required in desktop build',
};
