import { invoke } from '@tauri-apps/api/core';
import type { CommandResult, LicenseStatus, SystemSpecs, TweakStates } from './types';

const isTauri = (): boolean =>
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

const WEB_HWID_KEY = 'techels_web_hwid';
const WEB_TOKEN_KEY = 'techels_web_signed_token';
const WEB_ONLINE_KEY = 'techels_web_license_key';

// Matches `PUBLIC_KEY_BYTES` in `src-tauri/src/license.rs`
const ED25519_PUBLIC_KEY = new Uint8Array([
  0x38, 0x79, 0x23, 0x09, 0xd9, 0xe3, 0x71, 0xf8,
  0x33, 0x39, 0xb6, 0xb7, 0xcc, 0xa6, 0x44, 0x9e,
  0xe9, 0x14, 0x9f, 0x29, 0x6d, 0xc4, 0x89, 0x23,
  0xa7, 0x47, 0xbf, 0xe8, 0xb5, 0xef, 0xa0, 0x06,
]);

// ASN.1 SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

const PRO_PROTECTED_COMMANDS = new Set([
  'execute_quick_boost',
  'set_hags',
  'set_game_dvr',
  'set_cpu_priority',
  'set_fullscreen_opt',
  'set_telemetry',
  'set_background_uwp',
  'set_auto_restart',
  'purge_temp_files',
  'set_nagle',
  'flush_dns_winsock',
  'set_dns',
  'create_restore_point',
  'export_reg_backup',
  'import_reg_backup',
  'revert_all_defaults',
]);

function getWebHwid(): string {
  if (typeof window === 'undefined') return 'WEB-HWID-00000000';
  let hwid = localStorage.getItem(WEB_HWID_KEY);
  if (!hwid || !/^WEB-[A-Z0-9-]{8,60}$/.test(hwid)) {
    const id =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID().toUpperCase()
        : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`.toUpperCase();
    hwid = `WEB-${id}`;
    localStorage.setItem(WEB_HWID_KEY, hwid);
  }
  return hwid;
}

function decodeBase64Url(input: string): Uint8Array | null {
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

interface SignedPayload {
  license_key: string;
  hwid: string;
  tier: string;
  issued_at: number;
  expires_at?: number | null;
}

async function verifyEd25519TokenWeb(token: string, expectedHwid: string): Promise<LicenseStatus> {
  const parts = token.trim().split('.');
  if (parts.length !== 2) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid: expectedHwid,
      license_key: null,
      expires_at: null,
      message: 'Invalid signed license token format',
    };
  }

  const payloadBytes = decodeBase64Url(parts[0]);
  const sigBytes = decodeBase64Url(parts[1]);
  if (!payloadBytes || !sigBytes || sigBytes.length !== 64) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid: expectedHwid,
      license_key: null,
      expires_at: null,
      message: 'Invalid license token encoding',
    };
  }

  if (typeof crypto === 'undefined' || !crypto.subtle) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid: expectedHwid,
      license_key: null,
      expires_at: null,
      message: 'WebCrypto API unavailable for signature verification',
    };
  }

  try {
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + ED25519_PUBLIC_KEY.length);
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(ED25519_PUBLIC_KEY, ED25519_SPKI_PREFIX.length);

    const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
    const validSig = await crypto.subtle.verify(
      { name: 'Ed25519' },
      key,
      sigBytes as BufferSource,
      payloadBytes as BufferSource
    );
    if (!validSig) {
      return {
        licensed: false,
        tier: 'UNLICENSED',
        hwid: expectedHwid,
        license_key: null,
        expires_at: null,
        message: 'License signature verification failed',
      };
    }

    const payload = JSON.parse(new TextDecoder().decode(payloadBytes)) as SignedPayload;
    if (!payload.hwid || payload.hwid.toUpperCase() !== expectedHwid.toUpperCase()) {
      return {
        licensed: false,
        tier: 'UNLICENSED',
        hwid: expectedHwid,
        license_key: null,
        expires_at: null,
        message: 'License is bound to a different hardware ID',
      };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.expires_at === 'number' && nowSec > payload.expires_at) {
      return {
        licensed: false,
        tier: 'UNLICENSED',
        hwid: expectedHwid,
        license_key: null,
        expires_at: null,
        message: 'License has expired',
      };
    }

    return {
      licensed: true,
      tier: payload.tier || 'PRO',
      hwid: expectedHwid,
      license_key: payload.license_key,
      expires_at: payload.expires_at ?? null,
      message: 'License active and cryptographically verified',
    };
  } catch {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid: expectedHwid,
      license_key: null,
      expires_at: null,
      message: 'Ed25519 verification error in browser runtime',
    };
  }
}

async function verifyViaSupabaseWeb(licenseKey: string, persist: boolean): Promise<LicenseStatus> {
  const hwid = getWebHwid();
  const url = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.trim();
  const anonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)?.trim();
  const customEdge = (import.meta.env.VITE_SUPABASE_EDGE_FUNCTION_URL as string | undefined)?.trim();

  if (!url && !customEdge) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid,
      license_key: null,
      expires_at: null,
      message: 'Supabase is not configured (set VITE_SUPABASE_URL & VITE_SUPABASE_ANON_KEY in .env)',
    };
  }

  if ((url && !url.startsWith('https://')) || (customEdge && !customEdge.startsWith('https://'))) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid,
      license_key: null,
      expires_at: null,
      message: 'Insecure Supabase URL rejected (HTTPS required)',
    };
  }

  // 1. Try Ed25519-signing Edge Function first
  const edgeUrl = customEdge || (url ? `${url.replace(/\/+$/, '')}/functions/v1/activate-license` : '');
  if (edgeUrl) {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (anonKey) {
        headers.apikey = anonKey;
        headers.Authorization = `Bearer ${anonKey}`;
      }
      const edgeResp = await fetch(edgeUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({ license_key: licenseKey, hwid }),
      });

      if (edgeResp.ok) {
        const edgeBody = (await edgeResp.json().catch(() => ({}))) as {
          valid?: boolean;
          signed_token?: string;
          message?: string;
        };
        if (edgeBody.valid && edgeBody.signed_token) {
          const verified = await verifyEd25519TokenWeb(edgeBody.signed_token, hwid);
          if (verified.licensed && persist) {
            localStorage.setItem(WEB_TOKEN_KEY, edgeBody.signed_token);
            localStorage.removeItem(WEB_ONLINE_KEY);
          }
          return verified;
        }
      } else if (edgeResp.status === 400 || edgeResp.status === 403 || edgeResp.status === 429) {
        const errBody = (await edgeResp.json().catch(() => ({}))) as { message?: string };
        return {
          licensed: false,
          tier: 'UNLICENSED',
          hwid,
          license_key: null,
          expires_at: null,
          message: errBody.message || `Verification rejected (HTTP ${edgeResp.status})`,
        };
      }
    } catch {
      // Fall through to SQL RPC in Hybrid mode if Edge Function is not reachable/deployed
    }
  }

  if (!url || !anonKey) {
    return {
      licensed: false,
      tier: 'UNLICENSED',
      hwid,
      license_key: null,
      expires_at: null,
      message: 'Supabase credentials missing',
    };
  }

  // 2. Hybrid Fallback: Hardened Supabase SQL RPC (always re-verified against server, never trusts plaintext status JSON)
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
        p_license_key: licenseKey,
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
      if (typeof window !== 'undefined') {
        localStorage.removeItem(WEB_ONLINE_KEY);
      }
      return {
        licensed: false,
        tier: 'UNLICENSED',
        hwid,
        license_key: null,
        expires_at: null,
        message: body.message || `Verification failed (HTTP ${resp.status})`,
      };
    }

    if (persist && typeof window !== 'undefined') {
      localStorage.setItem(WEB_ONLINE_KEY, licenseKey);
    }

    return {
      licensed: true,
      tier: body.tier || 'PRO',
      hwid,
      license_key: licenseKey,
      expires_at: body.expires_at ?? null,
      message: body.message || 'License verified online',
    };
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

async function resolveWebLicenseStatus(): Promise<LicenseStatus> {
  const hwid = getWebHwid();
  if (typeof window === 'undefined') {
    return { ...defaultLicenseStatus, hwid };
  }

  // Never trust an unsigned `licensed: true` JSON object in localStorage.
  // Always cryptographically verify a stored Ed25519 token or re-verify the key live against Supabase.
  const signedToken = localStorage.getItem(WEB_TOKEN_KEY);
  if (signedToken) {
    const status = await verifyEd25519TokenWeb(signedToken, hwid);
    if (status.licensed) {
      return status;
    }
    localStorage.removeItem(WEB_TOKEN_KEY);
  }

  const onlineKey = localStorage.getItem(WEB_ONLINE_KEY);
  if (onlineKey) {
    return await verifyViaSupabaseWeb(onlineKey, false);
  }

  // Clean up any legacy plaintext key if present
  localStorage.removeItem('techels_web_license');
  return { ...defaultLicenseStatus, hwid };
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
    const hwid = getWebHwid();
    if (token.includes('.')) {
      const status = await verifyEd25519TokenWeb(token, hwid);
      if (status.licensed && typeof window !== 'undefined') {
        localStorage.setItem(WEB_TOKEN_KEY, token);
        localStorage.removeItem(WEB_ONLINE_KEY);
      }
      return status as unknown as T;
    }
    return (await verifyViaSupabaseWeb(token, true)) as unknown as T;
  }

  if (command === 'get_license_status') {
    return (await resolveWebLicenseStatus()) as unknown as T;
  }

  if (command === 'deactivate_license') {
    if (typeof window !== 'undefined') {
      localStorage.removeItem(WEB_TOKEN_KEY);
      localStorage.removeItem(WEB_ONLINE_KEY);
      localStorage.removeItem('techels_web_license');
    }
    return emptyResult('License deactivated') as unknown as T;
  }

  if (PRO_PROTECTED_COMMANDS.has(command)) {
    const status = await resolveWebLicenseStatus();
    if (!status.licensed || status.tier.toUpperCase() !== 'PRO') {
      return {
        success: false,
        message: 'PRO tier license required for this action',
        output: `Activation required: ${status.message}`,
      } as unknown as T;
    }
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
  is_admin: false,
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
