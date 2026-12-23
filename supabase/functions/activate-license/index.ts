// Supabase Edge Function: `activate-license`
// Validates a license key + HWID via Supabase service_role and returns an
// Ed25519-signed offline-verifiable token (`<payload_b64url>.<sig_b64url>`)
// matching `PUBLIC_KEY_BYTES` in `src-tauri/src/license.rs`.
//
// Deploy instructions:
// 1. Set Edge Function secret (32-byte Ed25519 seed in hex, or PKCS#8 DER base64):
//    supabase secrets set ED25519_SEED_HEX=<64-char-hex-private-seed>
// 2. Deploy function:
//    supabase functions deploy activate-license --no-verify-jwt

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.45.0';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Content-Type': 'application/json',
};

// Standard PKCS#8 v1 ASN.1 prefix for a 32-byte Ed25519 private seed (RFC 8410)
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length !== 64 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('ED25519_SEED_HEX must be a 64-character hex string (32 bytes)');
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64UrlNoPad(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function importSigningKey(seedHex: string): Promise<CryptoKey> {
  const seed = hexToBytes(seedHex);
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + seed.length);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  return await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: CORS_HEADERS });
  }
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ valid: false, message: 'Method not allowed' }), {
      status: 405,
      headers: CORS_HEADERS,
    });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL');
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
  const seedHex = Deno.env.get('ED25519_SEED_HEX');

  if (!supabaseUrl || !serviceRoleKey || !seedHex) {
    return new Response(
      JSON.stringify({ valid: false, message: 'Activation server is not fully configured' }),
      { status: 500, headers: CORS_HEADERS }
    );
  }

  let body: { license_key?: unknown; hwid?: unknown };
  try {
    body = await req.json();
  } catch {
    return new Response(JSON.stringify({ valid: false, message: 'Invalid JSON request body' }), {
      status: 400,
      headers: CORS_HEADERS,
    });
  }

  const licenseKey = typeof body.license_key === 'string' ? body.license_key.trim() : '';
  const hwid = typeof body.hwid === 'string' ? body.hwid.trim().toUpperCase() : '';

  if (licenseKey.length < 12 || licenseKey.length > 128 || !/^[A-Z0-9][A-Z0-9_-]{7,63}$/.test(hwid)) {
    return new Response(
      JSON.stringify({ valid: false, message: 'Invalid license key or HWID format' }),
      { status: 400, headers: CORS_HEADERS }
    );
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false },
  });

  const { data, error } = await supabase.rpc('verify_or_activate_license', {
    p_license_key: licenseKey,
    p_hwid: hwid,
  });

  if (error || !data?.valid) {
    return new Response(
      JSON.stringify({
        valid: false,
        message: data?.message || 'License verification failed',
      }),
      { status: 403, headers: CORS_HEADERS }
    );
  }

  try {
    const signingKey = await importSigningKey(seedHex);
    const nowSec = Math.floor(Date.now() / 1000);
    const payloadObj = {
      license_key: licenseKey,
      hwid,
      tier: typeof data.tier === 'string' ? data.tier : 'PRO',
      issued_at: typeof data.issued_at === 'number' ? data.issued_at : nowSec,
      expires_at: typeof data.expires_at === 'number' ? data.expires_at : null,
    };

    const payloadBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
    const sigBuffer = await crypto.subtle.sign({ name: 'Ed25519' }, signingKey, payloadBytes);
    const signedToken = `${base64UrlNoPad(payloadBytes)}.${base64UrlNoPad(new Uint8Array(sigBuffer))}`;

    return new Response(
      JSON.stringify({
        valid: true,
        tier: payloadObj.tier,
        expires_at: payloadObj.expires_at,
        signed_token: signedToken,
        message: 'License activated and signed successfully.',
      }),
      { status: 200, headers: CORS_HEADERS }
    );
  } catch {
    return new Response(
      JSON.stringify({ valid: false, message: 'Server signing error' }),
      { status: 500, headers: CORS_HEADERS }
    );
  }
});
