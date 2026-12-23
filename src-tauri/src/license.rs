use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Replace this 32-byte Ed25519 public key with your own production public key.
/// Keep the corresponding private key strictly on your activation server / Supabase Edge Secrets.
const PUBLIC_KEY_BYTES: [u8; 32] = [
    0x38, 0x79, 0x23, 0x09, 0xd9, 0xe3, 0x71, 0xf8,
    0x33, 0x39, 0xb6, 0xb7, 0xcc, 0xa6, 0x44, 0x9e,
    0xe9, 0x14, 0x9f, 0x29, 0x6d, 0xc4, 0x89, 0x23,
    0xa7, 0x47, 0xbf, 0xe8, 0xb5, 0xef, 0xa0, 0x06,
];

const HWID_SALT: &str = "TECHELS-SWISS-ED-2026-SALT";

/// Re-verify Supabase RPC-activated licenses every 1 hour when online,
/// with an offline grace window of up to 72 hours.
const ONLINE_RECHECK_INTERVAL_SECS: u64 = 3600;
const ONLINE_OFFLINE_GRACE_SECS: u64 = 72 * 3600;
const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

// Configured at compile time via allowlisted keys in build.rs:
const SUPABASE_URL: Option<&str> = option_env!("SUPABASE_URL");
const SUPABASE_ANON_KEY: Option<&str> = option_env!("SUPABASE_ANON_KEY");
const SUPABASE_EDGE_FUNCTION_URL: Option<&str> = option_env!("SUPABASE_EDGE_FUNCTION_URL");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_key: String,
    pub hwid: String,
    pub tier: String,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub licensed: bool,
    pub tier: String,
    pub hwid: String,
    pub license_key: Option<String>,
    pub expires_at: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum StoredLicenseKind {
    SignedEd25519 {
        token: String,
    },
    SupabaseOnline {
        license_key: String,
        hwid: String,
        tier: String,
        issued_at: u64,
        expires_at: Option<u64>,
        last_online_check: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredLicenseEnvelope {
    kind: StoredLicenseKind,
    last_seen_ts: u64,
}

#[cfg(all(target_os = "windows", not(debug_assertions)))]
#[link(name = "kernel32")]
extern "system" {
    fn IsDebuggerPresent() -> i32;
    fn GetCurrentProcess() -> isize;
    fn CheckRemoteDebuggerPresent(hProcess: isize, pbDebuggerPresent: *mut i32) -> i32;
}

fn check_debugger() -> bool {
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote_present: i32 = 0;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote_present) != 0
            && remote_present != 0
        {
            return true;
        }
        false
    }
    #[cfg(not(all(target_os = "windows", not(debug_assertions))))]
    {
        false
    }
}

#[cfg(target_os = "windows")]
fn windows_system32_exe(exe_name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(exe_name)
}

#[cfg(target_os = "windows")]
fn query_registry_sz(key: &str, value: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let output = Command::new(windows_system32_exe("reg.exe"))
        .args(["query", key, "/v", value])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(value) {
            if let Some((_, rest)) = trimmed.split_once("REG_") {
                if let Some((_, val)) = rest.split_once(char::is_whitespace) {
                    let clean = val.trim();
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Collects a stable Hardware ID (HWID) without relying on mutable process
/// environment variables such as `COMPUTERNAME`, and hashes it with SHA-256.
pub fn get_hwid() -> String {
    let mut raw = String::from(HWID_SALT);

    #[cfg(target_os = "windows")]
    {
        if let Some(guid) =
            query_registry_sz(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid")
        {
            raw.push('|');
            raw.push_str(&guid);
        }
        if let Some(board) =
            query_registry_sz(r"HKLM\HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct")
        {
            raw.push('|');
            raw.push_str(&board);
        }
    }

    #[cfg(target_os = "android")]
    {
        let mut found_hw = false;
        if let Ok(out) = Command::new("/system/bin/settings")
            .args(["get", "secure", "android_id"])
            .output()
        {
            let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !id.is_empty() && id != "null" {
                raw.push('|');
                raw.push_str(&id);
                found_hw = true;
            }
        }
        if let Ok(out) = Command::new("/system/bin/getprop")
            .arg("ro.product.board")
            .output()
        {
            let board = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !board.is_empty() {
                raw.push('|');
                raw.push_str(&board);
            }
        }
        if !found_hw {
            if let Some(device_id) = get_or_create_device_id() {
                raw.push('|');
                raw.push_str(&device_id);
            }
        }
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
    {
        if let Ok(machine_id) = fs::read_to_string("/etc/machine-id") {
            let trimmed = machine_id.trim();
            if !trimmed.is_empty() {
                raw.push('|');
                raw.push_str(trimmed);
            }
        } else if let Some(device_id) = get_or_create_device_id() {
            raw.push('|');
            raw.push_str(&device_id);
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hex::encode_upper(hasher.finalize());
    let short = &digest[..24];
    format!(
        "{}-{}-{}-{}-{}-{}",
        &short[0..4],
        &short[4..8],
        &short[8..12],
        &short[12..16],
        &short[16..20],
        &short[20..24]
    )
}

#[cfg(not(target_os = "windows"))]
fn get_or_create_device_id() -> Option<String> {
    use aes_gcm::aead::rand_core::RngCore;
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("XDG_DATA_HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = base.join(".techels").join("device_id.dat");
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let mut bytes = [0u8; 16];
    let _ = OsRng.try_fill_bytes(&mut bytes);
    let generated = hex::encode_upper(bytes);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&path, &generated);
    Some(generated)
}

fn app_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Techels")
}

fn license_file_path() -> PathBuf {
    app_data_dir().join("license.dat")
}

fn clock_file_path() -> PathBuf {
    app_data_dir().join("clock.dat")
}

fn derive_storage_key(hwid: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(hwid.as_bytes());
    hasher.update(HWID_SALT.as_bytes());
    hasher.finalize().into()
}

fn encrypt_with_hwid(plaintext: &[u8], hwid: &str) -> Result<Vec<u8>, String> {
    let key = derive_storage_key(hwid);
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher init failed: {}", e))?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| format!("Encryption failed: {}", e))?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_with_hwid(data: &[u8], hwid: &str) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let key = derive_storage_key(hwid);
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher.decrypt(nonce, ciphertext).ok()
}

fn current_unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
fn read_registry_clock(hwid: &str) -> Option<u64> {
    let encoded = query_registry_sz(r"HKCU\Software\Techels\State", "SyncStamp")?;
    let raw_enc = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let dec = decrypt_with_hwid(&raw_enc, hwid)?;
    if dec.len() == 8 {
        Some(u64::from_le_bytes(dec.try_into().ok()?))
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn write_registry_clock(hwid: &str, ts: u64) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    if let Ok(enc) = encrypt_with_hwid(&ts.to_le_bytes(), hwid) {
        let b64 = URL_SAFE_NO_PAD.encode(enc);
        let _ = Command::new(windows_system32_exe("reg.exe"))
            .args([
                "add",
                r"HKCU\Software\Techels\State",
                "/v",
                "SyncStamp",
                "/t",
                "REG_SZ",
                "/d",
                &b64,
                "/f",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

fn read_file_clock(hwid: &str) -> Option<u64> {
    let encrypted = fs::read(clock_file_path()).ok()?;
    let raw = decrypt_with_hwid(&encrypted, hwid)?;
    if raw.len() == 8 {
        Some(u64::from_le_bytes(raw.try_into().ok()?))
    } else {
        None
    }
}

fn write_file_clock(hwid: &str, ts: u64) {
    let path = clock_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(encrypted) = encrypt_with_hwid(&ts.to_le_bytes(), hwid) {
        let _ = fs::write(path, encrypted);
    }
}

/// Validates system time against multiple monotonic anchors (`license.dat` envelope,
/// `clock.dat`, and HKCU registry on Windows) so deleting `clock.dat` alone cannot
/// bypass expiration checks.
fn check_and_update_clock(hwid: &str, now: u64, envelope_seen: u64) -> Result<u64, String> {
    let mut max_seen = envelope_seen;
    if let Some(file_ts) = read_file_clock(hwid) {
        max_seen = max_seen.max(file_ts);
    }
    #[cfg(target_os = "windows")]
    if let Some(reg_ts) = read_registry_clock(hwid) {
        max_seen = max_seen.max(reg_ts);
    }

    if max_seen > 0 && now + CLOCK_SKEW_TOLERANCE_SECS < max_seen {
        return Err("System clock rollback detected".to_string());
    }

    let updated = max_seen.max(now);
    if updated > max_seen || read_file_clock(hwid).is_none() {
        write_file_clock(hwid, updated);
        #[cfg(target_os = "windows")]
        write_registry_clock(hwid, updated);
    }
    Ok(updated)
}

fn save_envelope(envelope: &StoredLicenseEnvelope, hwid: &str) -> Result<(), String> {
    let path = license_file_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create license directory: {}", e))?;
    }
    let json = serde_json::to_vec(envelope)
        .map_err(|e| format!("Failed to serialize license state: {}", e))?;
    let encrypted = encrypt_with_hwid(&json, hwid)?;
    fs::write(&path, encrypted).map_err(|e| format!("Failed to write license file: {}", e))
}

fn load_envelope(hwid: &str) -> Option<StoredLicenseEnvelope> {
    let data = fs::read(license_file_path()).ok()?;
    let plaintext = decrypt_with_hwid(&data, hwid)?;

    if let Ok(env) = serde_json::from_slice::<StoredLicenseEnvelope>(&plaintext) {
        return Some(env);
    }

    // Backwards compatibility with legacy raw Ed25519 token files
    if let Ok(raw_token) = String::from_utf8(plaintext) {
        let trimmed = raw_token.trim();
        if trimmed.contains('.') {
            return Some(StoredLicenseEnvelope {
                kind: StoredLicenseKind::SignedEd25519 {
                    token: trimmed.to_string(),
                },
                last_seen_ts: current_unix_ts(),
            });
        }
    }
    None
}

pub fn deactivate_license() -> Result<(), String> {
    let path = license_file_path();
    if path.exists() {
        fs::remove_file(path).map_err(|e| format!("Failed to remove license: {}", e))?;
    }
    Ok(())
}

/// Cryptographically verifies an offline/Edge-signed Ed25519 token (`<payload>.<sig>`).
pub fn verify_token_with_clock(
    token: &str,
    local_hwid: &str,
    envelope_seen_ts: u64,
) -> Result<(LicensePayload, u64), String> {
    if check_debugger() {
        return Err("Security check failed: debugger detected".to_string());
    }

    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 2 {
        return Err("Invalid license token format".to_string());
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| "Invalid license payload encoding".to_string())?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| "Invalid license signature encoding".to_string())?;

    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Invalid signature length".to_string())?;
    let signature = Signature::from_bytes(&sig_array);

    let verifying_key = VerifyingKey::from_bytes(&PUBLIC_KEY_BYTES)
        .map_err(|_| "Internal public key error".to_string())?;

    verifying_key
        .verify(&payload_bytes, &signature)
        .map_err(|_| "License signature verification failed".to_string())?;

    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "Invalid license payload structure".to_string())?;

    if !payload.hwid.eq_ignore_ascii_case(local_hwid) {
        return Err("License is bound to a different hardware ID".to_string());
    }

    let now = current_unix_ts();
    if now + CLOCK_SKEW_TOLERANCE_SECS < payload.issued_at {
        return Err("System clock is invalid (clock rollback detected)".to_string());
    }
    let updated_clock =
        check_and_update_clock(local_hwid, now, envelope_seen_ts.max(payload.issued_at))?;

    if let Some(exp) = payload.expires_at {
        if now > exp {
            return Err("License has expired".to_string());
        }
    }

    Ok((payload, updated_clock))
}

enum OnlineCheckOutcome {
    SignedToken(String, String),
    VerifiedRpc {
        tier: String,
        issued_at: u64,
        expires_at: Option<u64>,
        message: String,
    },
    Rejected(String),
    NetworkUnavailable(String),
    NotConfigured,
}

fn query_supabase_online(license_key: &str, hwid: &str) -> OnlineCheckOutcome {
    let base_url = SUPABASE_URL.map(str::trim).filter(|s| !s.is_empty());
    let anon_key = SUPABASE_ANON_KEY.map(str::trim).filter(|s| !s.is_empty());
    let custom_edge = SUPABASE_EDGE_FUNCTION_URL
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if base_url.is_none() && custom_edge.is_none() {
        return OnlineCheckOutcome::NotConfigured;
    }

    if let Some(u) = base_url {
        if !u.starts_with("https://") {
            return OnlineCheckOutcome::Rejected(
                "Insecure SUPABASE_URL rejected (HTTPS is required)".to_string(),
            );
        }
    }
    if let Some(e) = custom_edge {
        if !e.starts_with("https://") {
            return OnlineCheckOutcome::Rejected(
                "Insecure SUPABASE_EDGE_FUNCTION_URL rejected (HTTPS is required)".to_string(),
            );
        }
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(8))
        .build();

    // 1. Try Ed25519-signing Edge Function first (either custom URL or default `/functions/v1/activate-license`)
    let edge_candidate = custom_edge.map(String::from).or_else(|| {
        base_url.map(|u| format!("{}/functions/v1/activate-license", u.trim_end_matches('/')))
    });

    if let Some(edge_url) = edge_candidate {
        let mut req = agent.post(&edge_url).set("Content-Type", "application/json");
        if let Some(ak) = anon_key {
            req = req
                .set("apikey", ak)
                .set("Authorization", &format!("Bearer {}", ak));
        }

        match req.send_json(serde_json::json!({
            "license_key": license_key,
            "hwid": hwid,
        })) {
            Ok(resp) => {
                let body: serde_json::Value = resp.into_json().unwrap_or_default();
                let valid = body.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
                let msg = body
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("License verified")
                    .to_string();

                if valid {
                    if let Some(signed) = body.get("signed_token").and_then(|v| v.as_str()) {
                        return OnlineCheckOutcome::SignedToken(signed.to_string(), msg);
                    }
                } else {
                    return OnlineCheckOutcome::Rejected(msg);
                }
            }
            Err(ureq::Error::Status(status, resp)) => {
                // 404 or 500 ("not configured") when Edge Function is not deployed -> fall back to SQL RPC in Hybrid mode
                if status != 404 && status != 500 && custom_edge.is_some() {
                    let body: serde_json::Value = resp.into_json().unwrap_or_default();
                    let msg = body
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("License verification failed")
                        .to_string();
                    return OnlineCheckOutcome::Rejected(msg);
                }
                if status == 403 || status == 400 || status == 429 {
                    let body: serde_json::Value = resp.into_json().unwrap_or_default();
                    let msg = body
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("License verification rejected")
                        .to_string();
                    return OnlineCheckOutcome::Rejected(msg);
                }
            }
            Err(ureq::Error::Transport(t)) => {
                if custom_edge.is_some() && base_url.is_none() {
                    return OnlineCheckOutcome::NetworkUnavailable(format!(
                        "Network error contacting activation server: {}",
                        t
                    ));
                }
            }
        }
    }

    // 2. Hybrid Fallback: Hardened Supabase SQL RPC (`/rest/v1/rpc/verify_or_activate_license`)
    let (Some(url), Some(ak)) = (base_url, anon_key) else {
        return OnlineCheckOutcome::NotConfigured;
    };

    let rpc_endpoint = format!(
        "{}/rest/v1/rpc/verify_or_activate_license",
        url.trim_end_matches('/')
    );

    let resp = agent
        .post(&rpc_endpoint)
        .set("apikey", ak)
        .set("Authorization", &format!("Bearer {}", ak))
        .send_json(serde_json::json!({
            "p_license_key": license_key,
            "p_hwid": hwid,
        }));

    match resp {
        Ok(r) => {
            let body: serde_json::Value = r.into_json().unwrap_or_default();
            let valid = body.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
            let msg = body
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Verification failed")
                .to_string();

            if !valid {
                return OnlineCheckOutcome::Rejected(msg);
            }

            let tier = body
                .get("tier")
                .and_then(|v| v.as_str())
                .unwrap_or("PRO")
                .to_string();
            let issued_at = body
                .get("issued_at")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(current_unix_ts);
            let expires_at = body.get("expires_at").and_then(|v| v.as_u64());

            OnlineCheckOutcome::VerifiedRpc {
                tier,
                issued_at,
                expires_at,
                message: msg,
            }
        }
        Err(ureq::Error::Status(_, r)) => {
            let body: serde_json::Value = r.into_json().unwrap_or_default();
            let msg = body
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("License verification failed")
                .to_string();
            OnlineCheckOutcome::Rejected(msg)
        }
        Err(ureq::Error::Transport(e)) => OnlineCheckOutcome::NetworkUnavailable(format!(
            "Network error contacting Supabase: {}",
            e
        )),
    }
}

pub fn get_license_status() -> LicenseStatus {
    let hwid = get_hwid();
    if check_debugger() {
        return LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid,
            license_key: None,
            expires_at: None,
            message: "Security check failed: debugger detected".to_string(),
        };
    }

    let Some(envelope) = load_envelope(&hwid) else {
        return LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid,
            license_key: None,
            expires_at: None,
            message: "No active license found".to_string(),
        };
    };

    match envelope.kind {
        StoredLicenseKind::SignedEd25519 { ref token } => {
            match verify_token_with_clock(token, &hwid, envelope.last_seen_ts) {
                Ok((payload, updated_ts)) => {
                    if updated_ts > envelope.last_seen_ts + 60 {
                        let _ = save_envelope(
                            &StoredLicenseEnvelope {
                                kind: StoredLicenseKind::SignedEd25519 {
                                    token: token.clone(),
                                },
                                last_seen_ts: updated_ts,
                            },
                            &hwid,
                        );
                    }
                    LicenseStatus {
                        licensed: true,
                        tier: payload.tier,
                        hwid,
                        license_key: Some(payload.license_key),
                        expires_at: payload.expires_at,
                        message: "License active and cryptographically verified".to_string(),
                    }
                }
                Err(err) => LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid,
                    license_key: None,
                    expires_at: None,
                    message: err,
                },
            }
        }
        StoredLicenseKind::SupabaseOnline {
            license_key,
            hwid: saved_hwid,
            tier,
            issued_at,
            expires_at,
            last_online_check,
        } => {
            if !saved_hwid.eq_ignore_ascii_case(&hwid) {
                return LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid,
                    license_key: None,
                    expires_at: None,
                    message: "License is bound to a different hardware ID".to_string(),
                };
            }

            let now = current_unix_ts();
            if now + CLOCK_SKEW_TOLERANCE_SECS < issued_at {
                return LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid,
                    license_key: None,
                    expires_at: None,
                    message: "System clock rollback detected".to_string(),
                };
            }

            let updated_ts = match check_and_update_clock(
                &hwid,
                now,
                envelope.last_seen_ts.max(last_online_check).max(issued_at),
            ) {
                Ok(ts) => ts,
                Err(err) => {
                    return LicenseStatus {
                        licensed: false,
                        tier: "UNLICENSED".to_string(),
                        hwid,
                        license_key: None,
                        expires_at: None,
                        message: err,
                    };
                }
            };

            if let Some(exp) = expires_at {
                if now > exp {
                    return LicenseStatus {
                        licensed: false,
                        tier: "UNLICENSED".to_string(),
                        hwid,
                        license_key: None,
                        expires_at: None,
                        message: "License has expired".to_string(),
                    };
                }
            }

            // Periodic online revocation / expiration check
            if now.saturating_sub(last_online_check) >= ONLINE_RECHECK_INTERVAL_SECS {
                match query_supabase_online(&license_key, &hwid) {
                    OnlineCheckOutcome::SignedToken(signed_token, _) => {
                        if let Ok((payload, ts)) =
                            verify_token_with_clock(&signed_token, &hwid, updated_ts)
                        {
                            let _ = save_envelope(
                                &StoredLicenseEnvelope {
                                    kind: StoredLicenseKind::SignedEd25519 {
                                        token: signed_token,
                                    },
                                    last_seen_ts: ts,
                                },
                                &hwid,
                            );
                            return LicenseStatus {
                                licensed: true,
                                tier: payload.tier,
                                hwid,
                                license_key: Some(payload.license_key),
                                expires_at: payload.expires_at,
                                message: "License active and upgraded to Ed25519 token".to_string(),
                            };
                        }
                    }
                    OnlineCheckOutcome::VerifiedRpc {
                        tier: fresh_tier,
                        expires_at: fresh_exp,
                        ..
                    } => {
                        let _ = save_envelope(
                            &StoredLicenseEnvelope {
                                kind: StoredLicenseKind::SupabaseOnline {
                                    license_key: license_key.clone(),
                                    hwid: hwid.clone(),
                                    tier: fresh_tier.clone(),
                                    issued_at,
                                    expires_at: fresh_exp,
                                    last_online_check: now,
                                },
                                last_seen_ts: updated_ts,
                            },
                            &hwid,
                        );
                        return LicenseStatus {
                            licensed: true,
                            tier: fresh_tier,
                            hwid,
                            license_key: Some(license_key),
                            expires_at: fresh_exp,
                            message: "License active and verified online".to_string(),
                        };
                    }
                    OnlineCheckOutcome::Rejected(reason) => {
                        let _ = deactivate_license();
                        return LicenseStatus {
                            licensed: false,
                            tier: "UNLICENSED".to_string(),
                            hwid,
                            license_key: None,
                            expires_at: None,
                            message: format!("License revoked or invalid: {}", reason),
                        };
                    }
                    OnlineCheckOutcome::NetworkUnavailable(_) | OnlineCheckOutcome::NotConfigured => {
                        if now.saturating_sub(last_online_check) > ONLINE_OFFLINE_GRACE_SECS {
                            return LicenseStatus {
                                licensed: false,
                                tier: "UNLICENSED".to_string(),
                                hwid,
                                license_key: None,
                                expires_at: None,
                                message: "Offline grace period expired — connect to internet to re-verify license".to_string(),
                            };
                        }
                    }
                }
            } else if updated_ts > envelope.last_seen_ts + 60 {
                let _ = save_envelope(
                    &StoredLicenseEnvelope {
                        kind: StoredLicenseKind::SupabaseOnline {
                            license_key: license_key.clone(),
                            hwid: hwid.clone(),
                            tier: tier.clone(),
                            issued_at,
                            expires_at,
                            last_online_check,
                        },
                        last_seen_ts: updated_ts,
                    },
                    &hwid,
                );
            }

            LicenseStatus {
                licensed: true,
                tier,
                hwid,
                license_key: Some(license_key),
                expires_at,
                message: "License active and verified".to_string(),
            }
        }
    }
}

pub fn activate_license(token: &str) -> LicenseStatus {
    let hwid = get_hwid();
    let trimmed = token.trim();

    if trimmed.is_empty() || trimmed.len() > 2048 {
        return LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid,
            license_key: None,
            expires_at: None,
            message: "Invalid license token length".to_string(),
        };
    }

    // 1. Offline / Edge-signed Ed25519 token (`<payload>.<signature>`)
    if trimmed.contains('.') {
        return match verify_token_with_clock(trimmed, &hwid, current_unix_ts()) {
            Ok((payload, updated_ts)) => {
                let env = StoredLicenseEnvelope {
                    kind: StoredLicenseKind::SignedEd25519 {
                        token: trimmed.to_string(),
                    },
                    last_seen_ts: updated_ts,
                };
                if let Err(e) = save_envelope(&env, &hwid) {
                    return LicenseStatus {
                        licensed: false,
                        tier: "UNLICENSED".to_string(),
                        hwid,
                        license_key: None,
                        expires_at: None,
                        message: e,
                    };
                }
                LicenseStatus {
                    licensed: true,
                    tier: payload.tier,
                    hwid,
                    license_key: Some(payload.license_key),
                    expires_at: payload.expires_at,
                    message: "Activation successful (Ed25519 verified)".to_string(),
                }
            }
            Err(err) => LicenseStatus {
                licensed: false,
                tier: "UNLICENSED".to_string(),
                hwid,
                license_key: None,
                expires_at: None,
                message: err,
            },
        };
    }

    // 2. Online activation via Supabase Edge Function (Ed25519) or Hardened SQL RPC
    activate_via_supabase(trimmed, &hwid)
}

fn activate_via_supabase(license_key: &str, hwid: &str) -> LicenseStatus {
    let now = current_unix_ts();

    match query_supabase_online(license_key, hwid) {
        OnlineCheckOutcome::SignedToken(signed_token, msg) => {
            match verify_token_with_clock(&signed_token, hwid, now) {
                Ok((payload, updated_ts)) => {
                    let env = StoredLicenseEnvelope {
                        kind: StoredLicenseKind::SignedEd25519 {
                            token: signed_token,
                        },
                        last_seen_ts: updated_ts,
                    };
                    if let Err(e) = save_envelope(&env, hwid) {
                        return LicenseStatus {
                            licensed: false,
                            tier: "UNLICENSED".to_string(),
                            hwid: hwid.to_string(),
                            license_key: None,
                            expires_at: None,
                            message: e,
                        };
                    }
                    LicenseStatus {
                        licensed: true,
                        tier: payload.tier,
                        hwid: hwid.to_string(),
                        license_key: Some(payload.license_key),
                        expires_at: payload.expires_at,
                        message: msg,
                    }
                }
                Err(err) => LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid: hwid.to_string(),
                    license_key: None,
                    expires_at: None,
                    message: format!("Server token signature check failed: {}", err),
                },
            }
        }
        OnlineCheckOutcome::VerifiedRpc {
            tier,
            issued_at,
            expires_at,
            message,
        } => {
            let updated_ts = match check_and_update_clock(hwid, now, issued_at) {
                Ok(ts) => ts,
                Err(err) => {
                    return LicenseStatus {
                        licensed: false,
                        tier: "UNLICENSED".to_string(),
                        hwid: hwid.to_string(),
                        license_key: None,
                        expires_at: None,
                        message: err,
                    };
                }
            };

            let env = StoredLicenseEnvelope {
                kind: StoredLicenseKind::SupabaseOnline {
                    license_key: license_key.to_string(),
                    hwid: hwid.to_string(),
                    tier: tier.clone(),
                    issued_at,
                    expires_at,
                    last_online_check: now,
                },
                last_seen_ts: updated_ts,
            };

            if let Err(e) = save_envelope(&env, hwid) {
                return LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid: hwid.to_string(),
                    license_key: None,
                    expires_at: None,
                    message: e,
                };
            }

            LicenseStatus {
                licensed: true,
                tier,
                hwid: hwid.to_string(),
                license_key: Some(license_key.to_string()),
                expires_at,
                message,
            }
        }
        OnlineCheckOutcome::Rejected(msg) | OnlineCheckOutcome::NetworkUnavailable(msg) => {
            LicenseStatus {
                licensed: false,
                tier: "UNLICENSED".to_string(),
                hwid: hwid.to_string(),
                license_key: None,
                expires_at: None,
                message: msg,
            }
        }
        OnlineCheckOutcome::NotConfigured => LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid: hwid.to_string(),
            license_key: None,
            expires_at: None,
            message: "Supabase is not configured (set SUPABASE_URL & SUPABASE_ANON_KEY)".to_string(),
        },
    }
}

pub fn require_license() -> Result<(), String> {
    let status = get_license_status();
    if status.licensed && status.tier.eq_ignore_ascii_case("PRO") {
        Ok(())
    } else if status.licensed {
        Err("PRO tier license required for this action".to_string())
    } else {
        Err(format!("Activation required: {}", status.message))
    }
}
