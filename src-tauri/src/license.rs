use aes_gcm::{
    aead::{rand_core::RngCore, Aead, AeadCore, KeyInit, OsRng},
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
/// Keep the corresponding private key strictly on your activation server.
const PUBLIC_KEY_BYTES: [u8; 32] = [
    0x38, 0x79, 0x23, 0x09, 0xd9, 0xe3, 0x71, 0xf8,
    0x33, 0x39, 0xb6, 0xb7, 0xcc, 0xa6, 0x44, 0x9e,
    0xe9, 0x14, 0x9f, 0x29, 0x6d, 0xc4, 0x89, 0x23,
    0xa7, 0x47, 0xbf, 0xe8, 0xb5, 0xef, 0xa0, 0x06,
];

const HWID_SALT: &str = "TECHELS-SWISS-ED-2026-SALT";

// Configure via environment variables at compile time:
// SUPABASE_URL=https://your-project.supabase.co
// SUPABASE_ANON_KEY=your-anon-key
const SUPABASE_URL: Option<&str> = option_env!("SUPABASE_URL");
const SUPABASE_ANON_KEY: Option<&str> = option_env!("SUPABASE_ANON_KEY");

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

#[cfg(target_os = "windows")]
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

/// Collects a stable Windows Hardware ID (HWID) and hashes it with SHA-256.
pub fn get_hwid() -> String {
    let mut raw = String::from(HWID_SALT);

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let mut cmd = Command::new("reg");
        cmd.args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .creation_flags(CREATE_NO_WINDOW);

        if let Ok(output) = cmd.output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(guid) = stdout.split_whitespace().last() {
                raw.push('|');
                raw.push_str(guid.trim());
            }
        }
    }

    if let Ok(comp) = std::env::var("COMPUTERNAME") {
        raw.push('|');
        raw.push_str(&comp);
    }

    #[cfg(not(target_os = "windows"))]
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

fn get_or_create_device_id() -> Option<String> {
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("XDG_DATA_HOME"))
        .map(PathBuf::from)?;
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

fn license_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| Some(std::env::temp_dir()));
    base.map(|p| p.join("Techels").join("license.dat"))
}

fn derive_storage_key(hwid: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(hwid.as_bytes());
    hasher.update(HWID_SALT.as_bytes());
    hasher.finalize().into()
}

fn encrypt_with_hwid(plaintext: &[u8], hwid: &str) -> Result<Vec<u8>, String> {
    let key = derive_storage_key(hwid);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher init failed: {}", e))?;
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

fn save_token(token: &str, hwid: &str) -> Result<(), String> {
    let path = license_file_path().ok_or("Cannot resolve local app data path")?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create license dir: {}", e))?;
    }
    let encrypted = encrypt_with_hwid(token.as_bytes(), hwid)?;
    fs::write(&path, encrypted).map_err(|e| format!("Failed to write license file: {}", e))
}

fn load_token(hwid: &str) -> Option<String> {
    let path = license_file_path()?;
    let data = fs::read(&path).ok()?;
    let plaintext = decrypt_with_hwid(&data, hwid)?;
    String::from_utf8(plaintext).ok()
}

pub fn deactivate_license() -> Result<(), String> {
    if let Some(path) = license_file_path() {
        if path.exists() {
            fs::remove_file(path).map_err(|e| format!("Failed to remove license: {}", e))?;
        }
    }
    Ok(())
}

fn current_unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn verify_token(token: &str) -> Result<LicensePayload, String> {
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

    let local_hwid = get_hwid();
    if payload.hwid != local_hwid {
        return Err("License is bound to a different hardware ID".to_string());
    }

    let now = current_unix_ts();
    // Prevent clock-rollback bypasses where system time is set before the token was issued
    // or rolled back after a previously observed timestamp.
    if now + 300 < payload.issued_at {
        return Err("System clock is invalid (clock rollback detected)".to_string());
    }
    check_and_update_clock(&payload.hwid, now)?;

    if let Some(exp) = payload.expires_at {
        if now > exp {
            return Err("License has expired".to_string());
        }
    }

    Ok(payload)
}

fn clock_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| Some(std::env::temp_dir()));
    base.map(|p| p.join("Techels").join("clock.dat"))
}

fn check_and_update_clock(hwid: &str, now: u64) -> Result<(), String> {
    let Some(path) = clock_file_path() else {
        return Ok(());
    };
    if let Ok(encrypted) = fs::read(&path) {
        if let Some(raw) = decrypt_with_hwid(&encrypted, hwid) {
            if raw.len() == 8 {
                let last_seen = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]));
                if now + 300 < last_seen {
                    return Err("System clock rollback detected".to_string());
                }
                if now <= last_seen {
                    return Ok(());
                }
            }
        }
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(encrypted) = encrypt_with_hwid(&now.to_le_bytes(), hwid) {
        let _ = fs::write(path, encrypted);
    }
    Ok(())
}

pub fn get_license_status() -> LicenseStatus {
    let hwid = get_hwid();
    if let Some(token) = load_token(&hwid) {
        match verify_token(&token) {
            Ok(payload) => LicenseStatus {
                licensed: true,
                tier: payload.tier,
                hwid,
                license_key: Some(payload.license_key),
                expires_at: payload.expires_at,
                message: "License active and verified".to_string(),
            },
            Err(err) => LicenseStatus {
                licensed: false,
                tier: "UNLICENSED".to_string(),
                hwid,
                license_key: None,
                expires_at: None,
                message: err,
            },
        }
    } else {
        LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid,
            license_key: None,
            expires_at: None,
            message: "No active license found".to_string(),
        }
    }
}

pub fn activate_license(token: &str) -> LicenseStatus {
    let hwid = get_hwid();
    let trimmed = token.trim();

    // If input is not a dot-separated Ed25519 token, verify via Supabase RPC
    if !trimmed.contains('.') {
        return activate_via_supabase(trimmed, &hwid);
    }

    match verify_token(trimmed) {
        Ok(payload) => {
            if let Err(e) = save_token(trimmed, &hwid) {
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
                message: "Activation successful".to_string(),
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

fn activate_via_supabase(license_key: &str, hwid: &str) -> LicenseStatus {
    let (Some(url), Some(anon_key)) = (SUPABASE_URL, SUPABASE_ANON_KEY) else {
        return LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid: hwid.to_string(),
            license_key: None,
            expires_at: None,
            message: "Supabase is not configured (set SUPABASE_URL & SUPABASE_ANON_KEY)".to_string(),
        };
    };

    let endpoint = format!("{}/rest/v1/rpc/verify_or_activate_license", url.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(8))
        .build();

    let resp = agent
        .post(&endpoint)
        .set("apikey", anon_key)
        .set("Authorization", &format!("Bearer {}", anon_key))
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
                return LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid: hwid.to_string(),
                    license_key: None,
                    expires_at: None,
                    message: msg,
                };
            }

            let tier = body
                .get("tier")
                .and_then(|v| v.as_str())
                .unwrap_or("PRO")
                .to_string();
            let expires_at = body.get("expires_at").and_then(|v| v.as_u64());

            LicenseStatus {
                licensed: true,
                tier,
                hwid: hwid.to_string(),
                license_key: Some(license_key.to_string()),
                expires_at,
                message: msg,
            }
        }
        Err(e) => LicenseStatus {
            licensed: false,
            tier: "UNLICENSED".to_string(),
            hwid: hwid.to_string(),
            license_key: None,
            expires_at: None,
            message: format!("Network error contacting Supabase: {}", e),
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
