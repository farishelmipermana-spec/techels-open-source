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
/// Keep the corresponding private key strictly on your activation server.
const PUBLIC_KEY_BYTES: [u8; 32] = [
    0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d,
    0x62, 0xa3, 0xa8, 0xd0, 0x2a, 0x6f, 0x0d, 0x73,
    0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6,
    0x3a, 0xc0, 0x48, 0xa1, 0x8b, 0x59, 0xda, 0x29,
];

const HWID_SALT: &str = "TECHELS-SWISS-ED-2026-SALT";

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
    match verify_token(token) {
        Ok(payload) => {
            if let Err(e) = save_token(token.trim(), &hwid) {
                return LicenseStatus {
                    licensed: false,
                    tier: "UNLICENSED".to_string(),
                    hwid,
                    license_key: None,
                    expires_at: None,
                    message: e,
                };
            }

            // Sinkronkan aktivasi ke server lokal (best-effort agar tetap jalan saat offline)
            let agent = ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(2))
                .build();
            let _ = agent
                .post("http://localhost:3000/api/v1/register")
                .send_json(serde_json::json!({
                    "owner_name": format!("{} ({})", payload.license_key, hwid),
                    "tier": payload.tier,
                }));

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

pub fn require_license() -> Result<(), String> {
    let status = get_license_status();
    if status.licensed {
        Ok(())
    } else {
        Err(format!("Activation required: {}", status.message))
    }
}
