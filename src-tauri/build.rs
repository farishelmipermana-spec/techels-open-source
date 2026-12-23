const ALLOWED_BUILD_ENV_KEYS: &[&str] = &[
    "SUPABASE_URL",
    "SUPABASE_ANON_KEY",
    "SUPABASE_EDGE_FUNCTION_URL",
];

fn sanitize_env_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    unquoted.replace(['\r', '\n'], "")
}

fn main() {
    // Only forward explicitly allowlisted public client variables from ../.env
    // Never forward service_role keys, private signing keys, or arbitrary secrets.
    if let Ok(content) = std::fs::read_to_string("../.env") {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if ALLOWED_BUILD_ENV_KEYS.contains(&key) {
                    let val = sanitize_env_value(v);
                    if !val.is_empty() {
                        println!("cargo:rustc-env={}={}", key, val);
                    }
                }
            }
        }
    }
    println!("cargo:rerun-if-changed=../.env");

    #[cfg(windows)]
    {
        let windows =
            tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest"));
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
            .expect("failed to run tauri-build");
    }

    #[cfg(not(windows))]
    {
        tauri_build::build();
    }
}
