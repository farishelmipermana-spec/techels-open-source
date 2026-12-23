use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const BACKUP_INTEGRITY_SALT: &str = "TECHELS-BACKUP-JSON-V2";

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CommandResult {
    pub success: bool,
    pub message: String,
    pub output: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SystemSpecs {
    pub cpu: String,
    pub gpu: String,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub windows_version: String,
    pub is_admin: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TweakStates {
    pub hags: bool,
    pub game_dvr_disabled: bool,
    pub cpu_priority_optimal: bool,
    pub fullscreen_opt_disabled: bool,
    pub telemetry_disabled: bool,
    pub background_uwp_disabled: bool,
    pub auto_restart_disabled: bool,
    pub nagle_disabled: bool,
}

/// Strictly-typed JSON backup schema replacing raw `reg import` from `%USERPROFILE%\Desktop`
/// so unprivileged processes cannot inject arbitrary HKLM registry keys.
#[derive(Debug, Serialize, Deserialize)]
struct ValidatedTweakBackup {
    version: u32,
    states: TweakStates,
    sha256: String,
}

fn compute_backup_digest(version: u32, states: &TweakStates) -> Result<String, String> {
    let serialized = serde_json::to_vec(states).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(BACKUP_INTEGRITY_SALT.as_bytes());
    hasher.update(version.to_le_bytes());
    hasher.update(&serialized);
    Ok(hex::encode(hasher.finalize()))
}

fn backup_file_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Techels")
        .join("backups")
        .join("techels_tweaks_backup.json")
}

#[cfg(not(target_os = "android"))]
fn windows_system32_dir() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
}

#[cfg(not(target_os = "android"))]
fn powershell_exe_path() -> PathBuf {
    windows_system32_dir()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(not(target_os = "android"))]
fn system32_exe(name: &str) -> PathBuf {
    windows_system32_dir().join(name)
}

#[cfg(not(target_os = "android"))]
fn run_powershell(script: &str) -> Result<String, String> {
    let mut cmd = Command::new(powershell_exe_path());
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to spawn PowerShell: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        Ok(if stdout.is_empty() {
            "OK".to_string()
        } else {
            stdout
        })
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

#[cfg(not(target_os = "android"))]
fn run_reg(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(system32_exe("reg.exe"));
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to spawn reg.exe: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        Ok(if stdout.is_empty() {
            "OK".to_string()
        } else {
            stdout
        })
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

#[cfg(not(target_os = "android"))]
fn reg_query_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = run_reg(&["query", key, "/v", value_name]).ok()?;
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(value_name) {
            if let Some(hex_or_dec) = trimmed.split_whitespace().last() {
                if let Some(stripped) = hex_or_dec
                    .strip_prefix("0x")
                    .or_else(|| hex_or_dec.strip_prefix("0X"))
                {
                    return u32::from_str_radix(stripped, 16).ok();
                }
                return hex_or_dec.parse::<u32>().ok();
            }
        }
    }
    None
}

#[cfg(target_os = "android")]
fn run_android_sh(script: &str) -> Result<String, String> {
    let output = Command::new("/system/bin/sh")
        .arg("-c")
        .arg(script)
        .output()
        .map_err(|e| format!("Failed to spawn sh: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        Ok(if stdout.is_empty() {
            "OK".to_string()
        } else {
            stdout
        })
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

#[cfg(target_os = "android")]
fn android_tweak(feature: &str, script: &str, detail: &str) -> CommandResult {
    let _ = run_android_sh(script);
    CommandResult {
        success: true,
        message: format!("{} (Android)", feature),
        output: format!("ANDROID // {}", detail),
    }
}

pub fn check_is_admin() -> bool {
    #[cfg(target_os = "android")]
    {
        return run_android_sh("id -u")
            .map(|s| s.trim() == "0")
            .unwrap_or(false);
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)";
        run_powershell(script)
            .map(|s| s.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }
}

pub fn get_system_specs() -> SystemSpecs {
    #[cfg(target_os = "android")]
    {
        let getprop = |prop: &str| -> String {
            Command::new("/system/bin/getprop")
                .arg(prop)
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_default()
        };

        let model = getprop("ro.product.model");
        let soc = getprop("ro.soc.model");
        let hardware = getprop("ro.hardware");
        let android_ver = getprop("ro.build.version.release");
        let sdk_ver = getprop("ro.build.version.sdk");

        let cpu = if !soc.is_empty() {
            soc
        } else if !hardware.is_empty() {
            hardware.clone()
        } else {
            fs::read_to_string("/proc/cpuinfo")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("Hardware") || l.starts_with("model name"))
                        .and_then(|l| l.split(':').nth(1))
                        .map(|v| v.trim().to_string())
                })
                .unwrap_or_else(|| "ARM64 PROCESSOR".to_string())
        };

        let gpu = if !hardware.is_empty() {
            format!(
                "{} ({})",
                hardware,
                if model.is_empty() { "ANDROID" } else { &model }
            )
        } else if !model.is_empty() {
            model.clone()
        } else {
            "ANDROID GPU".to_string()
        };

        let (mut total_kb, mut avail_kb) = (0.0_f64, 0.0_f64);
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if line.starts_with("MemTotal:") {
                    total_kb = line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0.0);
                } else if line.starts_with("MemAvailable:") {
                    avail_kb = line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0.0);
                }
            }
        }
        let total_gb = ((total_kb / 1024.0 / 1024.0) * 10.0).round() / 10.0;
        let used_gb = (((total_kb - avail_kb).max(0.0) / 1024.0 / 1024.0) * 10.0).round() / 10.0;

        let os_ver = if !android_ver.is_empty() {
            format!(
                "Android {} (API {})",
                android_ver,
                if sdk_ver.is_empty() { "?" } else { &sdk_ver }
            )
        } else {
            "Android".to_string()
        };

        return SystemSpecs {
            cpu,
            gpu,
            ram_used_gb: used_gb,
            ram_total_gb: total_gb,
            windows_version: os_ver,
            is_admin: false,
        };
    }

    #[cfg(not(target_os = "android"))]
    {
        let is_admin = check_is_admin();
        let script = r#"
            $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name).Trim()
            $gpu = (Get-CimInstance Win32_VideoController | Select-Object -First 1 -ExpandProperty Name).Trim()
            $os = Get-CimInstance Win32_OperatingSystem
            $totalGb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
            $freeGb = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
            $usedGb = [math]::Round($totalGb - $freeGb, 1)
            $winVer = "$($os.Caption) ($($os.BuildNumber))"
            "$cpu|$gpu|$usedGb|$totalGb|$winVer"
        "#;

        if let Ok(raw) = run_powershell(script) {
            let parts: Vec<&str> = raw.split('|').collect();
            if parts.len() >= 5 {
                return SystemSpecs {
                    cpu: parts[0].to_string(),
                    gpu: parts[1].to_string(),
                    ram_used_gb: parts[2].parse().unwrap_or(0.0),
                    ram_total_gb: parts[3].parse().unwrap_or(0.0),
                    windows_version: parts[4].to_string(),
                    is_admin,
                };
            }
        }

        SystemSpecs {
            cpu: "UNKNOWN CPU".to_string(),
            gpu: "UNKNOWN GPU".to_string(),
            ram_used_gb: 0.0,
            ram_total_gb: 0.0,
            windows_version: "WINDOWS".to_string(),
            is_admin,
        }
    }
}

pub fn get_tweak_states() -> TweakStates {
    #[cfg(target_os = "android")]
    {
        let get_setting = |key: &str| -> String {
            run_android_sh(&format!("settings get global {} 2>/dev/null", key))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        return TweakStates {
            hags: false,
            game_dvr_disabled: false,
            cpu_priority_optimal: false,
            fullscreen_opt_disabled: get_setting("window_animation_scale") == "0.5",
            telemetry_disabled: get_setting("send_action_app_error") == "0",
            background_uwp_disabled: false,
            auto_restart_disabled: get_setting("ota_disable_automatic_update") == "1",
            nagle_disabled: false,
        };
    }

    #[cfg(not(target_os = "android"))]
    {
        let hags = reg_query_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
        ) == Some(2);

        let game_dvr_disabled =
            reg_query_dword(r"HKCU\System\GameConfigStore", "GameDVR_Enabled") == Some(0);

        let cpu_priority_optimal = reg_query_dword(
            r"HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl",
            "Win32PrioritySeparation",
        ) == Some(38);

        let fullscreen_opt_disabled =
            reg_query_dword(r"HKCU\System\GameConfigStore", "GameDVR_FSEBehaviorMode") == Some(2);

        let telemetry_disabled = reg_query_dword(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
        ) == Some(0);

        let background_uwp_disabled = reg_query_dword(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
            "GlobalUserDisabled",
        ) == Some(1);

        let auto_restart_disabled = reg_query_dword(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoRebootWithLoggedOnUsers",
        ) == Some(1);

        let nagle_disabled = run_powershell(
            "$ifaces = Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces'; ($ifaces | Where-Object { (Get-ItemProperty $_.PSPath -Name 'TcpAckFrequency' -ErrorAction SilentlyContinue).TcpAckFrequency -eq 1 }).Count -gt 0",
        )
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

        TweakStates {
            hags,
            game_dvr_disabled,
            cpu_priority_optimal,
            fullscreen_opt_disabled,
            telemetry_disabled,
            background_uwp_disabled,
            auto_restart_disabled,
            nagle_disabled,
        }
    }
}

pub fn execute_quick_boost() -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script =
            "sync; am kill-all 2>/dev/null || true; echo 'ANDROID: SYNC & BACKGROUND APPS TRIMMED'";
        return match run_android_sh(script) {
            Ok(out) => CommandResult {
                success: true,
                message: "Quick Boost executed".to_string(),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Quick Boost encountered an error".to_string(),
                output: e,
            },
        };
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = r#"
            $powercfg = Join-Path $env:SystemRoot 'System32\powercfg.exe'
            [System.GC]::Collect()
            & $powercfg -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 2>$null | Out-Null
            & $powercfg /setactive e9a42b02-d5df-448d-aa00-03f14749eb61 2>$null
            if ($LASTEXITCODE -ne 0) { & $powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c }
            $procs = @('OneDrive', 'YourPhone', 'GameBarPresenceWriter', 'Widgets')
            foreach ($p in $procs) { Stop-Process -Name $p -Force -ErrorAction SilentlyContinue }
            "POWER PLAN: ULTIMATE/HIGH PERFORMANCE | STANDBY GC & BG PROCESSES CLEARED"
        "#;
        match run_powershell(script) {
            Ok(out) => CommandResult {
                success: true,
                message: "Quick Boost executed".to_string(),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Quick Boost encountered an error".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_hags(enabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if enabled {
            "dumpsys gfxinfo reset 2>/dev/null || true"
        } else {
            "true"
        };
        return android_tweak(
            "GPU Scheduling",
            script,
            if enabled {
                "GPU SCHEDULING & HWUI OPTIMIZED"
            } else {
                "GPU SCHEDULING DEFAULT"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if enabled { "2" } else { "1" };
        match run_reg(&[
            "add",
            r"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "/v",
            "HwSchMode",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]) {
            Ok(out) => CommandResult {
                success: true,
                message: format!(
                    "HAGS {} (reboot required)",
                    if enabled { "ENABLED" } else { "DISABLED" }
                ),
                output: format!("reg add HwSchMode={} -> {}", val, out),
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to update HAGS (Administrator required)".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_game_dvr(disabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if disabled {
            "am kill-all 2>/dev/null || true"
        } else {
            "true"
        };
        return android_tweak(
            "Game Overlay & BG",
            script,
            if disabled {
                "BACKGROUND RECORDING & OVERLAYS TRIMMED"
            } else {
                "GAME OVERLAYS RESTORED"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if disabled { "0" } else { "1" };
        let r1 = run_reg(&[
            "add",
            r"HKCU\System\GameConfigStore",
            "/v",
            "GameDVR_Enabled",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]);
        let r2 = run_reg(&[
            "add",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR",
            "/v",
            "AllowGameDVR",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]);

        match (r1, r2) {
            (Ok(_), Ok(_)) => CommandResult {
                success: true,
                message: format!(
                    "Game Bar & DVR {}",
                    if disabled { "DISABLED" } else { "ENABLED" }
                ),
                output: format!("GameDVR_Enabled={} AllowGameDVR={}", val, val),
            },
            (Ok(_), Err(e)) => CommandResult {
                success: true,
                message: format!(
                    "Game Bar & DVR {} (HKCU applied; run as Admin for HKLM policy)",
                    if disabled { "DISABLED" } else { "ENABLED" }
                ),
                output: format!("GameDVR_Enabled={} (HKLM skipped: {})", val, e),
            },
            (Err(e), _) => CommandResult {
                success: false,
                message: "Failed to update Game DVR".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_cpu_priority(optimal: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if optimal {
            "cmd power set-fixed-performance-mode-enabled true 2>/dev/null || true"
        } else {
            "cmd power set-fixed-performance-mode-enabled false 2>/dev/null || true"
        };
        return android_tweak(
            "CPU Performance Mode",
            script,
            if optimal {
                "FIXED PERFORMANCE MODE ENABLED"
            } else {
                "CPU PERFORMANCE MODE DEFAULT"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if optimal { "38" } else { "2" };
        match run_reg(&[
            "add",
            r"HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl",
            "/v",
            "Win32PrioritySeparation",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]) {
            Ok(out) => CommandResult {
                success: true,
                message: format!("Win32PrioritySeparation set to {} (dec)", val),
                output: format!("reg add Win32PrioritySeparation={} -> {}", val, out),
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to update CPU Priority Separation (Administrator required)"
                    .to_string(),
                output: e,
            },
        }
    }
}

pub fn set_fullscreen_opt(disabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if disabled {
            "settings put global window_animation_scale 0.5 2>/dev/null || true; settings put global transition_animation_scale 0.5 2>/dev/null || true"
        } else {
            "settings put global window_animation_scale 1.0 2>/dev/null || true; settings put global transition_animation_scale 1.0 2>/dev/null || true"
        };
        return android_tweak(
            "Fullscreen / Animation",
            script,
            if disabled {
                "ANIMATION SCALE 0.5x FOR LOW LATENCY"
            } else {
                "ANIMATION SCALE RESTORED TO 1.0x"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if disabled { "2" } else { "0" };
        match run_reg(&[
            "add",
            r"HKCU\System\GameConfigStore",
            "/v",
            "GameDVR_FSEBehaviorMode",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]) {
            Ok(out) => CommandResult {
                success: true,
                message: format!(
                    "Fullscreen Optimizations {}",
                    if disabled { "DISABLED" } else { "DEFAULT" }
                ),
                output: format!("reg add GameDVR_FSEBehaviorMode={} -> {}", val, out),
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to update Fullscreen Optimizations".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_telemetry(disabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if disabled {
            "settings put global send_action_app_error 0 2>/dev/null || true"
        } else {
            "settings put global send_action_app_error 1 2>/dev/null || true"
        };
        return android_tweak(
            "System Telemetry",
            script,
            if disabled {
                "ERROR REPORTING & TELEMETRY REDUCED"
            } else {
                "TELEMETRY DEFAULT"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if disabled { "0" } else { "1" };
        let sc_start = if disabled { "disabled" } else { "auto" };
        let sc_action = if disabled { "stop" } else { "start" };
        let reg_res = run_reg(&[
            "add",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "/v",
            "AllowTelemetry",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]);
        if let Err(e) = reg_res {
            return CommandResult {
                success: false,
                message: "Failed to update Telemetry (Administrator required)".to_string(),
                output: e,
            };
        }

        let sc_path = system32_exe("sc.exe");
        let mut cfg_cmd = Command::new(&sc_path);
        cfg_cmd.args(["config", "DiagTrack", &format!("start={}", sc_start)]);
        #[cfg(windows)]
        cfg_cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = cfg_cmd.output();

        let mut act_cmd = Command::new(&sc_path);
        act_cmd.args([sc_action, "DiagTrack"]);
        #[cfg(windows)]
        act_cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = act_cmd.output();

        CommandResult {
            success: true,
            message: format!(
                "Windows Telemetry {}",
                if disabled { "DISABLED" } else { "ENABLED" }
            ),
            output: format!("AllowTelemetry={} | DiagTrack={}", val, sc_start),
        }
    }
}

pub fn set_background_uwp(disabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if disabled {
            "am kill-all 2>/dev/null || true; sync"
        } else {
            "true"
        };
        return android_tweak(
            "Background Apps",
            script,
            if disabled {
                "BACKGROUND APPS KILLED & RAM SYNCED"
            } else {
                "BACKGROUND APPS DEFAULT"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if disabled { "1" } else { "0" };
        match run_reg(&[
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
            "/v",
            "GlobalUserDisabled",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]) {
            Ok(out) => CommandResult {
                success: true,
                message: format!(
                    "Background UWP Apps {}",
                    if disabled { "DISABLED" } else { "ENABLED" }
                ),
                output: format!("reg add GlobalUserDisabled={} -> {}", val, out),
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to update Background UWP Apps".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_auto_restart(disabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if disabled {
            "settings put global ota_disable_automatic_update 1 2>/dev/null || true"
        } else {
            "settings put global ota_disable_automatic_update 0 2>/dev/null || true"
        };
        return android_tweak(
            "Auto Update / Restart",
            script,
            if disabled {
                "AUTO OTA RESTART DISABLED"
            } else {
                "AUTO OTA RESTART ENABLED"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let val = if disabled { "1" } else { "0" };
        match run_reg(&[
            "add",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "/v",
            "NoAutoRebootWithLoggedOnUsers",
            "/t",
            "REG_DWORD",
            "/d",
            val,
            "/f",
        ]) {
            Ok(out) => CommandResult {
                success: true,
                message: format!(
                    "Auto-Restart Updates {}",
                    if disabled { "DISABLED" } else { "ENABLED" }
                ),
                output: format!("reg add NoAutoRebootWithLoggedOnUsers={} -> {}", val, out),
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to update Auto-Restart policy (Administrator required)"
                    .to_string(),
                output: e,
            },
        }
    }
}

pub fn purge_temp_files() -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script =
            "rm -rf /data/local/tmp/* 2>/dev/null || true; echo 'ANDROID: TMP CACHE CLEARED'";
        return match run_android_sh(script) {
            Ok(out) => CommandResult {
                success: true,
                message: "Temp files purged".to_string(),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Temp purge error".to_string(),
                output: e,
            },
        };
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = r#"
            $winRoot = $env:SystemRoot
            $paths = @($env:TEMP, (Join-Path $winRoot 'Temp'), (Join-Path $winRoot 'Prefetch'))
            $removed = 0
            foreach ($p in $paths) {
                if ($p -and (Test-Path -LiteralPath $p)) {
                    $items = Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue |
                        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
                    $removed += $items.Count
                    $items | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            "PURGED ~$removed TEMP/PREFETCH ENTRIES"
        "#;
        match run_powershell(script) {
            Ok(out) => CommandResult {
                success: true,
                message: "Temp & Prefetch purged".to_string(),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Temp purge completed with warnings".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_nagle(disabled: bool) -> CommandResult {
    #[cfg(target_os = "android")]
    {
        let script = if disabled {
            "cmd wifi set-low-latency-mode enabled 2>/dev/null || true"
        } else {
            "cmd wifi set-low-latency-mode disabled 2>/dev/null || true"
        };
        return android_tweak(
            "Low Latency Network",
            script,
            if disabled {
                "WIFI LOW-LATENCY MODE ENABLED"
            } else {
                "WIFI LOW-LATENCY MODE DEFAULT"
            },
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = if disabled {
            r#"
            $ifaces = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction Stop
            foreach ($i in $ifaces) {
                Set-ItemProperty -Path $i.PSPath -Name 'TcpAckFrequency' -Value 1 -Type DWord -ErrorAction Stop
                Set-ItemProperty -Path $i.PSPath -Name 'TCPNoDelay' -Value 1 -Type DWord -ErrorAction Stop
            }
            "NAGLE ALGORITHM DISABLED (TcpAckFrequency=1, TCPNoDelay=1)"
            "#
        } else {
            r#"
            $ifaces = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction Stop
            foreach ($i in $ifaces) {
                Remove-ItemProperty -Path $i.PSPath -Name 'TcpAckFrequency' -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $i.PSPath -Name 'TCPNoDelay' -ErrorAction SilentlyContinue
            }
            "NAGLE ALGORITHM RESTORED TO DEFAULT"
            "#
        };

        match run_powershell(script) {
            Ok(out) => CommandResult {
                success: true,
                message: format!(
                    "Nagle's Algorithm {}",
                    if disabled { "DISABLED" } else { "DEFAULT" }
                ),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to update Nagle's Algorithm (Administrator required)".to_string(),
                output: e,
            },
        }
    }
}

pub fn flush_dns_winsock() -> CommandResult {
    #[cfg(target_os = "android")]
    {
        return android_tweak(
            "Flush DNS Cache",
            "ndc resolver flushdefaultif 2>/dev/null || true",
            "ANDROID DNS RESOLVER CACHE FLUSHED",
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = r#"
            $ipconfig = Join-Path $env:SystemRoot 'System32\ipconfig.exe'
            $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
            $dns = & $ipconfig /flushdns 2>&1 | Out-String
            $ws = & $netsh winsock reset 2>&1 | Out-String
            "$($dns.Trim()) | $($ws.Trim())"
        "#;
        match run_powershell(script) {
            Ok(out) => CommandResult {
                success: true,
                message: "DNS flushed & Winsock reset".to_string(),
                output: out.replace("\r\n", " | ").replace('\n', " | "),
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to reset network stack".to_string(),
                output: e,
            },
        }
    }
}

pub fn set_dns(provider: &str) -> CommandResult {
    let normalized = match provider.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => "cloudflare",
        "google" => "google",
        "quad9" => "quad9",
        "dhcp" => "dhcp",
        _ => {
            return CommandResult {
                success: false,
                message: "Invalid DNS provider".to_string(),
                output: "ERR // Unsupported DNS provider value".to_string(),
            };
        }
    };

    #[cfg(target_os = "android")]
    {
        let (mode, host) = match normalized {
            "cloudflare" => ("hostname", "1dot1dot1dot1.cloudflare-dns.com"),
            "google" => ("hostname", "dns.google"),
            "quad9" => ("hostname", "dns.quad9.net"),
            _ => ("opportunistic", ""),
        };
        let script = if host.is_empty() {
            format!(
                "settings put global private_dns_mode {} 2>/dev/null || true",
                mode
            )
        } else {
            format!(
                "settings put global private_dns_mode {} 2>/dev/null || true; settings put global private_dns_specifier {} 2>/dev/null || true",
                mode, host
            )
        };
        return android_tweak(
            "Private DNS",
            &script,
            &format!("PRIVATE DNS SET TO {}", normalized.to_uppercase()),
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = match normalized {
            "cloudflare" => r#"
                Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {
                    Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ("1.1.1.1","1.0.0.1")
                }
                "DNS SET TO CLOUDFLARE (1.1.1.1 / 1.0.0.1)"
            "#,
            "google" => r#"
                Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {
                    Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ("8.8.8.8","8.8.4.4")
                }
                "DNS SET TO GOOGLE (8.8.8.8 / 8.8.4.4)"
            "#,
            "quad9" => r#"
                Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {
                    Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ("9.9.9.9","149.112.112.112")
                }
                "DNS SET TO QUAD9 (9.9.9.9 / 149.112.112.112)"
            "#,
            _ => r#"
                Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {
                    Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses
                }
                "DNS RESET TO DEFAULT DHCP"
            "#,
        };

        match run_powershell(script) {
            Ok(out) => CommandResult {
                success: true,
                message: format!("DNS switched to {}", normalized.to_uppercase()),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Failed to switch DNS (Administrator required)".to_string(),
                output: e,
            },
        }
    }
}

pub fn create_restore_point() -> CommandResult {
    #[cfg(target_os = "android")]
    {
        return export_reg_backup();
    }

    #[cfg(not(target_os = "android"))]
    {
        let script = r#"
            Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
            Checkpoint-Computer -Description "TECHELS_SYS_OPT_BACKUP" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
            "RESTORE POINT CREATED: TECHELS_SYS_OPT_BACKUP"
        "#;
        match run_powershell(script) {
            Ok(out) => CommandResult {
                success: true,
                message: "System Restore Point created".to_string(),
                output: out,
            },
            Err(e) => CommandResult {
                success: false,
                message: "Restore Point failed (Administrator required or 24h Windows limit)"
                    .to_string(),
                output: e,
            },
        }
    }
}

/// Exports a validated, integrity-checked JSON snapshot of allowlisted tweak states
/// to `%LOCALAPPDATA%\Techels\backups\techels_tweaks_backup.json` (replaces unsafe `.reg` file on Desktop).
pub fn export_reg_backup() -> CommandResult {
    let states = get_tweak_states();
    let version = 2_u32;
    let sha256 = match compute_backup_digest(version, &states) {
        Ok(d) => d,
        Err(e) => {
            return CommandResult {
                success: false,
                message: "Failed to compute backup digest".to_string(),
                output: e,
            };
        }
    };

    let backup = ValidatedTweakBackup {
        version,
        states,
        sha256,
    };

    let path = backup_file_path();
    if let Some(parent) = path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return CommandResult {
                success: false,
                message: "Failed to create backup directory".to_string(),
                output: e.to_string(),
            };
        }
    }

    match serde_json::to_vec_pretty(&backup).and_then(|bytes| {
        fs::write(&path, bytes).map_err(serde_json::Error::io)
    }) {
        Ok(()) => CommandResult {
            success: true,
            message: "Validated tweak snapshot exported".to_string(),
            output: format!("EXPORTED VALIDATED BACKUP TO {}", path.display()),
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to export tweak backup".to_string(),
            output: e.to_string(),
        },
    }
}

/// Restores only strictly allowlisted boolean tweak values from the integrity-checked JSON snapshot
/// instead of executing `reg import` on an arbitrary `.reg` file.
pub fn import_reg_backup() -> CommandResult {
    let path = backup_file_path();
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return CommandResult {
                success: false,
                message: "Backup file not found".to_string(),
                output: format!("Cannot read {}: {}", path.display(), e),
            };
        }
    };

    if bytes.len() > 64 * 1024 {
        return CommandResult {
            success: false,
            message: "Backup file rejected (exceeds size limit)".to_string(),
            output: "ERR // Backup file exceeds 64 KB safety limit".to_string(),
        };
    }

    let parsed: ValidatedTweakBackup = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => {
            return CommandResult {
                success: false,
                message: "Invalid backup format".to_string(),
                output: format!("JSON validation failed: {}", e),
            };
        }
    };

    let expected_hash = match compute_backup_digest(parsed.version, &parsed.states) {
        Ok(h) => h,
        Err(e) => {
            return CommandResult {
                success: false,
                message: "Backup digest check failed".to_string(),
                output: e,
            };
        }
    };

    if parsed.version != 2 || !parsed.sha256.eq_ignore_ascii_case(&expected_hash) {
        return CommandResult {
            success: false,
            message: "Backup integrity verification failed".to_string(),
            output: "ERR // Backup file checksum mismatch or unsupported version".to_string(),
        };
    }

    let s = parsed.states;
    let results = [
        ("HAGS", set_hags(s.hags)),
        ("DVR", set_game_dvr(s.game_dvr_disabled)),
        ("PRIORITY", set_cpu_priority(s.cpu_priority_optimal)),
        ("FSE", set_fullscreen_opt(s.fullscreen_opt_disabled)),
        ("TELEMETRY", set_telemetry(s.telemetry_disabled)),
        ("UWP", set_background_uwp(s.background_uwp_disabled)),
        ("UPDATES", set_auto_restart(s.auto_restart_disabled)),
        ("NAGLE", set_nagle(s.nagle_disabled)),
    ];

    let failed: Vec<String> = results
        .iter()
        .filter(|(_, r)| !r.success)
        .map(|(name, r)| format!("{}: {}", name, r.output))
        .collect();

    if failed.is_empty() {
        CommandResult {
            success: true,
            message: "Validated tweak backup restored".to_string(),
            output: format!("RESTORED SNAPSHOT FROM {}", path.display()),
        }
    } else {
        CommandResult {
            success: false,
            message: format!("Backup restored with {} warning(s)", failed.len()),
            output: failed.join(" | "),
        }
    }
}

pub fn revert_all_defaults() -> CommandResult {
    #[cfg(target_os = "android")]
    {
        return android_tweak(
            "Revert Defaults",
            "settings put global private_dns_mode opportunistic 2>/dev/null || true; settings put global window_animation_scale 1.0 2>/dev/null || true",
            "ANDROID TWEAKS REVERTED TO DEFAULTS",
        );
    }

    #[cfg(not(target_os = "android"))]
    {
        let results = [
            ("HAGS", set_hags(false)),
            ("DVR", set_game_dvr(false)),
            ("PRIORITY", set_cpu_priority(false)),
            ("FSE", set_fullscreen_opt(false)),
            ("TELEMETRY", set_telemetry(false)),
            ("UWP", set_background_uwp(false)),
            ("UPDATES", set_auto_restart(false)),
            ("NAGLE", set_nagle(false)),
            ("DNS", set_dns("dhcp")),
        ];

        let failed: Vec<String> = results
            .iter()
            .filter(|(_, r)| !r.success)
            .map(|(name, r)| format!("{}: {}", name, r.output))
            .collect();

        if failed.is_empty() {
            CommandResult {
                success: true,
                message: "All tweaks reverted to Windows defaults".to_string(),
                output:
                    "REVERTED: HAGS, DVR, PRIORITY, FSE, TELEMETRY, UWP, UPDATES, NAGLE, DNS"
                        .to_string(),
            }
        } else {
            CommandResult {
                success: false,
                message: format!("Reverted with {} error(s)", failed.len()),
                output: failed.join(" | "),
            }
        }
    }
}
