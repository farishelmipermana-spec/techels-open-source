use serde::{Deserialize, Serialize};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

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

fn run_powershell(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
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

fn run_cmd(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("cmd");
    cmd.arg("/C").args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to spawn CMD: {}", e))?;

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

fn reg_query_dword(path: &str, value_name: &str) -> Option<u32> {
    let script = format!(
        "(Get-ItemProperty -Path '{}' -Name '{}' -ErrorAction SilentlyContinue).'{}'",
        path, value_name, value_name
    );
    run_powershell(&script)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

pub fn check_is_admin() -> bool {
    let script = "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)";
    run_powershell(script)
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

pub fn get_system_specs() -> SystemSpecs {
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

pub fn get_tweak_states() -> TweakStates {
    let hags = reg_query_dword(
        "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
        "HwSchMode",
    ) == Some(2);

    let game_dvr_disabled = reg_query_dword(
        "HKCU:\\System\\GameConfigStore",
        "GameDVR_Enabled",
    ) == Some(0);

    let cpu_priority_optimal = reg_query_dword(
        "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\PriorityControl",
        "Win32PrioritySeparation",
    ) == Some(38);

    let fullscreen_opt_disabled = reg_query_dword(
        "HKCU:\\System\\GameConfigStore",
        "GameDVR_FSEBehaviorMode",
    ) == Some(2);

    let telemetry_disabled = reg_query_dword(
        "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection",
        "AllowTelemetry",
    ) == Some(0);

    let background_uwp_disabled = reg_query_dword(
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications",
        "GlobalUserDisabled",
    ) == Some(1);

    let auto_restart_disabled = reg_query_dword(
        "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
        "NoAutoRebootWithLoggedOnUsers",
    ) == Some(1);

    let nagle_disabled = run_powershell(
        "$ifaces = Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces'; ($ifaces | Where-Object { (Get-ItemProperty $_.PSPath -Name 'TcpAckFrequency' -ErrorAction SilentlyContinue).TcpAckFrequency -eq 1 }).Count -gt 0"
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

pub fn execute_quick_boost() -> CommandResult {
    let script = r#"
        [System.GC]::Collect()
        powercfg -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 2>$null | Out-Null
        powercfg /setactive e9a42b02-d5df-448d-aa00-03f14749eb61 2>$null
        if ($LASTEXITCODE -ne 0) { powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c }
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

pub fn set_hags(enabled: bool) -> CommandResult {
    let val = if enabled { "2" } else { "1" };
    match run_cmd(&[
        "reg",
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
            message: format!("HAGS {} (reboot required)", if enabled { "ENABLED" } else { "DISABLED" }),
            output: format!("reg add HwSchMode={} -> {}", val, out),
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update HAGS".to_string(),
            output: e,
        },
    }
}

pub fn set_game_dvr(disabled: bool) -> CommandResult {
    let dvr_val = if disabled { "0" } else { "1" };
    let allow_val = if disabled { "0" } else { "1" };
    let script = format!(
        r#"
        reg add "HKCU\System\GameConfigStore" /v GameDVR_Enabled /t REG_DWORD /d {} /f | Out-Null
        reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR" /v AllowGameDVR /t REG_DWORD /d {} /f | Out-Null
        "GameDVR_Enabled={} AllowGameDVR={}"
        "#,
        dvr_val, allow_val, dvr_val, allow_val
    );
    match run_powershell(&script) {
        Ok(out) => CommandResult {
            success: true,
            message: format!("Game Bar & DVR {}", if disabled { "DISABLED" } else { "ENABLED" }),
            output: out,
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update Game DVR".to_string(),
            output: e,
        },
    }
}

pub fn set_cpu_priority(optimal: bool) -> CommandResult {
    let val = if optimal { "38" } else { "2" };
    match run_cmd(&[
        "reg",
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
            message: "Failed to update CPU Priority Separation".to_string(),
            output: e,
        },
    }
}

pub fn set_fullscreen_opt(disabled: bool) -> CommandResult {
    let val = if disabled { "2" } else { "0" };
    match run_cmd(&[
        "reg",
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
            message: format!("Fullscreen Optimizations {}", if disabled { "DISABLED" } else { "DEFAULT" }),
            output: format!("reg add GameDVR_FSEBehaviorMode={} -> {}", val, out),
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update Fullscreen Optimizations".to_string(),
            output: e,
        },
    }
}

pub fn set_telemetry(disabled: bool) -> CommandResult {
    let val = if disabled { "0" } else { "1" };
    let sc_start = if disabled { "disabled" } else { "auto" };
    let sc_action = if disabled { "stop" } else { "start" };
    let script = format!(
        r#"
        reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" /v AllowTelemetry /t REG_DWORD /d {} /f | Out-Null
        sc.exe config DiagTrack start= {} | Out-Null
        sc.exe {} DiagTrack 2>$null | Out-Null
        "AllowTelemetry={} | DiagTrack={}"
        "#,
        val, sc_start, sc_action, val, sc_start
    );
    match run_powershell(&script) {
        Ok(out) => CommandResult {
            success: true,
            message: format!("Windows Telemetry {}", if disabled { "DISABLED" } else { "ENABLED" }),
            output: out,
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update Telemetry".to_string(),
            output: e,
        },
    }
}

pub fn set_background_uwp(disabled: bool) -> CommandResult {
    let val = if disabled { "1" } else { "0" };
    match run_cmd(&[
        "reg",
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
            message: format!("Background UWP Apps {}", if disabled { "DISABLED" } else { "ENABLED" }),
            output: format!("reg add GlobalUserDisabled={} -> {}", val, out),
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update Background UWP Apps".to_string(),
            output: e,
        },
    }
}

pub fn set_auto_restart(disabled: bool) -> CommandResult {
    let val = if disabled { "1" } else { "0" };
    match run_cmd(&[
        "reg",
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
            message: format!("Auto-Restart Updates {}", if disabled { "DISABLED" } else { "ENABLED" }),
            output: format!("reg add NoAutoRebootWithLoggedOnUsers={} -> {}", val, out),
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update Auto-Restart policy".to_string(),
            output: e,
        },
    }
}

pub fn purge_temp_files() -> CommandResult {
    let script = r#"
        $paths = @($env:TEMP, "C:\Windows\Temp", "C:\Windows\Prefetch")
        $removed = 0
        foreach ($p in $paths) {
            if (Test-Path $p) {
                $items = Get-ChildItem -Path $p -Force -ErrorAction SilentlyContinue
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

pub fn set_nagle(disabled: bool) -> CommandResult {
    let script = if disabled {
        r#"
        $ifaces = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
        foreach ($i in $ifaces) {
            Set-ItemProperty -Path $i.PSPath -Name 'TcpAckFrequency' -Value 1 -Type DWord -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $i.PSPath -Name 'TCPNoDelay' -Value 1 -Type DWord -ErrorAction SilentlyContinue
        }
        "NAGLE ALGORITHM DISABLED (TcpAckFrequency=1, TCPNoDelay=1)"
        "#
    } else {
        r#"
        $ifaces = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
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
            message: format!("Nagle's Algorithm {}", if disabled { "DISABLED" } else { "DEFAULT" }),
            output: out,
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to update Nagle's Algorithm".to_string(),
            output: e,
        },
    }
}

pub fn flush_dns_winsock() -> CommandResult {
    let script = r#"
        $dns = ipconfig /flushdns 2>&1 | Out-String
        $ws = netsh winsock reset 2>&1 | Out-String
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

pub fn set_dns(provider: &str) -> CommandResult {
    let script = match provider {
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
            message: format!("DNS switched to {}", provider.to_uppercase()),
            output: out,
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to switch DNS".to_string(),
            output: e,
        },
    }
}

pub fn create_restore_point() -> CommandResult {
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
            message: "Restore Point failed (may be throttled by Windows 24h limit)".to_string(),
            output: e,
        },
    }
}

pub fn export_reg_backup() -> CommandResult {
    let script = r#"
        $dir = "$env:USERPROFILE\Desktop"
        $file = "$dir\techels_backup.reg"
        reg export "HKCU\System\GameConfigStore" "$file" /y | Out-Null
        "EXPORTED REGISTRY BACKUP TO $file"
    "#;
    match run_powershell(script) {
        Ok(out) => CommandResult {
            success: true,
            message: "Registry backup exported to Desktop".to_string(),
            output: out,
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to export registry backup".to_string(),
            output: e,
        },
    }
}

pub fn import_reg_backup() -> CommandResult {
    let script = r#"
        $file = "$env:USERPROFILE\Desktop\techels_backup.reg"
        if (-not (Test-Path $file)) { throw "Backup file not found at $file" }
        reg import "$file" | Out-Null
        "IMPORTED REGISTRY BACKUP FROM $file"
    "#;
    match run_powershell(script) {
        Ok(out) => CommandResult {
            success: true,
            message: "Registry backup imported".to_string(),
            output: out,
        },
        Err(e) => CommandResult {
            success: false,
            message: "Failed to import registry backup".to_string(),
            output: e,
        },
    }
}

pub fn revert_all_defaults() -> CommandResult {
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
            output: "REVERTED: HAGS, DVR, PRIORITY, FSE, TELEMETRY, UWP, UPDATES, NAGLE, DNS".to_string(),
        }
    } else {
        CommandResult {
            success: false,
            message: format!("Reverted with {} error(s)", failed.len()),
            output: failed.join(" | "),
        }
    }
}
