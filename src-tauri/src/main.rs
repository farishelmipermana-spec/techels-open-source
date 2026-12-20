#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod license;
mod system;

use license::LicenseStatus;
use system::{CommandResult, SystemSpecs, TweakStates};

fn guard_license(action: impl FnOnce() -> CommandResult) -> CommandResult {
    match license::require_license() {
        Ok(()) => action(),
        Err(msg) => CommandResult {
            success: false,
            message: msg.clone(),
            output: msg,
        },
    }
}

#[tauri::command]
fn get_hwid() -> String {
    license::get_hwid()
}

#[tauri::command]
fn get_license_status() -> LicenseStatus {
    license::get_license_status()
}

#[tauri::command]
fn activate_license(token: String) -> LicenseStatus {
    license::activate_license(&token)
}

#[tauri::command]
fn deactivate_license() -> Result<(), String> {
    license::deactivate_license()
}

#[tauri::command]
fn get_system_specs() -> SystemSpecs {
    system::get_system_specs()
}

#[tauri::command]
fn get_tweak_states() -> TweakStates {
    system::get_tweak_states()
}

#[tauri::command]
fn execute_quick_boost() -> CommandResult {
    guard_license(system::execute_quick_boost)
}

#[tauri::command]
fn set_hags(enabled: bool) -> CommandResult {
    guard_license(|| system::set_hags(enabled))
}

#[tauri::command]
fn set_game_dvr(disabled: bool) -> CommandResult {
    guard_license(|| system::set_game_dvr(disabled))
}

#[tauri::command]
fn set_cpu_priority(optimal: bool) -> CommandResult {
    guard_license(|| system::set_cpu_priority(optimal))
}

#[tauri::command]
fn set_fullscreen_opt(disabled: bool) -> CommandResult {
    guard_license(|| system::set_fullscreen_opt(disabled))
}

#[tauri::command]
fn set_telemetry(disabled: bool) -> CommandResult {
    guard_license(|| system::set_telemetry(disabled))
}

#[tauri::command]
fn set_background_uwp(disabled: bool) -> CommandResult {
    guard_license(|| system::set_background_uwp(disabled))
}

#[tauri::command]
fn set_auto_restart(disabled: bool) -> CommandResult {
    guard_license(|| system::set_auto_restart(disabled))
}

#[tauri::command]
fn purge_temp_files() -> CommandResult {
    guard_license(system::purge_temp_files)
}

#[tauri::command]
fn set_nagle(disabled: bool) -> CommandResult {
    guard_license(|| system::set_nagle(disabled))
}

#[tauri::command]
fn flush_dns_winsock() -> CommandResult {
    guard_license(system::flush_dns_winsock)
}

#[tauri::command]
fn set_dns(provider: String) -> CommandResult {
    guard_license(|| system::set_dns(&provider))
}

#[tauri::command]
fn create_restore_point() -> CommandResult {
    guard_license(system::create_restore_point)
}

#[tauri::command]
fn export_reg_backup() -> CommandResult {
    guard_license(system::export_reg_backup)
}

#[tauri::command]
fn import_reg_backup() -> CommandResult {
    guard_license(system::import_reg_backup)
}

#[tauri::command]
fn revert_all_defaults() -> CommandResult {
    guard_license(system::revert_all_defaults)
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_hwid,
            get_license_status,
            activate_license,
            deactivate_license,
            get_system_specs,
            get_tweak_states,
            execute_quick_boost,
            set_hags,
            set_game_dvr,
            set_cpu_priority,
            set_fullscreen_opt,
            set_telemetry,
            set_background_uwp,
            set_auto_restart,
            purge_temp_files,
            set_nagle,
            flush_dns_winsock,
            set_dns,
            create_restore_point,
            export_reg_backup,
            import_reg_backup,
            revert_all_defaults
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
