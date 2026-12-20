import { invoke } from '@tauri-apps/api/core';
import type { CommandResult, LicenseStatus, SystemSpecs, TweakStates } from './types';

const isTauri = (): boolean =>
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

export async function callBackend<T>(
  command: string,
  args?: Record<string, unknown>,
  fallback?: T
): Promise<T> {
  if (isTauri()) {
    return invoke<T>(command, args);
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
