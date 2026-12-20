export type SectionId = 'overview' | 'gaming' | 'debloat' | 'network' | 'restore';

export interface CommandResult {
  success: boolean;
  message: string;
  output: string;
}

export interface SystemSpecs {
  cpu: string;
  gpu: string;
  ram_used_gb: number;
  ram_total_gb: number;
  windows_version: string;
  is_admin: boolean;
}

export interface TweakStates {
  hags: boolean;
  game_dvr_disabled: boolean;
  cpu_priority_optimal: boolean;
  fullscreen_opt_disabled: boolean;
  telemetry_disabled: boolean;
  background_uwp_disabled: boolean;
  auto_restart_disabled: boolean;
  nagle_disabled: boolean;
}

export interface LicenseStatus {
  licensed: boolean;
  tier: string;
  hwid: string;
  license_key: string | null;
  expires_at: number | null;
  message: string;
}
