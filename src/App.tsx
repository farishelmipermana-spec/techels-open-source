import { useEffect, useState } from 'react';
import { callBackend, defaultLicenseStatus, defaultSpecs, defaultTweaks } from './api';
import type {
  CommandResult,
  LicenseStatus,
  SectionId,
  SystemSpecs,
  TweakStates,
} from './types';

const NAV_ITEMS: { id: SectionId; label: string }[] = [
  { id: 'overview', label: '01 / OVERVIEW' },
  { id: 'gaming', label: '02 / GAMING & GPU' },
  { id: 'debloat', label: '03 / DEBLOAT' },
  { id: 'network', label: '04 / NETWORK' },
  { id: 'restore', label: '05 / RESTORE' },
];

export default function App() {
  const [section, setSection] = useState<SectionId>('overview');
  const [dark, setDark] = useState(false);
  const [specs, setSpecs] = useState<SystemSpecs>(defaultSpecs);
  const [tweaks, setTweaks] = useState<TweakStates>(defaultTweaks);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState('READY // AWAITING COMMAND');
  const [dnsChoice, setDnsChoice] = useState<'cloudflare' | 'google' | 'dhcp'>('dhcp');
  const [license, setLicense] = useState<LicenseStatus>(defaultLicenseStatus);
  const [showLicenseModal, setShowLicenseModal] = useState(false);
  const [tokenInput, setTokenInput] = useState('');

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  }, [dark]);

  const refreshState = async () => {
    const [s, t, lic] = await Promise.all([
      callBackend<SystemSpecs>('get_system_specs', undefined, defaultSpecs),
      callBackend<TweakStates>('get_tweak_states', undefined, defaultTweaks),
      callBackend<LicenseStatus>('get_license_status', undefined, defaultLicenseStatus),
    ]);
    setSpecs(s);
    setTweaks(t);
    setLicense(lic);
  };

  const handleActivate = async () => {
    if (!tokenInput.trim()) return;
    setBusy(true);
    try {
      const res = await callBackend<LicenseStatus>('activate_license', {
        token: tokenInput.trim(),
      });
      setLicense(res);
      setLog(`${res.licensed ? 'OK' : 'ERR'} // ${res.message}`);
      if (res.licensed) {
        setTokenInput('');
      }
    } catch (err) {
      setLog(`ERR // ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };


  const handleDeactivate = async () => {
    setBusy(true);
    try {
      await callBackend('deactivate_license');
      const lic = await callBackend<LicenseStatus>(
        'get_license_status',
        undefined,
        defaultLicenseStatus
      );
      setLicense(lic);
      setLog('OK // LICENSE DEACTIVATED');
    } catch (err) {
      setLog(`ERR // ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };


  useEffect(() => {
    refreshState();
  }, []);

  const runAction = async (
    command: string,
    args?: Record<string, unknown>,
    onSuccess?: () => void
  ) => {
    setBusy(true);
    setLog(`EXECUTING ${command.toUpperCase()}...`);
    try {
      const res = await callBackend<CommandResult>(command, args);
      setLog(`${res.success ? 'OK' : 'ERR'} // ${res.output}`);
      if (res.success && onSuccess) onSuccess();
    } catch (err) {
      setLog(`ERR // ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };


  const isPro = license.licensed && license.tier === 'PRO';

  const handleActivateFree = async () => {
    setBusy(true);
    setLog('ACTIVATING FREE TIER...');
    setLicense({
      ...license,
      licensed: true,
      tier: 'FREE',
      license_key: `FREE-${license.hwid}`,
      expires_at: null,
      message: 'FREE TIER ACTIVE (OVERVIEW ONLY)',
    });
    setShowLicenseModal(false);
    setLog('OK // FREE TIER ACTIVE (OVERVIEW ONLY)');
    setBusy(false);
  };

  return (
    <div className="app-shell">
      {/* TOP HEADER */}
      <header className="top-header">
        <div className="brand-title">TECHELS</div>
        <div className="header-meta">
          <span>v1.0 &nbsp; SYS.OPT</span>
          <button
            className="theme-btn"
            onClick={() => setDark((d) => !d)}
            title="Toggle Monochrome Inversion"
          >
            {dark ? 'THEME: INVERTED' : 'THEME: PAPER'}
          </button>
          <button
            className={`admin-badge ${license.licensed ? 'granted' : ''}`}
            onClick={() => setShowLicenseModal(true)}
            style={{ cursor: 'pointer' }}
            title="Manage License & Activation"
          >
            {license.licensed ? `LIC: ${license.tier}` : 'LIC: UNLICENSED'}
          </button>
          <span className={`admin-badge ${specs.is_admin ? 'granted' : ''}`}>
            {specs.is_admin ? 'ADMIN: GRANTED' : 'ADMIN: STANDARD'}
          </span>
        </div>
      </header>

      {/* MAIN GRID */}
      <div className="main-grid">
        {/* LEFT NAVIGATION */}
        <nav className="side-nav">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${section === item.id ? 'active' : ''}`}
              onClick={() => setSection(item.id)}
            >
              {item.label} {item.id !== 'overview' && !isPro ? ' [PRO]' : ''}
            </button>
          ))}
        </nav>

        {/* CONTENT AREA */}
        <main className="content-area">
          {section !== 'overview' && !isPro && (
            <div className="panel" style={{ padding: '24px', textAlign: 'center' }}>
              <div className="section-header" style={{ justifyContent: 'center' }}>
                PRO FEATURE LOCKED
              </div>
              <p style={{ margin: '12px 0', fontSize: '13px' }}>
                Fitur ini hanya tersedia untuk lisensi <strong>PRO</strong>. Tier{' '}
                <strong>{license.tier}</strong> hanya dapat mengakses halaman{' '}
                <strong>01 / OVERVIEW</strong>.
              </p>
              <button className="btn-accent" onClick={() => setShowLicenseModal(true)}>
                ACTIVATE PRO LICENSE
              </button>
            </div>
          )}
          {section === 'overview' && (
            <>
              <div className="section-header">
                <div>
                  <div className="section-kicker">01 // SYSTEM TELEMETRY</div>
                  <h1 className="section-title">OVERVIEW</h1>
                </div>
                <button
                  className="btn-accent"
                  disabled={busy}
                  onClick={() =>
                    isPro ? runAction('execute_quick_boost') : setShowLicenseModal(true)
                  }
                >
                  {isPro ? 'EXECUTE QUICK BOOST' : 'EXECUTE QUICK BOOST [PRO]'}
                </button>
              </div>

              <div className="specs-grid">
                <div className="spec-cell">
                  <div className="spec-label">PROCESSOR (CPU)</div>
                  <div className="spec-value">{specs.cpu}</div>
                </div>
                <div className="spec-cell">
                  <div className="spec-label">GRAPHICS (GPU)</div>
                  <div className="spec-value">{specs.gpu}</div>
                </div>
                <div className="spec-cell">
                  <div className="spec-label">MEMORY (USED / TOTAL)</div>
                  <div className="spec-value">
                    {specs.ram_used_gb} GB / {specs.ram_total_gb} GB
                  </div>
                </div>
                <div className="spec-cell">
                  <div className="spec-label">OPERATING SYSTEM</div>
                  <div className="spec-value">{specs.windows_version}</div>
                </div>
              </div>
            </>
          )}

          {section === 'gaming' && isPro && (
            <>
              <div className="section-header">
                <div>
                  <div className="section-kicker">02 // DIRECTX &amp; SCHEDULER</div>
                  <h1 className="section-title">GAMING &amp; GPU</h1>
                </div>
              </div>
              <div className="tweak-list">
                <TweakRow
                  index="02.1"
                  name="Hardware-Accelerated GPU Scheduling (HAGS)"
                  desc="Reduces GPU scheduling overhead via HKLM\...\GraphicsDrivers (HwSchMode=2)."
                  checked={tweaks.hags}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_hags', { enabled: next }, () =>
                      setTweaks((t) => ({ ...t, hags: next }))
                    )
                  }
                />
                <TweakRow
                  index="02.2"
                  name="Disable Game Bar &amp; DVR"
                  desc="Stops background recording hooks to eliminate frame-time stuttering."
                  checked={tweaks.game_dvr_disabled}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_game_dvr', { disabled: next }, () =>
                      setTweaks((t) => ({ ...t, game_dvr_disabled: next }))
                    )
                  }
                />
                <TweakRow
                  index="02.3"
                  name="CPU Priority Separation (38 dec / 26 hex)"
                  desc="Optimizes Win32PrioritySeparation for foreground game responsiveness."
                  checked={tweaks.cpu_priority_optimal}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_cpu_priority', { optimal: next }, () =>
                      setTweaks((t) => ({ ...t, cpu_priority_optimal: next }))
                    )
                  }
                />
                <TweakRow
                  index="02.4"
                  name="Disable Fullscreen Optimizations"
                  desc="Forces exclusive fullscreen behavior globally via GameDVR_FSEBehaviorMode=2."
                  checked={tweaks.fullscreen_opt_disabled}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_fullscreen_opt', { disabled: next }, () =>
                      setTweaks((t) => ({ ...t, fullscreen_opt_disabled: next }))
                    )
                  }
                />
              </div>
            </>
          )}

          {section === 'debloat' && isPro && (
            <>
              <div className="section-header">
                <div>
                  <div className="section-kicker">03 // TELEMETRY &amp; SERVICES</div>
                  <h1 className="section-title">DEBLOAT</h1>
                </div>
              </div>
              <div className="tweak-list">
                <TweakRow
                  index="03.1"
                  name="Disable Windows Telemetry"
                  desc="Sets AllowTelemetry=0 and disables the DiagTrack background service."
                  checked={tweaks.telemetry_disabled}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_telemetry', { disabled: next }, () =>
                      setTweaks((t) => ({ ...t, telemetry_disabled: next }))
                    )
                  }
                />
                <TweakRow
                  index="03.2"
                  name="Disable Background UWP Apps"
                  desc="Prevents built-in Store apps from running silently in the background."
                  checked={tweaks.background_uwp_disabled}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_background_uwp', { disabled: next }, () =>
                      setTweaks((t) => ({ ...t, background_uwp_disabled: next }))
                    )
                  }
                />
                <TweakRow
                  index="03.3"
                  name="Disable Auto-Restart Updates"
                  desc="Sets NoAutoRebootWithLoggedOnUsers=1 to prevent forced update reboots."
                  checked={tweaks.auto_restart_disabled}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_auto_restart', { disabled: next }, () =>
                      setTweaks((t) => ({ ...t, auto_restart_disabled: next }))
                    )
                  }
                />
                <div className="tweak-row">
                  <div className="tweak-index">03.4</div>
                  <div>
                    <div className="tweak-name">Purge Temporary &amp; Prefetch Files</div>
                    <div className="tweak-desc">
                      Clears %TEMP%, C:\Windows\Temp, and C:\Windows\Prefetch directories.
                    </div>
                  </div>
                  <button
                    className="btn-outline"
                    disabled={busy}
                    onClick={() => runAction('purge_temp_files')}
                  >
                    PURGE NOW
                  </button>
                </div>
              </div>
            </>
          )}

          {section === 'network' && isPro && (
            <>
              <div className="section-header">
                <div>
                  <div className="section-kicker">04 // TCP/IP &amp; DNS</div>
                  <h1 className="section-title">NETWORK</h1>
                </div>
              </div>
              <div className="tweak-list">
                <TweakRow
                  index="04.1"
                  name="Disable Nagle's Algorithm"
                  desc="Sets TcpAckFrequency=1 &amp; TCPNoDelay=1 on active interfaces to lower ping."
                  checked={tweaks.nagle_disabled}
                  disabled={busy}
                  onToggle={(next) =>
                    runAction('set_nagle', { disabled: next }, () =>
                      setTweaks((t) => ({ ...t, nagle_disabled: next }))
                    )
                  }
                />
                <div className="tweak-row">
                  <div className="tweak-index">04.2</div>
                  <div>
                    <div className="tweak-name">Flush DNS &amp; Reset Winsock</div>
                    <div className="tweak-desc">
                      Executes ipconfig /flushdns and netsh winsock reset.
                    </div>
                  </div>
                  <button
                    className="btn-outline"
                    disabled={busy}
                    onClick={() => runAction('flush_dns_winsock')}
                  >
                    FLUSH &amp; RESET
                  </button>
                </div>
                <div className="tweak-row">
                  <div className="tweak-index">04.3</div>
                  <div>
                    <div className="tweak-name">DNS Switcher</div>
                    <div className="tweak-desc">
                      Apply low-latency DNS resolvers across active network adapters.
                    </div>
                  </div>
                  <div className="action-group">
                    {(['cloudflare', 'google', 'dhcp'] as const).map((p) => (
                      <button
                        key={p}
                        disabled={busy}
                        className={`btn-outline ${dnsChoice === p ? 'active-choice' : ''}`}
                        onClick={() =>
                          runAction('set_dns', { provider: p }, () => setDnsChoice(p))
                        }
                      >
                        {p === 'cloudflare'
                          ? '1.1.1.1'
                          : p === 'google'
                            ? '8.8.8.8'
                            : 'DHCP'}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {section === 'restore' && isPro && (
            <>
              <div className="section-header">
                <div>
                  <div className="section-kicker">05 // SAFETY &amp; RECOVERY</div>
                  <h1 className="section-title">BACKUP &amp; RESTORE</h1>
                </div>
                <button
                  className="btn-accent"
                  disabled={busy}
                  onClick={() => runAction('create_restore_point')}
                >
                  CREATE RESTORE POINT
                </button>
              </div>
              <div className="tweak-list">
                <div className="tweak-row">
                  <div className="tweak-index">05.1</div>
                  <div>
                    <div className="tweak-name">Export Validated Tweak Snapshot (.json)</div>
                    <div className="tweak-desc">
                      Saves an integrity-checked backup of tweak states to %LOCALAPPDATA%\Techels\backups.
                    </div>
                  </div>
                  <button
                    className="btn-outline"
                    disabled={busy}
                    onClick={() => runAction('export_reg_backup')}
                  >
                    EXPORT BACKUP
                  </button>
                </div>
                <div className="tweak-row">
                  <div className="tweak-index">05.2</div>
                  <div>
                    <div className="tweak-name">Import Validated Tweak Snapshot (.json)</div>
                    <div className="tweak-desc">
                      Verifies SHA-256 checksum and restores allowlisted tweak settings safely.
                    </div>
                  </div>
                  <button
                    className="btn-outline"
                    disabled={busy}
                    onClick={() => runAction('import_reg_backup', undefined, refreshState)}
                  >
                    IMPORT BACKUP
                  </button>
                </div>
                <div className="tweak-row">
                  <div className="tweak-index">05.3</div>
                  <div>
                    <div className="tweak-name">Revert All to Windows Default</div>
                    <div className="tweak-desc">
                      Resets all Gaming, Debloat, and Network tweaks to stock values.
                    </div>
                  </div>
                  <button
                    className="btn-accent"
                    disabled={busy}
                    onClick={() => runAction('revert_all_defaults', undefined, refreshState)}
                  >
                    REVERT ALL TO DEFAULT
                  </button>
                </div>
              </div>
            </>
          )}
        </main>
      </div>

      {/* FOOTER CONSOLE */}
      <footer className="footer-console">
        <div>
          <span className="console-prefix">&gt;_</span>
          <span>{log}</span>
        </div>
        <span>{busy ? 'STATUS: RUNNING' : 'STATUS: IDLE'}</span>
      </footer>

      {showLicenseModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.65)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999,
          }}
        >
          <div
            style={{
              background: dark ? '#111' : '#f4f1ea',
              color: dark ? '#f4f1ea' : '#111',
              border: '2px solid currentColor',
              padding: '24px',
              width: '480px',
              maxWidth: '90vw',
              fontFamily: 'monospace',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '16px' }}>
              <strong>LICENSE &amp; ACTIVATION</strong>
              <button
                className="theme-btn"
                onClick={() => setShowLicenseModal(false)}
              >
                CLOSE [X]
              </button>
            </div>

            <div style={{ marginBottom: '12px', fontSize: '12px' }}>
              <div>STATUS: <strong>{license.licensed ? `ACTIVE (${license.tier})` : 'UNLICENSED'}</strong></div>
              <div>INFO: {license.message}</div>
            </div>

            <div style={{ marginBottom: '16px', fontSize: '12px' }}>
              <div style={{ marginBottom: '4px' }}>HARDWARE ID (HWID):</div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <input
                  readOnly
                  value={license.hwid}
                  style={{
                    flex: 1,
                    padding: '6px 8px',
                    border: '1px solid currentColor',
                    background: 'transparent',
                    color: 'inherit',
                    fontFamily: 'monospace',
                  }}
                />
                <button
                  className="theme-btn"
                  onClick={() => {
                    navigator.clipboard?.writeText(license.hwid);
                    setLog('OK // HWID COPIED TO CLIPBOARD');
                  }}
                >
                  COPY
                </button>
              </div>
            </div>

            {!license.licensed ? (
              <div>
                <div style={{ marginBottom: '4px', fontSize: '12px' }}>LICENSE KEY / SIGNED TOKEN:</div>
                <textarea
                  rows={3}
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Paste Ed25519 signed token or Supabase PRO license key..."
                  style={{
                    width: '100%',
                    padding: '8px',
                    border: '1px solid currentColor',
                    background: 'transparent',
                    color: 'inherit',
                    fontFamily: 'monospace',
                    marginBottom: '12px',
                    boxSizing: 'border-box',
                  }}
                />
                <button
                  className="btn-accent"
                  disabled={busy || !tokenInput.trim()}
                  onClick={handleActivate}
                  style={{ width: '100%', marginBottom: '8px' }}
                >
                  ACTIVATE PRO LICENSE
                </button>
                <button
                  className="theme-btn"
                  disabled={busy}
                  onClick={handleActivateFree}
                  style={{ width: '100%', marginBottom: '12px' }}
                >
                  USE FREE TIER (OVERVIEW ONLY)
                </button>
              </div>
            ) : (
              <button
                className="theme-btn"
                disabled={busy}
                onClick={handleDeactivate}
                style={{ width: '100%', marginBottom: '12px' }}
              >
                DEACTIVATE THIS MACHINE
              </button>
            )}

            <div
              style={{
                borderTop: '1px solid currentColor',
                paddingTop: '12px',
                fontSize: '11px',
                lineHeight: 1.5,
              }}
            >
              <div><strong>UPGRADE TO PRO / FULL VERSION:</strong></div>
              <div>
                Hubungi WhatsApp:{' '}
                <a
                  href="https://wa.me/6283131531052"
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ color: 'inherit', fontWeight: 'bold' }}
                >
                  083131531052
                </a>
              </div>
              <div>Kirimkan HWID Anda di atas untuk mendapatkan Signed License Token.</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

interface TweakRowProps {
  index: string;
  name: string;
  desc: string;
  checked: boolean;
  disabled: boolean;
  onToggle: (next: boolean) => void;
}

function TweakRow({ index, name, desc, checked, disabled, onToggle }: TweakRowProps) {
  return (
    <div className="tweak-row">
      <div className="tweak-index">{index}</div>
      <div>
        <div className="tweak-name">{name}</div>
        <div className="tweak-desc">{desc}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        className={`swiss-toggle ${checked ? 'on' : ''}`}
        onClick={() => onToggle(!checked)}
      >
        <span className="swiss-toggle-knob" />
      </button>
    </div>
  );
}
