<script lang="ts">
  import type { ConsentPreferences, DesktopAppBridge, PrivacyPolicyResponse } from '../lib/types';
  import type { DensityPreference, MotionPreference, ThemePreference } from '../lib/theme';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    themePref: ThemePreference;
    densityPref: DensityPreference;
    motionPref: MotionPreference;
    onThemeChange: (pref: ThemePreference) => void;
    onDensityChange: (density: DensityPreference) => void;
    onMotionChange: (motion: MotionPreference) => void;
    onOfflineModeChange: (offline: boolean) => void;
    onToast: (message: string) => void;
  }

  let {
    bridge,
    themePref,
    densityPref,
    motionPref,
    onThemeChange,
    onDensityChange,
    onMotionChange,
    onOfflineModeChange,
    onToast
  }: Props = $props();

  let policy = $state<PrivacyPolicyResponse | null>(null);
  let prefs = $state<ConsentPreferences | null>(null);
  let loading = $state(true);
  let saving = $state(false);
  let error = $state<string | null>(null);

  async function loadPolicy() {
    loading = true;
    error = null;
    try {
      const res = await bridge.GetPrivacyPolicy();
      policy = res;
      prefs = { ...res.preferences };
      onOfflineModeChange(res.preferences.offlineMode);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load privacy policy and settings.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadPolicy();
  });

  async function handleSaveSettings() {
    if (!prefs) return;
    saving = true;
    error = null;
    try {
      const saved = await bridge.UpdateConsentPreferences({
        ...prefs,
        telemetryEnabled: false
      });
      prefs = { ...saved };
      onOfflineModeChange(saved.offlineMode);
      onToast('Saved local privacy and workspace settings');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to save settings.';
    } finally {
      saving = false;
    }
  }
</script>

<div class="workspace-container reading-width">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Privacy &amp; Settings</h1>
      <p class="view-subtitle">
        Manage local-first privacy guardrails, appearance, bounded scan defaults, secret redaction, and review the formal GDPR &amp; 2026 CCPA/CPRA Privacy Policy.
      </p>
    </div>
    <div class="view-actions">
      <button
        type="button"
        class="btn btn-primary"
        disabled={saving || !prefs}
        aria-busy={saving}
        onclick={handleSaveSettings}
      >
        <Icon name="check" size={14} />
        <span>{saving ? 'Saving...' : 'Save Settings'}</span>
      </button>
    </div>
  </header>

  {#if error}
    <Banner variant="error" title="Settings error" message={error} />
  {/if}

  {#if loading && !policy}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Loading formal privacy policy and local preferences...</p>
    </div>
  {:else if policy && prefs}
    <!-- Local-First & Zero-AI-Egress Guardrail Summary -->
    <section class="panel" aria-labelledby="guardrails-heading">
      <div class="section-header">
        <h2 id="guardrails-heading" class="section-title">Local-First &amp; Zero-AI-Egress Guardrails</h2>
        <StatusBadge status="Verified" label="Zero Silent Uploads" />
      </div>
      <div class="toolbar-group" style="margin-bottom: 12px;">
        <StatusBadge status="Verified" label="Local-First Storage" />
        <StatusBadge status="Verified" label="AI Egress: Blocked" />
        <StatusBadge status="Verified" label="Zero Secret Telemetry" />
        <StatusBadge status="Verified" label="Zero Sale / Zero ADMT" />
      </div>

      <div class="switch-row">
        <div>
          <div style="font-weight: 500;">Strict Air-Gapped / Offline Mode</div>
          <div class="text-caption text-secondary">
            Blocks all outbound HTTP requests (update checks, MoR portal, Owner API refresh). All local scanning and policy workflows remain available.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          class="switch-btn"
          aria-checked={prefs.offlineMode}
          aria-label="Toggle Strict Air-Gapped Offline Mode"
          onclick={() => {
            if (!prefs) return;
            const nextOffline = !prefs.offlineMode;
            prefs = {
              ...prefs,
              offlineMode: nextOffline,
              optionalLicenseSync: nextOffline ? false : prefs.optionalLicenseSync,
              autoBootstrapOnStartup: nextOffline ? false : prefs.autoBootstrapOnStartup
            };
            onOfflineModeChange(prefs.offlineMode);
          }}
        >
          <span class="switch-thumb"></span>
        </button>
      </div>

      <div class="switch-row">
        <div>
          <div style="font-weight: 500;">Auto-Download Missing Portable Runtimes on Startup (Opt-In)</div>
          <div class="text-caption text-secondary">
            When enabled, launching wallphp.exe automatically downloads missing open-source runtimes/compilers (PHP Windows NTS, Composer, Go, Node.js LTS) from official allowlisted HTTPS origins with SHA-256 verification into .wallphp/toolchains. Never downloads commercial vendor encoders or uploads source code.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          class="switch-btn"
          aria-checked={prefs.autoBootstrapOnStartup}
          aria-label="Toggle Auto-Download Missing Portable Runtimes on Startup"
          disabled={prefs.offlineMode}
          onclick={() => {
            if (!prefs) return;
            prefs = { ...prefs, autoBootstrapOnStartup: !prefs.autoBootstrapOnStartup };
          }}
        >
          <span class="switch-thumb"></span>
        </button>
      </div>

      <div class="switch-row">
        <div>
          <div style="font-weight: 500;">Optional Commercial License Sync (Opt-In)</div>
          <div class="text-caption text-secondary">
            Disabled by default. When opted in, sends only minimized license metadata (hashed key + salted device hash) to the Owner API; never sends source files.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          class="switch-btn"
          aria-checked={prefs.optionalLicenseSync}
          aria-label="Toggle Optional License Sync"
          disabled={prefs.offlineMode}
          onclick={() => {
            if (!prefs) return;
            prefs = { ...prefs, optionalLicenseSync: !prefs.optionalLicenseSync };
          }}
        >
          <span class="switch-thumb"></span>
        </button>
      </div>

      <div class="switch-row">
        <div>
          <div style="font-weight: 500;">Background Telemetry &amp; Source Upload</div>
          <div class="text-caption text-secondary">
            Permanently disabled by WALLPHP architecture invariant. Secrets and source code are never transmitted.
          </div>
        </div>
        <StatusBadge status="Blocked" label="Permanently Off" />
      </div>
    </section>

    <!-- Appearance & Accessibility -->
    <section class="panel" aria-labelledby="appearance-heading">
      <h2 id="appearance-heading" class="section-title" style="margin-bottom: 12px;">Appearance &amp; Accessibility</h2>
      <div class="form-grid">
        <div class="field">
          <label for="theme-select" class="field-label">Color Theme</label>
          <select
            id="theme-select"
            class="select"
            value={themePref}
            onchange={(e) => onThemeChange((e.currentTarget as HTMLSelectElement).value as ThemePreference)}
          >
            <option value="dark">Dark Neutral (#0F1115)</option>
            <option value="light">Crisp Daylight (#F8FAFC)</option>
            <option value="system">Match Operating System</option>
          </select>
        </div>

        <div class="field">
          <label for="density-select" class="field-label">Table Density</label>
          <select
            id="density-select"
            class="select"
            value={densityPref}
            onchange={(e) => onDensityChange((e.currentTarget as HTMLSelectElement).value as DensityPreference)}
          >
            <option value="standard">Standard (44px rows)</option>
            <option value="compact">Compact (36px rows)</option>
          </select>
        </div>

        <div class="field field-full">
          <label for="motion-select" class="field-label">Motion Preference</label>
          <select
            id="motion-select"
            class="select"
            value={motionPref}
            onchange={(e) => onMotionChange((e.currentTarget as HTMLSelectElement).value as MotionPreference)}
          >
            <option value="system">Follow OS prefers-reduced-motion</option>
            <option value="reduce">Always Reduce Motion (0ms transitions)</option>
          </select>
        </div>
      </div>
    </section>

    <!-- Workspace & Scan Defaults -->
    <section class="panel" aria-labelledby="scan-defaults-heading">
      <h2 id="scan-defaults-heading" class="section-title" style="margin-bottom: 12px;">
        Isolated Output &amp; Scan Defaults
      </h2>
      <div class="form-grid">
        <div class="field">
          <label for="default-output-dir" class="field-label">Default Isolated Output Directory</label>
          <input id="default-output-dir" type="text" class="input mono" bind:value={prefs.defaultOutputDir} />
        </div>
        <div class="field">
          <label for="default-php-bin" class="field-label">Default Allowlisted PHP CLI Path</label>
          <input id="default-php-bin" type="text" class="input mono" bind:value={prefs.defaultPhpBinary} />
        </div>
        <div class="field">
          <label for="default-max-files" class="field-label">Default Max Scan Files</label>
          <input id="default-max-files" type="number" min="100" max="500000" class="input mono tabular" bind:value={prefs.maxScanFiles} />
        </div>
        <div class="field">
          <label for="default-max-depth" class="field-label">Default Max Directory Depth</label>
          <input id="default-max-depth" type="number" min="1" max="128" class="input mono tabular" bind:value={prefs.maxScanDepth} />
        </div>
      </div>
    </section>

    <!-- Diagnostics Secret Redaction -->
    <section class="panel" aria-labelledby="redaction-heading">
      <h2 id="redaction-heading" class="section-title" style="margin-bottom: 8px;">
        Diagnostics Secret Redaction
      </h2>
      <p class="text-caption text-secondary" style="margin: 0 0 10px;">
        Before any diagnostic log or report is displayed or exported, Go <span class="mono">internal/privacy.RedactSecrets</span> strips sensitive credentials automatically:
      </p>
      <ul class="check-list">
        {#each policy.redactionPatterns as pattern}
          <li>
            <Icon name="lock" size={13} />
            <span class="mono">{pattern}</span>
          </li>
        {/each}
      </ul>
    </section>

    <!-- Formal GDPR & 2026 CCPA/CPRA Privacy Policy Viewer -->
    <section class="panel policy-article" aria-labelledby="formal-privacy-policy-heading">
      <div class="section-header">
        <div>
          <h2 id="formal-privacy-policy-heading" class="section-title">
            Formal WALLPHP Privacy Policy (v{policy.policyVersion})
          </h2>
          <div class="text-caption text-muted">
            Effective {policy.effectiveDate} · {policy.gdprCompliance}
          </div>
        </div>
        <StatusBadge status="Verified" label="GDPR & 2026 CCPA/CPRA" />
      </div>

      <p>{policy.summary}</p>
      <p class="text-caption text-muted">{policy.ccpaCompliance}</p>

      {#each policy.sections as section (section.id)}
        <h3>{section.heading}</h3>
        <div class="text-caption text-muted" style="margin-bottom: 6px;">{section.citation}</div>
        <p>{section.body}</p>
        <ul class="check-list">
          {#each section.bullets as item}
            <li>
              <Icon name="check" size={13} />
              <span>{item}</span>
            </li>
          {/each}
        </ul>
      {/each}
    </section>
  {/if}
</div>
