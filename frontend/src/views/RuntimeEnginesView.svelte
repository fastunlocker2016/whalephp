<script lang="ts">
  import type {
    CompatibilityStatus,
    DesktopAppBridge,
    EnvironmentBootstrapPlanResponse,
    EnvironmentBootstrapResultResponse,
    EnvironmentComponentState,
    EnvironmentStatusResponse,
    ManagedVerifyResponse,
    NativeEngineStatusResponse,
    PHPRuntimeResponse,
    VendorPreflightResponse
  } from '../lib/types';
  import { formatUtcTimestamp, middleTruncate } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import ConfirmModal from '../components/ConfirmModal.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onToast: (message: string) => void;
  }

  let { bridge, onToast }: Props = $props();

  let phpBinaryPath = $state('/usr/bin/php');
  let runtime = $state<PHPRuntimeResponse | null>(null);
  let vendorPreflight = $state<VendorPreflightResponse | null>(null);
  let nativeStatus = $state<NativeEngineStatusResponse | null>(null);
  let envStatus = $state<EnvironmentStatusResponse | null>(null);
  let bootstrapPlan = $state<EnvironmentBootstrapPlanResponse | null>(null);
  let bootstrapResult = $state<EnvironmentBootstrapResultResponse | null>(null);
  let verifyResult = $state<ManagedVerifyResponse | null>(null);

  let explicitDownloadConsent = $state(false);
  let loading = $state(true);
  let inspecting = $state(false);
  let planningBootstrap = $state(false);
  let runningBootstrap = $state(false);
  let verifyingManaged = $state(false);
  let pendingRemoveComponent = $state<{ id: string; name: string } | null>(null);
  let error = $state<string | null>(null);
  let bootstrapError = $state<string | null>(null);

  function mapEnvStateBadge(state: EnvironmentComponentState): { status: CompatibilityStatus; label: string } {
    switch (state) {
      case 'ready_system':
        return { status: 'Verified', label: 'Ready (System)' };
      case 'ready_managed':
        return { status: 'Verified', label: 'Ready (Managed SHA-256)' };
      case 'outdated':
        return { status: 'Unknown', label: 'Outdated' };
      case 'missing':
        return { status: 'Blocked', label: 'Missing' };
      case 'guided_system_only':
        return { status: 'Planned', label: 'Build / OS Guided' };
      case 'vendor_licensed_required':
        return { status: 'Vendor-stated', label: 'External Optional' };
      case 'blocked_offline':
        return { status: 'Blocked', label: 'Blocked (Offline)' };
    }
  }

  async function loadAll() {
    loading = true;
    error = null;
    try {
      const [env, preflight, native] = await Promise.all([
        bridge.GetEnvironmentStatus(),
        bridge.GetVendorPreflight(),
        bridge.GetNativeEngineStatus()
      ]);
      envStatus = env;
      vendorPreflight = preflight;
      nativeStatus = native;
      if (env.activePhpPath && env.activePhpPath.trim().length > 0) {
        phpBinaryPath = env.activePhpPath;
      }
      runtime = await bridge.InspectPHPRuntime(phpBinaryPath);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to inspect environment, PHP runtime, or native engine status.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadAll();
  });

  async function handleInspectPHP(event?: SubmitEvent) {
    event?.preventDefault();
    inspecting = true;
    error = null;
    try {
      runtime = await bridge.InspectPHPRuntime(phpBinaryPath);
      onToast(`Inspected local PHP CLI ${runtime.cli.phpVersion} (Web/FPM SAPI remains Unknown)`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'PHP runtime probe rejected.';
    } finally {
      inspecting = false;
    }
  }

  async function handleRefreshEnvironment() {
    bootstrapError = null;
    try {
      envStatus = await bridge.GetEnvironmentStatus();
      onToast(`Environment probed: ${envStatus.readyCount} ready, ${envStatus.missingCount} missing`);
    } catch (err) {
      bootstrapError = err instanceof Error ? err.message : 'Unable to probe local environment.';
    }
  }

  async function handlePlanBootstrap(components?: string[]) {
    planningBootstrap = true;
    bootstrapError = null;
    try {
      bootstrapPlan = await bridge.PlanEnvironmentBootstrap({
        components,
        explicitConsent: explicitDownloadConsent,
        offlineMode: envStatus?.offlineMode ?? false
      });
      onToast(`Previewed bootstrap plan (${bootstrapPlan.downloadCount} download(s) queued)`);
    } catch (err) {
      bootstrapError = err instanceof Error ? err.message : 'Unable to build environment bootstrap plan.';
    } finally {
      planningBootstrap = false;
    }
  }

  async function handleRunBootstrap(components?: string[], forceReinstall = false) {
    runningBootstrap = true;
    bootstrapError = null;
    try {
      const res = await bridge.RunEnvironmentBootstrap({
        components,
        forceReinstall,
        explicitConsent: explicitDownloadConsent,
        offlineMode: envStatus?.offlineMode ?? false
      });
      bootstrapResult = res;
      envStatus = res.status;
      if (res.activePhpPath) {
        phpBinaryPath = res.activePhpPath;
      }
      const installedCount = res.results.filter((r) => r.status === 'installed').length;
      onToast(
        installedCount > 0
          ? `Downloaded & SHA-256 verified ${installedCount} toolchain component(s)`
          : 'Environment bootstrap check completed (all targeted components satisfied)'
      );
    } catch (err) {
      bootstrapError = err instanceof Error ? err.message : 'Environment bootstrap failed.';
    } finally {
      runningBootstrap = false;
    }
  }

  async function handleVerifyManaged() {
    verifyingManaged = true;
    bootstrapError = null;
    try {
      verifyResult = await bridge.VerifyManagedToolchains();
      onToast(
        verifyResult.totalCount === 0
          ? 'No WALLPHP-managed portable toolchains installed yet'
          : verifyResult.allPassed
            ? `Verified SHA-256 on ${verifyResult.totalCount}/${verifyResult.totalCount} managed toolchains`
            : 'Managed toolchain SHA-256 verification detected a mismatch'
      );
    } catch (err) {
      bootstrapError = err instanceof Error ? err.message : 'Unable to verify managed toolchain checksums.';
    } finally {
      verifyingManaged = false;
    }
  }

  async function confirmRemoveManaged() {
    if (!pendingRemoveComponent) return;
    const target = pendingRemoveComponent;
    pendingRemoveComponent = null;
    bootstrapError = null;
    try {
      envStatus = await bridge.RemoveManagedToolchain(target.id);
      verifyResult = null;
      onToast(`Removed WALLPHP-managed ${target.name} (system binaries untouched)`);
    } catch (err) {
      bootstrapError = err instanceof Error ? err.message : 'Failed to remove managed toolchain.';
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Runtime &amp; Engines</h1>
      <p class="view-subtitle">
        Inspect Go, Rust, PHP, Composer, and Node.js compilers/runtimes, monitor WhalePHP's 100% first-party Native Engine (<span class="mono">whalephp</span> · WPHP04), and verify CLI vs. Web/FPM PHP ABI axes.
      </p>
    </div>
    <div class="view-actions">
      <button
        type="button"
        class="btn btn-secondary"
        onclick={handleRefreshEnvironment}
      >
        <Icon name="scan" size={14} />
        <span>Re-Probe Environment</span>
      </button>
      <button
        type="button"
        class="btn btn-primary"
        disabled={inspecting}
        aria-busy={inspecting}
        onclick={() => handleInspectPHP()}
      >
        <Icon name="cpu" size={14} />
        <span>{inspecting ? 'Inspecting...' : 'Inspect PHP Runtime'}</span>
      </button>
    </div>
  </header>

  {#if error}
    <Banner variant="error" title="Runtime inspection error" message={error} />
  {/if}

  <!-- Phase 5: Automatic Portable Environment & Compiler Bootstrapper -->
  {#if envStatus}
    <section class="panel" aria-labelledby="env-bootstrap-heading">
      <div class="section-header">
        <div>
          <h2 id="env-bootstrap-heading" class="section-title">Environment &amp; Compiler Auto-Bootstrapper</h2>
          <p class="text-caption text-secondary" style="margin: 4px 0 0;">
            Isolated managed directory: <span class="mono">{envStatus.toolchainsDir}</span> · Host <span class="mono">{envStatus.hostOs}/{envStatus.hostArch}</span>
          </p>
        </div>
        <div class="toolbar-group">
          <StatusBadge
            status={envStatus.allCoreReady ? 'Verified' : 'Blocked'}
            label={envStatus.allCoreReady ? `Core Ready (${envStatus.readyCount} Ready)` : `${envStatus.missingCount + envStatus.outdatedCount} Need Setup`}
          />
          {#if envStatus.offlineMode}
            <StatusBadge status="Blocked" label="Strict Offline Mode" />
          {:else if envStatus.autoBootstrapOnStartup}
            <StatusBadge status="Verified" label="Auto-Bootstrap on Launch: ON" />
          {/if}
        </div>
      </div>

      <Banner
        variant="info"
        title="Verified HTTPS Allowlist & Zero Vendor Bypass"
        message={envStatus.honestyNotice}
      />

      {#if bootstrapError}
        <div style="margin-top: 12px;">
          <Banner variant="error" title="Environment bootstrap blocked or failed" message={bootstrapError} />
        </div>
      {/if}

      <div style="margin: 12px 0; display: flex; flex-direction: column; gap: 10px;">
        <div class="toolbar-group" style="flex-wrap: wrap;">
          <span class="text-caption text-muted">Allowed HTTPS origins:</span>
          {#each envStatus.allowedDownloadHosts as host}
            <span class="scope-chip mono">{host}</span>
          {/each}
        </div>

        <label
          style="display: flex; align-items: flex-start; gap: 8px; cursor: pointer; font-size: 13px;"
        >
          <input
            id="bootstrap-consent-checkbox"
            type="checkbox"
            bind:checked={explicitDownloadConsent}
            disabled={envStatus.offlineMode}
            style="margin-top: 3px;"
          />
          <span>
            Allow SHA-256 verified HTTPS downloads of missing open-source runtimes &amp; compilers from the official origins listed above into <span class="mono">.wallphp/toolchains</span> (zero source code or telemetry is ever sent).
          </span>
        </label>

        <div class="toolbar" style="justify-content: flex-start; gap: 8px; flex-wrap: wrap;">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={planningBootstrap}
            aria-busy={planningBootstrap}
            onclick={() => handlePlanBootstrap()}
          >
            <Icon name="scan" size={14} />
            <span>{planningBootstrap ? 'Planning...' : 'Preview Download Plan'}</span>
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={runningBootstrap || envStatus.offlineMode}
            aria-busy={runningBootstrap}
            onclick={() => handleRunBootstrap()}
          >
            <Icon name="check" size={14} />
            <span>{runningBootstrap ? 'Downloading & Verifying...' : 'Auto-Download & Install Missing'}</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            disabled={verifyingManaged}
            aria-busy={verifyingManaged}
            onclick={handleVerifyManaged}
          >
            <Icon name="shield" size={14} />
            <span>{verifyingManaged ? 'Verifying...' : 'Verify SHA-256 Checksums'}</span>
          </button>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Component</th>
              <th>Status</th>
              <th>Detected / Required</th>
              <th>Official Origin &amp; Active Path</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {#each envStatus.components as comp (comp.id)}
              {@const badge = mapEnvStateBadge(comp.status)}
              <tr>
                <td>
                  <div style="font-weight: 600;">{comp.name}</div>
                  <div class="text-caption text-secondary">{comp.notes}</div>
                  {#if comp.missingExtensions && comp.missingExtensions.length > 0}
                    <div class="text-caption" style="color: var(--status-warning); margin-top: 2px;">
                      Missing extensions: <span class="mono">{comp.missingExtensions.join(', ')}</span>
                    </div>
                  {/if}
                </td>
                <td>
                  <StatusBadge status={badge.status} label={badge.label} />
                </td>
                <td>
                  <div class="mono">{comp.detectedVersion || 'Not detected'}</div>
                  <div class="text-caption text-muted">{comp.requiredVersion}</div>
                </td>
                <td>
                  <div class="mono text-caption">{comp.sourceOrigin}</div>
                  {#if comp.activePath}
                    <div class="mono text-caption text-secondary" title={comp.activePath}>
                      {middleTruncate(comp.activePath, 42)}
                    </div>
                  {:else if comp.guidedCommand}
                    <div class="mono text-caption text-muted">{comp.guidedCommand}</div>
                  {/if}
                </td>
                <td>
                  <div class="toolbar-group">
                    {#if comp.autoDownloadable && comp.status !== 'ready_system' && comp.status !== 'ready_managed'}
                      <button
                        type="button"
                        class="btn btn-secondary btn-sm"
                        disabled={runningBootstrap || envStatus.offlineMode}
                        onclick={() => handleRunBootstrap([comp.id], false)}
                      >
                        Download
                      </button>
                    {/if}
                    {#if comp.managedPath}
                      <button
                        type="button"
                        class="btn btn-danger btn-sm"
                        onclick={() => (pendingRemoveComponent = { id: comp.id, name: comp.name })}
                      >
                        Remove
                      </button>
                    {/if}
                    {#if !comp.autoDownloadable && !comp.managedPath}
                      <span class="text-caption text-muted">Manual / Licensed</span>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      {#if bootstrapPlan}
        {@const planItems = bootstrapPlan.items ?? []}
        <div class="panel" style="margin-top: 12px;" aria-label="Environment bootstrap dry-run plan">
          <div class="section-header">
            <h3 class="section-title">Dry-Run Bootstrap Plan</h3>
            <StatusBadge
              status={bootstrapPlan.offlineBlocked ? 'Blocked' : 'Verified'}
              label={`${bootstrapPlan.downloadCount} download(s) · consent ${bootstrapPlan.consentRequired ? 'needed' : 'granted'}`}
            />
          </div>
          <ul class="check-list" style="margin: 0;">
            {#each planItems as item (item.componentId)}
              <li>
                <strong>{item.name}</strong> (<span class="mono">{item.action}</span>): {item.reason}
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if bootstrapResult}
        {@const installResults = bootstrapResult.results ?? []}
        <div class="panel" style="margin-top: 12px;" aria-label="Environment bootstrap execution results">
          <div class="section-header">
            <h3 class="section-title">Latest Bootstrap Execution</h3>
            <StatusBadge
              status={bootstrapResult.success ? 'Verified' : 'Blocked'}
              label={bootstrapResult.success ? 'SHA-256 Verified' : 'Completed with Errors'}
            />
          </div>
          <ul class="check-list" style="margin: 0;">
            {#each installResults as r (r.componentId)}
              <li>
                <strong>{r.name}</strong> [<span class="mono">{r.status}</span>]
                {#if r.version} · v{r.version}{/if}
                {#if r.binaryPath} · <span class="mono">{r.binaryPath}</span>{/if}
                {#if r.archiveSha256} · SHA-256 <span class="mono">{r.archiveSha256.slice(0, 16)}…</span>{/if}
                {#if r.error} — <span style="color: var(--status-error);">{r.error}</span>{:else if r.note} — {r.note}{/if}
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if verifyResult}
        {@const verifyRecords = verifyResult.records ?? []}
        <div class="panel" style="margin-top: 12px;" aria-label="Managed toolchain SHA-256 verification">
          <div class="section-header">
            <h3 class="section-title">Managed Toolchain Integrity Verification</h3>
            <StatusBadge
              status={verifyResult.allPassed ? 'Verified' : 'Blocked'}
              label={verifyResult.totalCount === 0 ? '0 Managed Installed' : `${verifyRecords.filter((r) => r.passed).length}/${verifyResult.totalCount} SHA-256 Match`}
            />
          </div>
          {#if verifyRecords.length === 0}
            <p class="text-caption text-secondary" style="margin: 0;">
              No WALLPHP-managed portable toolchains are currently installed under <span class="mono">{envStatus.toolchainsDir}</span> (system PATH binaries are used where available).
            </p>
          {:else}
            <ul class="check-list" style="margin: 0;">
              {#each verifyRecords as rec (rec.componentId)}
                <li>
                  <strong>{rec.componentId}</strong> v{rec.version}: <span class="mono">{rec.passed ? 'PASS' : 'FAIL'}</span> — {rec.detail}
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      {/if}
    </section>
  {/if}

  <!-- Explicit Allowlisted Binary Selector -->
  <section class="panel" aria-labelledby="php-probe-heading">
    <h2 id="php-probe-heading" class="section-title" style="margin-bottom: 10px;">
      Allowlisted PHP CLI Executable Probe
    </h2>
    <form class="toolbar" onsubmit={handleInspectPHP} novalidate>
      <div class="field" style="flex: 1; min-width: 260px;">
        <label for="php-binary-input" class="field-label">PHP Binary Path (Non-Mutating Flags: -v, -m, --ini)</label>
        <input
          id="php-binary-input"
          type="text"
          class="input mono"
          bind:value={phpBinaryPath}
          placeholder="/usr/bin/php"
        />
      </div>
      <button type="submit" class="btn btn-secondary" disabled={inspecting} style="align-self: flex-end;">
        Run Probe
      </button>
    </form>
  </section>

  {#if loading && !runtime}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Collecting PHP ABI fingerprint and vendor preflight contracts...</p>
    </div>
  {:else if runtime}
    <!-- Split Two-Column View: PHP CLI vs Web / FPM SAPI -->
    <section class="split-grid" aria-label="PHP CLI versus Web FPM SAPI separation">
      <article class="panel" aria-labelledby="php-cli-heading">
        <div class="section-header">
          <h2 id="php-cli-heading" class="section-title">PHP CLI Fingerprint</h2>
          <StatusBadge status={runtime.cli.status} label="CLI Inspected" />
        </div>
        <table class="kv-table">
          <tbody>
            <tr>
              <th>Executable Path</th>
              <td class="mono">{runtime.cli.executablePath}</td>
            </tr>
            <tr>
              <th>PHP Version / Minor</th>
              <td class="mono tabular">{runtime.cli.phpVersion} (minor {runtime.cli.phpMinor})</td>
            </tr>
            <tr>
              <th>ZEND_MODULE_API_NO</th>
              <td class="mono tabular">{runtime.cli.zendModuleApiNo}</td>
            </tr>
            <tr>
              <th>Architecture &amp; Thread Safety</th>
              <td class="mono">{runtime.cli.architecture} · {runtime.cli.threadSafety} · {runtime.cli.buildMode}</td>
            </tr>
            <tr>
              <th>OS &amp; libc / Runtime</th>
              <td class="mono">{runtime.cli.osAndLibc}</td>
            </tr>
            <tr>
              <th>Loaded php.ini</th>
              <td class="mono">{runtime.cli.loadedIni}</td>
            </tr>
            <tr>
              <th>INI Scan Directories</th>
              <td class="mono">{runtime.cli.scanIniDirs}</td>
            </tr>
            <tr>
              <th>extension_dir</th>
              <td class="mono">{runtime.cli.extensionDir}</td>
            </tr>
            <tr>
              <th>Inspected At (UTC)</th>
              <td class="mono tabular">{formatUtcTimestamp(runtime.cli.inspectedAt)}</td>
            </tr>
          </tbody>
        </table>
        <div style="margin-top: 12px;">
          <div class="text-caption text-secondary" style="margin-bottom: 6px;">
            Loaded CLI Modules ({runtime.cli.loadedModules.length})
          </div>
          <div class="scope-list">
            {#each runtime.cli.loadedModules as mod}
              <span class="scope-chip">{mod}</span>
            {/each}
          </div>
        </div>
      </article>

      <article class="panel" aria-labelledby="web-sapi-heading">
        <div class="section-header">
          <h2 id="web-sapi-heading" class="section-title">Web / FPM SAPI</h2>
          <StatusBadge status={runtime.webSapi.status} label="Unknown / not inspected" />
        </div>
        <Banner
          variant="warning"
          title="Web/FPM SAPI: Unknown / not inspected"
          message={runtime.webSapi.note}
        />
        <table class="kv-table" style="margin-top: 12px;">
          <tbody>
            <tr>
              <th>SAPI Target</th>
              <td class="mono">{runtime.webSapi.sapi}</td>
            </tr>
            <tr>
              <th>Parity Proof Status</th>
              <td><StatusBadge status={runtime.webSapi.status} /></td>
            </tr>
            <tr>
              <th>ZEND_MODULE_API_NO (Web)</th>
              <td class="mono text-muted">Unknown — verify on target FPM/Apache pool</td>
            </tr>
            <tr>
              <th>Loaded Web php.ini</th>
              <td class="mono text-muted">Unknown — CLI php.ini never proves FPM php.ini</td>
            </tr>
            <tr>
              <th>Zend Loader Availability</th>
              <td class="mono text-muted">Unknown — inspect target web server directly</td>
            </tr>
          </tbody>
        </table>
      </article>
    </section>
  {/if}

  <!-- WhalePHP First-Party Native Engine & Multi-Version PHP Matrix -->
  {#if nativeStatus}
    <section aria-labelledby="wallphp-native-heading" style="display: flex; flex-direction: column; gap: 14px;">
      <div class="section-header" style="margin-bottom: 0;">
        <h2 id="wallphp-native-heading" class="section-title">WhalePHP v2.0.0 First-Party Native Engine (100% Proprietary)</h2>
        <span class="text-caption text-muted">Rust OpenSSL 3 Core + Hardened C Zend Extension (whalephp) · WPHP04 String-Vault Bytecode</span>
      </div>

      <Banner
        variant="info"
        title="Multi-Version PHP Support & Honest ABI Rule"
        message={nativeStatus.honestyNotice}
      />

      <div class="split-grid">
        <article class="panel" aria-labelledby="native-engine-live-heading">
          <div class="section-header">
            <div>
              <h3 id="native-engine-live-heading" class="section-title">WhalePHP Native Encoder &amp; Zend Loader</h3>
              <div class="mono text-caption text-muted">{nativeStatus.format}</div>
            </div>
            <StatusBadge
              status={nativeStatus.ready ? 'Verified' : 'Planned'}
              label={nativeStatus.ready ? 'Ready (First-Party)' : 'Build Locally'}
            />
          </div>

          <table class="kv-table" style="margin-bottom: 12px;">
            <tbody>
              <tr>
                <th>Rust Encoder (wallphp-encoder)</th>
                <td class="mono">
                  <StatusBadge status={nativeStatus.encoderReady ? 'Verified' : 'Blocked'} label={nativeStatus.encoderReady ? nativeStatus.encoderVersion : 'Not Built'} />
                </td>
              </tr>
              <tr>
                <th>Native Zend Loader (whalephp)</th>
                <td class="mono">
                  <StatusBadge status={nativeStatus.loaderReady ? 'Verified' : 'Planned'} label={nativeStatus.loaderReady ? `v${nativeStatus.loaderVersion} · PHP ${nativeStatus.phpVersion} (${nativeStatus.buildProfile || 'runtime-only'})` : 'Build for Target PHP ABI'} />
                </td>
              </tr>
              <tr>
                <th>ZEND_MODULE_API_NO</th>
                <td class="mono tabular">{nativeStatus.zendModuleApiNo || 'Not loaded yet'}</td>
              </tr>
              <tr>
                <th>Execution Mode</th>
                <td class="mono">zend_compile_file -> WPHPBC04 String-Vault zend_ast_process in RAM (userland eval: {nativeStatus.usesUserlandEval ? 'yes' : 'no'})</td>
              </tr>
              <tr>
                <th>Pre-Decrypt Guard &amp; Licensing</th>
                <td class="mono">{nativeStatus.strictRuntimeDefault ? 'Pre-decrypt anti-debugger (xdebug/vld/uopz/LD_PRELOAD/Frida/TracerPid) + .whalelic + Signed CRL + 1-symbol ELF lockdown' : 'Configurable'}</td>
              </tr>
            </tbody>
          </table>
          <p class="text-caption text-secondary" style="margin: 0;">{nativeStatus.notes}</p>
        </article>

        <article class="panel" aria-labelledby="native-php-matrix-heading">
          <div class="section-header">
            <div>
              <h3 id="native-php-matrix-heading" class="section-title">Multi-Version PHP Support Matrix</h3>
              <div class="mono text-caption text-muted">WPHP04 Armored (WPHPBC04 String-Vault Bytecode) · Per-minor ABI loader builds</div>
            </div>
            <StatusBadge status="Verified" label="PHP 8.1–8.5 Matrix" />
          </div>

          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Target PHP &amp; Platform</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <div style="font-weight: 500;">Linux x86_64 NTS — PHP 8.1, 8.2, 8.3, 8.4, 8.5</div>
                    <div class="text-caption text-secondary">Compiled per minor ABI (whalephp_php8.x.so) &amp; live-tested over CLI + OPcache + HTTP server</div>
                  </td>
                  <td><StatusBadge status="Verified" /></td>
                </tr>
                <tr>
                  <td>
                    <div style="font-weight: 500;">PHP Installer for Extensions (PIE)</div>
                    <div class="text-caption text-secondary">composer.json (type: php-ext · ext-whalephp) + PHP 8.5 built-in OPcache zend_add_system_entropy()</div>
                  </td>
                  <td><StatusBadge status="Planned" label="PIE Ready" /></td>
                </tr>
                <tr>
                  <td>
                    <div style="font-weight: 500;">Windows x64 NTS — PHP 8.1–8.5 (.dll)</div>
                    <div class="text-caption text-secondary">Rust encoder builds natively on Windows; config.w32 prepared for php_whalephp.dll compilation</div>
                  </td>
                  <td><StatusBadge status="Planned" label="SDK Ready" /></td>
                </tr>
                <tr>
                  <td>
                    <div style="font-weight: 500;">Shared Hosting (No Custom Extensions)</div>
                    <div class="text-caption text-secondary">Use WhalePHP Portable Envelope (WALLPHP-ENV-V1) — zero extensions beyond standard openssl + sodium</div>
                  </td>
                  <td><StatusBadge status="Verified" label="Fallback Verified" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>
      </div>

      {#if vendorPreflight}
        <!-- Hosting Preflight Profiles -->
        <section aria-labelledby="hosting-preflight-heading">
          <div class="section-header">
            <h2 id="hosting-preflight-heading" class="section-title">Server Deployment &amp; Hosting Preflight (VPS, cPanel / WHM &amp; Hostinger)</h2>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Platform</th>
                  <th>Preflight Check</th>
                  <th>Status</th>
                  <th>Remediation</th>
                </tr>
              </thead>
              <tbody>
                {#each vendorPreflight.hostingChecks as item}
                  <tr>
                    <td style="font-weight: 600;">{item.platform}</td>
                    <td>{item.check}</td>
                    <td><StatusBadge status={item.status} /></td>
                    <td class="text-secondary">{item.remediation}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    </section>
  {/if}
</div>

<ConfirmModal
  open={pendingRemoveComponent !== null}
  title="Remove WALLPHP-Managed Toolchain"
  description={`Remove isolated WALLPHP-managed ${pendingRemoveComponent?.name ?? ''} from ${envStatus?.toolchainsDir ?? '.wallphp/toolchains'}? System-installed binaries outside WALLPHP are never modified.`}
  confirmLabel="Remove Managed Toolchain"
  danger={true}
  onConfirm={confirmRemoveManaged}
  onCancel={() => (pendingRemoveComponent = null)}
/>
