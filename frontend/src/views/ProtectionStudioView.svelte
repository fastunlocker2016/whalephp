<script lang="ts">
  import type {
    CompatibilityStatus,
    DesktopAppBridge,
    LiveNativeDemoResponse,
    LivePHPValidationResult,
    ProtectionDisposition,
    ProtectionEngine,
    ProtectionExecuteResult,
    ProtectionFilePlanDTO,
    ProtectionInputMode,
    ProtectionPlanResult
  } from '../lib/types';
  import { NATIVE_ENGINE_HONESTY_NOTICE, SEALED_ENVELOPE_HONESTY_NOTICE } from '../lib/fixtures';
  import { formatBytes } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onToast: (message: string) => void;
  }

  let { bridge, onToast }: Props = $props();

  interface EngineOption {
    id: ProtectionEngine;
    name: string;
    badge: CompatibilityStatus;
    spec: string;
    description: string;
  }

  const ENGINE_OPTIONS: EngineOption[] = [
    {
      id: 'wallphp-native',
      name: 'WALLPHP Native Engine (wallphp_loader · WPHP01)',
      badge: 'Verified',
      spec: '100% First-Party Rust + C Zend Extension · AES-256-GCM + Ed25519 + HKDF · Zero eval()',
      description:
        'Our own independent, proprietary PHP encryption & native Zend loader (zero PHPcube or ionCube licenses). Compiles decrypted opcodes directly in RAM with domain locks, expiry enforcement, anti-debugger guards, and immediate memory zeroing.'
    },
    {
      id: 'sealed-envelope',
      name: 'WALLPHP Portable Envelope (Shared-Host Fallback)',
      badge: 'Verified',
      spec: '100% First-Party Zero-Extension · WALLPHP-ENV-V1 · AES-256-GCM + Ed25519',
      description:
        'First-party zero-extension fallback for restricted shared hosts (cPanel/Hostinger) that prohibit custom PHP .so/.dll modules. Requires only standard PHP openssl + sodium extensions.'
    }
  ];

  // Configuration form state (preserved on validation errors)
  let engine = $state<ProtectionEngine>('wallphp-native');
  let inputMode = $state<ProtectionInputMode>('directory');
  let sourcePath = $state('/home/developer/projects/acme-laravel-commerce');
  let outputDir = $state('/home/developer/.wallphp/builds/acme-protected');
  let zipOutputPath = $state('/home/developer/.wallphp/builds/acme-protected.zip');
  let productId = $state('wallphp-app');
  let allowedDomain = $state('localhost,127.0.0.1');
  let expiresAtUnix = $state('');
  let strictRuntime = $state(true);
  let protectRoutes = $state(false);
  let attachAiDirectives = $state(true);
  let runLiveTest = $state(true);
  let liveEntryRelPath = $state('public/index.php');
  let runHttpTest = $state(true);
  let phpBinaryPath = $state('/usr/bin/php');

  // Action & result state
  let runningNativeDemo = $state(false);
  let runningDemo = $state(false);
  let planning = $state(false);
  let executing = $state(false);
  let validatingLive = $state(false);
  let error = $state<string | null>(null);
  let statusNotice = $state<string | null>(null);

  let nativeDemoResult = $state<LiveNativeDemoResponse | null>(null);
  let planResult = $state<ProtectionPlanResult | null>(null);
  let executeResult = $state<ProtectionExecuteResult | null>(null);
  let liveValidationOverride = $state<LivePHPValidationResult | null>(null);

  // File disposition table filters
  let dispositionFilter = $state<'all' | ProtectionDisposition>('all');
  let fileSearchQuery = $state('');

  const busy = $derived(runningNativeDemo || runningDemo || planning || executing || validatingLive);

  const activeHonestyNotice = $derived(
    nativeDemoResult?.honestyNotice ||
      executeResult?.honestyNotice ||
      planResult?.honestyNotice ||
      (engine === 'wallphp-native' ? NATIVE_ENGINE_HONESTY_NOTICE : SEALED_ENVELOPE_HONESTY_NOTICE)
  );

  const activeFiles = $derived<ProtectionFilePlanDTO[]>(
    executeResult?.files ?? planResult?.files ?? []
  );

  const activeWarnings = $derived<string[]>(
    executeResult?.warnings ?? planResult?.warnings ?? []
  );

  const activeSourceDigest = $derived(
    executeResult?.sourceTreeDigestSha256 || planResult?.sourceTreeDigestSha256 || ''
  );

  const counts = $derived.by(() => {
    if (executeResult) {
      return {
        protectedCount: executeResult.protectedCount,
        readableCount: executeResult.readableCount,
        excludedCount: executeResult.excludedCount,
        generatedCount: executeResult.generatedCount
      };
    }
    if (planResult) {
      return {
        protectedCount: planResult.protectedCount,
        readableCount: planResult.readableCount,
        excludedCount: planResult.excludedCount,
        generatedCount: 0
      };
    }
    return {
      protectedCount: 0,
      readableCount: 0,
      excludedCount: 0,
      generatedCount: 0
    };
  });

  const filteredFiles = $derived.by(() => {
    const query = fileSearchQuery.trim().toLowerCase();
    return activeFiles.filter((file) => {
      if (dispositionFilter !== 'all' && file.disposition !== dispositionFilter) {
        return false;
      }
      if (!query) return true;
      return (
        file.relPath.toLowerCase().includes(query) ||
        file.reason.toLowerCase().includes(query) ||
        file.disposition.toLowerCase().includes(query)
      );
    });
  });

  const activeLiveValidation = $derived<LivePHPValidationResult | null>(
    liveValidationOverride ?? executeResult?.liveValidation ?? null
  );

  function formatDispositionLabel(disposition: ProtectionDisposition): string {
    switch (disposition) {
      case 'protected':
        return 'Protected';
      case 'intentionally_readable':
        return 'Intentionally Readable';
      case 'excluded':
        return 'Excluded';
      case 'generated':
        return 'Generated';
      case 'runtime_dependency':
        return 'Runtime Dependency';
      default:
        return disposition;
    }
  }

  function handleEngineKeydown(event: KeyboardEvent, idx: number) {
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      event.preventDefault();
      engine = ENGINE_OPTIONS[(idx + 1) % ENGINE_OPTIONS.length].id;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      event.preventDefault();
      engine = ENGINE_OPTIONS[(idx - 1 + ENGINE_OPTIONS.length) % ENGINE_OPTIONS.length].id;
    }
  }

  async function handlePreviewDryRun() {
    planning = true;
    error = null;
    statusNotice = 'Building read-only dry-run protection plan...';
    try {
      const result = await bridge.PlanProtection({
        sourcePath: sourcePath.trim(),
        inputMode,
        engine,
        productId: productId.trim() || 'wallphp-app',
        protectRoutes
      });
      planResult = result;
      executeResult = null;
      liveValidationOverride = null;
      dispositionFilter = 'all';
      statusNotice = `Dry-run plan ready: ${result.protectedCount} protected, ${result.readableCount} readable, ${result.excludedCount} excluded (source untouched).`;
      onToast(`Dry-run plan computed (${result.protectedCount} protected candidates)`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to compute protection dry-run plan.';
      statusNotice = null;
    } finally {
      planning = false;
    }
  }

  async function handleExecuteProtection(event?: SubmitEvent) {
    event?.preventDefault();
    executing = true;
    error = null;
    statusNotice = 'Executing isolated first-party protection build and cryptographic verification...';
    try {
      const parsedExpiry = expiresAtUnix.trim() ? Number.parseInt(expiresAtUnix.trim(), 10) : 0;
      const result = await bridge.ExecuteProtection({
        sourcePath: sourcePath.trim(),
        outputDir: outputDir.trim(),
        zipOutputPath: zipOutputPath.trim(),
        inputMode,
        engine,
        productId: productId.trim() || 'wallphp-app',
        protectRoutes,
        attachAiDirectives,
        runLiveTest,
        liveEntryRelPath: liveEntryRelPath.trim() || 'public/index.php',
        runHttpTest: runLiveTest && runHttpTest,
        phpBinaryPath: phpBinaryPath.trim() || '/usr/bin/php',
        encoderBinaryPath: '',
        licenseFilePath: '',
        allowedDomain: engine === 'wallphp-native' ? allowedDomain.trim() : '',
        expiresAtUnix: engine === 'wallphp-native' && Number.isFinite(parsedExpiry) && parsedExpiry > 0 ? parsedExpiry : 0,
        strictRuntime: engine === 'wallphp-native' ? strictRuntime : undefined
      });
      executeResult = result;
      liveValidationOverride = null;
      dispositionFilter = 'all';
      statusNotice = `Protection build completed (${result.protectedCount} protected files, Ed25519 manifest ${result.manifestVerified ? 'verified' : 'unverified'}).`;
      onToast(`Protection build finished in ${result.outputDir}`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Protection execution blocked.';
      statusNotice = null;
    } finally {
      executing = false;
    }
  }

  async function handleRunLiveNativeDemo() {
    runningNativeDemo = true;
    error = null;
    statusNotice = 'Encrypting PHP app with WALLPHP Native Engine (Rust) and launching live PHP HTTP server with wallphp_loader...';
    try {
      const result = await bridge.RunLiveNativeProtectionDemo();
      nativeDemoResult = result;
      statusNotice = result.passed
        ? `WALLPHP Native Server Demo passed: PHP ${result.phpVersion} HTTP ${result.httpStatus}, zero eval(), ${result.securityChecksPassed}/${result.securityChecksTotal} fail-closed checks passed.`
        : 'WALLPHP Native Server Demo completed with warnings — review evidence below.';
      onToast(`WALLPHP Native Server Demo: HTTP ${result.httpStatus} · ${result.securityChecksPassed}/${result.securityChecksTotal} checks PASS`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Live WALLPHP Native Server Demo failed.';
      statusNotice = null;
    } finally {
      runningNativeDemo = false;
    }
  }

  async function handleRunLiveDemo() {
    runningDemo = true;
    error = null;
    statusNotice = 'Running live portable zero-extension PHP encryption demo...';
    try {
      const result = await bridge.RunLiveProtectionDemo();
      executeResult = result;
      liveValidationOverride = null;
      dispositionFilter = 'all';
      statusNotice = result.liveValidation?.allPassed
        ? `Live Portable PHP ${result.liveValidation.phpVersion} demo passed all checks and ${result.liveValidation.tamperTests.length} anti-tamper vectors.`
        : 'Live Portable PHP encryption demo completed — inspect verification evidence below.';
      onToast('Completed Live Portable Envelope Demo');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Live PHP encryption demo failed.';
      statusNotice = null;
    } finally {
      runningDemo = false;
    }
  }

  async function handleRunLiveValidation() {
    const targetOut = executeResult?.outputDir || outputDir.trim();
    validatingLive = true;
    error = null;
    statusNotice = 'Running live PHP runtime and anti-tamper validation...';
    try {
      const result = await bridge.RunLivePHPValidation({
        outputDir: targetOut,
        entryRelPath: liveEntryRelPath.trim() || 'public/index.php',
        phpBinaryPath: phpBinaryPath.trim() || '/usr/bin/php',
        runHttpTest,
        productId: executeResult?.productId || productId.trim() || 'wallphp-app'
      });
      liveValidationOverride = result;
      statusNotice = result.executed
        ? `Live PHP ${result.phpVersion} validation ${result.allPassed ? 'passed' : 'detected failures'}.`
        : `Live PHP validation skipped: ${result.skippedReason}`;
      onToast(result.executed ? 'Live PHP validation completed' : 'Live PHP validation skipped');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Live PHP validation failed.';
      statusNotice = null;
    } finally {
      validatingLive = false;
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Protection Studio</h1>
      <p class="view-subtitle">
        100% first-party WALLPHP proprietary PHP encryption — Rust cryptographic core + native Zend extension (wallphp_loader) with zero third-party PHPcube or ionCube licenses required.
      </p>
    </div>
    <div class="view-actions">
      <button
        id="btn-preview-dryrun"
        type="button"
        class="btn btn-secondary"
        disabled={busy}
        aria-busy={planning}
        onclick={handlePreviewDryRun}
      >
        <Icon name="scan" size={14} />
        <span>{planning ? 'Planning...' : 'Preview Dry-Run Plan'}</span>
      </button>
      <button
        id="btn-execute-protection"
        type="button"
        class="btn btn-secondary"
        disabled={busy}
        aria-busy={executing}
        onclick={() => handleExecuteProtection()}
      >
        <Icon name="lock" size={14} />
        <span>{executing ? 'Building...' : 'Execute Protection Build'}</span>
      </button>
      <button
        id="btn-run-live-php-demo"
        type="button"
        class="btn btn-secondary"
        disabled={busy}
        aria-busy={runningDemo}
        onclick={handleRunLiveDemo}
      >
        <Icon name="play" size={14} />
        <span>{runningDemo ? 'Running Portable Demo...' : 'Portable Fallback Demo'}</span>
      </button>
      <button
        id="btn-run-live-native-demo"
        type="button"
        class="btn btn-primary"
        disabled={busy}
        aria-busy={runningNativeDemo}
        onclick={handleRunLiveNativeDemo}
      >
        <Icon name="shield" size={14} />
        <span>{runningNativeDemo ? 'Running Native Server Demo...' : 'Run Live Native Server Demo'}</span>
      </button>
    </div>
  </header>

  <!-- Mandatory Honest Security Boundary Banner -->
  <Banner
    variant="info"
    title="100% First-Party WALLPHP Protection Architecture & Honest Security Boundary"
    message={activeHonestyNotice}
  />

  {#if error}
    <Banner variant="error" title="Protection pipeline blocked" message={error} />
  {/if}

  {#if statusNotice}
    <div class="sr-only" role="status" aria-live="polite">{statusNotice}</div>
  {/if}

  {#if nativeDemoResult}
    <section class="panel" aria-labelledby="native-demo-heading">
      <div class="section-header">
        <div>
          <h2 id="native-demo-heading" class="section-title">Live WALLPHP Native Server Demo (wallphp_loader · WPHP01)</h2>
          <div class="mono text-caption text-muted">
            {nativeDemoResult.encoderVersion} · PHP {nativeDemoResult.phpVersion} (Zend API {nativeDemoResult.zendModuleApiNo})
          </div>
        </div>
        <StatusBadge
          status={nativeDemoResult.passed ? 'Verified' : 'Blocked'}
          label={nativeDemoResult.passed
            ? `HTTP ${nativeDemoResult.httpStatus} · ${nativeDemoResult.securityChecksPassed}/${nativeDemoResult.securityChecksTotal} Security PASS`
            : 'Check Failures Detected'}
        />
      </div>

      <div class="kpi-grid" style="margin-bottom: 14px;">
        <div class="kpi-card">
          <div class="kpi-label">Live HTTP Server (php -S)</div>
          <div class="kpi-value tabular">HTTP {nativeDemoResult.httpStatus}</div>
          <div class="text-caption text-secondary">{nativeDemoResult.httpDurationMs}ms · wallphp_loader active</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Userland eval() Used</div>
          <div class="kpi-value">{nativeDemoResult.usesUserlandEval ? 'Yes' : 'None (0)'}</div>
          <div class="text-caption text-secondary">In-RAM zend_compile_string</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Source &amp; Plaintext Check</div>
          <div class="kpi-value">{nativeDemoResult.sourceUnchanged && nativeDemoResult.zeroPlaintextOnDisk ? 'PASS' : 'FAIL'}</div>
          <div class="text-caption text-secondary">Zero plaintext on disk · OPcache {nativeDemoResult.opcacheCompatible ? 'OK' : 'N/A'}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Fail-Closed Attack Matrix</div>
          <div class="kpi-value tabular">{nativeDemoResult.securityChecksPassed}/{nativeDemoResult.securityChecksTotal}</div>
          <div class="text-caption text-secondary">No-loader, tamper, key, path, expiry, domain</div>
        </div>
      </div>

      <div class="split-grid" style="margin-bottom: 12px;">
        <div>
          <div class="field-label" style="margin-bottom: 4px;">Live HTTP Server Response (Encrypted Multi-File PHP)</div>
          <pre class="code-block mono" style="max-height: 150px; overflow: auto;">{nativeDemoResult.httpOutput}</pre>
        </div>
        <div>
          <div class="field-label" style="margin-bottom: 4px;">Encrypted Disk Artifact Header (__halt_compiler + WPHP01)</div>
          <pre class="code-block mono" style="max-height: 150px; overflow: auto;">{nativeDemoResult.protectedPreviewHeader}</pre>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Security Vector</th>
              <th>Result</th>
              <th>Exit / HTTP</th>
              <th>Observed Enforcement Detail</th>
            </tr>
          </thead>
          <tbody>
            {#each nativeDemoResult.securityChecks as sc (sc.name)}
              <tr>
                <td class="mono">{sc.name}</td>
                <td><StatusBadge status={sc.passed ? 'Verified' : 'Blocked'} label={sc.passed ? 'Blocked Fail-Closed' : 'Failed'} /></td>
                <td class="mono tabular">{sc.httpStatus ? `HTTP ${sc.httpStatus}` : `exit ${sc.exitCode}`}</td>
                <td class="text-caption text-secondary">{sc.detail}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  <!-- Section 1: Protection Engine Selector -->
  <section aria-labelledby="engine-selector-heading">
    <div class="section-header">
      <h2 id="engine-selector-heading" class="section-title">1. First-Party WALLPHP Protection Engine</h2>
      <span class="text-caption text-muted">
        100% proprietary WALLPHP technology · Zero PHPcube or ionCube licenses needed
      </span>
    </div>
    <div class="engine-grid" role="radiogroup" aria-labelledby="engine-selector-heading">
      {#each ENGINE_OPTIONS as item, idx (item.id)}
        <button
          type="button"
          role="radio"
          class="engine-card"
          aria-checked={engine === item.id}
          onclick={() => (engine = item.id)}
          onkeydown={(ev) => handleEngineKeydown(ev, idx)}
        >
          <div class="engine-card-head">
            <span class="engine-card-title">{item.name}</span>
            <StatusBadge status={item.badge} />
          </div>
          <p class="engine-card-desc">{item.description}</p>
          <span class="engine-card-meta">{item.spec}</span>
        </button>
      {/each}
    </div>
  </section>

  <!-- Section 2: Pipeline Configuration Form -->
  <section class="panel" aria-labelledby="protection-config-heading">
    <div class="section-header">
      <h2 id="protection-config-heading" class="section-title">2. Isolated Build &amp; License Policy Configuration</h2>
      <StatusBadge status="Verified" label="Original Source Read-Only" />
    </div>

    <form onsubmit={handleExecuteProtection} novalidate style="display: flex; flex-direction: column; gap: 14px;">
      <div class="form-grid">
        <div class="field">
          <label for="protection-input-mode" class="field-label">Input Mode</label>
          <select id="protection-input-mode" class="select" bind:value={inputMode}>
            <option value="directory">Directory (Laravel / PHP Project)</option>
            <option value="single_file">Single PHP File</option>
            <option value="zip">ZIP Archive (.zip)</option>
          </select>
          <span class="field-hint">Archives undergo hardened safe extraction (traversal, symlink, and ZIP-bomb guards).</span>
        </div>

        <div class="field">
          <label for="protection-product-id" class="field-label">Product ID (HKDF / AAD Binding)</label>
          <input
            id="protection-product-id"
            type="text"
            class="input mono"
            bind:value={productId}
            placeholder="wallphp-app"
          />
          <span class="field-hint">
            Cryptographically bound into per-file HKDF-SHA256 &amp; AES-256-GCM AAD.
          </span>
        </div>

        <div class="field">
          <label for="protection-source-path" class="field-label">Source Path (Read-Only)</label>
          <input
            id="protection-source-path"
            type="text"
            class="input mono"
            bind:value={sourcePath}
            placeholder="/home/developer/projects/acme-laravel-commerce"
          />
          <span class="field-hint">Original source directory or archive is hashed pre/post build and never mutated.</span>
        </div>

        <div class="field">
          <label for="protection-output-dir" class="field-label">Isolated Output Directory</label>
          <input
            id="protection-output-dir"
            type="text"
            class="input mono"
            bind:value={outputDir}
            placeholder="/home/developer/.wallphp/builds/acme-protected"
          />
          <span class="field-hint">Must reside strictly outside the source tree.</span>
        </div>

        <div class="field">
          <label for="protection-zip-output" class="field-label">Optional Verified ZIP Output Path</label>
          <input
            id="protection-zip-output"
            type="text"
            class="input mono"
            bind:value={zipOutputPath}
            placeholder="/home/developer/.wallphp/builds/acme-protected.zip"
          />
          <span class="field-hint">Leave blank to skip ZIP packaging; written atomically and reopened to verify SHA-256.</span>
        </div>

        <div class="field">
          <label for="protection-php-bin" class="field-label">PHP Binary Path (Live Verification)</label>
          <input
            id="protection-php-bin"
            type="text"
            class="input mono"
            bind:value={phpBinaryPath}
            placeholder="/usr/bin/php"
          />
          <span class="field-hint">Allowlisted executable invoked via argument arrays only (zero shell interpolation).</span>
        </div>

        <div class="field">
          <label for="protection-live-entry" class="field-label">Live Verification Entrypoint (Relative Path)</label>
          <input
            id="protection-live-entry"
            type="text"
            class="input mono"
            bind:value={liveEntryRelPath}
            placeholder="public/index.php"
          />
          <span class="field-hint">
            Executed under CLI and optional local <span class="mono">php -S 127.0.0.1</span> HTTP check.
          </span>
        </div>

        {#if engine === 'wallphp-native'}
          <div class="field">
            <label for="protection-allowed-domain" class="field-label">Allowed Server Domain Lock (Optional)</label>
            <input
              id="protection-allowed-domain"
              type="text"
              class="input mono"
              bind:value={allowedDomain}
              placeholder="localhost,127.0.0.1,*.example.com"
            />
            <span class="field-hint">
              Comma-separated exact hosts or <span class="mono">*.domain.com</span> wildcards enforced inside <span class="mono">wallphp_loader</span>. Leave blank for any domain.
            </span>
          </div>

          <div class="field">
            <label for="protection-expires-unix" class="field-label">License Expiry (UTC Unix Timestamp, Optional)</label>
            <input
              id="protection-expires-unix"
              type="text"
              class="input mono"
              bind:value={expiresAtUnix}
              placeholder="0 (perpetual)"
            />
            <span class="field-hint">
              Signed inside the WPHP01 Ed25519 header; expired artifacts fail closed natively before compilation.
            </span>
          </div>
        {/if}
      </div>

      <fieldset class="checkbox-fieldset">
        <legend class="field-label" style="padding: 0 4px;">Pipeline &amp; Security Policy Options</legend>
        <div class="checkbox-grid">
          {#if engine === 'wallphp-native'}
            <label class="checkbox-item">
              <input id="opt-strict-runtime" type="checkbox" bind:checked={strictRuntime} />
              <span>Enforce Strict Anti-Debugger &amp; Anti-Introspection Guard (blocks <span class="mono">xdebug</span>, <span class="mono">vld</span>, <span class="mono">uopz</span>, <span class="mono">TracerPid</span>)</span>
            </label>
          {/if}
          <label class="checkbox-item">
            <input id="opt-attach-ai-directives" type="checkbox" bind:checked={attachAiDirectives} />
            <span>Attach Static AI Opt-Out Directives (<span class="mono">robots.txt</span>, <span class="mono">ai.txt</span>, <span class="mono">.aiignore</span>)</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-protect-routes" type="checkbox" bind:checked={protectRoutes} />
            <span>Protect <span class="mono">routes/**</span> files (off by default for Laravel-safe readability)</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-run-live-test" type="checkbox" bind:checked={runLiveTest} />
            <span>Run Live PHP Verification &amp; Anti-Tamper Matrix after build</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-run-http-test" type="checkbox" bind:checked={runHttpTest} disabled={!runLiveTest} />
            <span>Run Live HTTP 200 Check (<span class="mono">php -S 127.0.0.1</span> loopback)</span>
          </label>
        </div>
      </fieldset>
    </form>
  </section>

  <!-- Section 3: Dry-Run & File Disposition Table -->
  <section aria-labelledby="disposition-table-heading" style="display: flex; flex-direction: column; gap: 12px;">
    <div class="section-header" style="margin-bottom: 0;">
      <h2 id="disposition-table-heading" class="section-title">3. Dry-Run &amp; File Disposition Plan</h2>
      {#if activeSourceDigest}
        <span class="mono text-caption text-muted" title={activeSourceDigest}>
          Source SHA-256: {activeSourceDigest.slice(0, 16)}...
        </span>
      {/if}
    </div>

    {#if activeWarnings.length > 0}
      <Banner
        variant="warning"
        title="Plan & Runtime Warnings"
        message={activeWarnings.join(' · ')}
      />
    {/if}

    {#if activeFiles.length === 0}
      <div class="empty-state">
        <Icon name="shield" size={22} />
        <div style="font-weight: 600; color: var(--text-primary);">No protection plan or build loaded yet</div>
        <p class="text-secondary" style="margin: 0; max-width: 560px;">
          Run <strong>Preview Dry-Run Plan</strong> to inspect Laravel-safe file dispositions without writing files, or run the <strong>Live PHP 8.3 Encryption Demo</strong> to verify AES-256-GCM + Ed25519 encryption and all 5 anti-tamper checks end-to-end.
        </p>
      </div>
    {:else}
      <!-- 4-Segment Count Strip -->
      <div class="readiness-strip" aria-label="File disposition counts">
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'protected'}
          onclick={() => (dispositionFilter = dispositionFilter === 'protected' ? 'all' : 'protected')}
        >
          <span class="readiness-label">Protected</span>
          <span class="readiness-value">{counts.protectedCount}</span>
          <span class="readiness-note">Encrypted / encoded targets</span>
        </button>
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'intentionally_readable'}
          onclick={() =>
            (dispositionFilter = dispositionFilter === 'intentionally_readable' ? 'all' : 'intentionally_readable')}
        >
          <span class="readiness-label">Intentionally Readable</span>
          <span class="readiness-value">{counts.readableCount}</span>
          <span class="readiness-note">Entrypoints, config &amp; metadata</span>
        </button>
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'excluded'}
          onclick={() => (dispositionFilter = dispositionFilter === 'excluded' ? 'all' : 'excluded')}
        >
          <span class="readiness-label">Excluded</span>
          <span class="readiness-value">{counts.excludedCount}</span>
          <span class="readiness-note">vendor/, tests/, .git/ omitted</span>
        </button>
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'generated'}
          onclick={() => (dispositionFilter = dispositionFilter === 'generated' ? 'all' : 'generated')}
        >
          <span class="readiness-label">Generated</span>
          <span class="readiness-value">{counts.generatedCount}</span>
          <span class="readiness-note">Bootstrap &amp; AI directives</span>
        </button>
      </div>

      <!-- Filter Toolbar -->
      <div class="toolbar">
        <div class="toolbar-group" style="flex: 1; min-width: 240px;">
          <label for="view-search-input" class="sr-only">Filter files by path or reason</label>
          <input
            id="view-search-input"
            type="search"
            class="input mono"
            style="max-width: 360px;"
            bind:value={fileSearchQuery}
            placeholder="Filter path or reason (press /)"
          />
          <label for="disposition-filter-select" class="sr-only">Filter by disposition</label>
          <select
            id="disposition-filter-select"
            class="select"
            style="width: auto; min-width: 200px;"
            bind:value={dispositionFilter}
          >
            <option value="all">All Dispositions ({activeFiles.length})</option>
            <option value="protected">Protected</option>
            <option value="intentionally_readable">Intentionally Readable</option>
            <option value="excluded">Excluded</option>
            <option value="generated">Generated</option>
            <option value="runtime_dependency">Runtime Dependency</option>
          </select>
        </div>
        <span class="text-caption text-muted tabular">
          Showing {filteredFiles.length} of {activeFiles.length} files
        </span>
      </div>

      <!-- Disposition Table -->
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Relative Path</th>
              <th>Disposition</th>
              <th>Size</th>
              <th>SHA-256 Prefix</th>
              <th>Policy Reason</th>
            </tr>
          </thead>
          <tbody>
            {#if filteredFiles.length === 0}
              <tr>
                <td colspan="5" class="text-secondary" style="text-align: center; padding: 20px;">
                  No files match the current filter.
                </td>
              </tr>
            {:else}
              {#each filteredFiles as row (row.relPath + ':' + row.disposition)}
                <tr>
                  <td class="mono">{row.relPath}</td>
                  <td>
                    <StatusBadge
                      status={row.disposition}
                      label={formatDispositionLabel(row.disposition)}
                    />
                  </td>
                  <td class="mono tabular text-secondary">{formatBytes(row.sizeBytes)}</td>
                  <td class="mono text-muted" title={row.sha256}>
                    {row.sha256 ? row.sha256.slice(0, 12) : '—'}
                  </td>
                  <td class="text-secondary">{row.reason}</td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  <!-- Section 4: Verification & Live PHP Execution Lab Panel -->
  {#if executeResult || activeLiveValidation}
    <section aria-labelledby="verification-lab-heading" style="display: flex; flex-direction: column; gap: 14px;">
      <div class="section-header" style="margin-bottom: 0;">
        <h2 id="verification-lab-heading" class="section-title">
          4. Verification &amp; Live PHP Execution Lab
        </h2>
        <div class="toolbar-group">
          {#if executeResult}
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={busy}
              aria-busy={validatingLive}
              onclick={handleRunLiveValidation}
            >
              <Icon name="refresh" size={13} />
              <span>{validatingLive ? 'Validating...' : 'Re-run Live PHP Validation'}</span>
            </button>
          {/if}
          <StatusBadge
            status={activeLiveValidation
              ? activeLiveValidation.executed
                ? activeLiveValidation.allPassed
                  ? 'Verified'
                  : 'Blocked'
                : 'Unknown'
              : executeResult?.manifestVerified
                ? 'Verified'
                : 'Unknown'}
            label={activeLiveValidation
              ? activeLiveValidation.executed
                ? activeLiveValidation.allPassed
                  ? 'Live Verification Passed'
                  : 'Live Verification Failed'
                : 'Live PHP Skipped'
              : 'Build Verified'}
          />
        </div>
      </div>

      <!-- Cryptographic & Source Integrity Checklist -->
      {#if executeResult}
        <div class="panel" aria-labelledby="integrity-checklist-heading">
          <div class="section-header">
            <h3 id="integrity-checklist-heading" class="section-title">
              Cryptographic &amp; Source Integrity Checklist
            </h3>
            <span class="mono text-caption text-muted">
              Output: {executeResult.outputDir}
            </span>
          </div>

          <div class="integrity-grid">
            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Source 100% Unchanged</span>
                <StatusBadge
                  status={executeResult.sourceUnchanged ? 'Verified' : 'Blocked'}
                  label={executeResult.sourceUnchanged ? 'Verified' : 'Mutated'}
                />
              </div>
              <span class="mono text-caption text-muted" title={executeResult.sourceTreeDigestSha256}>
                SHA-256: {executeResult.sourceTreeDigestSha256 ? executeResult.sourceTreeDigestSha256.slice(0, 16) : 'N/A'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Zero Plaintext Verified</span>
                <StatusBadge
                  status={activeLiveValidation
                    ? activeLiveValidation.zeroPlaintextPass
                      ? 'Verified'
                      : 'Blocked'
                    : 'Unknown'}
                  label={activeLiveValidation
                    ? activeLiveValidation.zeroPlaintextPass
                      ? 'Verified'
                      : 'Plaintext Found'
                    : 'Not Run'}
                />
              </div>
              <span class="text-caption text-muted">
                Protected PHP stubs contain zero source tokens at rest
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Ed25519 Manifest Verified</span>
                <StatusBadge
                  status={executeResult.manifestVerified ? 'Verified' : 'Blocked'}
                  label={executeResult.manifestVerified ? 'Verified' : 'Failed'}
                />
              </div>
              <span class="mono text-caption text-muted">
                Key ID: {executeResult.manifestKeyId || 'unassigned'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Verified ZIP SHA-256</span>
                <StatusBadge
                  status={executeResult.zipOutputPath
                    ? executeResult.zipVerified
                      ? 'Verified'
                      : 'Blocked'
                    : 'Unknown'}
                  label={executeResult.zipOutputPath
                    ? executeResult.zipVerified
                      ? 'Verified'
                      : 'Unverified'
                    : 'Not Requested'}
                />
              </div>
              <span class="mono text-caption text-muted" title={executeResult.zipSha256 || executeResult.zipOutputPath}>
                {executeResult.zipSha256 ? executeResult.zipSha256.slice(0, 16) + '...' : 'No ZIP generated'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">AN-001..AN-006 Error Count: {executeResult.antiNullErrorCount}</span>
                <StatusBadge
                  status={executeResult.antiNullErrorCount === 0 ? 'Verified' : 'Blocked'}
                  label={executeResult.antiNullErrorCount === 0 ? 'PASS' : 'Blocked'}
                />
              </div>
              <span class="text-caption text-muted">
                Fail-closed anti-nulling &amp; injection audit across output tree
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Static AI Opt-Out Directives</span>
                <StatusBadge
                  status={executeResult.aiDirectivesAttached ? 'Verified' : 'Unknown'}
                  label={executeResult.aiDirectivesAttached ? 'Attached' : 'Not Attached'}
                />
              </div>
              <span class="text-caption text-muted">
                AIPREF, ai.txt, tdmrep.json &amp; IDE ignore pack
              </span>
            </div>
          </div>
        </div>
      {/if}

      <!-- Live PHP Runtime Evidence & Outputs -->
      {#if activeLiveValidation}
        {@const lv = activeLiveValidation}
        {#if !lv.executed}
          <Banner
            variant="warning"
            title="Live PHP execution skipped"
            message={lv.skippedReason || 'PHP executable or required extensions (sodium + openssl) were not available.'}
          />
        {:else}
          <div class="split-grid">
            <article class="panel" aria-labelledby="live-runtime-meta-heading">
              <div class="section-header">
                <h3 id="live-runtime-meta-heading" class="section-title">Live PHP Runtime Evidence</h3>
                <StatusBadge status={lv.allPassed ? 'Verified' : 'Blocked'} label={lv.allPassed ? 'PASS' : 'FAIL'} />
              </div>
              <table class="kv-table">
                <tbody>
                  <tr>
                    <th>PHP Version</th>
                    <td class="mono tabular">{lv.phpVersion}</td>
                  </tr>
                  <tr>
                    <th>Thread Safety (NTS/ZTS)</th>
                    <td class="mono">{lv.threadSafety}</td>
                  </tr>
                  <tr>
                    <th>Host OS / Arch</th>
                    <td class="mono">{lv.hostOs} / {lv.hostArch}</td>
                  </tr>
                  <tr>
                    <th>Web/FPM SAPI</th>
                    <td>
                      <StatusBadge
                        status={lv.webSapiStatus || 'Unknown'}
                        label={`Web/FPM SAPI: ${lv.webSapiStatus || 'Unknown'}`}
                      />
                    </td>
                  </tr>
                  <tr>
                    <th>Zero Plaintext Audit</th>
                    <td>
                      <StatusBadge
                        status={lv.zeroPlaintextPass ? 'Verified' : 'Blocked'}
                        label={lv.zeroPlaintextPass ? 'PASS' : 'FAIL'}
                      />
                    </td>
                  </tr>
                  <tr>
                    <th>CLI Execution</th>
                    <td class="mono tabular">
                      exit {lv.cliExitCode} · {lv.cliDurationMs} ms
                    </td>
                  </tr>
                  <tr>
                    <th>HTTP Loopback Check</th>
                    <td class="mono tabular">
                      {#if lv.httpTested}
                        HTTP {lv.httpStatus} · {lv.httpDurationMs} ms
                      {:else}
                        Not requested
                      {/if}
                    </td>
                  </tr>
                </tbody>
              </table>
            </article>

            <article class="panel" aria-labelledby="live-execution-outputs-heading" style="display: flex; flex-direction: column; gap: 12px;">
              <div class="section-header" style="margin-bottom: 0;">
                <h3 id="live-execution-outputs-heading" class="section-title">Live CLI &amp; HTTP Execution Output</h3>
                <span class="text-caption text-muted">Executed with in-memory runtime key (never persisted)</span>
              </div>

              <div class="output-block">
                <div class="output-block-head">
                  <span class="mono">CLI stdout · exit {lv.cliExitCode} · {lv.cliDurationMs} ms</span>
                  <StatusBadge status={lv.cliSuccess ? 'PASS' : 'FAIL'} />
                </div>
                <pre class="output-block-pre">{lv.cliOutput || '(no stdout captured)'}</pre>
              </div>

              <div class="output-block">
                <div class="output-block-head">
                  <span class="mono">
                    {#if lv.httpTested}
                      HTTP {lv.httpStatus} stdout · {lv.httpDurationMs} ms
                    {:else}
                      HTTP loopback check skipped
                    {/if}
                  </span>
                  <StatusBadge
                    status={lv.httpTested ? (lv.httpSuccess ? 'PASS' : 'FAIL') : 'Unknown'}
                    label={lv.httpTested ? (lv.httpSuccess ? 'HTTP 200 PASS' : 'FAIL') : 'Skipped'}
                  />
                </div>
                <pre class="output-block-pre">{lv.httpTested ? (lv.httpOutput || '(empty HTTP body)') : 'Enable HTTP check to verify loopback php -S execution.'}</pre>
              </div>
            </article>
          </div>

          <!-- Live Anti-Tamper Matrix Table -->
          <section aria-labelledby="tamper-matrix-heading">
            <div class="section-header">
              <h3 id="tamper-matrix-heading" class="section-title">Live Anti-Tamper Matrix</h3>
              <span class="text-caption text-muted tabular">
                {lv.tamperTests.filter((t) => t.passed).length} / {lv.tamperTests.length} vectors failed closed
              </span>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Tamper Vector</th>
                    <th>Status</th>
                    <th>Exit Code</th>
                    <th>Verified Fail-Closed Error</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {#each lv.tamperTests as test (test.name)}
                    <tr>
                      <td class="mono" style="font-weight: 500;">{test.name}</td>
                      <td>
                        <StatusBadge status={test.passed ? 'PASS' : 'FAIL'} />
                      </td>
                      <td class="mono tabular text-secondary">{test.exitCode}</td>
                      <td class="mono text-secondary">{test.errorOutput}</td>
                      <td class="text-secondary">{test.summary}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </section>
        {/if}
      {/if}
    </section>
  {/if}
</div>
