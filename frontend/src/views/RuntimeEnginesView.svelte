<script lang="ts">
  import type { DesktopAppBridge, PHPRuntimeResponse, VendorPreflightResponse } from '../lib/types';
  import { formatUtcTimestamp } from '../lib/format';
  import Banner from '../components/Banner.svelte';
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
  let loading = $state(true);
  let inspecting = $state(false);
  let error = $state<string | null>(null);

  async function loadAll() {
    loading = true;
    error = null;
    try {
      const [rt, preflight] = await Promise.all([
        bridge.InspectPHPRuntime(phpBinaryPath),
        bridge.GetVendorPreflight()
      ]);
      runtime = rt;
      vendorPreflight = preflight;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to inspect PHP runtime or vendor preflight.';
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
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Runtime &amp; Engines</h1>
      <p class="view-subtitle">
        Inspect exact local PHP CLI ABI axes separately from Web/FPM SAPI, and review honest read-only preflight matrices for licensed vendor encoders.
      </p>
    </div>
    <div class="view-actions">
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

  <!-- Read-Only Vendor Preflight Cards -->
  {#if vendorPreflight}
    <section aria-labelledby="vendor-preflight-heading" style="display: flex; flex-direction: column; gap: 14px;">
      <div class="section-header" style="margin-bottom: 0;">
        <h2 id="vendor-preflight-heading" class="section-title">Licensed Vendor Engines (Read-Only Preflight)</h2>
        <span class="text-caption text-muted">Go is not a PHP Zend extension · Official interfaces only</span>
      </div>

      <Banner
        variant="info"
        title="Compatibility Evidence Rule"
        message={vendorPreflight.honestyNotice}
      />

      <div class="split-grid">
        {#each vendorPreflight.vendors as vendor (vendor.id)}
          <article class="panel" aria-labelledby={`vendor-${vendor.id}`}>
            <div class="section-header">
              <div>
                <h3 id={`vendor-${vendor.id}`} class="section-title">{vendor.name}</h3>
                <div class="mono text-caption text-muted">{vendor.versionLabel}</div>
              </div>
              <StatusBadge status={vendor.overallStatus} />
            </div>

            <table class="kv-table" style="margin-bottom: 12px;">
              <tbody>
                <tr>
                  <th>Install Status</th>
                  <td><StatusBadge status={vendor.installStatus} /></td>
                </tr>
                <tr>
                  <th>License Prerequisite</th>
                  <td class="text-secondary">{vendor.licensePrerequisiteState}</td>
                </tr>
              </tbody>
            </table>

            <p class="text-caption text-secondary" style="margin: 0 0 12px;">{vendor.architectureNotes}</p>

            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Target / Scope</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {#each vendor.capabilities as cap}
                    <tr>
                      <td>
                        <div style="font-weight: 500;">{cap.target}</div>
                        <div class="text-caption text-secondary">{cap.capability} — {cap.notes}</div>
                      </td>
                      <td><StatusBadge status={cap.status} /></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </article>
        {/each}
      </div>

      <!-- Hosting Preflight Profiles -->
      <section aria-labelledby="hosting-preflight-heading">
        <div class="section-header">
          <h2 id="hosting-preflight-heading" class="section-title">Hosting Target Preflight (cPanel / WHM &amp; Hostinger)</h2>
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
    </section>
  {/if}
</div>
