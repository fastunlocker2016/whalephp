<script lang="ts">
  import type {
    BillingStatusResponse,
    CRLSyncResult,
    DesktopAppBridge,
    LicenseVerificationResult,
    RuntimeAppLicenseResult
  } from '../lib/types';
  import { formatUtcTimestamp } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    offlineMode?: boolean;
    onToast: (message: string) => void;
  }

  let { bridge, offlineMode = false, onToast }: Props = $props();

  const SAMPLE_VALID_ENTITLEMENT = JSON.stringify(
    {
      payload: {
        license_id: 'lic_wallphp_2026_pro_001',
        key_id: 'ed25519-2026-01',
        product_code: 'wallphp-desktop',
        plan_code: 'pro-workstation',
        status: 'active',
        max_activations: 3,
        issued_at: '2026-11-01T00:00:00Z',
        expires_at: '2027-11-01T00:00:00Z',
        skills: [
          'skill.laravel-architecture',
          'skill.ai-policy-hardening',
          'skill.payment-mor-integration',
          'skill.php-runtime-validation'
        ]
      },
      signature_base64: 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5'
    },
    null,
    2
  );

  let billing = $state<BillingStatusResponse | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);

  // Online activation & CRL lifecycle state
  let ownerApiUrl = $state('https://api.whalephp.example');
  let licenseKeyInput = $state('');
  let deviceLabelInput = $state('workstation-primary');
  let onlineBusy = $state(false);
  let onlineResult = $state<LicenseVerificationResult | null>(null);
  let crlResult = $state<CRLSyncResult | null>(null);

  // Offline .walllic Ed25519 verifier state
  let payloadInput = $state(SAMPLE_VALID_ENTITLEMENT);
  let verifyResult = $state<LicenseVerificationResult | null>(null);
  let verifying = $state(false);

  // Customer .whalelic runtime license generator state
  let appProductId = $state('acme-commerce');
  let appPlanCode = $state('pro');
  let appDomainsCsv = $state('app.example.com,*.example.com');
  let appFeaturesCsv = $state('billing,reports');
  let appValidDays = $state('365');
  let appKeyId = $state('whalephp-app-k1');
  let mintingAppLicense = $state(false);
  let mintedAppLicense = $state<RuntimeAppLicenseResult | null>(null);

  const isEvalMode = $derived(Boolean(billing?.evaluationMode));

  async function loadBilling() {
    loading = true;
    error = null;
    try {
      const next = await bridge.GetBillingStatus();
      billing = next;
      if (next.ownerApiUrl && next.ownerApiUrl.trim()) {
        ownerApiUrl = next.ownerApiUrl;
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load billing and license status.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadBilling();
  });

  async function handleOnlineActivate(event?: SubmitEvent) {
    event?.preventDefault();
    onlineBusy = true;
    error = null;
    onlineResult = null;
    try {
      const res = await bridge.ActivateLicenseOnline({
        ownerApiUrl: ownerApiUrl.trim(),
        licenseKey: licenseKeyInput.trim(),
        deviceLabel: deviceLabelInput.trim() || undefined
      });
      onlineResult = res;
      licenseKeyInput = '';
      billing = await bridge.GetBillingStatus();
      onToast(res.valid ? 'Workstation activated & persisted to local SQLite' : 'Activation failed closed');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Online workstation activation failed.';
    } finally {
      onlineBusy = false;
    }
  }

  async function handleOnlineRefresh() {
    onlineBusy = true;
    error = null;
    try {
      const res = await bridge.RefreshLicenseOnline({ ownerApiUrl: ownerApiUrl.trim() || undefined });
      onlineResult = res;
      billing = await bridge.GetBillingStatus();
      onToast(res.valid ? 'Workstation license lease refreshed' : 'License refresh returned non-active status');
    } catch (err) {
      error = err instanceof Error ? err.message : 'License lease refresh failed.';
    } finally {
      onlineBusy = false;
    }
  }

  async function handleSyncCRL() {
    onlineBusy = true;
    error = null;
    try {
      crlResult = await bridge.SyncRevocationList(ownerApiUrl.trim());
      billing = await bridge.GetBillingStatus();
      onToast(
        crlResult.verified
          ? `Signed CRL verified (${crlResult.revokedLicenseCount} revoked licenses)`
          : 'Signed CRL verification failed closed'
      );
    } catch (err) {
      error = err instanceof Error ? err.message : 'CRL sync failed.';
    } finally {
      onlineBusy = false;
    }
  }

  async function handleDeactivate() {
    onlineBusy = true;
    error = null;
    try {
      billing = await bridge.DeactivateLicenseOnline({ ownerApiUrl: ownerApiUrl.trim() || undefined });
      onlineResult = null;
      onToast('Workstation deactivated — reverted to Limited Evaluation Mode');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Workstation deactivation failed.';
    } finally {
      onlineBusy = false;
    }
  }

  async function handleVerify(event?: SubmitEvent) {
    event?.preventDefault();
    verifying = true;
    error = null;
    try {
      verifyResult = await bridge.VerifyLicensePayload(payloadInput);
      billing = await bridge.GetBillingStatus();
      onToast(verifyResult.valid ? 'Entitlement payload verified' : 'Entitlement verification failed closed');
    } catch (err) {
      error = err instanceof Error ? err.message : 'License verification error.';
    } finally {
      verifying = false;
    }
  }

  function parseCsv(raw: string): string[] {
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }

  async function handleMintAppLicense(event?: SubmitEvent) {
    event?.preventDefault();
    mintingAppLicense = true;
    error = null;
    try {
      const days = Number.parseInt(appValidDays.trim(), 10);
      mintedAppLicense = await bridge.IssueRuntimeAppLicense({
        productId: appProductId.trim(),
        planCode: appPlanCode.trim() || 'pro',
        allowedDomains: parseCsv(appDomainsCsv),
        features: parseCsv(appFeaturesCsv),
        validDays: Number.isFinite(days) && days > 0 ? days : 365,
        keyId: appKeyId.trim() || 'whalephp-app-k1'
      });
      onToast(`Minted Ed25519 .whalelic (${mintedAppLicense.licenseId})`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to mint customer .whalelic license.';
    } finally {
      mintingAppLicense = false;
    }
  }

  async function copyMintedJson() {
    if (!mintedAppLicense) return;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard) {
        await navigator.clipboard.writeText(mintedAppLicense.signedJson);
      }
      onToast('Copied signed .whalelic JSON to clipboard');
    } catch {
      onToast('Copy manually from the signed .whalelic JSON block');
    }
  }

  function openExternalPortal() {
    if (!billing) return;
    onToast(`Hosted MoR portal URL ready: ${billing.portalUrl} (opens in system browser under Wails)`);
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Billing &amp; Licensing</h1>
      <p class="view-subtitle">
        WhalePHP v2.0.0 Full Licensing Authority: hardware-bound workstation activation (.walllic), signed CRL sync, customer PHP server .whalelic minting, and PCI-DSS SAQ-A MoR handoff.
      </p>
    </div>
    <div class="view-actions">
      <button
        type="button"
        class="btn btn-primary"
        disabled={offlineMode || !billing}
        title={offlineMode ? 'Disabled in Strict Offline Mode' : 'Open hosted MoR customer billing portal'}
        onclick={openExternalPortal}
      >
        <Icon name="external" size={14} />
        <span>Manage Subscription</span>
      </button>
    </div>
  </header>

  {#if offlineMode}
    <Banner
      variant="warning"
      title="Strict Offline Mode Active"
      message="Hosted MoR billing portal, online activation, lease refresh, and CRL network sync are disabled. Local Ed25519 offline entitlement verification (.walllic) remains fully available."
    />
  {/if}

  {#if error}
    <Banner variant="error" title="Billing or licensing error" message={error} />
  {/if}

  {#if loading && !billing}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Loading local license entitlement, CRL state, and MoR adapter status...</p>
    </div>
  {:else if billing}
    {#if isEvalMode}
      <Banner
        variant="warning"
        title="Limited Evaluation Mode Active"
        message="Read-only inspection, AI/REG audits, dry-run plans, and 7-day watermarked demo builds are free. Activate a Pro or Enterprise .walllic license below to unlock production WPHP04 encryption, multi-language code generation, and customer .whalelic/CRL minting."
      />
    {/if}

    <!-- Explicit License Separation Banner -->
    <Banner
      variant="info"
      title="Three-Way License Separation"
      message="1) WhalePHP Workstation License (.walllic, Ed25519 signed by Owner API) is strictly separate from 2) Your Protected PHP Application Runtime Keys (0600 whalephp.keyring, owned solely by you) and 3) Customer PHP Server Runtime Licenses (.whalelic + signed revocations.sig.json verified by whalephp.so)."
    />

    <!-- Explicit Lemon Squeezy Sunset Notice -->
    <Banner
      variant="warning"
      title="Merchant of Record Deprecation Notice (March 31, 2027)"
      message={billing.sunsetNotice}
    />

    <div class="split-grid">
      <!-- Current Entitlement Panel -->
      <section class="panel" aria-labelledby="current-entitlement-heading">
        <div class="section-header">
          <h2 id="current-entitlement-heading" class="section-title">Current WhalePHP Entitlement</h2>
          <StatusBadge
            status={isEvalMode ? 'Planned' : billing.licenseStatus}
            label={isEvalMode ? 'Limited Evaluation Mode' : `${(billing.tier || 'pro').toUpperCase()} · ${billing.licenseStatus}`}
          />
        </div>
        <table class="kv-table">
          <tbody>
            <tr>
              <th>Plan Tier</th>
              <td style="font-weight: 600;">{billing.planTier}</td>
            </tr>
            {#if billing.licenseId}
              <tr>
                <th>License ID</th>
                <td class="mono">{billing.licenseId}</td>
              </tr>
            {/if}
            <tr>
              <th>Ed25519 Verification</th>
              <td>
                <StatusBadge
                  status={billing.signatureVerified ? 'Verified' : 'Blocked'}
                  label={billing.signatureVerified ? `Signature Valid · ${billing.keyId}` : 'Unlicensed / Evaluation'}
                />
              </td>
            </tr>
            <tr>
              <th>Seat Activations</th>
              <td class="mono tabular">{billing.seatsUsed} / {billing.seatsMax} devices</td>
            </tr>
            <tr>
              <th>Issued / Expires (UTC)</th>
              <td class="mono tabular">
                {billing.issuedAt ? formatUtcTimestamp(billing.issuedAt) : 'N/A'} → {billing.expiresAt ? formatUtcTimestamp(billing.expiresAt) : 'N/A'}
              </td>
            </tr>
            <tr>
              <th>Offline Grace Window</th>
              <td class="mono tabular">{billing.offlineGraceDaysRemaining} days remaining (cached Ed25519 token)</td>
            </tr>
            <tr>
              <th>Signed CRL Status</th>
              <td class="mono tabular">
                {billing.crlSynced ? `Verified · ${billing.crlRevokedCount ?? 0} revoked entries` : 'Not synced yet'}
              </td>
            </tr>
            <tr>
              <th>Anti-Rollback Watermark</th>
              <td class="mono tabular">{billing.clockWatermarkUnix ?? 0} (HMAC-SHA256 protected)</td>
            </tr>
            <tr>
              <th>Salted Device Hash</th>
              <td class="mono text-secondary">{billing.deviceHashPrefix}</td>
            </tr>
            {#if billing.machineFingerprintPrefix}
              <tr>
                <th>Machine Fingerprint</th>
                <td class="mono text-secondary">{billing.machineFingerprintPrefix}</td>
              </tr>
            {/if}
          </tbody>
        </table>

        <div style="margin-top: 12px;">
          <div class="text-caption text-secondary" style="margin-bottom: 6px;">Unlocked Signed Skill Entitlements</div>
          {#if billing.unlockedSkills.length > 0}
            <div class="scope-list">
              {#each billing.unlockedSkills as sk}
                <span class="scope-chip">{sk}</span>
              {/each}
            </div>
          {:else}
            <p class="text-caption text-muted" style="margin: 0;">No commercial skill packs active in Limited Evaluation Mode.</p>
          {/if}
        </div>
      </section>

      <!-- Online Workstation Activation & CRL Lifecycle Panel -->
      <section class="panel" aria-labelledby="online-activation-heading">
        <div class="section-header">
          <h2 id="online-activation-heading" class="section-title">Online Activation &amp; Signed CRL Sync</h2>
          <StatusBadge status={offlineMode ? 'Blocked' : 'Verified'} label={offlineMode ? 'Offline Locked' : 'HTTPS / Loopback'} />
        </div>
        <p class="text-caption text-secondary" style="margin: 0 0 10px;">
          Bind this workstation to your WhalePHP Owner API using a hardware-salted device hash. License keys are never written to logs or plaintext disk.
        </p>
        <form onsubmit={handleOnlineActivate} novalidate style="display: flex; flex-direction: column; gap: 10px;">
          <div class="field">
            <label for="owner-api-url" class="field-label">Owner API Base URL</label>
            <input
              id="owner-api-url"
              type="url"
              class="input mono"
              bind:value={ownerApiUrl}
              placeholder="https://api.whalephp.example"
              disabled={offlineMode || onlineBusy}
            />
          </div>
          <div class="field">
            <label for="license-key-input" class="field-label">Workstation License Key</label>
            <input
              id="license-key-input"
              type="password"
              autocomplete="off"
              class="input mono"
              bind:value={licenseKeyInput}
              placeholder="WPHP-XXXX-XXXX-XXXX-XXXX"
              disabled={offlineMode || onlineBusy}
            />
          </div>
          <div class="field">
            <label for="device-label-input" class="field-label">Workstation Label</label>
            <input
              id="device-label-input"
              type="text"
              class="input"
              bind:value={deviceLabelInput}
              placeholder="build-workstation-01"
              disabled={offlineMode || onlineBusy}
            />
          </div>
          <div class="toolbar" style="flex-wrap: wrap;">
            <button
              id="btn-activate-online"
              type="submit"
              class="btn btn-primary btn-sm"
              disabled={offlineMode || onlineBusy}
              aria-busy={onlineBusy}
            >
              {onlineBusy ? 'Working...' : 'Activate Workstation Online'}
            </button>
            <button
              id="btn-refresh-lease"
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={offlineMode || onlineBusy}
              onclick={handleOnlineRefresh}
            >
              Refresh Lease
            </button>
            <button
              id="btn-sync-crl"
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={offlineMode || onlineBusy}
              onclick={handleSyncCRL}
            >
              Sync Signed CRL
            </button>
            <button
              id="btn-deactivate-seat"
              type="button"
              class="btn btn-ghost btn-sm"
              disabled={onlineBusy || isEvalMode}
              onclick={handleDeactivate}
            >
              Deactivate Seat
            </button>
          </div>
        </form>

        {#if onlineResult}
          <div style="margin-top: 12px;">
            <Banner
              variant={onlineResult.valid ? 'success' : 'error'}
              title={onlineResult.verdict}
              message={`${onlineResult.detail} (Tier: ${onlineResult.tier || 'unknown'}, Plan: ${onlineResult.planCode})`}
            />
          </div>
        {/if}

        {#if crlResult}
          <div style="margin-top: 10px;">
            <Banner
              variant={crlResult.verified ? 'info' : 'error'}
              title={crlResult.verified ? 'Signed CRL Verified' : 'CRL Verification Failed'}
              message={crlResult.detail}
            />
          </div>
        {/if}
      </section>
    </div>

    <div class="split-grid">
      <!-- Offline Ed25519 Public-Key Entitlement Verifier -->
      <section class="panel" aria-labelledby="entitlement-verifier-heading">
        <div class="section-header">
          <h2 id="entitlement-verifier-heading" class="section-title">Ed25519 Entitlement Verifier (.walllic)</h2>
          <StatusBadge status="Verified" label="Public Key Only" />
        </div>
        <p class="text-caption text-secondary" style="margin: 0 0 10px;">
          Private signing keys remain strictly server-side/offline (HSM/KMS). The desktop client verifies entitlements fail-closed using pinned public keys.
        </p>
        <form onsubmit={handleVerify} novalidate style="display: flex; flex-direction: column; gap: 10px;">
          <div class="field">
            <label for="license-payload-input" class="field-label">Signed Entitlement JSON Payload</label>
            <textarea
              id="license-payload-input"
              class="textarea mono"
              rows="8"
              bind:value={payloadInput}
            ></textarea>
          </div>
          <div class="toolbar">
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              onclick={() => {
                payloadInput = JSON.stringify({ payload: { key_id: 'ed25519-2026-01' }, signature_base64: 'tampered_sig' }, null, 2);
              }}
            >
              Load Tampered Sample
            </button>
            <button type="submit" class="btn btn-secondary btn-sm" disabled={verifying} aria-busy={verifying}>
              {verifying ? 'Verifying...' : 'Verify Entitlement Payload'}
            </button>
          </div>
        </form>

        {#if verifyResult}
          <div style="margin-top: 12px;">
            <Banner
              variant={verifyResult.valid ? 'success' : 'error'}
              title={verifyResult.verdict}
              message={`${verifyResult.detail} (Key ID: ${verifyResult.keyId}, Plan: ${verifyResult.planCode})`}
            />
          </div>
        {/if}
      </section>

      <!-- Customer PHP Server .whalelic Runtime License Generator -->
      <section class="panel" aria-labelledby="whalelic-generator-heading">
        <div class="section-header">
          <h2 id="whalelic-generator-heading" class="section-title">Customer .whalelic Runtime License Generator</h2>
          <StatusBadge
            status={isEvalMode ? 'Blocked' : 'Verified'}
            label={isEvalMode ? 'Pro / Enterprise Required' : 'Ed25519 Ready'}
          />
        </div>
        <p class="text-caption text-secondary" style="margin: 0 0 10px;">
          Mint Ed25519-signed <span class="mono">.whalelic</span> files for your customers' PHP servers. Verified natively in <span class="mono">whalephp.so</span> via <span class="mono">whalephp.license_file</span> and queryable with <span class="mono">whalephp_license_has_feature()</span>.
        </p>
        <form onsubmit={handleMintAppLicense} novalidate style="display: flex; flex-direction: column; gap: 10px;">
          <div class="form-grid">
            <div class="field">
              <label for="whalelic-product" class="field-label">Product ID</label>
              <input id="whalelic-product" type="text" class="input mono" bind:value={appProductId} placeholder="acme-commerce" />
            </div>
            <div class="field">
              <label for="whalelic-plan" class="field-label">Customer Plan</label>
              <input id="whalelic-plan" type="text" class="input mono" bind:value={appPlanCode} placeholder="pro" />
            </div>
          </div>
          <div class="field">
            <label for="whalelic-domains" class="field-label">Allowed Server Domains (CSV)</label>
            <input id="whalelic-domains" type="text" class="input mono" bind:value={appDomainsCsv} placeholder="app.example.com,*.example.com" />
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="whalelic-features" class="field-label">Entitled PHP Features (CSV)</label>
              <input id="whalelic-features" type="text" class="input mono" bind:value={appFeaturesCsv} placeholder="billing,reports" />
            </div>
            <div class="field">
              <label for="whalelic-days" class="field-label">Validity (Days)</label>
              <input id="whalelic-days" type="number" min="1" max="3650" class="input mono" bind:value={appValidDays} />
            </div>
          </div>
          <div class="field">
            <label for="whalelic-key-id" class="field-label">Signing Key ID (kid)</label>
            <input id="whalelic-key-id" type="text" class="input mono" bind:value={appKeyId} placeholder="whalephp-app-k1" />
          </div>
          <div class="toolbar">
            <button
              id="btn-mint-whalelic"
              type="submit"
              class="btn btn-primary btn-sm"
              disabled={mintingAppLicense || isEvalMode}
              aria-busy={mintingAppLicense}
              title={isEvalMode ? 'Activate a Pro or Enterprise license to mint customer .whalelic files' : 'Sign a new customer .whalelic runtime license'}
            >
              {mintingAppLicense ? 'Minting...' : 'Mint Signed .whalelic'}
            </button>
            {#if mintedAppLicense}
              <button type="button" class="btn btn-secondary btn-sm" onclick={copyMintedJson}>
                Copy .whalelic JSON
              </button>
            {/if}
          </div>
        </form>

        {#if mintedAppLicense}
          <div style="margin-top: 12px; display: flex; flex-direction: column; gap: 8px;">
            <Banner
              variant="success"
              title={`Minted ${mintedAppLicense.licenseId} (${mintedAppLicense.planCode})`}
              message={`Product: ${mintedAppLicense.productId} · Key ID: ${mintedAppLicense.keyId} · Public Key Hex: ${mintedAppLicense.publicKeyHex.slice(0, 24)}...`}
            />
            <pre class="code-pre" style="max-height: 200px;"><code>{mintedAppLicense.signedJson}</code></pre>
          </div>
        {/if}
      </section>
    </div>

    <!-- Provider-Agnostic MoR Table -->
    <section aria-labelledby="mor-providers-heading" style="display: flex; flex-direction: column; gap: 12px;">
      <div class="section-header" style="margin-bottom: 0;">
        <h2 id="mor-providers-heading" class="section-title">Merchant of Record &amp; Payment Adapters</h2>
        <span class="text-caption text-muted">PCI-DSS SAQ-A · Zero raw card handling in desktop or Owner API</span>
      </div>

      <Banner variant="info" title="PCI-DSS SAQ-A Payment Boundary" message={billing.pciNotice} />

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Provider</th>
              <th>Role</th>
              <th>Status</th>
              <th>PCI &amp; Webhook Boundary</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {#each billing.providers as provider (provider.id)}
              <tr>
                <td style="font-weight: 600;">{provider.name}</td>
                <td>{provider.role}</td>
                <td><StatusBadge status={provider.status} /></td>
                <td class="mono text-caption text-secondary">{provider.pciBoundary}</td>
                <td class="text-secondary">{provider.notes}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}
</div>
