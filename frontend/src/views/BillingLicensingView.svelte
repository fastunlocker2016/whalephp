<script lang="ts">
  import type {
    BillingStatusResponse,
    DesktopAppBridge,
    LicenseVerificationResult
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

  let payloadInput = $state(SAMPLE_VALID_ENTITLEMENT);
  let verifyResult = $state<LicenseVerificationResult | null>(null);
  let verifying = $state(false);

  async function loadBilling() {
    loading = true;
    error = null;
    try {
      billing = await bridge.GetBillingStatus();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load billing and license status.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadBilling();
  });

  async function handleVerify(event?: SubmitEvent) {
    event?.preventDefault();
    verifying = true;
    error = null;
    try {
      verifyResult = await bridge.VerifyLicensePayload(payloadInput);
      onToast(verifyResult.valid ? 'Entitlement payload verified' : 'Entitlement verification failed closed');
    } catch (err) {
      error = err instanceof Error ? err.message : 'License verification error.';
    } finally {
      verifying = false;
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
        Provider-agnostic Merchant of Record billing handoff (PCI-DSS SAQ-A) and local Ed25519 public-key entitlement verification.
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
      message="Hosted MoR billing portal and online license refreshes are disabled. Local Ed25519 offline entitlement verification (.walllic) remains fully available."
    />
  {/if}

  {#if error}
    <Banner variant="error" title="Billing or verification error" message={error} />
  {/if}

  {#if loading && !billing}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Loading local license entitlement and MoR adapter status...</p>
    </div>
  {:else if billing}
    <!-- Explicit License Separation Banner -->
    <Banner
      variant="info"
      title="Three-Way License Separation"
      message="1) WhalePHP Workstation License (Ed25519 signed by Owner API) is strictly separate from 2) Your Protected PHP Application Runtime Keys (0600 whalephp.keyring / CKL revocation, owned solely by you) and 3) Customer Application Licenses."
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
          <h2 id="current-entitlement-heading" class="section-title">Current WALLPHP Entitlement</h2>
          <StatusBadge status={billing.licenseStatus} />
        </div>
        <table class="kv-table">
          <tbody>
            <tr>
              <th>Plan Tier</th>
              <td style="font-weight: 600;">{billing.planTier}</td>
            </tr>
            <tr>
              <th>Ed25519 Verification</th>
              <td>
                <StatusBadge
                  status={billing.signatureVerified ? 'Verified' : 'Blocked'}
                  label={`Signature Valid · ${billing.keyId}`}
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
                {formatUtcTimestamp(billing.issuedAt)} → {formatUtcTimestamp(billing.expiresAt)}
              </td>
            </tr>
            <tr>
              <th>Offline Grace Window</th>
              <td class="mono tabular">{billing.offlineGraceDaysRemaining} days remaining (cached Ed25519 token)</td>
            </tr>
            <tr>
              <th>Salted Device Hash</th>
              <td class="mono text-secondary">{billing.deviceHashPrefix}</td>
            </tr>
          </tbody>
        </table>

        <div style="margin-top: 12px;">
          <div class="text-caption text-secondary" style="margin-bottom: 6px;">Unlocked Signed Skill Entitlements</div>
          <div class="scope-list">
            {#each billing.unlockedSkills as sk}
              <span class="scope-chip">{sk}</span>
            {/each}
          </div>
        </div>
      </section>

      <!-- Ed25519 Public-Key Entitlement Verifier -->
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
