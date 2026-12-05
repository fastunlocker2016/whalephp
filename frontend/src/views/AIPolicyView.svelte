<script lang="ts">
  import type {
    AIDirectiveBundle,
    AntiNullingAuditResult,
    DesktopAppBridge
  } from '../lib/types';
  import { HONEST_LIMITS_NOTICE } from '../lib/fixtures';
  import { formatUtcTimestamp } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import CodePreview from '../components/CodePreview.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onToast: (message: string) => void;
  }

  let { bridge, onToast }: Props = $props();

  let activeSection = $state<'directives' | 'antinulling'>('directives');

  // Static AI directives state
  let domain = $state('example.com');
  let contactEmail = $state('security@example.com');
  let policyUrl = $state('https://example.com/policies/ai-protection');
  let outputDir = $state('/home/developer/.wallphp/policies/out');
  let includeRobotsTxt = $state(true);
  let includeWellKnown = $state(true);
  let includeHttpHeaders = $state(true);
  let includeIdeIgnores = $state(true);
  let protectedDirsText = $state('app/Domain/\napp/Services/Licensing/\nprotected/\nmanifests/');

  let bundle = $state<AIDirectiveBundle | null>(null);
  let selectedFileId = $state('robots');
  let generating = $state(false);
  let directiveError = $state<string | null>(null);

  // Anti-nulling & Ed25519 integrity state
  let auditTargetPath = $state('/home/developer/.wallphp/builds/acme-laravel-commerce');
  let verifySignature = $state(true);
  let auditResult = $state<AntiNullingAuditResult | null>(null);
  let auditing = $state(false);
  let auditError = $state<string | null>(null);

  async function generateBundle() {
    generating = true;
    directiveError = null;
    try {
      const protectedDirs = protectedDirsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await bridge.GenerateAIDirectives({
        domain,
        contactEmail,
        policyUrl,
        outputDir,
        includeRobotsTxt,
        includeWellKnown,
        includeHttpHeaders,
        includeIdeIgnores,
        protectedDirs
      });
      bundle = res;
      if (res.files.length > 0 && !res.files.some((f) => f.id === selectedFileId)) {
        selectedFileId = res.files[0].id;
      }
      onToast(`Generated ${res.files.length} static AI opt-out policy artifacts`);
    } catch (err) {
      directiveError = err instanceof Error ? err.message : 'Failed to generate AI directives.';
    } finally {
      generating = false;
    }
  }

  async function runAudit(simulateTamper = false) {
    auditing = true;
    auditError = null;
    try {
      auditResult = await bridge.RunAntiNullingAudit({
        targetPath: auditTargetPath,
        verifyManifestSignature: verifySignature,
        simulateTamper
      });
      onToast(
        auditResult.verdict === 'PASS'
          ? 'Anti-nulling & Ed25519 manifest audit passed'
          : 'Fail-closed tamper check blocked altered artifact'
      );
    } catch (err) {
      auditError = err instanceof Error ? err.message : 'Anti-nulling audit failed.';
    } finally {
      auditing = false;
    }
  }

  $effect(() => {
    if (!bundle) {
      void generateBundle();
    }
  });

  const activeFile = $derived.by(() => {
    if (!bundle || bundle.files.length === 0) return null;
    return bundle.files.find((f) => f.id === selectedFileId) ?? bundle.files[0];
  });
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">AI Policy &amp; Anti-Nulling</h1>
      <p class="view-subtitle">
        Generate multi-standard static AI opt-out directives (AIPREF, ai.txt, TDMRep, IDE ignores) and run fail-closed Ed25519 manifest &amp; anti-nulling audits.
      </p>
    </div>
    <div class="view-actions">
      {#if activeSection === 'directives'}
        <button
          type="button"
          class="btn btn-primary"
          disabled={generating}
          aria-busy={generating}
          onclick={generateBundle}
        >
          <Icon name="policy" size={14} />
          <span>{generating ? 'Generating...' : 'Generate Policy Pack'}</span>
        </button>
      {:else}
        <button
          type="button"
          class="btn btn-primary"
          disabled={auditing}
          aria-busy={auditing}
          onclick={() => runAudit(false)}
        >
          <Icon name="shield" size={14} />
          <span>{auditing ? 'Auditing...' : 'Run Integrity Audit'}</span>
        </button>
      {/if}
    </div>
  </header>

  <!-- Mandatory Honest Threat-Boundary Callout per AGENTS.md -->
  <Banner
    variant="info"
    title="Honest Security & Compliance Boundary"
    message={bundle?.honestLimitsNotice ?? HONEST_LIMITS_NOTICE}
  />

  <div class="tablist" role="tablist" aria-label="AI Policy and Anti-Nulling sections">
    <button
      type="button"
      role="tab"
      class="tab-btn"
      aria-selected={activeSection === 'directives'}
      onclick={() => (activeSection = 'directives')}
    >
      Static AI Opt-Out Directives
    </button>
    <button
      type="button"
      role="tab"
      class="tab-btn"
      aria-selected={activeSection === 'antinulling'}
      onclick={() => (activeSection = 'antinulling')}
    >
      Anti-Nulling &amp; Ed25519 Integrity Audit
    </button>
  </div>

  {#if activeSection === 'directives'}
    {#if directiveError}
      <Banner variant="error" title="Directive generation failed" message={directiveError} />
    {/if}

    <div class="split-grid-asymmetric">
      <!-- Configuration Form -->
      <section class="panel" aria-labelledby="ai-directive-config-heading">
        <h2 id="ai-directive-config-heading" class="section-title" style="margin-bottom: 12px;">
          Directive Profile
        </h2>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="field">
            <label for="ai-domain" class="field-label">Target Domain</label>
            <input id="ai-domain" type="text" class="input mono" bind:value={domain} />
          </div>
          <div class="field">
            <label for="ai-contact" class="field-label">Security Contact Email</label>
            <input id="ai-contact" type="email" class="input mono" bind:value={contactEmail} />
          </div>
          <div class="field">
            <label for="ai-policy-url" class="field-label">Policy URL</label>
            <input id="ai-policy-url" type="url" class="input mono" bind:value={policyUrl} />
          </div>
          <div class="field">
            <label for="ai-output-dir" class="field-label">Isolated Export Path</label>
            <input id="ai-output-dir" type="text" class="input mono" bind:value={outputDir} />
            <span class="field-hint">Exports never overwrite source files without diff review.</span>
          </div>

          <fieldset style="border: 1px solid var(--border-subtle); border-radius: 6px; padding: 10px 12px; margin: 0;">
            <legend class="field-label" style="padding: 0 4px;">Included Artifacts</legend>
            <div style="display: flex; flex-direction: column; gap: 8px;">
              <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
                <input type="checkbox" bind:checked={includeRobotsTxt} />
                <span>robots.txt (<span class="mono">__usage_ai-training</span> + 15 crawlers)</span>
              </label>
              <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
                <input type="checkbox" bind:checked={includeWellKnown} />
                <span>/.well-known/ai.txt, ai.json &amp; tdmrep.json</span>
              </label>
              <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
                <input type="checkbox" bind:checked={includeHttpHeaders} />
                <span>HTTP Headers (<span class="mono">Content-Usage</span>, <span class="mono">X-Robots-Tag</span>)</span>
              </label>
              <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
                <input type="checkbox" bind:checked={includeIdeIgnores} />
                <span>IDE Ignore Pack (.aiignore, .cursorignore, .claudeignore, .geminiignore)</span>
              </label>
            </div>
          </fieldset>

          <div class="field">
            <label for="ai-protected-dirs" class="field-label">Proprietary Paths to Ignore (one per line)</label>
            <textarea
              id="ai-protected-dirs"
              class="textarea mono"
              rows="4"
              bind:value={protectedDirsText}
            ></textarea>
          </div>
        </div>
      </section>

      <!-- Tabbed Preview Pane -->
      <section aria-labelledby="ai-preview-heading" style="display: flex; flex-direction: column; gap: 12px; min-width: 0;">
        <div class="toolbar">
          <h2 id="ai-preview-heading" class="section-title">Generated Static Policy Preview</h2>
          {#if bundle}
            <div class="toolbar-group">
              <StatusBadge status="Verified" label={`${bundle.crawlerCount} Named Crawlers`} />
              <span class="mono text-caption text-muted">Export: {bundle.outputDir}</span>
            </div>
          {/if}
        </div>

        {#if bundle && bundle.files.length > 0}
          <div class="tablist" role="tablist" aria-label="Generated AI directive files">
            {#each bundle.files as file (file.id)}
              <button
                type="button"
                role="tab"
                class="tab-btn"
                aria-selected={activeFile?.id === file.id}
                onclick={() => (selectedFileId = file.id)}
              >
                {file.filename}
              </button>
            {/each}
          </div>

          {#if activeFile}
            <CodePreview
              filename={activeFile.filename}
              subtitle={activeFile.standard}
              sha256Prefix={activeFile.sha256Prefix}
              content={activeFile.content}
            />
          {/if}
        {:else}
          <div class="empty-state">
            <p class="text-secondary" style="margin: 0;">Select at least one artifact type and click Generate Policy Pack.</p>
          </div>
        {/if}
      </section>
    </div>
  {:else}
    <!-- Tab 2: Anti-Nulling & Ed25519 Manifest Integrity Audit -->
    {#if auditError}
      <Banner variant="error" title="Audit execution error" message={auditError} />
    {/if}

    <section class="panel" aria-labelledby="antinulling-runner-heading">
      <div class="section-header">
        <h2 id="antinulling-runner-heading" class="section-title">Fail-Closed Manifest &amp; Anti-Nulling Scanner</h2>
        <StatusBadge status="Verified" label="Zero-AI-Egress: Disabled (Local-First)" />
      </div>
      <div class="form-grid">
        <div class="field field-full">
          <label for="audit-target-path" class="field-label">Build Output or Signed Manifest Directory</label>
          <input id="audit-target-path" type="text" class="input mono" bind:value={auditTargetPath} />
          <span class="field-hint">
            Statically inspects manifest.json + manifest.sig (Ed25519) and scans for AN-001..AN-005 nulling/tamper indicators without executing PHP.
          </span>
        </div>
      </div>
      <div class="toolbar" style="margin-top: 12px;">
        <label style="display: flex; align-items: center; gap: 8px; font-size: 13px;">
          <input type="checkbox" bind:checked={verifySignature} />
          <span>Require valid Ed25519 <span class="mono">manifest.sig</span> (fail closed)</span>
        </label>
        <div class="toolbar-group">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            disabled={auditing}
            onclick={() => runAudit(true)}
          >
            Test Tampered / Nulled Artifact
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled={auditing}
            onclick={() => runAudit(false)}
          >
            Run Clean Verification
          </button>
        </div>
      </div>
    </section>

    {#if auditResult}
      <Banner
        variant={auditResult.verdict === 'PASS' ? 'success' : 'error'}
        title={`Integrity Verdict: ${auditResult.verdict}`}
        message={`Key ID: ${auditResult.keyId} · Verified files: ${auditResult.filesVerified} · Manifest SHA-256: ${auditResult.manifestSha256.slice(0, 16)}... · Audited ${formatUtcTimestamp(auditResult.auditedAt)}`}
      />

      <div class="panel">
        <table class="kv-table">
          <tbody>
            <tr>
              <th>Ed25519 Signature Status</th>
              <td><StatusBadge status={auditResult.signatureStatus} /></td>
            </tr>
            <tr>
              <th>Signing Key ID (kid)</th>
              <td class="mono">{auditResult.keyId}</td>
            </tr>
            <tr>
              <th>Manifest SHA-256</th>
              <td class="mono tabular">{auditResult.manifestSha256}</td>
            </tr>
            <tr>
              <th>Zero-AI-Egress Guard</th>
              <td>{auditResult.egressGuardStatus}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <section aria-labelledby="antinull-findings-heading">
        <div class="section-header">
          <h2 id="antinull-findings-heading" class="section-title">Static Anti-Nulling Findings (AN-001..AN-005)</h2>
          <span class="text-caption text-muted tabular">{auditResult.findings.length} finding(s)</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Rule</th>
                <th>Severity</th>
                <th>Path</th>
                <th>Indicator &amp; Remediation</th>
              </tr>
            </thead>
            <tbody>
              {#each auditResult.findings as finding (`${finding.ruleId}-${finding.relPath}`)}
                <tr>
                  <td class="mono" style="font-weight: 600;">{finding.ruleId}</td>
                  <td>
                    <StatusBadge
                      status={finding.severity === 'error' ? 'Blocked' : 'Vendor-stated'}
                      label={finding.severity === 'error' ? 'Blocked' : 'Warning'}
                    />
                  </td>
                  <td class="mono">{finding.relPath}</td>
                  <td>
                    <div style="font-weight: 500;">{finding.title}</div>
                    <div class="text-caption text-secondary">{finding.detail}</div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}
  {/if}
</div>
