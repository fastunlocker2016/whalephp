<script lang="ts">
  import type { DesktopAppBridge, OverviewResponse, ViewId } from '../lib/types';
  import { formatUtcTimestamp, middleTruncate } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onNavigate: (view: ViewId, options?: { openAddProject?: boolean; projectId?: string }) => void;
    onToast: (message: string) => void;
  }

  let { bridge, onNavigate, onToast }: Props = $props();

  let overview: OverviewResponse | null = $state(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let cancellingJobId = $state<string | null>(null);

  async function loadOverview() {
    loading = true;
    error = null;
    try {
      overview = await bridge.GetOverview();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load workspace overview.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadOverview();
  });

  async function handleCancelJob(jobId: string) {
    cancellingJobId = jobId;
    try {
      await bridge.CancelJob(jobId);
      onToast(`Cancelled job ${jobId}`);
      await loadOverview();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to cancel job.';
    } finally {
      cancellingJobId = null;
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Overview</h1>
      <p class="view-subtitle">
        {#if overview}
          Workspace <span class="mono">{overview.workspaceDir}</span> · Local SQLite registry · Read-only source guarantee
        {:else}
          Local-first workspace readiness, runtime health, and active jobs
        {/if}
      </p>
    </div>
    <div class="view-actions">
      <button
        type="button"
        class="btn btn-secondary"
        onclick={() => onNavigate('code-studio')}
      >
        <Icon name="code" size={14} />
        <span>Code Studio</span>
      </button>
      <button
        type="button"
        class="btn btn-secondary"
        onclick={() => onNavigate('inspect')}
      >
        <Icon name="scan" size={14} />
        <span>Run Inspection</span>
      </button>
      <button
        type="button"
        class="btn btn-secondary"
        onclick={() => onNavigate('projects', { openAddProject: true })}
      >
        <Icon name="plus" size={14} />
        <span>Add Project</span>
      </button>
      <button
        type="button"
        class="btn btn-primary"
        onclick={() => onNavigate('protection')}
      >
        <Icon name="lock" size={14} />
        <span>Protection Studio</span>
      </button>
    </div>
  </header>

  {#if error}
    <Banner variant="error" title="Overview load failed" message={error} actionLabel="Retry" onAction={loadOverview} />
  {/if}

  {#if loading && !overview}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Loading local workspace status...</p>
    </div>
  {:else if overview}
    <!-- Local-First & AI-Egress-Blocked Posture Bar -->
    <section aria-label="Security and privacy posture" class="panel">
      <div class="toolbar">
        <div class="toolbar-group">
          <StatusBadge
            status={overview.localFirstOnly ? 'Verified' : 'Unknown'}
            label={overview.localFirstOnly ? 'Local-First Active' : 'Remote Sync Enabled'}
          />
          <StatusBadge
            status={overview.aiEgressBlocked ? 'Verified' : 'Blocked'}
            label={overview.aiEgressBlocked ? 'AI Egress: Blocked' : 'AI Egress: Unblocked'}
          />
          <StatusBadge
            status={overview.webSapiStatus}
            label={`Web/FPM SAPI: ${overview.webSapiStatus} / not inspected`}
          />
        </div>
        <div class="toolbar-group text-caption text-muted">
          <Icon name="lock" size={13} />
          <span class="mono">{overview.sqlitePath}</span>
        </div>
      </div>
    </section>

    <!-- 4-Segment Hairline Workspace Readiness Strip -->
    <section aria-label="Workspace readiness metrics" class="readiness-strip">
      <button type="button" class="readiness-cell" onclick={() => onNavigate('projects')}>
        <span class="readiness-label">Registered Projects</span>
        <span class="readiness-value">{overview.projectCount}</span>
        <span class="readiness-note">Read-only source roots</span>
      </button>
      <button type="button" class="readiness-cell" onclick={() => onNavigate('inspect')}>
        <span class="readiness-label">Latest Dry-Run</span>
        <span class="readiness-value" style="font-size: 16px;">
          <StatusBadge status={overview.lastInspectionStatus} />
        </span>
        <span class="readiness-note tabular">{formatUtcTimestamp(overview.lastInspectionAt)}</span>
      </button>
      <button type="button" class="readiness-cell" onclick={() => onNavigate('runtime')}>
        <span class="readiness-label">PHP CLI Runtime</span>
        <span class="readiness-value mono" style="font-size: 16px;">{overview.phpCliVersion}</span>
        <span class="readiness-note">Web SAPI: {overview.webSapiStatus} · Vendors: Preflight</span>
      </button>
      <button type="button" class="readiness-cell" onclick={() => onNavigate('billing')}>
        <span class="readiness-label">Entitlement &amp; Policy</span>
        <span class="readiness-value" style="font-size: 16px;">
          <StatusBadge status={overview.licenseStatus} />
        </span>
        <span class="readiness-note">{overview.offlineMode ? 'Strict Offline Mode' : 'Ed25519 public-key verified'}</span>
      </button>
    </section>

    <!-- Actionable Warnings Feed -->
    <section aria-labelledby="overview-warnings-heading">
      <div class="section-header">
        <h2 id="overview-warnings-heading" class="section-title">Actionable Compatibility &amp; Security Notices</h2>
        <span class="text-caption text-muted tabular">{overview.warnings.length} active</span>
      </div>
      {#if overview.warnings.length === 0}
        <p class="text-caption text-muted" style="margin: 0;">No active warnings.</p>
      {:else}
        <div style="display: flex; flex-direction: column; gap: 10px;">
          {#each overview.warnings as warning (warning.id)}
            <Banner
              variant={warning.severity}
              title={warning.title}
              message={warning.detail}
              actionLabel={warning.actionLabel}
              onAction={warning.targetView ? () => onNavigate(warning.targetView!) : undefined}
            />
          {/each}
        </div>
      {/if}
    </section>

    {#if overview.recentProjects.length === 0}
      <section class="empty-state" aria-label="First run onboarding">
        <h2 class="section-title">Complete your first safe workspace check</h2>
        <ol class="check-list" style="text-align: left; max-width: 520px;">
          <li>1. Register a local project directory (strictly read-only; source trees are never modified).</li>
          <li>2. Inspect your local PHP CLI executable without conflating CLI with Web/FPM SAPI.</li>
          <li>3. Run a bounded dry-run inspection to produce a SHA-256 verified report in an isolated output folder.</li>
        </ol>
        <button
          type="button"
          class="btn btn-primary"
          onclick={() => onNavigate('projects', { openAddProject: true })}
        >
          Add First Project
        </button>
      </section>
    {:else}
      <!-- Recent Projects Table -->
      <section aria-labelledby="recent-projects-heading">
        <div class="section-header">
          <h2 id="recent-projects-heading" class="section-title">Recent Projects</h2>
          <button type="button" class="btn btn-ghost btn-sm" onclick={() => onNavigate('projects')}>
            View all projects
          </button>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Project</th>
                <th>Stack</th>
                <th>Source Path (Read-Only)</th>
                <th>Last Scan SHA-256</th>
                <th>Latest Status</th>
              </tr>
            </thead>
            <tbody>
              {#each overview.recentProjects as proj (proj.id)}
                <tr>
                  <td>
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      style="padding: 0; height: auto; color: var(--text-primary); font-weight: 600;"
                      onclick={() => onNavigate('inspect', { projectId: proj.id })}
                    >
                      {proj.name}
                    </button>
                  </td>
                  <td><span class="scope-chip">{proj.stack}</span></td>
                  <td class="mono text-secondary" title={proj.rootPath}>{middleTruncate(proj.rootPath, 44)}</td>
                  <td class="mono tabular text-muted">{proj.lastScanDigest ?? '—'}</td>
                  <td><StatusBadge status={proj.lastScanStatus} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}

    <!-- Recent Jobs -->
    <section aria-labelledby="recent-jobs-heading">
      <div class="section-header">
        <h2 id="recent-jobs-heading" class="section-title">Active &amp; Recent Jobs</h2>
        <button type="button" class="btn btn-ghost btn-sm" onclick={() => onNavigate('inspect')}>
          Open Inspection &amp; Dry-Run
        </button>
      </div>
      {#if overview.recentJobs.length === 0}
        <div class="panel">
          <p class="text-secondary" style="margin: 0;">No inspection jobs recorded yet.</p>
        </div>
      {:else}
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Job ID</th>
                <th>Project</th>
                <th>Stage</th>
                <th>Elapsed</th>
                <th>Started (UTC)</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {#each overview.recentJobs as job (job.id)}
                <tr>
                  <td class="mono">{job.id}</td>
                  <td>{job.projectName}</td>
                  <td><StatusBadge status={job.state} /></td>
                  <td class="mono tabular">{job.elapsedSeconds}s</td>
                  <td class="mono tabular text-secondary">{formatUtcTimestamp(job.startedAt)}</td>
                  <td>
                    {#if job.cancellable}
                      <button
                        type="button"
                        class="btn btn-danger btn-sm"
                        disabled={cancellingJobId === job.id}
                        onclick={() => handleCancelJob(job.id)}
                      >
                        Cancel
                      </button>
                    {:else}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        onclick={() => onNavigate('inspect', { projectId: job.projectId })}
                      >
                        Inspect
                      </button>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
</div>
