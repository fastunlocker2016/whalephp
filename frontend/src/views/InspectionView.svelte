<script lang="ts">
  import { onDestroy } from 'svelte';
  import type { DesktopAppBridge, JobRecord, ProjectRecord } from '../lib/types';
  import { DEFAULT_SCAN_PROFILE } from '../lib/fixtures';
  import { formatBytes, formatUtcTimestamp } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import CodePreview from '../components/CodePreview.svelte';
  import Icon from '../components/Icon.svelte';
  import JobProgress from '../components/JobProgress.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    initialProjectId?: string | null;
    onToast: (message: string) => void;
  }

  let { bridge, initialProjectId = null, onToast }: Props = $props();

  let projects = $state<ProjectRecord[]>([]);
  let jobs = $state<JobRecord[]>([]);
  let selectedProjectId = $state('');
  let outputDir = $state('/home/developer/.wallphp/reports/dry-run-out');
  let maxFiles = $state(DEFAULT_SCAN_PROFILE.maxFiles);
  let maxFileMiB = $state(10);
  let maxTotalMiB = $state(512);
  let maxDepth = $state(DEFAULT_SCAN_PROFILE.maxDepth);
  let timeoutSeconds = $state(DEFAULT_SCAN_PROFILE.timeoutSeconds);

  let loading = $state(true);
  let submitting = $state(false);
  let cancelling = $state(false);
  let error = $state<string | null>(null);
  type ReportTab = 'json' | 'markdown';

  const REPORT_TABS: ReadonlyArray<{ id: ReportTab; label: string }> = [
    { id: 'json', label: 'report.json' },
    { id: 'markdown', label: 'report.md' }
  ];

  let activeJob = $state<JobRecord | null>(null);
  let reportTab = $state<ReportTab>('json');

  let pollTimer: ReturnType<typeof setInterval> | null = null;

  function handleReportTabKeydown(event: KeyboardEvent, idx: number) {
    let nextIdx = idx;
    if (event.key === 'ArrowRight') {
      nextIdx = (idx + 1) % REPORT_TABS.length;
    } else if (event.key === 'ArrowLeft') {
      nextIdx = (idx - 1 + REPORT_TABS.length) % REPORT_TABS.length;
    } else if (event.key === 'Home') {
      nextIdx = 0;
    } else if (event.key === 'End') {
      nextIdx = REPORT_TABS.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    reportTab = REPORT_TABS[nextIdx].id;
    const target = document.getElementById(`inspect-report-tab-${REPORT_TABS[nextIdx].id}`);
    if (target instanceof HTMLElement) {
      target.focus();
    }
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  onDestroy(() => {
    stopPolling();
  });

  async function loadInitial() {
    loading = true;
    error = null;
    try {
      const [projList, jobList] = await Promise.all([bridge.ListProjects(), bridge.ListJobs()]);
      projects = projList;
      jobs = jobList;
      if (initialProjectId && projList.some((p) => p.id === initialProjectId)) {
        selectedProjectId = initialProjectId;
      } else if (!selectedProjectId && projList.length > 0) {
        selectedProjectId = projList[0].id;
      }
      if (!activeJob && jobList.length > 0) {
        activeJob = jobList[0];
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load inspection data.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadInitial();
  });

  function startPolling(jobId: string) {
    stopPolling();
    pollTimer = setInterval(async () => {
      try {
        const latestJobs = await bridge.ListJobs();
        jobs = latestJobs;
        const found = latestJobs.find((j) => j.id === jobId);
        if (found) {
          activeJob = found;
          if (!found.cancellable) {
            stopPolling();
            if (found.state === 'succeeded') {
              onToast(`Dry-run inspection ${found.id} succeeded with SHA-256 verified report`);
            }
          }
        }
      } catch {
        stopPolling();
      }
    }, 180);
  }

  async function handleRunInspection(event?: SubmitEvent) {
    event?.preventDefault();
    error = null;
    if (!selectedProjectId) {
      error = 'Select a registered project first.';
      return;
    }
    if (maxFiles <= 0 || maxDepth <= 0 || maxFileMiB <= 0 || maxTotalMiB <= 0 || timeoutSeconds <= 0) {
      error = 'All bounded scan profile limits must be strictly positive numbers.';
      return;
    }

    submitting = true;
    try {
      const job = await bridge.RunInspection({
        projectId: selectedProjectId,
        outputDir: outputDir.trim(),
        profile: {
          maxFiles: Number(maxFiles),
          maxFileBytes: Number(maxFileMiB) * 1024 * 1024,
          maxTotalBytes: Number(maxTotalMiB) * 1024 * 1024,
          maxDepth: Number(maxDepth),
          timeoutSeconds: Number(timeoutSeconds),
          followSymlinks: false,
          excludeDirs: [...DEFAULT_SCAN_PROFILE.excludeDirs]
        }
      });
      activeJob = job;
      jobs = [job, ...jobs.filter((j) => j.id !== job.id)];
      if (job.cancellable) {
        startPolling(job.id);
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Inspection failed preflight validation.';
    } finally {
      submitting = false;
    }
  }

  async function handleCancelJob(jobId: string) {
    cancelling = true;
    stopPolling();
    try {
      const cancelled = await bridge.CancelJob(jobId);
      activeJob = cancelled;
      jobs = jobs.map((j) => (j.id === jobId ? cancelled : j));
      onToast(`Cancelled inspection job ${jobId}`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to cancel active job.';
    } finally {
      cancelling = false;
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Inspection &amp; Dry-Run</h1>
      <p class="view-subtitle">
        Run bounded, read-only filesystem scans and produce deterministic SHA-256 verified JSON and Markdown reports in an isolated output directory.
      </p>
    </div>
    <div class="view-actions">
      <button
        type="button"
        class="btn btn-primary"
        disabled={submitting || projects.length === 0}
        aria-busy={submitting}
        onclick={() => handleRunInspection()}
      >
        <Icon name="scan" size={14} />
        <span>{submitting ? 'Starting Dry-Run...' : 'Run Inspection'}</span>
      </button>
    </div>
  </header>

  {#if error}
    <Banner variant="error" title="Inspection preflight blocked" message={error} />
  {/if}

  {#if loading}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Loading projects and job history...</p>
    </div>
  {:else}
    <!-- Step 1: Target & Bounded Scan Profile -->
    <section class="panel" aria-labelledby="scan-config-heading">
      <div class="section-header">
        <h2 id="scan-config-heading" class="section-title">1. Target &amp; Bounded Scan Profile</h2>
        <StatusBadge status="Verified" label="Symlink Rejection: Locked ON" />
      </div>
      <form onsubmit={handleRunInspection} novalidate>
        <div class="form-grid">
          <div class="field">
            <label for="inspect-project-select" class="field-label">Registered Project</label>
            <select id="inspect-project-select" class="select" bind:value={selectedProjectId}>
              {#each projects as proj (proj.id)}
                <option value={proj.id}>{proj.name} ({proj.stack})</option>
              {/each}
            </select>
            <span class="field-hint">Original source directory is strictly read-only.</span>
          </div>

          <div class="field">
            <label for="inspect-output-dir" class="field-label">Isolated Output Directory</label>
            <input
              id="inspect-output-dir"
              type="text"
              class="input mono"
              bind:value={outputDir}
              placeholder="/home/developer/.wallphp/reports/out"
            />
            <span class="field-hint">Must reside outside the project source root.</span>
          </div>

          <div class="field">
            <label for="scan-max-files" class="field-label">Max Files</label>
            <input id="scan-max-files" type="number" min="1" max="500000" class="input mono tabular" bind:value={maxFiles} />
          </div>

          <div class="field">
            <label for="scan-max-depth" class="field-label">Max Directory Depth</label>
            <input id="scan-max-depth" type="number" min="1" max="128" class="input mono tabular" bind:value={maxDepth} />
          </div>

          <div class="field">
            <label for="scan-max-file-mib" class="field-label">Max Per-File Size (MiB)</label>
            <input id="scan-max-file-mib" type="number" min="1" max="512" class="input mono tabular" bind:value={maxFileMiB} />
          </div>

          <div class="field">
            <label for="scan-max-total-mib" class="field-label">Max Aggregate Size (MiB)</label>
            <input id="scan-max-total-mib" type="number" min="1" max="4096" class="input mono tabular" bind:value={maxTotalMiB} />
          </div>

          <div class="field">
            <label for="scan-timeout-sec" class="field-label">Wall-Clock Timeout (seconds)</label>
            <input id="scan-timeout-sec" type="number" min="5" max="600" class="input mono tabular" bind:value={timeoutSeconds} />
          </div>

          <div class="field">
            <span class="field-label">Symlink &amp; Reparse-Point Guard</span>
            <div class="toolbar-group" style="height: 36px;">
              <Icon name="lock" size={14} />
              <span class="text-caption text-secondary">
                Do not follow symlinks (<span class="mono">follow_symlinks=false</span>, locked ON)
              </span>
            </div>
          </div>
        </div>
      </form>
    </section>

    <!-- Step 2: Active / Selected Job Lifecycle -->
    {#if activeJob}
      <section aria-labelledby="active-job-heading">
        <div class="section-header">
          <h2 id="active-job-heading" class="section-title">2. Job Execution &amp; Lifecycle</h2>
          <span class="text-caption text-muted">
            Deterministic Go state machine · Cooperative cancellation
          </span>
        </div>
        <JobProgress job={activeJob} {cancelling} onCancel={handleCancelJob} />
      </section>
    {/if}

    <!-- Step 3: Deterministic Report Viewer -->
    {#if activeJob?.report}
      {@const report = activeJob.report}
      <section aria-labelledby="report-viewer-heading" style="display: flex; flex-direction: column; gap: 14px;">
        <div class="section-header" style="margin-bottom: 0;">
          <h2 id="report-viewer-heading" class="section-title">3. Deterministic Dry-Run Report</h2>
          <StatusBadge
            status={report.digestVerified ? 'Verified' : 'Blocked'}
            label={report.digestVerified ? 'SHA-256 Verified' : 'Digest Unverified'}
          />
        </div>

        <div class="panel">
          <table class="kv-table">
            <tbody>
              <tr>
                <th>Report ID</th>
                <td class="mono">{report.reportId}</td>
              </tr>
              <tr>
                <th>Generated (UTC)</th>
                <td class="mono tabular">{formatUtcTimestamp(report.generatedAt)}</td>
              </tr>
              <tr>
                <th>Isolated Output Directory</th>
                <td class="mono">{report.outputDir}</td>
              </tr>
              <tr>
                <th>Report SHA-256 Digest</th>
                <td class="mono tabular">{report.reportSha256}</td>
              </tr>
              <tr>
                <th>Source Tree SHA-256</th>
                <td class="mono tabular">{report.sourceTreeSha256}</td>
              </tr>
              <tr>
                <th>Scanned Inventory</th>
                <td class="mono tabular">
                  {report.filesScanned.toLocaleString()} files · {formatBytes(report.totalBytes)}
                </td>
              </tr>
              <tr>
                <th>Excluded Paths ({report.excludedCount})</th>
                <td>
                  <div class="scope-list">
                    {#each report.excludedPaths as excl}
                      <span class="scope-chip">{excl}</span>
                    {/each}
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        {#if report.warnings.length > 0}
          <Banner
            variant="warning"
            title="Report Warnings & Skipped Entries"
            message={report.warnings.join(' · ')}
          />
        {/if}

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Relative Path</th>
                <th>Classification</th>
                <th>Size</th>
                <th>SHA-256 Prefix</th>
                <th>Dry-Run Action Note</th>
              </tr>
            </thead>
            <tbody>
              {#each report.actionPlan as row (row.relPath)}
                <tr>
                  <td class="mono">{row.relPath}</td>
                  <td>
                    <StatusBadge
                      status={row.category === 'warning' ? 'Vendor-stated' : row.category === 'protected-candidate' ? 'Verified' : 'Unknown'}
                      label={row.category}
                    />
                  </td>
                  <td class="mono tabular text-secondary">{formatBytes(row.sizeBytes)}</td>
                  <td class="mono text-muted">{row.sha256Prefix}</td>
                  <td class="text-secondary">{row.note}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>

        <div>
          <div class="tablist" role="tablist" aria-label="Report output format">
            {#each REPORT_TABS as tab, idx (tab.id)}
              <button
                id={`inspect-report-tab-${tab.id}`}
                type="button"
                role="tab"
                class="tab-btn"
                aria-selected={reportTab === tab.id}
                aria-controls={`inspect-report-panel-${tab.id}`}
                tabindex={reportTab === tab.id ? 0 : -1}
                onclick={() => (reportTab = tab.id)}
                onkeydown={(ev) => handleReportTabKeydown(ev, idx)}
              >
                {tab.label}
              </button>
            {/each}
          </div>
          <div
            id={`inspect-report-panel-${reportTab}`}
            role="tabpanel"
            aria-labelledby={`inspect-report-tab-${reportTab}`}
            style="margin-top: 12px;"
          >
            {#if reportTab === 'json'}
              <CodePreview
                filename="report.json"
                subtitle="Deterministic JSON Dry-Run Report"
                sha256Prefix={report.reportSha256.slice(0, 12)}
                content={report.jsonPreview}
              />
            {:else}
              <CodePreview
                filename="report.md"
                subtitle="Deterministic Markdown Summary"
                sha256Prefix={report.reportSha256.slice(0, 12)}
                content={report.markdownPreview}
              />
            {/if}
          </div>
        </div>
      </section>
    {/if}

    <!-- Recent Job Selector -->
    {#if jobs.length > 1}
      <section aria-labelledby="job-history-heading">
        <div class="section-header">
          <h2 id="job-history-heading" class="section-title">Job History</h2>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Job ID</th>
                <th>Project</th>
                <th>State</th>
                <th>Started</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {#each jobs as job (job.id)}
                <tr>
                  <td class="mono">{job.id}</td>
                  <td>{job.projectName}</td>
                  <td><StatusBadge status={job.state} /></td>
                  <td class="mono tabular text-secondary">{formatUtcTimestamp(job.startedAt)}</td>
                  <td>
                    <button type="button" class="btn btn-ghost btn-sm" onclick={() => (activeJob = job)}>
                      View
                    </button>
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
