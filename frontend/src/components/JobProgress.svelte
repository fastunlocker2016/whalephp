<script lang="ts">
  import type { JobRecord, JobState } from '../lib/types';
  import { formatDuration } from '../lib/format';
  import StatusBadge from './StatusBadge.svelte';

  interface Props {
    job: JobRecord;
    cancelling?: boolean;
    onCancel?: (jobId: string) => void;
  }

  let { job, cancelling = false, onCancel }: Props = $props();

  const stages: JobState[] = ['queued', 'preflight', 'running'];
  const stageOrder: Record<JobState, number> = {
    queued: 0,
    preflight: 1,
    running: 2,
    succeeded: 3,
    failed: 3,
    cancelled: 3
  };

  function stageClass(stage: JobState): string {
    const current = stageOrder[job.state];
    const idx = stageOrder[stage];
    if (job.state === stage) return 'stage-pill active';
    if (current > idx) return 'stage-pill done';
    return 'stage-pill';
  }

  const terminalLabel = $derived.by(() => {
    if (job.state === 'succeeded') return 'succeeded';
    if (job.state === 'failed') return 'failed';
    if (job.state === 'cancelled') return 'cancelled';
    return 'complete';
  });

  const terminalClass = $derived.by(() => {
    if (job.state === 'succeeded') return 'stage-pill done';
    if (job.state === 'failed') return 'stage-pill failed';
    if (job.state === 'cancelled') return 'stage-pill cancelled';
    return 'stage-pill';
  });
</script>

<div class="panel" aria-live="polite">
  <div class="toolbar" style="margin-bottom: 12px;">
    <div class="toolbar-group">
      <StatusBadge status={job.state} />
      <span class="mono" style="font-weight: 600;">{job.id}</span>
      <span class="text-secondary">{job.projectName}</span>
    </div>
    <div class="toolbar-group">
      <span class="mono tabular text-secondary">Elapsed: {formatDuration(job.elapsedSeconds)}</span>
      <span class="mono tabular text-secondary">Files: {job.filesProcessed.toLocaleString()}</span>
      {#if job.cancellable && onCancel}
        <button
          type="button"
          class="btn btn-danger btn-sm"
          disabled={cancelling}
          onclick={() => onCancel(job.id)}
        >
          {cancelling ? 'Cancelling...' : 'Cancel Job'}
        </button>
      {/if}
    </div>
  </div>

  <div class="job-stages" aria-label="Job lifecycle stages">
    {#each stages as st}
      <span class={stageClass(st)}>{st}</span>
    {/each}
    <span class={terminalClass}>{terminalLabel}</span>
  </div>

  {#if job.events.length > 0}
    <ul class="check-list" style="margin-top: 12px;">
      {#each job.events as ev}
        <li>
          <span class="mono tabular text-muted" style="flex-shrink: 0;">{ev.stage}</span>
          <span>{ev.message}</span>
        </li>
      {/each}
    </ul>
  {/if}
</div>
