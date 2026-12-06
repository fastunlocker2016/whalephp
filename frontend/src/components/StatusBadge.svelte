<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';

  interface Props {
    status: string;
    label?: string;
  }

  let { status, label }: Props = $props();

  const meta = $derived.by((): { tone: string; icon: IconName; dashed: boolean } => {
    switch (status) {
      case 'Verified':
      case 'succeeded':
      case 'Active':
      case 'Built-in':
      case 'Ed25519 Verified':
      case 'PASS':
      case 'Ready':
      case 'protected':
      case 'Deployment-validated':
      case 'Security-reviewed':
      case 'Tested':
      case 'Present':
      case 'Included':
        return { tone: 'badge-success', icon: 'check', dashed: false };
      case 'Vendor-stated':
      case 'Offline Grace':
      case 'cancelled':
      case 'Detected — Unverified':
      case 'runtime_dependency':
      case 'warning':
        return { tone: 'badge-warning', icon: 'warning', dashed: false };
      case 'Blocked':
      case 'failed':
      case 'FAIL':
      case 'Revoked':
      case 'Deprecated':
      case 'Unverified — Blocked':
      case 'TAMPERED / UNSIGNED — BLOCKED':
      case 'error':
      case 'Missing':
        return { tone: 'badge-error', icon: 'error', dashed: false };
      case 'running':
      case 'preflight':
      case 'queued':
      case 'intentionally_readable':
      case 'generated':
      case 'Buildable':
      case 'Scaffolded':
      case 'info':
        return { tone: 'badge-info', icon: 'info', dashed: false };
      case 'Unsupported':
        return { tone: 'badge-neutral', icon: 'slash', dashed: true };
      case 'Planned':
        return { tone: 'badge-neutral', icon: 'calendar', dashed: false };
      case 'excluded':
      case 'Omitted':
      case 'Skipped':
        return { tone: 'badge-neutral', icon: 'slash', dashed: false };
      case 'Unknown':
      case 'Not Detected':
      default:
        return { tone: 'badge-neutral', icon: 'unknown', dashed: false };
    }
  });

  const displayText = $derived(label ?? status);
</script>

<span class={`badge ${meta.tone}${meta.dashed ? ' badge-dashed' : ''}`}>
  <Icon name={meta.icon} size={12} />
  <span>{displayText}</span>
</span>
