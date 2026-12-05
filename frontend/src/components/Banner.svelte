<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';

  interface Props {
    variant?: 'info' | 'warning' | 'error' | 'success';
    title?: string;
    message: string;
    actionLabel?: string;
    onAction?: () => void;
  }

  let { variant = 'info', title, message, actionLabel, onAction }: Props = $props();

  const iconName = $derived.by((): IconName => {
    if (variant === 'warning') return 'warning';
    if (variant === 'error') return 'error';
    if (variant === 'success') return 'check';
    return 'info';
  });
</script>

<div
  class={`banner banner-${variant}`}
  role={variant === 'error' ? 'alert' : 'status'}
>
  <div class="banner-content">
    <span class="banner-icon">
      <Icon name={iconName} size={16} />
    </span>
    <div>
      {#if title}
        <p class="banner-title">{title}</p>
      {/if}
      <p class="banner-body">{message}</p>
    </div>
  </div>
  {#if actionLabel && onAction}
    <button type="button" class="btn btn-secondary btn-sm" onclick={onAction}>
      {actionLabel}
    </button>
  {/if}
</div>
