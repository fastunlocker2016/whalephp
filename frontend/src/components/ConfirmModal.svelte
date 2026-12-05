<script lang="ts">
  import { onMount } from 'svelte';

  interface Props {
    open: boolean;
    title: string;
    description: string;
    detail?: string;
    confirmLabel: string;
    cancelLabel?: string;
    danger?: boolean;
    onConfirm: () => void;
    onCancel: () => void;
  }

  let {
    open,
    title,
    description,
    detail,
    confirmLabel,
    cancelLabel = 'Cancel',
    danger = true,
    onConfirm,
    onCancel
  }: Props = $props();

  let cancelBtn: HTMLButtonElement | undefined = $state();
  let previouslyFocused: HTMLElement | null = null;

  $effect(() => {
    if (open) {
      previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      queueMicrotask(() => {
        cancelBtn?.focus();
      });
    } else if (previouslyFocused) {
      previouslyFocused.focus();
      previouslyFocused = null;
    }
  });

  function handleKeydown(event: KeyboardEvent) {
    if (!open) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onCancel();
    }
  }

  onMount(() => {
    window.addEventListener('keydown', handleKeydown);
    return () => window.removeEventListener('keydown', handleKeydown);
  });
</script>

{#if open}
  <div class="modal-backdrop" role="presentation">
    <div
      class="modal-dialog"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="confirm-modal-title"
      aria-describedby="confirm-modal-desc"
    >
      <h2 id="confirm-modal-title" class="modal-title">{title}</h2>
      <div id="confirm-modal-desc">
        <p class="modal-body">{description}</p>
        {#if detail}
          <p class="mono text-caption text-muted" style="margin: 10px 0 0;">{detail}</p>
        {/if}
      </div>
      <div class="modal-actions">
        <button
          bind:this={cancelBtn}
          type="button"
          class="btn btn-secondary"
          onclick={onCancel}
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          class={danger ? 'btn btn-danger' : 'btn btn-primary'}
          onclick={onConfirm}
        >
          {confirmLabel}
        </button>
      </div>
    </div>
  </div>
{/if}
