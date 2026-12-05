<script lang="ts">
  import Icon from './Icon.svelte';
  import { copyToClipboard } from '../lib/format';

  interface Props {
    filename: string;
    subtitle?: string;
    sha256Prefix?: string;
    content: string;
  }

  let { filename, subtitle, sha256Prefix, content }: Props = $props();
  let copied = $state(false);

  async function handleCopy() {
    const ok = await copyToClipboard(content);
    if (ok) {
      copied = true;
      setTimeout(() => {
        copied = false;
      }, 2000);
    }
  }
</script>

<div class="code-panel">
  <div class="code-header">
    <div style="display: flex; align-items: center; gap: 10px; min-width: 0; flex-wrap: wrap;">
      <span class="mono" style="font-weight: 600; color: var(--text-primary);">{filename}</span>
      {#if subtitle}
        <span class="text-caption text-secondary">{subtitle}</span>
      {/if}
      {#if sha256Prefix}
        <span class="scope-chip tabular">sha256:{sha256Prefix}</span>
      {/if}
    </div>
    <button
      type="button"
      class="btn btn-secondary btn-sm"
      onclick={handleCopy}
      aria-label={`Copy ${filename} content`}
    >
      <Icon name="copy" size={13} />
      <span>{copied ? 'Copied' : 'Copy'}</span>
    </button>
  </div>
  <pre class="code-pre"><code>{content}</code></pre>
</div>
