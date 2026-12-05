<script lang="ts">
  import type { DesktopAppBridge, PluginItem, PluginsAndSkillsResponse } from '../lib/types';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onToast: (message: string) => void;
  }

  let { bridge, onToast }: Props = $props();

  let data = $state<PluginsAndSkillsResponse | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let activeTab = $state<'plugins' | 'agent-skills' | 'wasm'>('plugins');
  let searchQuery = $state('');
  let togglingId = $state<string | null>(null);

  async function loadInventory() {
    loading = true;
    error = null;
    try {
      data = await bridge.ListPluginsAndSkills();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load plugins and skills.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadInventory();
  });

  async function handleToggle(item: PluginItem) {
    if (!item.canToggle) return;
    togglingId = item.id;
    error = null;
    try {
      const updated = await bridge.TogglePlugin(item.id, !item.enabled);
      if (data) {
        data = {
          ...data,
          plugins: data.plugins.map((p) => (p.id === updated.id ? updated : p)),
          skillPacks: data.skillPacks.map((s) => (s.id === updated.id ? updated : s))
        };
      }
      onToast(`${updated.enabled ? 'Enabled' : 'Disabled'} ${updated.name}`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to toggle plugin.';
    } finally {
      togglingId = null;
    }
  }

  async function verifyAll() {
    await loadInventory();
    onToast('Verified Ed25519 trust states for built-in plugins and skill packs');
  }

  function matchesSearch(item: PluginItem): boolean {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      item.id.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q) ||
      item.capabilities.some((c) => c.toLowerCase().includes(q))
    );
  }

  const filteredPlugins = $derived((data?.plugins ?? []).filter(matchesSearch));
  const filteredSkillPacks = $derived((data?.skillPacks ?? []).filter(matchesSearch));
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Skills &amp; Plugins</h1>
      <p class="view-subtitle">
        Deny-by-default capability registry for built-in verified Go plugins, Ed25519-signed WALLPHP Skill Packs, and Workspace Agent Skills.
      </p>
    </div>
    <div class="view-actions">
      <button type="button" class="btn btn-primary" onclick={verifyAll}>
        <Icon name="shield" size={14} />
        <span>Verify All Skills</span>
      </button>
    </div>
  </header>

  {#if error}
    <Banner variant="error" title="Plugin authorization notice" message={error} />
  {/if}

  <div class="tablist" role="tablist" aria-label="Skill and plugin tiers">
    <button
      type="button"
      role="tab"
      class="tab-btn"
      aria-selected={activeTab === 'plugins'}
      onclick={() => (activeTab = 'plugins')}
    >
      Built-In Plugins &amp; Signed Skill Packs
    </button>
    <button
      type="button"
      role="tab"
      class="tab-btn"
      aria-selected={activeTab === 'agent-skills'}
      onclick={() => (activeTab = 'agent-skills')}
    >
      Workspace Agent Skills (.agents/skills/)
    </button>
    <button
      type="button"
      role="tab"
      class="tab-btn"
      aria-selected={activeTab === 'wasm'}
      onclick={() => (activeTab = 'wasm')}
    >
      Tier-2 Wasm Sandbox (Planned)
    </button>
  </div>

  {#if loading && !data}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Verifying local skill and plugin manifests...</p>
    </div>
  {:else if data}
    {#if activeTab === 'plugins'}
      <div class="toolbar">
        <label for="view-search-input" class="sr-only">Filter plugins and capabilities</label>
        <input
          id="view-search-input"
          type="search"
          class="input"
          style="max-width: 360px;"
          placeholder="Filter by plugin name, ID, or capability (e.g., fs:read)"
          bind:value={searchQuery}
        />
        <span class="text-caption text-muted">
          Fail-closed rule: unsigned or digest-mismatched packs cannot be enabled.
        </span>
      </div>

      <!-- Built-in Verified Plugins -->
      <section aria-labelledby="builtin-plugins-heading">
        <div class="section-header">
          <h2 id="builtin-plugins-heading" class="section-title">Built-In Verified Go Plugins (Tier 1)</h2>
          <span class="text-caption text-muted tabular">{filteredPlugins.length} plugin(s)</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Plugin</th>
                <th>Trust State</th>
                <th>Capability Scopes</th>
                <th>SHA-256</th>
                <th>Enabled</th>
              </tr>
            </thead>
            <tbody>
              {#each filteredPlugins as plugin (plugin.id)}
                <tr>
                  <td>
                    <div style="font-weight: 600;">{plugin.name}</div>
                    <div class="mono text-caption text-muted">{plugin.id} · v{plugin.version}</div>
                    <div class="text-caption text-secondary">{plugin.description}</div>
                  </td>
                  <td><StatusBadge status={plugin.trustLevel} /></td>
                  <td>
                    <div class="scope-list">
                      {#each plugin.capabilities as cap}
                        <span class="scope-chip">{cap}</span>
                      {/each}
                    </div>
                  </td>
                  <td class="mono text-muted">{plugin.sha256Prefix}</td>
                  <td>
                    <button
                      type="button"
                      role="switch"
                      class="switch-btn"
                      aria-checked={plugin.enabled}
                      aria-label={`Toggle ${plugin.name}`}
                      disabled={!plugin.canToggle || togglingId === plugin.id}
                      onclick={() => handleToggle(plugin)}
                    >
                      <span class="switch-thumb"></span>
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>

      <!-- WALLPHP Signed Declarative Skill Packs -->
      <section aria-labelledby="signed-packs-heading">
        <div class="section-header">
          <h2 id="signed-packs-heading" class="section-title">WALLPHP Signed Skill Packs</h2>
          <span class="text-caption text-muted tabular">{filteredSkillPacks.length} pack(s)</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Skill Pack</th>
                <th>Ed25519 Verification</th>
                <th>Capability Scopes</th>
                <th>Key ID / Digest</th>
                <th>Enabled</th>
              </tr>
            </thead>
            <tbody>
              {#each filteredSkillPacks as pack (pack.id)}
                <tr>
                  <td>
                    <div style="font-weight: 600;">{pack.name}</div>
                    <div class="mono text-caption text-muted">{pack.id} · v{pack.version}</div>
                    <div class="text-caption text-secondary">{pack.description}</div>
                  </td>
                  <td><StatusBadge status={pack.trustLevel} /></td>
                  <td>
                    <div class="scope-list">
                      {#each pack.capabilities as cap}
                        <span class="scope-chip">{cap}</span>
                      {/each}
                    </div>
                  </td>
                  <td class="mono text-caption text-muted">
                    <div>{pack.keyId}</div>
                    <div>{pack.sha256Prefix}</div>
                  </td>
                  <td>
                    <button
                      type="button"
                      role="switch"
                      class="switch-btn"
                      aria-checked={pack.enabled}
                      aria-label={`Toggle ${pack.name}`}
                      disabled={!pack.canToggle || togglingId === pack.id}
                      onclick={() => handleToggle(pack)}
                    >
                      <span class="switch-thumb"></span>
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {:else if activeTab === 'agent-skills'}
      <section aria-labelledby="agent-skills-heading">
        <div class="section-header">
          <h2 id="agent-skills-heading" class="section-title">Workspace Agent Skills (agentskills.io)</h2>
          <span class="text-caption text-muted">Read-only repository discovery</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Skill Name</th>
                <th>Path</th>
                <th>Description</th>
                <th>Lines</th>
                <th>Frontmatter</th>
              </tr>
            </thead>
            <tbody>
              {#each data.agentSkills as skill (skill.name)}
                <tr>
                  <td class="mono" style="font-weight: 600;">{skill.name}</td>
                  <td class="mono text-secondary">{skill.path}</td>
                  <td class="text-secondary">{skill.description}</td>
                  <td class="mono tabular">{skill.lineCount}</td>
                  <td>
                    <StatusBadge
                      status={skill.frontmatterValid ? 'Verified' : 'Blocked'}
                      label={skill.frontmatterValid ? 'Valid Frontmatter' : 'Invalid'}
                    />
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {:else}
      <section class="panel" aria-labelledby="wasm-sandbox-heading">
        <div class="section-header">
          <h2 id="wasm-sandbox-heading" class="section-title">Tier-2 WebAssembly Plugin Sandbox</h2>
          <StatusBadge status={data.wasmTierStatus} />
        </div>
        <p class="text-secondary" style="margin: 0 0 12px;">{data.wasmTierNote}</p>
        <ul class="check-list">
          <li>Zero-CGO pure-Go <span class="mono">wazero</span> execution with memory limits and explicit host capability functions.</li>
          <li>Native Go <span class="mono">.so</span> plugins are permanently rejected due to cross-platform ABI fragility and lack of sandboxing.</li>
          <li>Install controls remain disabled until Phase 3+ ADR approval and security audit completion.</li>
        </ul>
      </section>
    {/if}
  {/if}
</div>
