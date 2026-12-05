<script lang="ts">
  import type { DesktopAppBridge, ProjectRecord, ProjectStack, ViewId } from '../lib/types';
  import { formatBytes, formatUtcTimestamp, middleTruncate } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import ConfirmModal from '../components/ConfirmModal.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    initialOpenAdd?: boolean;
    onNavigate: (view: ViewId, options?: { projectId?: string }) => void;
    onToast: (message: string) => void;
  }

  let { bridge, initialOpenAdd = false, onNavigate, onToast }: Props = $props();

  let projects = $state<ProjectRecord[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);

  let searchQuery = $state('');
  let stackFilter = $state<'All' | ProjectStack>('All');
  let sortBy = $state<'recent' | 'name' | 'files'>('recent');

  let showAddForm = $state(false);
  let newName = $state('');
  let newPath = $state('');
  let addError = $state<string | null>(null);
  let adding = $state(false);

  let renamingId = $state<string | null>(null);
  let renameDraft = $state('');
  let renameError = $state<string | null>(null);

  let pendingRemove = $state<ProjectRecord | null>(null);

  $effect(() => {
    if (initialOpenAdd) {
      showAddForm = true;
    }
  });

  async function loadProjects() {
    loading = true;
    error = null;
    try {
      projects = await bridge.ListProjects();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load projects.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadProjects();
  });

  const filteredProjects = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = projects.filter((p) => {
      if (stackFilter !== 'All' && p.stack !== stackFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.rootPath.toLowerCase().includes(q) ||
        p.stack.toLowerCase().includes(q)
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'name') return a.name.localeCompare(b.name);
      if (sortBy === 'files') return b.fileCount - a.fileCount;
      const aTime = a.lastScanAt ? Date.parse(a.lastScanAt) : 0;
      const bTime = b.lastScanAt ? Date.parse(b.lastScanAt) : 0;
      return bTime - aTime;
    });
  });

  async function handleAddSubmit(event: SubmitEvent) {
    event.preventDefault();
    addError = null;
    const trimmedName = newName.trim();
    const trimmedPath = newPath.trim();

    if (!trimmedName) {
      addError = 'Project name is required.';
      return;
    }
    if (!trimmedPath) {
      addError = 'Provide an absolute local directory path.';
      return;
    }
    if (trimmedPath.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(trimmedPath)) {
      addError = 'Unsafe path rejected: path traversal (..) and NUL bytes are not allowed.';
      return;
    }

    adding = true;
    try {
      const created = await bridge.AddProject({ name: trimmedName, rootPath: trimmedPath });
      projects = [created, ...projects];
      newName = '';
      newPath = '';
      showAddForm = false;
      onToast(`Registered read-only project "${created.name}"`);
    } catch (err) {
      addError = err instanceof Error ? err.message : 'Failed to register project.';
    } finally {
      adding = false;
    }
  }

  function startRename(proj: ProjectRecord) {
    renamingId = proj.id;
    renameDraft = proj.name;
    renameError = null;
  }

  async function commitRename(id: string) {
    renameError = null;
    try {
      const updated = await bridge.RenameProject(id, renameDraft);
      projects = projects.map((p) => (p.id === id ? updated : p));
      renamingId = null;
      onToast(`Renamed reference to "${updated.name}"`);
    } catch (err) {
      renameError = err instanceof Error ? err.message : 'Rename failed.';
    }
  }

  async function confirmRemove() {
    if (!pendingRemove) return;
    const target = pendingRemove;
    pendingRemove = null;
    try {
      await bridge.RemoveProject(target.id);
      projects = projects.filter((p) => p.id !== target.id);
      onToast(`Removed "${target.name}" from WALLPHP registry (source files untouched)`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to remove project reference.';
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Projects</h1>
      <p class="view-subtitle">
        Local read-only project references stored in SQLite. WALLPHP inspects composer.json statically and never modifies or deletes your source files.
      </p>
    </div>
    <div class="view-actions">
      <button
        type="button"
        class="btn btn-primary"
        onclick={() => {
          showAddForm = !showAddForm;
          addError = null;
        }}
      >
        <Icon name="plus" size={14} />
        <span>{showAddForm ? 'Close Add Form' : 'Add Project'}</span>
      </button>
    </div>
  </header>

  {#if error}
    <Banner variant="error" title="Registry error" message={error} actionLabel="Reload" onAction={loadProjects} />
  {/if}

  {#if showAddForm}
    <section class="panel" aria-labelledby="add-project-heading">
      <div class="section-header">
        <h2 id="add-project-heading" class="section-title">Register Local Project Directory (Read-Only)</h2>
        <StatusBadge status="Verified" label="Source Read-Only" />
      </div>
      <p class="text-secondary text-caption" style="margin: 0 0 12px;">
        WALLPHP only stores a metadata reference in its local SQLite database. Composer scripts and PHP files are never executed during registration.
      </p>
      <form onsubmit={handleAddSubmit} novalidate>
        <div class="form-grid">
          <div class="field">
            <label for="project-name-input" class="field-label">Project Name</label>
            <input
              id="project-name-input"
              type="text"
              class="input"
              bind:value={newName}
              placeholder="e.g., billing-laravel-portal"
              aria-invalid={addError ? 'true' : 'false'}
              aria-describedby={addError ? 'add-project-error' : 'project-name-hint'}
            />
            <span id="project-name-hint" class="field-hint">Display name inside WALLPHP workspace.</span>
          </div>
          <div class="field">
            <label for="project-path-input" class="field-label">Absolute Local Source Directory</label>
            <input
              id="project-path-input"
              type="text"
              class="input mono"
              bind:value={newPath}
              placeholder="/home/developer/projects/my-laravel-app"
              aria-invalid={addError ? 'true' : 'false'}
              aria-describedby={addError ? 'add-project-error' : 'project-path-hint'}
            />
            <span id="project-path-hint" class="field-hint">
              Source files remain read-only; path traversal (..) is rejected.
            </span>
          </div>
        </div>
        {#if addError}
          <p id="add-project-error" class="field-error" role="alert" style="margin: 10px 0 0;">{addError}</p>
        {/if}
        <div class="toolbar" style="margin-top: 14px; justify-content: flex-end;">
          <button type="button" class="btn btn-secondary" onclick={() => (showAddForm = false)}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={adding} aria-busy={adding}>
            {adding ? 'Registering...' : 'Register Read-Only Project'}
          </button>
        </div>
      </form>
    </section>
  {/if}

  <!-- Search / Filter / Sort Controls -->
  <section class="toolbar" aria-label="Filter and sort projects">
    <div class="toolbar-group" style="flex: 1; min-width: 240px;">
      <label for="view-search-input" class="sr-only">Search projects</label>
      <input
        id="view-search-input"
        type="search"
        class="input"
        style="max-width: 340px;"
        placeholder="Search projects by name, path, or stack (/)"
        bind:value={searchQuery}
      />
      <label for="stack-filter-select" class="sr-only">Filter by stack</label>
      <select id="stack-filter-select" class="select" style="width: auto;" bind:value={stackFilter}>
        <option value="All">All Stacks</option>
        <option value="Laravel">Laravel</option>
        <option value="PHP">PHP</option>
        <option value="Go">Go</option>
        <option value="Rust">Rust</option>
      </select>
    </div>
    <div class="toolbar-group">
      <label for="sort-projects-select" class="field-label text-caption text-secondary">Sort:</label>
      <select id="sort-projects-select" class="select" style="width: auto;" bind:value={sortBy}>
        <option value="recent">Recently Scanned</option>
        <option value="name">Name A–Z</option>
        <option value="files">File Count</option>
      </select>
    </div>
  </section>

  {#if renameError}
    <Banner variant="error" message={renameError} />
  {/if}

  {#if loading}
    <div class="panel" aria-busy="true">
      <p class="text-secondary" style="margin: 0;">Loading registered projects...</p>
    </div>
  {:else if filteredProjects.length === 0}
    <div class="empty-state">
      <h2 class="section-title">No matching projects</h2>
      <p class="text-secondary" style="margin: 0;">
        {projects.length === 0
          ? 'Register a local directory to inspect its PHP constraints and run non-destructive dry-runs.'
          : 'Adjust your search query or stack filter to see registered projects.'}
      </p>
      {#if projects.length === 0}
        <button type="button" class="btn btn-primary" onclick={() => (showAddForm = true)}>Add Project</button>
      {/if}
    </div>
  {:else}
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Project Name</th>
            <th>Stack &amp; PHP Constraint</th>
            <th>Source Path (Read-Only)</th>
            <th>Inventory</th>
            <th>Last Scan</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each filteredProjects as proj (proj.id)}
            <tr>
              <td>
                {#if renamingId === proj.id}
                  <div class="toolbar-group">
                    <label for={`rename-${proj.id}`} class="sr-only">New name for {proj.name}</label>
                    <input
                      id={`rename-${proj.id}`}
                      type="text"
                      class="input"
                      style="width: 170px; padding: 4px 8px;"
                      bind:value={renameDraft}
                    />
                    <button type="button" class="btn btn-primary btn-sm" onclick={() => commitRename(proj.id)}>
                      Save
                    </button>
                    <button type="button" class="btn btn-ghost btn-sm" onclick={() => (renamingId = null)}>
                      Cancel
                    </button>
                  </div>
                {:else}
                  <span style="font-weight: 600;">{proj.name}</span>
                {/if}
              </td>
              <td>
                <div class="toolbar-group">
                  <span class="scope-chip">{proj.stack}</span>
                  <span class="mono text-caption text-secondary">{proj.phpConstraint}</span>
                </div>
              </td>
              <td class="mono text-secondary" title={proj.rootPath}>{middleTruncate(proj.rootPath, 38)}</td>
              <td class="mono tabular text-secondary">
                {proj.fileCount.toLocaleString()} files · {formatBytes(proj.totalBytes)}
              </td>
              <td class="mono tabular text-secondary">{formatUtcTimestamp(proj.lastScanAt)}</td>
              <td><StatusBadge status={proj.lastScanStatus} /></td>
              <td>
                <div class="toolbar-group">
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    onclick={() => onNavigate('inspect', { projectId: proj.id })}
                  >
                    Inspect
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    aria-label={`Rename ${proj.name}`}
                    onclick={() => startRename(proj)}
                  >
                    <Icon name="edit" size={13} />
                    <span>Rename</span>
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    aria-label={`Remove reference ${proj.name}`}
                    onclick={() => (pendingRemove = proj)}
                  >
                    <Icon name="trash" size={13} />
                    <span>Remove</span>
                  </button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <ConfirmModal
    open={pendingRemove !== null}
    title={pendingRemove ? `Remove "${pendingRemove.name}" from registry?` : 'Remove project reference?'}
    description={pendingRemove
      ? `Removes "${pendingRemove.name}" from WALLPHP's local SQLite registry. Your source files on disk at ${pendingRemove.rootPath} will NEVER be deleted or modified.`
      : ''}
    detail={pendingRemove ? `Protected source path (untouched): ${pendingRemove.rootPath}` : undefined}
    confirmLabel="Remove Project Reference"
    danger={true}
    onConfirm={confirmRemove}
    onCancel={() => (pendingRemove = null)}
  />
</div>
