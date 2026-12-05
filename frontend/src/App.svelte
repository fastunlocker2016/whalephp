<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { createDesktopClient, type WallphpClient } from './lib/api';
  import type { RuntimeMode, ViewId } from './lib/types';
  import {
    applyDensity,
    applyMotion,
    applyTheme,
    loadDensityPreference,
    loadMotionPreference,
    loadRailCollapsed,
    loadThemePreference,
    saveRailCollapsed,
    type DensityPreference,
    type MotionPreference,
    type ResolvedTheme,
    type ThemePreference
  } from './lib/theme';
  import Icon, { type IconName } from './components/Icon.svelte';
  import OverviewView from './views/OverviewView.svelte';
  import ProjectsView from './views/ProjectsView.svelte';
  import InspectionView from './views/InspectionView.svelte';
  import CodeStudioView from './views/CodeStudioView.svelte';
  import ProtectionStudioView from './views/ProtectionStudioView.svelte';
  import AIPolicyView from './views/AIPolicyView.svelte';
  import SkillsPluginsView from './views/SkillsPluginsView.svelte';
  import RuntimeEnginesView from './views/RuntimeEnginesView.svelte';
  import BillingLicensingView from './views/BillingLicensingView.svelte';
  import PrivacySettingsView from './views/PrivacySettingsView.svelte';

  interface Props {
    client?: WallphpClient;
    initialView?: ViewId;
  }

  let { client, initialView = 'overview' }: Props = $props();

  // Initialize once on component setup; caller may inject a test client.
  const activeClient: WallphpClient = (() => client ?? createDesktopClient())();

  interface NavItem {
    id: ViewId;
    label: string;
    shortLabel: string;
    group: 'Core' | 'Governance' | 'Platform' | 'System';
    icon: IconName;
    shortcut: string;
  }

  const NAV_ITEMS: NavItem[] = [
    { id: 'overview', label: 'Overview', shortLabel: 'Overview', group: 'Core', icon: 'overview', shortcut: '1' },
    { id: 'projects', label: 'Projects', shortLabel: 'Projects', group: 'Core', icon: 'folder', shortcut: '2' },
    { id: 'inspect', label: 'Inspection & Dry-Run', shortLabel: 'Inspection', group: 'Core', icon: 'scan', shortcut: '3' },
    { id: 'code-studio', label: 'Code Studio', shortLabel: 'Code Studio', group: 'Core', icon: 'code', shortcut: '4' },
    { id: 'protection', label: 'Protection Studio', shortLabel: 'Protection Studio', group: 'Core', icon: 'lock', shortcut: '5' },
    { id: 'ai-policy', label: 'AI Policy & Anti-Nulling', shortLabel: 'AI Policy', group: 'Governance', icon: 'policy', shortcut: '6' },
    { id: 'skills', label: 'Skills & Plugins', shortLabel: 'Skills & Plugins', group: 'Governance', icon: 'plugins', shortcut: '7' },
    { id: 'runtime', label: 'Runtime & Engines', shortLabel: 'Runtime & Engines', group: 'Platform', icon: 'cpu', shortcut: '8' },
    { id: 'billing', label: 'Billing & Licensing', shortLabel: 'Billing & License', group: 'Platform', icon: 'billing', shortcut: '9' },
    { id: 'settings', label: 'Privacy & Settings', shortLabel: 'Privacy & Settings', group: 'System', icon: 'settings', shortcut: '0' }
  ];

  const NAV_GROUPS: Array<NavItem['group']> = ['Core', 'Governance', 'Platform', 'System'];

  let currentView = $state<ViewId>((() => initialView)());
  let runtimeMode = $state<RuntimeMode>(activeClient.mode);
  let runtimeModeLabel = $state<string>(activeClient.modeLabel);
  let projectsOpenAdd = $state(false);
  let inspectProjectId = $state<string | null>(null);
  let offlineMode = $state(false);

  let themePref = $state<ThemePreference>(loadThemePreference());
  let resolvedTheme = $state<ResolvedTheme>(applyTheme(loadThemePreference()));
  let densityPref = $state<DensityPreference>(loadDensityPreference());
  let motionPref = $state<MotionPreference>(loadMotionPreference());
  let railCollapsed = $state<boolean>(loadRailCollapsed());

  let toastMessage = $state<string | null>(null);
  let toastTimer: ReturnType<typeof setTimeout> | null = null;

  function showToast(message: string) {
    toastMessage = message;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastMessage = null;
      toastTimer = null;
    }, 3500);
  }

  function handleNavigate(view: ViewId, options?: { openAddProject?: boolean; projectId?: string }) {
    currentView = view;
    projectsOpenAdd = Boolean(options?.openAddProject);
    if (options?.projectId) {
      inspectProjectId = options.projectId;
    }
  }

  function handleThemeChange(next: ThemePreference) {
    themePref = next;
    resolvedTheme = applyTheme(next);
  }

  function toggleQuickTheme() {
    const next: ThemePreference = resolvedTheme === 'dark' ? 'light' : 'dark';
    handleThemeChange(next);
    showToast(`Switched to ${next === 'dark' ? 'Dark Neutral' : 'Crisp Daylight'} theme`);
  }

  function handleDensityChange(next: DensityPreference) {
    densityPref = next;
    applyDensity(next);
  }

  function handleMotionChange(next: MotionPreference) {
    motionPref = next;
    applyMotion(next);
  }

  function toggleRail() {
    railCollapsed = !railCollapsed;
    saveRailCollapsed(railCollapsed);
  }

  function handleGlobalKeydown(event: KeyboardEvent) {
    if (event.altKey && !event.ctrlKey && !event.metaKey && /^[0-9]$/.test(event.key)) {
      const idx = event.key === '0' ? 9 : Number(event.key) - 1;
      if (idx >= 0 && idx < NAV_ITEMS.length) {
        event.preventDefault();
        handleNavigate(NAV_ITEMS[idx].id);
        return;
      }
    }

    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'b') {
      event.preventDefault();
      toggleRail();
      return;
    }

    if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey) {
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') {
        const searchEl = document.getElementById('view-search-input');
        if (searchEl instanceof HTMLInputElement) {
          event.preventDefault();
          searchEl.focus();
        }
      }
    }
  }

  onMount(() => {
    resolvedTheme = applyTheme(themePref);
    applyDensity(densityPref);
    applyMotion(motionPref);
    const unsubMode = activeClient.onModeChange?.((nextMode, nextLabel) => {
      runtimeMode = nextMode;
      runtimeModeLabel = nextLabel;
    });
    window.addEventListener('keydown', handleGlobalKeydown);
    return () => {
      unsubMode?.();
      window.removeEventListener('keydown', handleGlobalKeydown);
    };
  });

  onDestroy(() => {
    if (toastTimer) clearTimeout(toastTimer);
    activeClient.dispose();
  });
</script>

<a href="#main-content" class="skip-link">Skip to main content</a>

<div class="app-shell">
  <!-- Top Status Bar (44px) -->
  <header class="topbar">
    <div class="topbar-left">
      <button
        type="button"
        class="btn btn-ghost btn-sm"
        aria-label={railCollapsed ? 'Expand navigation rail' : 'Collapse navigation rail'}
        aria-pressed={railCollapsed}
        title="Toggle navigation rail (Ctrl+B)"
        onclick={toggleRail}
      >
        <Icon name="panel-left" size={15} />
      </button>

      <div class="brand-mark">
        <span class="brand-glyph">
          <Icon name="shield" size={14} />
        </span>
        <span>WALLPHP</span>
      </div>

      <span class="topbar-divider" aria-hidden="true"></span>

      <span class="topbar-meta topbar-meta-hide-sm">
        Workspace: <strong style="color: var(--text-primary); font-weight: 600;">default</strong>
      </span>

      {#if offlineMode}
        <span class="topbar-chip warning" aria-label="Offline mode active">
          <Icon name="wifi-off" size={12} />
          <span>Offline</span>
        </span>
      {:else}
        <span class="topbar-chip info">
          <Icon name="lock" size={12} />
          <span>Local-Only</span>
        </span>
      {/if}
    </div>

    <div class="topbar-right">
      <span
        class={`topbar-chip ${runtimeMode === 'wails' || runtimeMode === 'live-rpc' ? 'success' : 'warning'}`}
        title={runtimeMode === 'wails'
          ? 'Connected to Wails Go DesktopApp runtime'
          : runtimeMode === 'live-rpc'
            ? 'Connected to local WALLPHP Go core over loopback HTTP RPC (/api/rpc)'
            : 'Running standalone outside Wails using deterministic local fixtures'}
      >
        <span>{runtimeModeLabel}</span>
      </span>

      <button
        type="button"
        class="btn btn-secondary btn-sm"
        aria-label={`Switch to ${resolvedTheme === 'dark' ? 'Crisp Daylight light' : 'Dark Neutral dark'} theme`}
        onclick={toggleQuickTheme}
      >
        <Icon name={resolvedTheme === 'dark' ? 'sun' : 'moon'} size={13} />
        <span>{resolvedTheme === 'dark' ? 'Light' : 'Dark'}</span>
      </button>
    </div>
  </header>

  <!-- Shell Body: Navigation Rail + Main Workspace -->
  <div class={`shell-body${railCollapsed ? ' rail-collapsed' : ''}`}>
    <nav class="nav-rail" aria-label="Primary navigation">
      <div>
        {#each NAV_GROUPS as group}
          <div class="nav-group">
            <div class="nav-group-label">{group}</div>
            <ul class="nav-list">
              {#each NAV_ITEMS.filter((item) => item.group === group) as item (item.id)}
                <li>
                  <button
                    type="button"
                    class="nav-item-btn"
                    aria-current={currentView === item.id ? 'page' : undefined}
                    aria-label={item.label}
                    title={`${item.label} (Alt+${item.shortcut})`}
                    onclick={() => handleNavigate(item.id)}
                  >
                    <span class="nav-item-main">
                      <span class="nav-item-icon">
                        <Icon name={item.icon} size={15} />
                      </span>
                      <span class="nav-item-label">{item.shortLabel}</span>
                    </span>
                    <span class="nav-item-shortcut" aria-hidden="true">Alt+{item.shortcut}</span>
                  </button>
                </li>
              {/each}
            </ul>
          </div>
        {/each}
      </div>

      <div class="nav-footer">
        <div class="nav-footer-text mono">v0.1.0-dev · SQLite Local</div>
        <div class="nav-footer-text">AI Egress: Blocked</div>
      </div>
    </nav>

    <main id="main-content" class="workspace-main" tabindex="-1">
      {#if currentView === 'overview'}
        <OverviewView bridge={activeClient.bridge} onNavigate={handleNavigate} onToast={showToast} />
      {:else if currentView === 'projects'}
        <ProjectsView
          bridge={activeClient.bridge}
          initialOpenAdd={projectsOpenAdd}
          onNavigate={handleNavigate}
          onToast={showToast}
        />
      {:else if currentView === 'inspect'}
        <InspectionView
          bridge={activeClient.bridge}
          initialProjectId={inspectProjectId}
          onToast={showToast}
        />
      {:else if currentView === 'code-studio'}
        <CodeStudioView bridge={activeClient.bridge} onToast={showToast} />
      {:else if currentView === 'protection'}
        <ProtectionStudioView bridge={activeClient.bridge} onToast={showToast} />
      {:else if currentView === 'ai-policy'}
        <AIPolicyView bridge={activeClient.bridge} onToast={showToast} />
      {:else if currentView === 'skills'}
        <SkillsPluginsView bridge={activeClient.bridge} onToast={showToast} />
      {:else if currentView === 'runtime'}
        <RuntimeEnginesView bridge={activeClient.bridge} onToast={showToast} />
      {:else if currentView === 'billing'}
        <BillingLicensingView
          bridge={activeClient.bridge}
          {offlineMode}
          onToast={showToast}
        />
      {:else if currentView === 'settings'}
        <PrivacySettingsView
          bridge={activeClient.bridge}
          {themePref}
          {densityPref}
          {motionPref}
          onThemeChange={handleThemeChange}
          onDensityChange={handleDensityChange}
          onMotionChange={handleMotionChange}
          onOfflineModeChange={(val) => (offlineMode = val)}
          onToast={showToast}
        />
      {/if}
    </main>
  </div>

  <!-- Bottom Status Strip -->
  <footer class="status-bar" aria-label="Workspace status bar">
    <div class="status-bar-group">
      <span class="mono">WALLPHP v0.1.0-dev</span>
      <span>·</span>
      <span>{runtimeModeLabel}</span>
    </div>
    <div class="status-bar-group">
      <span>Local-First · Zero-AI-Egress</span>
      <span class="topbar-meta-hide-sm">·</span>
      <span class="mono topbar-meta-hide-sm">Alt+1..0 views · Ctrl+B rail</span>
    </div>
  </footer>
</div>

{#if toastMessage}
  <div class="toast" role="status" aria-live="polite">
    <Icon name="info" size={14} />
    <span>{toastMessage}</span>
  </div>
{/if}
