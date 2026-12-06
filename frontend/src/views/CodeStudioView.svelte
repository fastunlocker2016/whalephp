<script lang="ts">
  import type {
    CodeQualityLabel,
    CodeStudioLanguage,
    DesktopAppBridge,
    LaravelGenerateRequest,
    LaravelGenerateResponse,
    LaravelLayerProfile,
    LaravelPlanResponse,
    LaravelScaffoldMode,
    LaravelSecurityAuditResponse,
    LiveLaravelDemoResponse,
    MultiLangGenerateRequest,
    MultiLangGenerateResponse,
    MultiLangPlanResponse
  } from '../lib/types';
  import {
    CODE_QUALITY_LADDER,
    createDefaultLaravelGenerateRequest,
    createDefaultMultiLangGenerateRequest,
    HONEST_PROTECTION_BOUNDARY_NOTICE,
    HONEST_QUALITY_NOTICE
  } from '../lib/fixtures';
  import { formatUtcTimestamp } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onToast: (message: string) => void;
  }

  let { bridge, onToast }: Props = $props();

  type CodeStudioTab = 'generator' | 'security' | 'live-lab' | 'multi-lang';

  const TABS: ReadonlyArray<{ id: CodeStudioTab; label: string }> = [
    { id: 'generator', label: 'Laravel 13 Generator & Dry-Run Plan' },
    { id: 'security', label: 'Laravel Security Guard (LSG-001–LSG-012)' },
    { id: 'live-lab', label: 'Live Protected Laravel Lab' },
    { id: 'multi-lang', label: 'Multi-Language Studio (PHP · Go · Rust · Laravel)' }
  ];

  const LANGUAGES: ReadonlyArray<{ id: CodeStudioLanguage; title: string; subtitle: string; badge: string }> = [
    { id: 'php', title: 'Pure Modern PHP', subtitle: 'PHP 8.3–8.5 · strict_types · PSR-4', badge: 'WPHP03 Bytecode' },
    { id: 'go', title: 'Go Service', subtitle: 'Go 1.24–1.26 · net/http · slog · -race', badge: 'Native Binary' },
    { id: 'rust', title: 'Rust Service', subtitle: 'Rust 2021 · forbid(unsafe_code) · 0 crates', badge: 'Clippy -D warnings' },
    { id: 'laravel', title: 'Laravel 13', subtitle: 'Laravel ^13.0 · 14-Layer · LSG-001..012', badge: 'WPHP03 Bytecode' }
  ];

  let activeTab = $state<CodeStudioTab>('generator');

  // Tab 1: Laravel 13 Generator & Dry-Run Plan form state
  const defaults = createDefaultLaravelGenerateRequest();
  let appName = $state(defaults.appName);
  let vendorName = $state(defaults.vendorName);
  let packageSlug = $state(defaults.packageSlug);
  let domainEntity = $state(defaults.domainEntity);
  let phpConstraint = $state(defaults.phpConstraint);
  let laravelConstraint = $state(defaults.laravelConstraint);
  let scaffoldMode = $state<LaravelScaffoldMode>(defaults.scaffoldMode);
  let layerProfile = $state<LaravelLayerProfile>(defaults.layerProfile);
  let includeApi = $state(defaults.includeApi);
  let includeAuthPolicies = $state(defaults.includeAuthPolicies);
  let includeQueuesEvents = $state(defaults.includeQueuesEvents);
  let includeAiDirectives = $state(defaults.includeAiDirectives);
  let includeNginxConfig = $state(defaults.includeNginxConfig);
  let outputDir = $state(defaults.outputDir);
  let registerProject = $state(defaults.registerProject);

  let planning = $state(false);
  let generating = $state(false);
  let planError = $state<string | null>(null);
  let planResult = $state<LaravelPlanResponse | null>(null);
  let generateResult = $state<LaravelGenerateResponse | null>(null);
  let fileFilterQuery = $state('');
  let fileDispositionFilter = $state<'all' | 'protected' | 'intentionally_readable' | 'excluded'>('all');

  // Tab 2: Laravel Security Guard state
  let auditTargetPath = $state('/home/developer/projects/acme-laravel-commerce');
  let auditing = $state(false);
  let auditError = $state<string | null>(null);
  let auditResult = $state<LaravelSecurityAuditResponse | null>(null);
  let severityFilter = $state<'all' | 'error' | 'warning' | 'info'>('all');

  // Tab 3: Live Protected Laravel Lab state
  let demoAppName = $state('WALLPHP Commerce Vault');
  let demoDomainEntity = $state('LicenseOrder');
  let demoScaffoldMode = $state<LaravelScaffoldMode>('blueprint');
  let demoLayerProfile = $state<LaravelLayerProfile>('enterprise');
  let demoRunHttpTest = $state(true);
  let runningDemo = $state(false);
  let demoError = $state<string | null>(null);
  let demoResult = $state<LiveLaravelDemoResponse | null>(null);

  // Tab 4: 4-Language Proprietary Code Studio state (PHP, Go, Rust, Laravel)
  const mlDefaults = createDefaultMultiLangGenerateRequest('php');
  let mlLanguage = $state<CodeStudioLanguage>(mlDefaults.language);
  let mlProjectName = $state(mlDefaults.projectName);
  let mlVendorName = $state(mlDefaults.vendorName);
  let mlPackageSlug = $state(mlDefaults.packageSlug);
  let mlModulePath = $state(mlDefaults.modulePath);
  let mlDomainEntity = $state(mlDefaults.domainEntity);
  let mlOutputDir = $state(mlDefaults.outputDir);
  let mlIncludeDocker = $state(mlDefaults.includeDocker);
  let mlIncludeCi = $state(mlDefaults.includeCi);
  let mlIncludeAi = $state(mlDefaults.includeAiDirectives);
  let mlRunNativeGates = $state(mlDefaults.runNativeGates);
  let mlAutoProtect = $state(mlDefaults.autoProtectBytecode);
  let mlBusy = $state(false);
  let mlError = $state<string | null>(null);
  let mlPlan = $state<MultiLangPlanResponse | null>(null);
  let mlResult = $state<MultiLangGenerateResponse | null>(null);

  // Live screen-reader announcement
  let statusNotice = $state<string | null>(null);

  const busy = $derived(planning || generating || auditing || runningDemo || mlBusy);

  const activePlan = $derived<LaravelPlanResponse | null>(generateResult?.plan ?? planResult);

  const activeQualityLabel = $derived.by((): CodeQualityLabel | null => {
    if (activeTab === 'multi-lang' && mlResult) return mlResult.qualityLabel;
    if (activeTab === 'multi-lang' && mlPlan) return mlPlan.qualityLabel;
    if (activeTab === 'live-lab' && demoResult) return demoResult.qualityLabel;
    if (generateResult) return generateResult.qualityLabel;
    if (planResult) return planResult.qualityLabel;
    if (demoResult) return demoResult.qualityLabel;
    return null;
  });

  const activeQualityIndex = $derived(
    activeQualityLabel ? CODE_QUALITY_LADDER.indexOf(activeQualityLabel) : -1
  );

  const activeHonestBannerMessage = $derived.by(() => {
    const qualityMsg =
      demoResult?.honestQualityNotice ||
      generateResult?.honestQualityNotice ||
      planResult?.honestQualityNotice ||
      HONEST_QUALITY_NOTICE;
    const boundaryMsg = demoResult?.honestProtectionBoundary || HONEST_PROTECTION_BOUNDARY_NOTICE;
    return `${qualityMsg} ${boundaryMsg}`;
  });

  const filteredPlannedFiles = $derived.by(() => {
    const files = activePlan?.plannedFiles ?? [];
    const q = fileFilterQuery.trim().toLowerCase();
    return files.filter((file) => {
      if (fileDispositionFilter !== 'all' && file.protectionDisposition !== fileDispositionFilter) {
        return false;
      }
      if (!q) return true;
      return (
        file.relPath.toLowerCase().includes(q) ||
        file.layer.toLowerCase().includes(q) ||
        file.purpose.toLowerCase().includes(q)
      );
    });
  });

  const filteredFindings = $derived.by(() => {
    const findings = auditResult?.findings ?? [];
    if (severityFilter === 'all') return findings;
    return findings.filter((f) => f.severity === severityFilter);
  });

  const laravel13ExtStats = $derived.by(() => {
    const checks = activePlan?.extensionChecks ?? [];
    const required = checks.filter((c) => c.required);
    const present = required.filter((c) => c.present);
    return { presentCount: present.length, totalCount: required.length };
  });

  const tamperStats = $derived.by(() => {
    const checks = demoResult?.tamperChecks ?? [];
    const passed = checks.filter((t) => t.passed).length;
    return { passed, total: checks.length };
  });

  function buildGenerateRequest(): LaravelGenerateRequest {
    return {
      appName: appName.trim(),
      vendorName: vendorName.trim().toLowerCase(),
      packageSlug: packageSlug.trim().toLowerCase(),
      domainEntity: domainEntity.trim(),
      phpConstraint: phpConstraint.trim() || '^8.3',
      laravelConstraint: laravelConstraint.trim() || '^13.0',
      scaffoldMode,
      layerProfile,
      includeApi,
      includeAuthPolicies,
      includeQueuesEvents,
      includeAiDirectives,
      includeNginxConfig,
      outputDir: outputDir.trim(),
      registerProject
    };
  }

  function formatDispositionLabel(disposition: string): string {
    switch (disposition) {
      case 'protected':
        return 'Protected';
      case 'intentionally_readable':
        return 'Intentionally Readable';
      case 'excluded':
        return 'Excluded';
      case 'generated':
        return 'Generated';
      case 'runtime_dependency':
        return 'Runtime Dependency';
      default:
        return disposition;
    }
  }

  function formatExtCategory(category: string): string {
    switch (category) {
      case 'laravel13':
        return 'Laravel 13 Required';
      case 'sqlite_tests':
        return 'SQLite Local Tests';
      case 'wallphp_envelope':
        return 'WALLPHP-ENV-V1';
      default:
        return category;
    }
  }

  function handleTabKeydown(event: KeyboardEvent, idx: number) {
    let nextIdx = idx;
    if (event.key === 'ArrowRight') {
      nextIdx = (idx + 1) % TABS.length;
    } else if (event.key === 'ArrowLeft') {
      nextIdx = (idx - 1 + TABS.length) % TABS.length;
    } else if (event.key === 'Home') {
      nextIdx = 0;
    } else if (event.key === 'End') {
      nextIdx = TABS.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    activeTab = TABS[nextIdx].id;
    const target = document.getElementById(`cs-tab-${TABS[nextIdx].id}`);
    if (target instanceof HTMLElement) {
      target.focus();
    }
  }

  async function handlePreviewPlan() {
    planning = true;
    planError = null;
    statusNotice = 'Computing read-only Laravel 13 generation dry-run plan...';
    try {
      const res = await bridge.PlanLaravelGeneration(buildGenerateRequest());
      planResult = res;
      generateResult = null;
      statusNotice = `Dry-run plan ready for ${res.composerPackageName}: ${res.protectedTargetCount} protected targets, ${res.readableTargetCount} intentionally readable files.`;
      onToast(`Laravel 13 dry-run plan computed (${res.plannedFiles.length} planned files)`);
    } catch (err) {
      planError = err instanceof Error ? err.message : 'Unable to compute Laravel 13 dry-run plan.';
      statusNotice = null;
    } finally {
      planning = false;
    }
  }

  async function handleGenerateLaravel(event?: SubmitEvent) {
    event?.preventDefault();
    generating = true;
    planError = null;
    statusNotice = 'Generating modular Laravel 13 project into isolated output directory...';
    try {
      const res = await bridge.GenerateLaravelApp(buildGenerateRequest());
      generateResult = res;
      planResult = res.plan;
      auditTargetPath = res.outputDir;
      auditResult = res.securityAudit;
      statusNotice = `Generated ${res.filesWrittenCount} files (${res.qualityLabel}) in ${res.outputDir}.`;
      onToast(`Generated Laravel 13 project (${res.qualityLabel}) in ${res.outputDir}`);
    } catch (err) {
      planError = err instanceof Error ? err.message : 'Laravel 13 project generation blocked.';
      statusNotice = null;
    } finally {
      generating = false;
    }
  }

  async function handleRunSecurityAudit(event?: SubmitEvent) {
    event?.preventDefault();
    auditing = true;
    auditError = null;
    statusNotice = 'Running read-only Laravel Security Guard (LSG-001..LSG-012) audit...';
    try {
      const res = await bridge.AuditLaravelSecurity({ targetPath: auditTargetPath.trim() });
      auditResult = res;
      severityFilter = 'all';
      statusNotice = `Security Guard audit ${res.passed ? 'passed' : 'blocked'} (Score ${res.score}/100, ${res.errorCount} errors, ${res.warningCount} warnings).`;
      onToast(
        res.passed
          ? `Laravel Security Guard passed (${res.score}/100)`
          : `Laravel Security Guard found ${res.errorCount} blocking errors`
      );
    } catch (err) {
      auditError = err instanceof Error ? err.message : 'Laravel Security Guard audit failed.';
      statusNotice = null;
    } finally {
      auditing = false;
    }
  }

  async function handleRunLiveLaravelDemo(event?: SubmitEvent) {
    event?.preventDefault();
    runningDemo = true;
    demoError = null;
    statusNotice = 'Running live Laravel 13 generate, WALLPHP-ENV-V1 protection, PHP gates, HTTP probes, and anti-tamper checks...';
    try {
      const res = await bridge.RunLiveLaravelProtectionDemo({
        appName: demoAppName.trim() || 'WALLPHP Commerce Vault',
        domainEntity: demoDomainEntity.trim() || 'LicenseOrder',
        scaffoldMode: demoScaffoldMode,
        layerProfile: demoLayerProfile,
        runHttpTest: demoRunHttpTest
      });
      demoResult = res;
      statusNotice = `Live Protected Laravel Lab ${res.passed ? 'passed' : 'failed'} (${res.qualityLabel}, ${res.tamperChecks.filter((t) => t.passed).length}/${res.tamperChecks.length} anti-tamper checks).`;
      onToast(`Live Protected Laravel Lab completed (${res.qualityLabel})`);
    } catch (err) {
      demoError = err instanceof Error ? err.message : 'Live Protected Laravel demo failed.';
      statusNotice = null;
    } finally {
      runningDemo = false;
    }
  }

  function selectMultiLang(lang: CodeStudioLanguage) {
    mlLanguage = lang;
    mlPackageSlug = `commerce-${lang}`;
    mlModulePath = `github.com/${mlVendorName.trim() || 'wallphp'}/commerce-${lang}`;
    mlAutoProtect = lang === 'php' || lang === 'laravel';
    mlError = null;
  }

  function buildMultiLangRequest(): MultiLangGenerateRequest {
    return {
      language: mlLanguage,
      projectName: mlProjectName.trim() || 'WALLPHP Commerce Vault',
      vendorName: mlVendorName.trim().toLowerCase() || 'wallphp',
      packageSlug: mlPackageSlug.trim().toLowerCase() || `commerce-${mlLanguage}`,
      modulePath: mlModulePath.trim() || `github.com/wallphp/commerce-${mlLanguage}`,
      domainEntity: mlDomainEntity.trim() || 'LicenseOrder',
      layerProfile: mlLanguage === 'laravel' ? 'enterprise' : 'standard',
      outputDir: mlOutputDir.trim(),
      includeDocker: mlIncludeDocker,
      includeCi: mlIncludeCi,
      includeAiDirectives: mlIncludeAi,
      runNativeGates: mlRunNativeGates,
      autoProtectBytecode: mlAutoProtect && (mlLanguage === 'php' || mlLanguage === 'laravel'),
      registerProject: false
    };
  }

  async function handlePlanMultiLang() {
    mlBusy = true;
    mlError = null;
    statusNotice = `Computing dry-run plan for ${mlLanguage.toUpperCase()} project...`;
    try {
      const res = await bridge.PlanProjectGeneration(buildMultiLangRequest());
      mlPlan = res;
      mlResult = null;
      statusNotice = `${res.language.toUpperCase()} dry-run plan ready (${res.plannedFiles.length} planned files).`;
      onToast(`${res.language.toUpperCase()} plan computed (${res.plannedFiles.length} files)`);
    } catch (err) {
      mlError = err instanceof Error ? err.message : 'Unable to compute multi-language plan.';
      statusNotice = null;
    } finally {
      mlBusy = false;
    }
  }

  async function handleGenerateMultiLang(event?: SubmitEvent) {
    event?.preventDefault();
    mlBusy = true;
    mlError = null;
    statusNotice = `Generating and verifying ${mlLanguage.toUpperCase()} project...`;
    try {
      const res = await bridge.GenerateMultiLangProject(buildMultiLangRequest());
      mlResult = res;
      mlPlan = res.plan;
      statusNotice = `Generated ${res.filesWrittenCount} ${res.language.toUpperCase()} files (${res.qualityLabel}) in ${res.outputDir}.`;
      onToast(`Generated ${res.language.toUpperCase()} project (${res.qualityLabel})`);
    } catch (err) {
      mlError = err instanceof Error ? err.message : 'Multi-language project generation blocked.';
      statusNotice = null;
    } finally {
      mlBusy = false;
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Code Studio</h1>
      <p class="view-subtitle">
        Multi-language source studio (Laravel 13 · Pure Modern PHP 8.3–8.5 · Go · Rust), Security Guard (LSG-001–LSG-012), native compiler gates, and 1-click WPHP03 armored bytecode protection.
      </p>
    </div>
    <div class="view-actions">
      <StatusBadge status={activeQualityLabel ?? 'Planned'} label={activeQualityLabel ?? 'Stage: Unverified'} />
    </div>
  </header>

  <!-- Mandatory Honest Quality & Security Boundary Banner -->
  <Banner
    variant="info"
    title="Honest Progressive Quality Ladder & Security Boundary"
    message={activeHonestBannerMessage}
  />

  <!-- Progressive Quality Ladder Strip (Static hairline pills — never auto-claims 100% production-ready) -->
  <section class="panel" aria-label="Progressive code verification ladder">
    <div class="section-header" style="margin-bottom: 10px;">
      <span class="text-caption" style="font-weight: 600; color: var(--text-primary);">
        Progressive Quality Ladder
      </span>
      <span class="text-caption text-muted">
        Advances only via real executed gates · Never auto-labeled "100% production-ready"
      </span>
    </div>
    <div class="quality-ladder">
      {#each CODE_QUALITY_LADDER as stage, idx (stage)}
        <span
          class={`stage-pill${
            activeQualityIndex === idx
              ? ' active'
              : activeQualityIndex > idx
                ? ' done'
                : ''
          }`}
        >
          {#if activeQualityIndex > idx}
            <Icon name="check" size={12} />
          {:else if activeQualityIndex === idx}
            <Icon name="info" size={12} />
          {/if}
          <span>{stage}</span>
        </span>
        {#if idx < CODE_QUALITY_LADDER.length - 1}
          <span class="quality-arrow" aria-hidden="true">→</span>
        {/if}
      {/each}
    </div>
  </section>

  {#if statusNotice}
    <div class="sr-only" role="status" aria-live="polite">{statusNotice}</div>
  {/if}

  <!-- 3 Accessible Tabs -->
  <div class="tablist" role="tablist" aria-label="Code Studio workspaces">
    {#each TABS as tab, idx (tab.id)}
      <button
        id={`cs-tab-${tab.id}`}
        type="button"
        role="tab"
        class="tab-btn"
        aria-selected={activeTab === tab.id}
        aria-controls={`cs-panel-${tab.id}`}
        tabindex={activeTab === tab.id ? 0 : -1}
        onclick={() => (activeTab = tab.id)}
        onkeydown={(ev) => handleTabKeydown(ev, idx)}
      >
        {tab.label}
      </button>
    {/each}
  </div>

  <!-- ====================================================================== -->
  <!-- TAB 1: LARAVEL 13 GENERATOR & DRY-RUN PLAN                             -->
  <!-- ====================================================================== -->
  {#if activeTab === 'generator'}
    <div
      id="cs-panel-generator"
      role="tabpanel"
      aria-labelledby="cs-tab-generator"
      style="display: flex; flex-direction: column; gap: 16px;"
    >
      {#if planError}
        <Banner variant="error" title="Laravel 13 generation or plan blocked" message={planError} />
      {/if}

      <section class="panel" aria-labelledby="cs-generator-form-heading">
        <div class="section-header">
          <h2 id="cs-generator-form-heading" class="section-title">Laravel 13 Modular Specification</h2>
          <StatusBadge status="Verified" label="Isolated Output · Zero Shell Interpolation" />
        </div>

        <form onsubmit={handleGenerateLaravel} novalidate style="display: flex; flex-direction: column; gap: 14px;">
          <div class="form-grid">
            <div class="field">
              <label for="cs-app-name" class="field-label">Application Name</label>
              <input
                id="cs-app-name"
                type="text"
                class="input"
                bind:value={appName}
                placeholder="WALLPHP Commerce Vault"
              />
              <span class="field-hint">Human-readable Laravel app title (1–80 printable characters).</span>
            </div>

            <div class="field">
              <label for="cs-domain-entity" class="field-label">Primary Domain Entity (PascalCase)</label>
              <input
                id="cs-domain-entity"
                type="text"
                class="input mono"
                bind:value={domainEntity}
                placeholder="LicenseOrder"
              />
              <span class="field-hint">Generates controller, FormRequest, policy engine, pricing service, model, and migration.</span>
            </div>

            <div class="field">
              <label for="cs-vendor-name" class="field-label">Composer Vendor</label>
              <input
                id="cs-vendor-name"
                type="text"
                class="input mono"
                bind:value={vendorName}
                placeholder="wallphp"
              />
              <span class="field-hint">Lowercase Composer vendor namespace segment.</span>
            </div>

            <div class="field">
              <label for="cs-package-slug" class="field-label">Package Slug</label>
              <input
                id="cs-package-slug"
                type="text"
                class="input mono"
                bind:value={packageSlug}
                placeholder="commerce-vault"
              />
              <span class="field-hint">
                Composer package: <span class="mono">{vendorName || 'wallphp'}/{packageSlug || 'commerce-vault'}</span>
              </span>
            </div>

            <div class="field">
              <label for="cs-scaffold-mode" class="field-label">Scaffold Mode</label>
              <select id="cs-scaffold-mode" class="select" bind:value={scaffoldMode}>
                <option value="official_composer">Official Composer Laravel 13 (composer create-project)</option>
                <option value="blueprint">Offline Blueprint (Air-Gapped Deterministic Layout)</option>
              </select>
              <span class="field-hint">
                Official mode invokes allowlisted Composer via argument arrays; Blueprint works with zero network.
              </span>
            </div>

            <div class="field">
              <label for="cs-layer-profile" class="field-label">Layer Architecture Profile</label>
              <select id="cs-layer-profile" class="select" bind:value={layerProfile}>
                <option value="minimal">minimal (Core HTTP, Domain, Pricing &amp; Persistence)</option>
                <option value="standard">standard (+ Auth Policies, Domain Events &amp; Jobs)</option>
                <option value="enterprise">enterprise (Full 14-Layer Architecture + Repository Contracts)</option>
              </select>
              <span class="field-hint">Only concrete layers with real files are scaffolded (zero empty abstractions).</span>
            </div>

            <div class="field">
              <label for="cs-php-constraint" class="field-label">PHP Constraint</label>
              <input
                id="cs-php-constraint"
                type="text"
                class="input mono"
                bind:value={phpConstraint}
                placeholder="^8.3"
              />
              <span class="field-hint">Laravel 13 requires PHP 8.3–8.5.</span>
            </div>

            <div class="field">
              <label for="cs-laravel-constraint" class="field-label">Laravel Framework Constraint</label>
              <input
                id="cs-laravel-constraint"
                type="text"
                class="input mono"
                bind:value={laravelConstraint}
                placeholder="^13.0"
              />
              <span class="field-hint">Targets official Laravel 13 (<span class="mono">^13.0</span>).</span>
            </div>

            <div class="field field-full">
              <label for="cs-output-dir" class="field-label">Isolated Output Directory</label>
              <input
                id="cs-output-dir"
                type="text"
                class="input mono"
                bind:value={outputDir}
                placeholder="/home/developer/.wallphp/generated/commerce-vault"
              />
              <span class="field-hint">Must be an empty or new absolute path with no traversal (<span class="mono">..</span>) or symlink escapes.</span>
            </div>
          </div>

          <fieldset class="checkbox-fieldset">
            <legend class="field-label" style="padding: 0 4px;">Included Modules &amp; Security Hardening</legend>
            <div class="checkbox-grid">
              <label class="checkbox-item">
                <input id="cs-opt-api" type="checkbox" bind:checked={includeApi} />
                <span>Include Stateless Versioned API (<span class="mono">routes/api.php</span>)</span>
              </label>
              <label class="checkbox-item">
                <input id="cs-opt-auth-policies" type="checkbox" bind:checked={includeAuthPolicies} />
                <span>Include Authorization Policies (<span class="mono">app/Policies</span>)</span>
              </label>
              <label class="checkbox-item">
                <input id="cs-opt-queues-events" type="checkbox" bind:checked={includeQueuesEvents} />
                <span>Include Domain Events &amp; Queued Audit Jobs</span>
              </label>
              <label class="checkbox-item">
                <input id="cs-opt-ai-directives" type="checkbox" bind:checked={includeAiDirectives} />
                <span>Attach Static AI Opt-Out Directives (<span class="mono">robots.txt</span>, <span class="mono">ai.txt</span>, <span class="mono">tdmrep.json</span>, <span class="mono">.aiignore</span>)</span>
              </label>
              <label class="checkbox-item">
                <input id="cs-opt-nginx" type="checkbox" bind:checked={includeNginxConfig} />
                <span>Include Hardened Nginx Config (<span class="mono">deploy/nginx.conf</span>)</span>
              </label>
              <label class="checkbox-item">
                <input id="cs-opt-register" type="checkbox" bind:checked={registerProject} />
                <span>Register Generated Project in Local SQLite Workspace</span>
              </label>
            </div>
          </fieldset>

          <div class="toolbar">
            <span class="text-caption text-muted">
              Dry-run planning is strictly read-only and never writes to disk.
            </span>
            <div class="toolbar-group">
              <button
                id="btn-cs-preview-plan"
                type="button"
                class="btn btn-secondary"
                disabled={busy}
                aria-busy={planning}
                onclick={handlePreviewPlan}
              >
                <Icon name="scan" size={14} />
                <span>{planning ? 'Planning...' : 'Preview Dry-Run Plan'}</span>
              </button>
              <button
                id="btn-cs-generate-laravel"
                type="submit"
                class="btn btn-primary"
                disabled={busy}
                aria-busy={generating}
              >
                <Icon name="code" size={14} />
                <span>{generating ? 'Generating...' : 'Generate Laravel 13 Project'}</span>
              </button>
            </div>
          </div>
        </form>
      </section>

      <!-- Generation Result Summary (when Generate has been run) -->
      {#if generateResult}
        <section class="panel" aria-labelledby="cs-gen-result-heading">
          <div class="section-header">
            <h2 id="cs-gen-result-heading" class="section-title">Generated Project Output Summary</h2>
            <div class="toolbar-group">
              <StatusBadge status={generateResult.qualityLabel} />
              <StatusBadge
                status={generateResult.securityAudit.passed ? 'PASS' : 'Blocked'}
                label={`Security Guard ${generateResult.securityAudit.score}/100`}
              />
            </div>
          </div>

          <div class="integrity-grid">
            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Output Directory</span>
                <span class="mono text-caption text-muted">{generateResult.scaffoldModeUsed}</span>
              </div>
              <span class="mono text-caption" title={generateResult.outputDir}>{generateResult.outputDir}</span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Files Written &amp; Tree SHA-256</span>
                <span class="mono tabular text-caption text-muted">{generateResult.filesWrittenCount} files</span>
              </div>
              <span class="mono text-caption text-muted" title={generateResult.projectTreeSha256}>
                {generateResult.projectTreeSha256 ? `${generateResult.projectTreeSha256.slice(0, 20)}...` : 'N/A'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Laravel Target &amp; AI Directives</span>
                <StatusBadge
                  status={generateResult.aiDirectivesAttached ? 'Present' : 'Missing'}
                  label={generateResult.aiDirectivesAttached ? 'AI Directives Attached' : 'No AI Directives'}
                />
              </div>
              <span class="mono text-caption text-muted">
                {generateResult.laravelVersion}
                {#if generateResult.registeredProjectId}
                  · Project ID: {generateResult.registeredProjectId}
                {/if}
              </span>
            </div>
          </div>
        </section>
      {/if}

      {#if !activePlan}
        <div class="empty-state">
          <Icon name="code" size={22} />
          <div style="font-weight: 600; color: var(--text-primary);">No Laravel 13 dry-run plan loaded yet</div>
          <p class="text-secondary" style="margin: 0; max-width: 580px;">
            Run <strong>Preview Dry-Run Plan</strong> to inspect PHP 8.3–8.5 compatibility, all 13 required Laravel 13 extensions, the 14-layer architectural rationale, and Laravel-safe protection dispositions before writing any files.
          </p>
        </div>
      {:else}
        {#if (activePlan.warnings ?? []).length > 0}
          <Banner
            variant="warning"
            title="Preflight & Compatibility Notes"
            message={activePlan.warnings.join(' · ')}
          />
        {/if}

        <!-- Plan Readiness KPI Strip -->
        <div class="readiness-strip" aria-label="Laravel 13 plan readiness summary">
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Quality Stage</span>
            <span class="readiness-value">{generateResult ? generateResult.qualityLabel : activePlan.qualityLabel}</span>
            <span class="readiness-note mono">{activePlan.composerPackageName}</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">PHP CLI Runtime</span>
            <span class="readiness-value mono">{activePlan.phpCliVersion || 'Not Detected'}</span>
            <span class="readiness-note">
              {activePlan.phpCompatible ? 'Laravel 13 Compatible (PHP 8.3–8.5)' : 'Requires PHP >= 8.3'}
            </span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Composer Toolchain</span>
            <span class="readiness-value">{activePlan.composerAvailable ? 'Available' : 'Unavailable'}</span>
            <span class="readiness-note mono">{activePlan.composerVersion || 'Install Composer 2.x for official mode'}</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Laravel-Safe Protection Split</span>
            <span class="readiness-value tabular">
              {activePlan.protectedTargetCount} / {activePlan.readableTargetCount}
            </span>
            <span class="readiness-note">Protected targets / Intentionally readable</span>
          </div>
        </div>

        <!-- 13-Extension Laravel 13 Readiness Grid -->
        <section class="panel" aria-labelledby="cs-ext-grid-heading">
          <div class="section-header">
            <h2 id="cs-ext-grid-heading" class="section-title">
              Laravel 13 Required Extension Readiness ({laravel13ExtStats.presentCount}/{laravel13ExtStats.totalCount})
            </h2>
            <StatusBadge
              status={activePlan.allLaravel13ExtsOk ? 'Verified' : 'Blocked'}
              label={activePlan.allLaravel13ExtsOk ? 'All 13 Laravel 13 Extensions Ready' : 'Missing Required Extensions'}
            />
          </div>
          <div class="ext-grid" aria-label="Laravel 13 PHP extensions check">
            {#each activePlan.extensionChecks ?? [] as ext (ext.name)}
              <div class="ext-cell">
                <div class="ext-meta">
                  <span class="ext-name">{ext.name}</span>
                  <span class="ext-cat">{formatExtCategory(ext.category)}</span>
                </div>
                <StatusBadge
                  status={ext.present ? 'Present' : ext.required ? 'Missing' : 'Unknown'}
                  label={ext.present ? 'Present' : 'Missing'}
                />
              </div>
            {/each}
          </div>
        </section>

        <!-- 14-Layer Architecture Rationale Table -->
        <section aria-labelledby="cs-layers-heading">
          <div class="section-header">
            <h2 id="cs-layers-heading" class="section-title">14-Layer Architecture Rationale</h2>
            <span class="text-caption text-muted tabular">
              {(activePlan.layers ?? []).filter((l) => l.included).length} / {(activePlan.layers ?? []).length} layers included
            </span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Layer</th>
                  <th>Status</th>
                  <th>Files</th>
                  <th>Rationale</th>
                </tr>
              </thead>
              <tbody>
                {#each activePlan.layers ?? [] as layer (layer.number)}
                  <tr>
                    <td class="mono tabular text-muted">{layer.number}</td>
                    <td style="font-weight: 500;">{layer.name}</td>
                    <td>
                      <StatusBadge
                        status={layer.included ? 'Included' : 'Omitted'}
                        label={layer.included ? 'Included' : 'Omitted'}
                      />
                    </td>
                    <td class="mono tabular text-secondary">{layer.fileCount}</td>
                    <td class="text-secondary">{layer.rationale}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>

        <!-- Planned Files & Protection Disposition Table -->
        <section aria-labelledby="cs-planned-files-heading" style="display: flex; flex-direction: column; gap: 10px;">
          <div class="section-header" style="margin-bottom: 0;">
            <h2 id="cs-planned-files-heading" class="section-title">
              Planned Files &amp; Laravel-Safe Protection Dispositions
            </h2>
            <span class="text-caption text-muted tabular">
              Showing {filteredPlannedFiles.length} of {(activePlan.plannedFiles ?? []).length} files
            </span>
          </div>

          <div class="toolbar">
            <div class="toolbar-group" style="flex: 1; min-width: 240px;">
              <label for="view-search-input" class="sr-only">Filter planned files by path, layer, or purpose</label>
              <input
                id="view-search-input"
                type="search"
                class="input mono"
                style="max-width: 340px;"
                bind:value={fileFilterQuery}
                placeholder="Filter path, layer, or purpose (press /)"
              />
              <label for="cs-file-disp-filter" class="sr-only">Filter by protection disposition</label>
              <select
                id="cs-file-disp-filter"
                class="select"
                style="width: auto; min-width: 210px;"
                bind:value={fileDispositionFilter}
              >
                <option value="all">All Dispositions ({(activePlan.plannedFiles ?? []).length})</option>
                <option value="protected">Protected ({activePlan.protectedTargetCount})</option>
                <option value="intentionally_readable">Intentionally Readable ({activePlan.readableTargetCount})</option>
                <option value="excluded">Excluded</option>
              </select>
            </div>
          </div>

          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Relative Path</th>
                  <th>Layer</th>
                  <th>Protection Disposition</th>
                  <th>Purpose</th>
                </tr>
              </thead>
              <tbody>
                {#if filteredPlannedFiles.length === 0}
                  <tr>
                    <td colspan="4" class="text-secondary" style="text-align: center; padding: 20px;">
                      No planned files match the current filter.
                    </td>
                  </tr>
                {:else}
                  {#each filteredPlannedFiles as row (row.relPath)}
                    <tr>
                      <td class="mono">{row.relPath}</td>
                      <td class="text-secondary">{row.layer}</td>
                      <td>
                        <StatusBadge
                          status={row.protectionDisposition}
                          label={formatDispositionLabel(row.protectionDisposition)}
                        />
                      </td>
                      <td class="text-secondary">{row.purpose}</td>
                    </tr>
                  {/each}
                {/if}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    </div>

  <!-- ====================================================================== -->
  <!-- TAB 2: LARAVEL SECURITY GUARD (LSG-001–LSG-012)                        -->
  <!-- ====================================================================== -->
  {:else if activeTab === 'security'}
    <div
      id="cs-panel-security"
      role="tabpanel"
      aria-labelledby="cs-tab-security"
      style="display: flex; flex-direction: column; gap: 16px;"
    >
      {#if auditError}
        <Banner variant="error" title="Laravel Security Guard audit blocked" message={auditError} />
      {/if}

      <section class="panel" aria-labelledby="cs-audit-form-heading">
        <div class="section-header">
          <h2 id="cs-audit-form-heading" class="section-title">Read-Only Laravel Security Guard Audit</h2>
          <StatusBadge status="Verified" label="LSG-001..LSG-012 + AN-001..AN-006" />
        </div>
        <form onsubmit={handleRunSecurityAudit} novalidate style="display: flex; flex-direction: column; gap: 12px;">
          <div class="field">
            <label for="cs-audit-target" class="field-label">Target Laravel Project Directory</label>
            <input
              id="cs-audit-target"
              type="text"
              class="input mono"
              bind:value={auditTargetPath}
              placeholder="/home/developer/projects/acme-laravel-commerce"
            />
            <span class="field-hint">
              Strictly read-only scan with symlink refusal (<span class="mono">LSG-012</span>) and bounded file/byte caps; never executes target PHP code.
            </span>
          </div>
          <div class="toolbar">
            <span class="text-caption text-muted">
              Detects debug exposure, committed .env/secrets, $guarded=[], SQL interpolation, unescaped Blade sinks, RCE sinks, env() outside config/, CORS/CSRF wildcards, missing headers/AI directives, stray public PHP files, Composer lock gaps, and anti-nulling indicators.
            </span>
            <button
              id="btn-cs-run-audit"
              type="submit"
              class="btn btn-primary"
              disabled={busy}
              aria-busy={auditing}
            >
              <Icon name="shield" size={14} />
              <span>{auditing ? 'Auditing...' : 'Run Security Audit'}</span>
            </button>
          </div>
        </form>
      </section>

      {#if !auditResult}
        <div class="empty-state">
          <Icon name="shield" size={22} />
          <div style="font-weight: 600; color: var(--text-primary);">No Laravel Security Guard audit run yet</div>
          <p class="text-secondary" style="margin: 0; max-width: 560px;">
            Enter a Laravel directory above and click <strong>Run Security Audit</strong> to evaluate all 12 Laravel Security Guard rules (<span class="mono">LSG-001</span>–<span class="mono">LSG-012</span>) and Anti-Nulling detectors (<span class="mono">AN-001</span>–<span class="mono">AN-006</span>).
          </p>
        </div>
      {:else}
        <!-- Score / Passed / Error / Warning KPI Strip -->
        <div class="readiness-strip" aria-label="Laravel Security Guard KPI summary">
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Security Posture Score</span>
            <span class="readiness-value tabular">{auditResult.score} / 100</span>
            <span class="readiness-note">Deterministic static score</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Audit Verdict</span>
            <div style="margin-top: 2px;">
              <StatusBadge
                status={auditResult.passed ? 'PASS' : 'Blocked'}
                label={auditResult.passed ? 'PASS' : 'BLOCKED'}
              />
            </div>
            <span class="readiness-note tabular">{auditResult.filesScanned} files scanned</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Blocking Errors</span>
            <span class="readiness-value tabular">{auditResult.errorCount}</span>
            <span class="readiness-note">Must be 0 to pass gate</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Warnings</span>
            <span class="readiness-value tabular">{auditResult.warningCount}</span>
            <span class="readiness-note">Hardening recommendations</span>
          </div>
        </div>

        <!-- AI Directives Status & Evaluated Rules -->
        <section class="panel" aria-labelledby="cs-audit-meta-heading">
          <div class="section-header" style="margin-bottom: 10px;">
            <h3 id="cs-audit-meta-heading" class="section-title">Audit Metadata &amp; Evaluated Rules</h3>
            <div class="toolbar-group">
              <StatusBadge
                status={auditResult.aiDirectivesPresent ? 'Present' : 'warning'}
                label={auditResult.aiDirectivesPresent ? 'AI Directives: Present' : 'AI Directives: Missing'}
              />
              <span class="mono text-caption text-muted">
                {formatUtcTimestamp(auditResult.auditedAt)}
              </span>
            </div>
          </div>
          <div class="mono text-caption text-muted" style="margin-bottom: 10px;">
            Target: {auditResult.targetPath}
          </div>
          <div class="scope-list" aria-label="Evaluated security guard rules">
            {#each auditResult.rulesEvaluated ?? [] as rule (rule)}
              <span class="scope-chip">{rule}</span>
            {/each}
          </div>
        </section>

        {#if auditResult.honestLimitsNotice}
          <Banner
            variant="info"
            title="Static Security Guard Scope & Limits"
            message={auditResult.honestLimitsNotice}
          />
        {/if}

        <!-- Findings Table -->
        <section aria-labelledby="cs-findings-heading" style="display: flex; flex-direction: column; gap: 10px;">
          <div class="toolbar">
            <h3 id="cs-findings-heading" class="section-title">
              Security Guard Findings ({filteredFindings.length})
            </h3>
            <div class="toolbar-group">
              <label for="cs-severity-filter" class="sr-only">Filter findings by severity</label>
              <select
                id="cs-severity-filter"
                class="select"
                style="width: auto; min-width: 170px;"
                bind:value={severityFilter}
              >
                <option value="all">All Severities ({(auditResult.findings ?? []).length})</option>
                <option value="error">Errors ({auditResult.errorCount})</option>
                <option value="warning">Warnings ({auditResult.warningCount})</option>
                <option value="info">Info</option>
              </select>
            </div>
          </div>

          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Severity</th>
                  <th>Path</th>
                  <th>Detail</th>
                  <th>Remediation</th>
                </tr>
              </thead>
              <tbody>
                {#if filteredFindings.length === 0}
                  <tr>
                    <td colspan="5" class="text-secondary" style="text-align: center; padding: 20px;">
                      {(auditResult.findings ?? []).length === 0
                        ? `Zero security guard findings across ${auditResult.filesScanned} scanned files.`
                        : 'No findings match the selected severity filter.'}
                    </td>
                  </tr>
                {:else}
                  {#each filteredFindings as finding, idx (`${finding.ruleId}-${finding.relPath}-${finding.line}-${idx}`)}
                    <tr>
                      <td class="mono" style="font-weight: 600;">{finding.ruleId}</td>
                      <td>
                        <StatusBadge status={finding.severity} label={finding.severity} />
                      </td>
                      <td class="mono text-secondary">
                        {finding.relPath}{finding.line > 0 ? `:${finding.line}` : ''}
                      </td>
                      <td>
                        <div style="font-weight: 500; color: var(--text-primary);">{finding.title}</div>
                        <div class="text-caption text-secondary">{finding.detail}</div>
                      </td>
                      <td class="text-secondary">{finding.remediation}</td>
                    </tr>
                  {/each}
                {/if}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    </div>

  <!-- ====================================================================== -->
  <!-- TAB 3: LIVE PROTECTED LARAVEL LAB                                      -->
  <!-- ====================================================================== -->
  {:else if activeTab === 'live-lab'}
    <div
      id="cs-panel-live-lab"
      role="tabpanel"
      aria-labelledby="cs-tab-live-lab"
      style="display: flex; flex-direction: column; gap: 16px;"
    >
      {#if demoError}
        <Banner variant="error" title="Live Protected Laravel Lab failed" message={demoError} />
      {/if}

      <section class="panel" aria-labelledby="cs-lab-controls-heading">
        <div class="section-header">
          <h2 id="cs-lab-controls-heading" class="section-title">
            End-to-End Generate + Protect + Live PHP Validation
          </h2>
          <StatusBadge status="Verified" label="Isolated Temp Workspace" />
        </div>

        <form onsubmit={handleRunLiveLaravelDemo} novalidate style="display: flex; flex-direction: column; gap: 14px;">
          <div class="form-grid">
            <div class="field">
              <label for="cs-demo-app-name" class="field-label">Demo App Name</label>
              <input id="cs-demo-app-name" type="text" class="input" bind:value={demoAppName} />
            </div>

            <div class="field">
              <label for="cs-demo-entity" class="field-label">Domain Entity</label>
              <input id="cs-demo-entity" type="text" class="input mono" bind:value={demoDomainEntity} />
            </div>

            <div class="field">
              <label for="cs-demo-scaffold-mode" class="field-label">Scaffold Mode</label>
              <select id="cs-demo-scaffold-mode" class="select" bind:value={demoScaffoldMode}>
                <option value="blueprint">Offline Blueprint (Fast Deterministic Validation)</option>
                <option value="official_composer">Official Composer Laravel 13 (Requires Network &amp; Composer)</option>
              </select>
            </div>

            <div class="field">
              <label for="cs-demo-layer-profile" class="field-label">Layer Profile</label>
              <select id="cs-demo-layer-profile" class="select" bind:value={demoLayerProfile}>
                <option value="minimal">minimal</option>
                <option value="standard">standard</option>
                <option value="enterprise">enterprise</option>
              </select>
            </div>
          </div>

          <label class="checkbox-item">
            <input id="cs-demo-http-test" type="checkbox" bind:checked={demoRunHttpTest} />
            <span>
              Run Live Loopback HTTP Probes (<span class="mono">php -S 127.0.0.1</span>) verifying HTTP 200, security headers, and <span class="mono">Content-Usage</span> AI headers
            </span>
          </label>

          <div class="toolbar">
            <span class="text-caption text-muted">
              Generates a Laravel 13 app in an isolated temp workspace, runs native PHP/Laravel gates, encrypts proprietary PHP business files with WALLPHP-ENV-V1, preserves Laravel entrypoints, executes protected CLI &amp; HTTP probes, and tests 4 fail-closed tamper vectors.
            </span>
            <button
              id="btn-cs-run-live-demo"
              type="submit"
              class="btn btn-primary"
              disabled={busy}
              aria-busy={runningDemo}
            >
              <Icon name="play" size={14} />
              <span>{runningDemo ? 'Running Live Validation...' : 'Run Live Laravel Generate + Protect + PHP Test'}</span>
            </button>
          </div>
        </form>
      </section>

      {#if !demoResult}
        <div class="empty-state">
          <Icon name="play" size={22} />
          <div style="font-weight: 600; color: var(--text-primary);">No live protected Laravel validation run yet</div>
          <p class="text-secondary" style="margin: 0; max-width: 600px;">
            Click <strong>Run Live Laravel Generate + Protect + PHP Test</strong> to execute the full end-to-end Laravel 13 generation, WALLPHP-ENV-V1 encryption, HTTP 200 header probes, and 4-vector fail-closed anti-tamper suite.
          </p>
        </div>
      {:else}
        {#if (demoResult.warnings ?? []).length > 0}
          <Banner
            variant="warning"
            title="Live Runtime Scope Warnings"
            message={demoResult.warnings.join(' · ')}
          />
        {/if}

        <!-- Live Demo Summary Header -->
        <section class="panel" aria-labelledby="cs-demo-summary-heading">
          <div class="section-header" style="margin-bottom: 10px;">
            <h3 id="cs-demo-summary-heading" class="section-title">Live Validation Evidence Summary</h3>
            <div class="toolbar-group">
              <StatusBadge status={demoResult.qualityLabel} />
              <StatusBadge status={demoResult.passed ? 'PASS' : 'FAIL'} />
              {#if demoResult.strictRuntimeRejectedXdebug}
                <StatusBadge status="Verified" label="Strict Xdebug Rejected" />
              {/if}
            </div>
          </div>
          <div class="scope-list">
            <span class="scope-chip">Host: {demoResult.hostOs}/{demoResult.hostArch}</span>
            <span class="scope-chip">PHP: {demoResult.phpVersion}</span>
            <span class="scope-chip">Laravel: {demoResult.laravelVersion}</span>
            <span class="scope-chip">Mode: {demoResult.scaffoldMode}</span>
            <span class="scope-chip">Vendor: {demoResult.vendorInstalled ? 'Installed' : 'Offline Blueprint'}</span>
            <span class="scope-chip">Security Score: {demoResult.securityAudit.score}/100</span>
          </div>
        </section>

        <!-- 4-Cell Invariants Strip -->
        <div class="readiness-strip" aria-label="Live protection cryptographic invariants">
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Source Unchanged</span>
            <div style="margin-top: 2px;">
              <StatusBadge
                status={demoResult.sourceUnchanged ? 'Verified' : 'Blocked'}
                label={demoResult.sourceUnchanged ? 'Verified' : 'Mutated'}
              />
            </div>
            <span class="readiness-note">Pre/post SHA-256 tree match</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Zero Plaintext</span>
            <div style="margin-top: 2px;">
              <StatusBadge
                status={demoResult.zeroPlaintextPass ? 'Verified' : 'Blocked'}
                label={demoResult.zeroPlaintextPass ? 'Verified' : 'Plaintext Found'}
              />
            </div>
            <span class="readiness-note">No source tokens in stubs</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">Ed25519 Manifest</span>
            <div style="margin-top: 2px;">
              <StatusBadge
                status={demoResult.manifestVerified ? 'Verified' : 'Blocked'}
                label={demoResult.manifestVerified ? 'Verified' : 'Failed'}
              />
            </div>
            <span class="readiness-note">Signed manifest.json + .sig</span>
          </div>
          <div class="readiness-cell readiness-cell-static">
            <span class="readiness-label">{tamperStats.passed}/{tamperStats.total} Anti-Tamper</span>
            <div style="margin-top: 2px;">
              <StatusBadge
                status={demoResult.allTamperChecksPassed ? 'Verified' : 'Blocked'}
                label={demoResult.allTamperChecksPassed ? 'All Failed Closed' : 'Check Failed'}
              />
            </div>
            <span class="readiness-note">AES-256-GCM + Ed25519 + AAD</span>
          </div>
        </div>

        <!-- Native Laravel Gate Steps Table -->
        <section aria-labelledby="cs-native-gates-heading">
          <div class="section-header">
            <h3 id="cs-native-gates-heading" class="section-title">Native Laravel Gate Steps</h3>
            <span class="text-caption text-muted tabular">
              {(demoResult.nativeGateSteps ?? []).filter((s) => s.passed).length} / {(demoResult.nativeGateSteps ?? []).length} passed
            </span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Gate Step</th>
                  <th>Status</th>
                  <th>Exit</th>
                  <th>Duration</th>
                  <th>Command</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {#each demoResult.nativeGateSteps ?? [] as step (step.name)}
                  <tr>
                    <td class="mono" style="font-weight: 500;">{step.name}</td>
                    <td>
                      <StatusBadge
                        status={step.skipped ? 'Skipped' : step.passed ? 'PASS' : 'FAIL'}
                        label={step.skipped ? 'Skipped' : step.passed ? 'PASS' : 'FAIL'}
                      />
                    </td>
                    <td class="mono tabular text-secondary">{step.exitCode}</td>
                    <td class="mono tabular text-secondary">{step.durationMs} ms</td>
                    <td class="mono text-muted">{step.command}</td>
                    <td class="text-secondary">{step.summary}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>

        <!-- Protected CLI Steps Table -->
        {#if (demoResult.protectedCliSteps ?? []).length > 0}
          <section aria-labelledby="cs-protected-cli-heading">
            <div class="section-header">
              <h3 id="cs-protected-cli-heading" class="section-title">Protected Laravel CLI Execution Steps</h3>
              <span class="text-caption text-muted tabular">
                {(demoResult.protectedCliSteps ?? []).filter((s) => s.passed).length} / {(demoResult.protectedCliSteps ?? []).length} passed
              </span>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>CLI Step</th>
                    <th>Status</th>
                    <th>Exit</th>
                    <th>Duration</th>
                    <th>Command</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {#each demoResult.protectedCliSteps ?? [] as step (step.name)}
                    <tr>
                      <td class="mono" style="font-weight: 500;">{step.name}</td>
                      <td>
                        <StatusBadge
                          status={step.skipped ? 'Skipped' : step.passed ? 'PASS' : 'FAIL'}
                          label={step.skipped ? 'Skipped' : step.passed ? 'PASS' : 'FAIL'}
                        />
                      </td>
                      <td class="mono tabular text-secondary">{step.exitCode}</td>
                      <td class="mono tabular text-secondary">{step.durationMs} ms</td>
                      <td class="mono text-muted">{step.command}</td>
                      <td class="text-secondary">{step.summary}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </section>
        {/if}

        <!-- Protected HTTP 200 Probes Table -->
        <section aria-labelledby="cs-http-probes-heading">
          <div class="section-header">
            <h3 id="cs-http-probes-heading" class="section-title">Protected HTTP 200 Probes</h3>
            <span class="text-caption text-muted tabular">
              {(demoResult.protectedHttpProbes ?? []).length} loopback probes executed
            </span>
          </div>
          {#if (demoResult.protectedHttpProbes ?? []).length === 0}
            <div class="panel text-secondary">
              Loopback HTTP probes were not requested for this run. Enable HTTP probes above to verify HTTP 200 responses, security headers, and <span class="mono">Content-Usage</span> headers.
            </div>
          {:else}
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>HTTP Status</th>
                    <th>Security Headers</th>
                    <th>Content-Usage Headers</th>
                    <th>Duration</th>
                    <th>Body Preview</th>
                  </tr>
                </thead>
                <tbody>
                  {#each demoResult.protectedHttpProbes ?? [] as probe (`${probe.method}-${probe.path}`)}
                    <tr>
                      <td class="mono" style="font-weight: 500;">{probe.method} {probe.path}</td>
                      <td>
                        <StatusBadge
                          status={probe.passed ? 'PASS' : 'FAIL'}
                          label={`HTTP ${probe.statusCode} ${probe.passed ? 'PASS' : 'FAIL'}`}
                        />
                      </td>
                      <td>
                        <StatusBadge
                          status={probe.securityHeadersOk ? 'Verified' : 'Blocked'}
                          label={probe.securityHeadersOk ? 'Security Headers OK' : 'Missing'}
                        />
                      </td>
                      <td>
                        <StatusBadge
                          status={probe.aiDirectiveHeaders ? 'Verified' : 'warning'}
                          label={probe.aiDirectiveHeaders ? 'Content-Usage OK' : 'Absent'}
                        />
                      </td>
                      <td class="mono tabular text-secondary">{probe.durationMs} ms</td>
                      <td class="mono text-secondary">
                        {probe.error ? probe.error : probe.bodyPreview}
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </section>

        <!-- Protected Business Files vs Preserved Laravel Entrypoints -->
        <div class="split-grid">
          <section class="panel" aria-labelledby="cs-protected-files-heading">
            <div class="section-header">
              <h3 id="cs-protected-files-heading" class="section-title">Protected Business Files</h3>
              <StatusBadge
                status="protected"
                label={`${(demoResult.protectedBusinessFiles ?? []).length} Sealed`}
              />
            </div>
            <ul class="file-list-mono">
              {#each demoResult.protectedBusinessFiles ?? [] as relPath (relPath)}
                <li>
                  <span>{relPath}</span>
                  <span class="text-caption text-muted">WALLPHP-ENV-V1</span>
                </li>
              {/each}
            </ul>
          </section>

          <section class="panel" aria-labelledby="cs-preserved-files-heading">
            <div class="section-header">
              <h3 id="cs-preserved-files-heading" class="section-title">Preserved Laravel Entrypoints</h3>
              <StatusBadge
                status="intentionally_readable"
                label={`${(demoResult.preservedLaravelEntrypoints ?? []).length} Readable`}
              />
            </div>
            <ul class="file-list-mono">
              {#each demoResult.preservedLaravelEntrypoints ?? [] as relPath (relPath)}
                <li>
                  <span>{relPath}</span>
                  <span class="text-caption text-muted">Laravel-safe</span>
                </li>
              {/each}
            </ul>
          </section>
        </div>

        <!-- 4-Vector Fail-Closed Tamper Checks Table -->
        <section aria-labelledby="cs-tamper-checks-heading">
          <div class="section-header">
            <h3 id="cs-tamper-checks-heading" class="section-title">
              Fail-Closed Anti-Tamper Checks
            </h3>
            <span class="text-caption text-muted tabular">
              {tamperStats.passed} / {tamperStats.total} vectors failed closed
            </span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Tamper Vector</th>
                  <th>Status</th>
                  <th>Exit Code</th>
                  <th>Verified Fail-Closed Error</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {#each demoResult.tamperChecks ?? [] as test (test.name)}
                  <tr>
                    <td class="mono" style="font-weight: 500;">{test.name}</td>
                    <td>
                      <StatusBadge status={test.passed ? 'PASS' : 'FAIL'} />
                    </td>
                    <td class="mono tabular text-secondary">{test.exitCode}</td>
                    <td class="mono text-secondary">{test.errorOutput}</td>
                    <td class="text-secondary">{test.summary}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    </div>
  {/if}

  <!-- ====================================================================== -->
  <!-- TAB 4: MULTI-LANGUAGE STUDIO (PHP · GO · RUST · LARAVEL + WPHP02)      -->
  <!-- ====================================================================== -->
  {#if activeTab === 'multi-lang'}
    <div
      id="cs-panel-multi-lang"
      role="tabpanel"
      aria-labelledby="cs-tab-multi-lang"
      style="display: flex; flex-direction: column; gap: 16px;"
    >
      {#if mlError}
        <Banner variant="error" title="Multi-language generation or plan blocked" message={mlError} />
      {/if}

      <section class="panel" aria-labelledby="cs-multilang-heading">
        <div class="section-header">
          <h2 id="cs-multilang-heading" class="section-title">
            Proprietary 4-Language Generator &amp; Native Gate Runner
          </h2>
          <StatusBadge
            status={mlPlan?.toolchainReady === false ? 'Warning' : 'Verified'}
            label={mlPlan ? `${mlPlan.toolchainName}: ${mlPlan.toolchainVersion || 'ready'}` : 'PHP · Go · Rust · Laravel'}
          />
        </div>

        <div
          role="radiogroup"
          aria-label="Target programming language"
          style="display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin-bottom: 16px;"
        >
          {#each LANGUAGES as lang (lang.id)}
            <button
              type="button"
              role="radio"
              aria-checked={mlLanguage === lang.id}
              class="panel"
              style={`text-align: left; cursor: pointer; padding: 12px; border: 1px solid ${
                mlLanguage === lang.id ? 'var(--accent)' : 'var(--border-subtle)'
              }; background: ${mlLanguage === lang.id ? 'var(--surface-elevated)' : 'var(--surface-base)'};`}
              onclick={() => selectMultiLang(lang.id)}
            >
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 4px;">
                <strong style="color: var(--text-primary); font-size: 0.9rem;">{lang.title}</strong>
                <span class="mono text-caption" style="color: var(--accent-text);">{lang.badge}</span>
              </div>
              <div class="text-caption text-muted">{lang.subtitle}</div>
            </button>
          {/each}
        </div>

        <form onsubmit={handleGenerateMultiLang} novalidate style="display: flex; flex-direction: column; gap: 14px;">
          <div class="form-grid">
            <div class="field">
              <label for="ml-project-name" class="field-label">Project Name</label>
              <input id="ml-project-name" type="text" class="input" bind:value={mlProjectName} />
            </div>
            <div class="field">
              <label for="ml-package-slug" class="field-label">Package / Crate / Binary Slug</label>
              <input id="ml-package-slug" type="text" class="input mono" bind:value={mlPackageSlug} />
            </div>
            <div class="field">
              <label for="ml-domain-entity" class="field-label">Primary Domain Entity</label>
              <input id="ml-domain-entity" type="text" class="input mono" bind:value={mlDomainEntity} />
            </div>
            {#if mlLanguage === 'go'}
              <div class="field">
                <label for="ml-module-path" class="field-label">Go Module Path</label>
                <input id="ml-module-path" type="text" class="input mono" bind:value={mlModulePath} />
              </div>
            {:else}
              <div class="field">
                <label for="ml-output-dir" class="field-label">Isolated Output Directory (blank = auto ~/.wallphp/generated)</label>
                <input
                  id="ml-output-dir"
                  type="text"
                  class="input mono"
                  bind:value={mlOutputDir}
                  placeholder="Leave blank for automatic managed output path"
                />
              </div>
            {/if}
          </div>

          <div style="display: flex; flex-wrap: wrap; gap: 16px;">
            <label class="checkbox-row">
              <input type="checkbox" bind:checked={mlRunNativeGates} />
              <span>Run Real Native Compiler, Formatter, Test &amp; AN-001..AN-007 Gates</span>
            </label>
            {#if mlLanguage === 'php' || mlLanguage === 'laravel'}
              <label class="checkbox-row">
                <input type="checkbox" bind:checked={mlAutoProtect} />
                <span>Auto-Protect Output with WhalePHP Native Bytecode (WPHP03) &amp; Verified ZIP</span>
              </label>
            {/if}
            <label class="checkbox-row">
              <input type="checkbox" bind:checked={mlIncludeDocker} />
              <span>Include Dockerfile</span>
            </label>
            <label class="checkbox-row">
              <input type="checkbox" bind:checked={mlIncludeCi} />
              <span>Include GitHub Actions CI</span>
            </label>
            <label class="checkbox-row">
              <input type="checkbox" bind:checked={mlIncludeAi} />
              <span>Include Static AI Opt-Out Pack</span>
            </label>
          </div>

          <div style="display: flex; flex-wrap: wrap; gap: 10px;">
            <button type="button" class="btn btn-secondary" disabled={busy} onclick={handlePlanMultiLang}>
              Preview Multi-Language Plan
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy}>
              {mlBusy ? 'Generating & Verifying...' : `Generate & Verify ${mlLanguage.toUpperCase()} Project`}
            </button>
          </div>
        </form>
      </section>

      {#if mlResult}
        <section class="panel" aria-labelledby="cs-multilang-result-heading">
          <div class="section-header">
            <h3 id="cs-multilang-result-heading" class="section-title">
              Generated {mlResult.language.toUpperCase()} Output &amp; Native Gate Report
            </h3>
            <StatusBadge status={mlResult.qualityLabel} label={`Quality: ${mlResult.qualityLabel}`} />
          </div>
          <p class="text-caption mono text-secondary" style="margin-bottom: 12px;">
            Output: {mlResult.outputDir} · {mlResult.filesWrittenCount} files written
          </p>

          {#if mlResult.verification}
            <div class="table-wrap" style="margin-bottom: 12px;">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Gate</th>
                    <th>Command</th>
                    <th>Status</th>
                    <th>Duration</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {#each mlResult.verification.gates as gate (gate.name)}
                    <tr>
                      <td class="mono" style="font-weight: 500;">{gate.name}</td>
                      <td class="mono text-secondary">{gate.command}</td>
                      <td>
                        <StatusBadge status={gate.skipped ? 'Unknown' : gate.passed ? 'PASS' : 'FAIL'} />
                      </td>
                      <td class="mono tabular text-secondary">{gate.durationMs} ms</td>
                      <td class="mono text-secondary">{gate.detail}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}

          {#if mlResult.autoProtection}
            <Banner
              variant="success"
              title={`1-Click Automated Bytecode Protection Complete (${mlResult.autoProtection.selectedEngine})`}
              message={`Encrypted Dir: ${mlResult.autoProtection.outputDir} · Verified ZIP: ${mlResult.autoProtection.zipOutputPath} · 0600 Key Vault: ${mlResult.autoProtection.keyVaultPath} · Zero Plaintext: ${mlResult.autoProtection.zeroPlaintextVerified ? 'PASS' : 'CHECK'}`}
            />
          {/if}
        </section>
      {:else if mlPlan}
        <section class="panel" aria-labelledby="cs-multilang-plan-heading">
          <div class="section-header">
            <h3 id="cs-multilang-plan-heading" class="section-title">
              {mlPlan.language.toUpperCase()} Dry-Run Plan ({mlPlan.plannedFiles.length} Files)
            </h3>
            <span class="text-caption text-muted">{mlPlan.runtimeTarget}</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Relative Path</th>
                  <th>Layer</th>
                  <th>Protection Disposition</th>
                  <th>Purpose</th>
                </tr>
              </thead>
              <tbody>
                {#each mlPlan.plannedFiles as f (f.relPath)}
                  <tr>
                    <td class="mono">{f.relPath}</td>
                    <td class="text-secondary">{f.layer}</td>
                    <td><StatusBadge status={f.protectionDisposition} label={formatDispositionLabel(f.protectionDisposition)} /></td>
                    <td class="text-secondary">{f.purpose}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    </div>
  {/if}
</div>
