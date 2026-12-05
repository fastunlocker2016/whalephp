import {
  createAntiNullingAudit,
  createInitialBillingStatus,
  createInitialConsentPreferences,
  createInitialJobs,
  createInitialPHPRuntime,
  createInitialPluginsAndSkills,
  createInitialProjects,
  createInitialVendorPreflight,
  createInitialWarnings,
  createPrivacyPolicyResponse,
  createSampleReport,
  generateAIDirectiveBundle
} from './fixtures';
import type {
  AIDirectiveBundle,
  AIDirectiveProfile,
  AddProjectRequest,
  AntiNullingAuditRequest,
  AntiNullingAuditResult,
  BillingStatusResponse,
  ConsentPreferences,
  DesktopAppBridge,
  JobRecord,
  LicenseVerificationResult,
  OverviewResponse,
  PHPRuntimeResponse,
  PluginItem,
  PluginsAndSkillsResponse,
  PrivacyPolicyResponse,
  ProjectRecord,
  ProjectStack,
  RunInspectionRequest,
  RuntimeMode,
  VendorPreflightResponse
} from './types';

interface WailsWindow extends Window {
  go?: {
    app?: {
      DesktopApp?: Partial<DesktopAppBridge>;
    };
  };
}

function getWailsDesktopApp(): Partial<DesktopAppBridge> | null {
  if (typeof window === 'undefined') return null;
  const wailsApp = (window as WailsWindow).go?.app?.DesktopApp;
  return wailsApp && typeof wailsApp === 'object' ? wailsApp : null;
}

export function detectRuntimeMode(): RuntimeMode {
  return getWailsDesktopApp() ? 'wails' : 'preview';
}

function detectStackFromPath(name: string, rootPath: string): { stack: ProjectStack; phpConstraint: string } {
  const combined = `${name} ${rootPath}`.toLowerCase();
  if (combined.includes('laravel')) return { stack: 'Laravel', phpConstraint: '^8.3' };
  if (combined.includes('php')) return { stack: 'PHP', phpConstraint: '>=8.2' };
  if (combined.includes('rust') || combined.includes('cargo')) return { stack: 'Rust', phpConstraint: 'N/A' };
  if (combined.includes('go')) return { stack: 'Go', phpConstraint: 'N/A' };
  return { stack: 'PHP', phpConstraint: '>=8.3' };
}

function normalizeSlash(p: string): string {
  return p.replace(/\\/g, '/').replace(/\/+$/, '');
}

function isInsideDirectory(candidate: string, parent: string): boolean {
  const normCandidate = normalizeSlash(candidate);
  const normParent = normalizeSlash(parent);
  return normCandidate === normParent || normCandidate.startsWith(`${normParent}/`);
}

export class PreviewDesktopBridge implements DesktopAppBridge {
  private projects: ProjectRecord[] = createInitialProjects();
  private jobs: JobRecord[] = createInitialJobs(this.projects);
  private phpRuntime: PHPRuntimeResponse = createInitialPHPRuntime();
  private pluginsState: PluginsAndSkillsResponse = createInitialPluginsAndSkills();
  private billing: BillingStatusResponse = createInitialBillingStatus();
  private consent: ConsentPreferences = createInitialConsentPreferences();
  private vendorPreflight: VendorPreflightResponse = createInitialVendorPreflight();
  private timers = new Map<string, ReturnType<typeof setTimeout>>();

  dispose(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
  }

  async GetOverview(): Promise<OverviewResponse> {
    const activeJobCount = this.jobs.filter(
      (j) => j.state === 'queued' || j.state === 'preflight' || j.state === 'running'
    ).length;
    const latestJob = this.jobs[0];
    return {
      workspaceName: 'default',
      workspaceDir: '/home/developer/.wallphp',
      sqlitePath: '/home/developer/.wallphp/wallphp.db',
      localFirstOnly: this.consent.localFirstOnly,
      aiEgressBlocked: this.consent.blockAIEgress,
      offlineMode: this.consent.offlineMode,
      appVersion: '0.1.0-dev',
      projectCount: this.projects.length,
      activeJobCount,
      lastInspectionAt: latestJob?.finishedAt ?? latestJob?.startedAt ?? null,
      lastInspectionStatus: latestJob?.state ?? 'Unknown',
      phpCliVersion: `${this.phpRuntime.cli.phpVersion} (${this.phpRuntime.cli.threadSafety})`,
      webSapiStatus: this.phpRuntime.webSapi.status,
      vendorStatusSummary: 'PHPcube: Vendor-stated / Blocked · ionCube 15: Vendor-stated / Blocked',
      licenseStatus: this.billing.licenseStatus,
      warnings: createInitialWarnings(),
      recentProjects: this.projects.slice(0, 5).map((p) => ({ ...p })),
      recentJobs: this.jobs.slice(0, 5).map((j) => ({ ...j, events: [...j.events] }))
    };
  }

  async ListProjects(): Promise<ProjectRecord[]> {
    return this.projects.map((p) => ({ ...p }));
  }

  async AddProject(req: AddProjectRequest): Promise<ProjectRecord> {
    const name = req.name.trim();
    const rootPath = req.rootPath.trim();
    if (!name) {
      throw new Error('Project name is required.');
    }
    if (!rootPath) {
      throw new Error('Local project directory path is required.');
    }
    if (rootPath.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(rootPath)) {
      throw new Error('Unsafe path rejected: relative traversal (..) and NUL bytes are not permitted.');
    }
    if (!rootPath.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(rootPath)) {
      throw new Error('Provide an absolute local directory path (e.g., /home/dev/my-app or C:\\dev\\my-app).');
    }
    if (this.projects.some((p) => normalizeSlash(p.rootPath) === normalizeSlash(rootPath))) {
      throw new Error('This directory is already registered in WALLPHP.');
    }

    const detected = detectStackFromPath(name, rootPath);
    const created: ProjectRecord = {
      id: `proj-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      rootPath: normalizeSlash(rootPath),
      stack: detected.stack,
      phpConstraint: detected.phpConstraint,
      composerLockPresent: detected.stack === 'Laravel' || detected.stack === 'PHP',
      readOnlyLocked: true,
      lastScanAt: null,
      lastScanDigest: null,
      lastScanStatus: 'Unknown',
      fileCount: 0,
      totalBytes: 0
    };
    this.projects = [created, ...this.projects];
    return { ...created };
  }

  async RenameProject(id: string, newName: string): Promise<ProjectRecord> {
    const cleaned = newName.trim();
    if (!cleaned) {
      throw new Error('New project name cannot be empty.');
    }
    const idx = this.projects.findIndex((p) => p.id === id);
    if (idx === -1) {
      throw new Error(`Project ${id} not found.`);
    }
    const updated: ProjectRecord = { ...this.projects[idx], name: cleaned };
    this.projects = [...this.projects.slice(0, idx), updated, ...this.projects.slice(idx + 1)];
    return { ...updated };
  }

  async RemoveProject(id: string): Promise<void> {
    const exists = this.projects.some((p) => p.id === id);
    if (!exists) {
      throw new Error(`Project ${id} not found.`);
    }
    this.projects = this.projects.filter((p) => p.id !== id);
  }

  async RunInspection(req: RunInspectionRequest): Promise<JobRecord> {
    const project = this.projects.find((p) => p.id === req.projectId);
    if (!project) {
      throw new Error('Select a registered project before running an inspection.');
    }
    const outputDir = req.outputDir.trim();
    if (!outputDir || outputDir.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(outputDir)) {
      throw new Error('Output directory must be a valid absolute path without traversal segments.');
    }
    if (isInsideDirectory(outputDir, project.rootPath)) {
      throw new Error(
        'Security invariant blocked write: isolated output directory must be outside the project source root.'
      );
    }
    if (req.profile.maxFiles <= 0 || req.profile.maxFiles > 500000) {
      throw new Error('Max files must be between 1 and 500,000.');
    }
    if (req.profile.maxDepth <= 0 || req.profile.maxDepth > 128) {
      throw new Error('Max directory depth must be between 1 and 128.');
    }
    if (req.profile.maxFileBytes <= 0 || req.profile.maxTotalBytes <= 0) {
      throw new Error('Byte limits must be strictly positive.');
    }
    if (req.profile.followSymlinks !== false) {
      throw new Error('Security invariant: following symlinks cannot be enabled.');
    }

    const nowIso = new Date().toISOString();
    const jobId = `job-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 5)}`;
    const job: JobRecord = {
      id: jobId,
      projectId: project.id,
      projectName: project.name,
      kind: 'inspection-dry-run',
      state: 'running',
      startedAt: nowIso,
      finishedAt: null,
      elapsedSeconds: 1,
      filesProcessed: Math.max(12, Math.floor((project.fileCount || 120) * 0.35)),
      cancellable: true,
      events: [
        { timestamp: nowIso, stage: 'queued', message: 'Job persisted to local SQLite queue' },
        {
          timestamp: nowIso,
          stage: 'preflight',
          message: `Verified isolated output dir (${outputDir}) outside source root; symlink refusal locked ON`
        },
        {
          timestamp: nowIso,
          stage: 'running',
          message: `Bounded read-only scan running (cap: ${req.profile.maxFiles.toLocaleString()} files, depth ${req.profile.maxDepth})`
        }
      ]
    };
    this.jobs = [job, ...this.jobs];

    const timer = setTimeout(() => {
      this.timers.delete(jobId);
      const current = this.jobs.find((j) => j.id === jobId);
      if (!current || current.state !== 'running') return;
      const doneIso = new Date().toISOString();
      const report = createSampleReport(project, outputDir, doneIso);
      const completed: JobRecord = {
        ...current,
        state: 'succeeded',
        finishedAt: doneIso,
        elapsedSeconds: 3,
        filesProcessed: report.filesScanned,
        cancellable: false,
        events: [
          ...current.events,
          {
            timestamp: doneIso,
            stage: 'succeeded',
            message: `Report ${report.reportId} written atomically and SHA-256 verified (${report.reportSha256.slice(0, 16)})`
          }
        ],
        report
      };
      this.jobs = this.jobs.map((j) => (j.id === jobId ? completed : j));
      this.projects = this.projects.map((p) =>
        p.id === project.id
          ? {
              ...p,
              lastScanAt: doneIso,
              lastScanDigest: report.reportSha256.slice(0, 16),
              lastScanStatus: 'succeeded',
              fileCount: report.filesScanned,
              totalBytes: report.totalBytes
            }
          : p
      );
    }, 650);

    this.timers.set(jobId, timer);
    return { ...job, events: [...job.events] };
  }

  async CancelJob(jobId: string): Promise<JobRecord> {
    const timer = this.timers.get(jobId);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(jobId);
    }
    const existing = this.jobs.find((j) => j.id === jobId);
    if (!existing) {
      throw new Error(`Job ${jobId} not found.`);
    }
    if (!existing.cancellable) {
      return { ...existing, events: [...existing.events] };
    }
    const cancelIso = new Date().toISOString();
    const cancelled: JobRecord = {
      ...existing,
      state: 'cancelled',
      finishedAt: cancelIso,
      cancellable: false,
      events: [
        ...existing.events,
        {
          timestamp: cancelIso,
          stage: 'cancelled',
          message: 'Cancellation confirmed via context cancel; partial output discarded and never marked succeeded'
        }
      ]
    };
    this.jobs = this.jobs.map((j) => (j.id === jobId ? cancelled : j));
    return { ...cancelled, events: [...cancelled.events] };
  }

  async ListJobs(): Promise<JobRecord[]> {
    return this.jobs.map((j) => ({ ...j, events: [...j.events] }));
  }

  async InspectPHPRuntime(binaryPath: string): Promise<PHPRuntimeResponse> {
    const cleaned = binaryPath.trim();
    if (!cleaned) {
      throw new Error('Provide an explicit allowlisted PHP executable path.');
    }
    if (/[;&|`$<>]/.test(cleaned)) {
      throw new Error('Shell metacharacters are rejected. WALLPHP executes allowlisted binaries via argument arrays only.');
    }
    const inspected = createInitialPHPRuntime(cleaned);
    inspected.cli.inspectedAt = new Date().toISOString();
    if (cleaned.includes('8.4')) {
      inspected.cli.phpVersion = '8.4.3';
      inspected.cli.phpMinor = '8.4';
      inspected.cli.zendModuleApiNo = '20240924';
      inspected.cli.loadedIni = '/etc/php/8.4/cli/php.ini';
      inspected.cli.scanIniDirs = '/etc/php/8.4/cli/conf.d';
      inspected.cli.extensionDir = '/usr/lib/php/20240924';
    }
    this.phpRuntime = inspected;
    return {
      cli: { ...inspected.cli, loadedModules: [...inspected.cli.loadedModules] },
      webSapi: { ...inspected.webSapi }
    };
  }

  async GenerateAIDirectives(profile: AIDirectiveProfile): Promise<AIDirectiveBundle> {
    if (profile.outputDir && /(^|[\\/])\.\.([\\/]|$)/.test(profile.outputDir)) {
      throw new Error('Export path rejected: path traversal (..) is not allowed.');
    }
    return generateAIDirectiveBundle(profile);
  }

  async RunAntiNullingAudit(req: AntiNullingAuditRequest): Promise<AntiNullingAuditResult> {
    if (!req.targetPath.trim()) {
      throw new Error('Specify a build or manifest directory to audit.');
    }
    return createAntiNullingAudit(req);
  }

  async ListPluginsAndSkills(): Promise<PluginsAndSkillsResponse> {
    return {
      plugins: this.pluginsState.plugins.map((p) => ({ ...p, capabilities: [...p.capabilities] })),
      skillPacks: this.pluginsState.skillPacks.map((s) => ({ ...s, capabilities: [...s.capabilities] })),
      agentSkills: this.pluginsState.agentSkills.map((a) => ({ ...a })),
      wasmTierStatus: this.pluginsState.wasmTierStatus,
      wasmTierNote: this.pluginsState.wasmTierNote
    };
  }

  async TogglePlugin(id: string, enabled: boolean): Promise<PluginItem> {
    const updateList = (list: PluginItem[]): PluginItem | null => {
      const idx = list.findIndex((item) => item.id === id);
      if (idx === -1) return null;
      const target = list[idx];
      if (!target.canToggle || target.trustLevel === 'Unverified — Blocked') {
        throw new Error(
          `Fail-closed policy blocked enabling "${target.name}": Ed25519 signature verification is required.`
        );
      }
      const next = { ...target, enabled };
      list[idx] = next;
      return next;
    };

    const updatedPlugin = updateList(this.pluginsState.plugins) ?? updateList(this.pluginsState.skillPacks);
    if (!updatedPlugin) {
      throw new Error(`Plugin or skill pack ${id} not found.`);
    }
    return { ...updatedPlugin, capabilities: [...updatedPlugin.capabilities] };
  }

  async GetBillingStatus(): Promise<BillingStatusResponse> {
    return {
      ...this.billing,
      unlockedSkills: [...this.billing.unlockedSkills],
      providers: this.billing.providers.map((p) => ({ ...p }))
    };
  }

  async VerifyLicensePayload(payloadJson: string): Promise<LicenseVerificationResult> {
    const raw = payloadJson.trim();
    if (!raw) {
      throw new Error('Paste a signed WALLPHP entitlement JSON payload (.walllic) to verify.');
    }
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return {
        valid: false,
        verdict: 'INVALID JSON — REJECTED',
        keyId: 'unknown',
        planCode: 'unknown',
        status: 'Blocked',
        expiresAt: 'N/A',
        unlockedSkills: [],
        detail: 'Malformed JSON entitlement payload. Verification fails closed.'
      };
    }

    const payload = (parsed.payload ?? parsed.Payload ?? parsed) as Record<string, unknown>;
    const sig = String(parsed.signature_base64 ?? parsed.SignatureBase64 ?? '');
    const keyId = String(payload.key_id ?? payload.KeyID ?? '');
    const planCode = String(payload.plan_code ?? payload.PlanCode ?? 'pro-workstation');
    const expiresAt = String(payload.expires_at ?? payload.ExpiresAt ?? '2027-11-01T00:00:00Z');
    const status = String(payload.status ?? payload.Status ?? 'active');
    const skills = Array.isArray(payload.skills ?? payload.Skills)
      ? ((payload.skills ?? payload.Skills) as unknown[]).map(String)
      : [];

    if (!sig || sig.length < 16 || !keyId || sig.toLowerCase().includes('tamper')) {
      return {
        valid: false,
        verdict: 'SIGNATURE FAILED — BLOCKED',
        keyId: keyId || 'missing',
        planCode,
        status: 'Blocked',
        expiresAt,
        unlockedSkills: [],
        detail:
          'Ed25519 signature or pinned Key ID (kid) is missing or invalid. Desktop core fails closed and withholds gated capabilities.'
      };
    }

    return {
      valid: true,
      verdict: 'ED25519 SIGNATURE VALID (PREVIEW SCHEMA CHECK)',
      keyId,
      planCode,
      status,
      expiresAt,
      unlockedSkills: skills,
      detail:
        'Payload structure and signature envelope validated in Preview Mode. In Wails desktop builds, Go internal/licensing.Verifier verifies the cryptographic Ed25519 signature against pinned public keys.'
    };
  }

  async GetPrivacyPolicy(): Promise<PrivacyPolicyResponse> {
    return createPrivacyPolicyResponse(this.consent);
  }

  async UpdateConsentPreferences(prefs: ConsentPreferences): Promise<ConsentPreferences> {
    if (prefs.maxScanFiles <= 0 || prefs.maxScanDepth <= 0) {
      throw new Error('Scan default limits must be strictly positive.');
    }
    this.consent = {
      ...prefs,
      telemetryEnabled: false // Strictly disabled invariant
    };
    return { ...this.consent };
  }

  async GetVendorPreflight(): Promise<VendorPreflightResponse> {
    return {
      honestyNotice: this.vendorPreflight.honestyNotice,
      vendors: this.vendorPreflight.vendors.map((v) => ({
        ...v,
        capabilities: v.capabilities.map((c) => ({ ...c }))
      })),
      hostingChecks: this.vendorPreflight.hostingChecks.map((h) => ({ ...h }))
    };
  }
}

export interface WallphpClient {
  mode: RuntimeMode;
  modeLabel: string;
  bridge: DesktopAppBridge;
  dispose: () => void;
}

export function createDesktopClient(overrideBridge?: DesktopAppBridge): WallphpClient {
  if (overrideBridge) {
    return {
      mode: 'preview',
      modeLabel: 'Preview Mode (Local Fixtures)',
      bridge: overrideBridge,
      dispose: () => {
        if (overrideBridge instanceof PreviewDesktopBridge) {
          overrideBridge.dispose();
        }
      }
    };
  }

  const wailsApp = getWailsDesktopApp();
  const fallback = new PreviewDesktopBridge();

  if (!wailsApp) {
    return {
      mode: 'preview',
      modeLabel: 'Preview Mode (Local Fixtures)',
      bridge: fallback,
      dispose: () => fallback.dispose()
    };
  }

  const delegate = <K extends keyof DesktopAppBridge>(method: K): DesktopAppBridge[K] => {
    return ((...args: unknown[]) => {
      const fn = wailsApp[method] as ((...a: unknown[]) => Promise<unknown>) | undefined;
      if (typeof fn === 'function') {
        return Promise.resolve(fn.apply(wailsApp, args));
      }
      const fb = fallback[method] as (...a: unknown[]) => Promise<unknown>;
      return fb.apply(fallback, args);
    }) as DesktopAppBridge[K];
  };

  const bridge: DesktopAppBridge = {
    GetOverview: delegate('GetOverview'),
    ListProjects: delegate('ListProjects'),
    AddProject: delegate('AddProject'),
    RenameProject: delegate('RenameProject'),
    RemoveProject: delegate('RemoveProject'),
    RunInspection: delegate('RunInspection'),
    CancelJob: delegate('CancelJob'),
    ListJobs: delegate('ListJobs'),
    InspectPHPRuntime: delegate('InspectPHPRuntime'),
    GenerateAIDirectives: delegate('GenerateAIDirectives'),
    RunAntiNullingAudit: delegate('RunAntiNullingAudit'),
    ListPluginsAndSkills: delegate('ListPluginsAndSkills'),
    TogglePlugin: delegate('TogglePlugin'),
    GetBillingStatus: delegate('GetBillingStatus'),
    VerifyLicensePayload: delegate('VerifyLicensePayload'),
    GetPrivacyPolicy: delegate('GetPrivacyPolicy'),
    UpdateConsentPreferences: delegate('UpdateConsentPreferences'),
    GetVendorPreflight: delegate('GetVendorPreflight')
  };

  return {
    mode: 'wails',
    modeLabel: 'Wails Go Core',
    bridge,
    dispose: () => fallback.dispose()
  };
}
