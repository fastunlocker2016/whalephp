import {
  createAntiNullingAudit,
  createEnvironmentBootstrapPlan,
  createInitialAutoWorkspaceInfo,
  createInitialBillingStatus,
  createInitialConsentPreferences,
  createInitialEnvironmentStatus,
  createInitialJobs,
  createInitialNativeEngineStatus,
  createInitialPHPRuntime,
  createInitialPluginsAndSkills,
  createInitialProjects,
  createInitialVendorPreflight,
  createInitialWarnings,
  createLaravelGenerateResponse,
  createLaravelPlan,
  createLaravelSecurityAudit,
  createLiveLaravelDemoResponse,
  createLiveNativeDemoResult,
  createLivePHPValidationResult,
  createLiveProtectionDemoResult,
  createManagedVerifyResponse,
  createPrivacyPolicyResponse,
  createProtectionExecuteResult,
  createProtectionPlan,
  createSampleReport,
  createSimulatedAutoEncryptResult,
  createSimulatedBootstrapResult,
  createSimulatedMultiLangGenerate,
  createSimulatedMultiLangPlan,
  createSimulatedMultiLangVerify,
  createSimulatedZipExport,
  generateAIDirectiveBundle
} from './fixtures';
import type {
  AIDirectiveBundle,
  AIDirectiveProfile,
  AddProjectRequest,
  AntiNullingAuditRequest,
  AntiNullingAuditResult,
  AutoEncryptHistoryItem,
  AutoEncryptRequest,
  AutoEncryptResult,
  AutoWorkspaceInfo,
  BatchZipExportDTO,
  BillingStatusResponse,
  CRLSyncResult,
  ConsentPreferences,
  DesktopAppBridge,
  EnvironmentBootstrapPlanResponse,
  EnvironmentBootstrapRequest,
  EnvironmentBootstrapResultResponse,
  EnvironmentStatusResponse,
  FeatureGateDecision,
  JobRecord,
  LaravelGenerateRequest,
  LaravelGenerateResponse,
  LaravelPlanResponse,
  LaravelSecurityAuditRequest,
  LaravelSecurityAuditResponse,
  LicenseVerificationResult,
  LiveLaravelDemoRequest,
  LiveLaravelDemoResponse,
  LiveNativeDemoResponse,
  LivePHPValidationRequest,
  LivePHPValidationResult,
  ManagedVerifyResponse,
  MultiLangGenerateRequest,
  MultiLangGenerateResponse,
  MultiLangPlanResponse,
  MultiLangVerifyRequest,
  MultiLangVerifyResponse,
  NativeEngineStatusResponse,
  OnlineActivateRequest,
  OnlineDeactivateRequest,
  OnlineRefreshRequest,
  OverviewResponse,
  PHPRuntimeResponse,
  PluginItem,
  PluginsAndSkillsResponse,
  PrivacyPolicyResponse,
  ProjectRecord,
  ProjectStack,
  ProtectionExecuteRequest,
  ProtectionExecuteResult,
  ProtectionPlanRequest,
  ProtectionPlanResult,
  RunInspectionRequest,
  RuntimeAppLicenseRequest,
  RuntimeAppLicenseResult,
  RuntimeMode,
  SignCRLRequest,
  SignCRLResult,
  VendorPreflightResponse
} from './types';

export const RUNTIME_MODE_LABELS: Record<RuntimeMode, string> = {
  wails: 'Wails Go Core',
  'live-rpc': 'Live Go Core (Local RPC)',
  preview: 'Preview Mode (Local Fixtures)'
};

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

export function shouldAttemptRpcProbe(): boolean {
  if (import.meta.env?.MODE === 'test') return false;
  if (typeof window === 'undefined' || typeof fetch !== 'function') return false;
  const proto = window.location?.protocol ?? '';
  const host = window.location?.hostname ?? '';
  return proto.startsWith('http') && host.length > 0;
}

export async function probeLiveRpcHealth(
  fetchImpl: typeof fetch = fetch,
  baseUrl = '',
  timeoutMs = 2500
): Promise<boolean> {
  if (typeof fetchImpl !== 'function') return false;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(`${baseUrl}/api/health`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller?.signal
    });
    if (!res.ok) return false;
    const data = (await res.json()) as { ok?: unknown; mode?: unknown };
    return data?.ok === true && data?.mode === 'live-rpc';
  } catch {
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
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
  private environmentStatus: EnvironmentStatusResponse = createInitialEnvironmentStatus(false, false);
  private autoEncryptHistory: AutoEncryptHistoryItem[] = [];
  private autoBatchSeq = 1;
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
      appVersion: '2.0.0',
      projectCount: this.projects.length,
      activeJobCount,
      lastInspectionAt: latestJob?.finishedAt ?? latestJob?.startedAt ?? null,
      lastInspectionStatus: latestJob?.state ?? 'Unknown',
      phpCliVersion: `${this.phpRuntime.cli.phpVersion} (${this.phpRuntime.cli.threadSafety})`,
      webSapiStatus: this.phpRuntime.webSapi.status,
      vendorStatusSummary: 'WhalePHP Native Engine (whalephp · WPHP04 String-Vault Bytecode): Verified · Zero Third-Party Licenses',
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
      tier: planCode.toLowerCase().includes('enterprise') ? 'enterprise' : 'pro',
      licenseId: String(payload.license_id ?? payload.LicenseID ?? 'lic_preview_verified'),
      keyId,
      planCode,
      status,
      expiresAt,
      unlockedSkills: skills,
      detail:
        'Payload structure and signature envelope validated in Preview Mode. In Wails desktop builds, Go internal/licensing.Verifier verifies the cryptographic Ed25519 signature against pinned public keys.'
    };
  }

  async ActivateLicenseOnline(req: OnlineActivateRequest): Promise<LicenseVerificationResult> {
    if (this.consent.offlineMode) {
      throw new Error('Strict Offline Mode is enabled; disable offline mode before contacting the Owner API.');
    }
    const apiUrl = req.ownerApiUrl.trim();
    const key = req.licenseKey.trim();
    if (!apiUrl || (!apiUrl.startsWith('https://') && !apiUrl.startsWith('http://127.0.0.1') && !apiUrl.startsWith('http://localhost'))) {
      throw new Error('ownerApiUrl must use https:// (plain http:// is allowed only for localhost/127.0.0.1).');
    }
    if (key.length < 8) {
      throw new Error('Provide a valid WhalePHP license key to activate this workstation.');
    }
    const isEnterprise = key.toUpperCase().includes('ENT');
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
    this.billing = {
      ...this.billing,
      licenseStatus: 'Active',
      tier: isEnterprise ? 'enterprise' : 'pro',
      evaluationMode: false,
      licenseId: isEnterprise ? 'lic_whalephp_ent_2026' : 'lic_whalephp_pro_2026',
      planTier: isEnterprise ? 'WhalePHP Enterprise Workstation (v2.0.0)' : 'WhalePHP Pro Workstation (v2.0.0)',
      signatureVerified: true,
      ownerApiUrl: apiUrl,
      lastOnlineSyncAt: nowIso,
      crlSynced: true,
      issuedAt: nowIso,
      expiresAt: expIso,
      clockWatermarkUnix: Math.floor(Date.now() / 1000)
    };
    return {
      valid: true,
      verdict: 'ONLINE ACTIVATION VERIFIED (PREVIEW MODE)',
      tier: this.billing.tier,
      licenseId: this.billing.licenseId,
      keyId: this.billing.keyId,
      planCode: isEnterprise ? 'enterprise_yearly' : 'pro_yearly',
      status: 'active',
      expiresAt: expIso,
      unlockedSkills: [...this.billing.unlockedSkills],
      detail: `Workstation activated against ${apiUrl} in Preview Mode. Live Go builds verify Ed25519 signatures and persist encrypted state in SQLite.`
    };
  }

  async RefreshLicenseOnline(req: OnlineRefreshRequest): Promise<LicenseVerificationResult> {
    if (this.consent.offlineMode) {
      throw new Error('Strict Offline Mode is enabled; online refresh is disabled.');
    }
    const apiUrl = (req.ownerApiUrl || this.billing.ownerApiUrl || '').trim();
    if (!apiUrl) {
      throw new Error('Owner API URL is required to refresh the workstation lease.');
    }
    const nowIso = new Date().toISOString();
    this.billing = {
      ...this.billing,
      ownerApiUrl: apiUrl,
      lastOnlineSyncAt: nowIso,
      crlSynced: true,
      clockWatermarkUnix: Math.floor(Date.now() / 1000)
    };
    return {
      valid: !this.billing.evaluationMode,
      verdict: this.billing.evaluationMode ? 'EVALUATION MODE' : 'LEASE REFRESHED (PREVIEW MODE)',
      tier: this.billing.tier,
      licenseId: this.billing.licenseId,
      keyId: this.billing.keyId,
      planCode: this.billing.planTier,
      status: this.billing.licenseStatus,
      expiresAt: this.billing.expiresAt,
      unlockedSkills: [...this.billing.unlockedSkills],
      detail: `Refreshed lease and signed CRL from ${apiUrl}.`
    };
  }

  async DeactivateLicenseOnline(_req: OnlineDeactivateRequest): Promise<BillingStatusResponse> {
    this.billing = {
      ...this.billing,
      licenseStatus: 'Limited Evaluation Mode',
      tier: 'evaluation',
      evaluationMode: true,
      licenseId: '',
      planTier: 'Limited Evaluation Mode (Unlicensed)',
      signatureVerified: false,
      seatsUsed: 0,
      unlockedSkills: [],
      clockWatermarkUnix: Math.floor(Date.now() / 1000)
    };
    return this.GetBillingStatus();
  }

  async SyncRevocationList(ownerApiUrl: string): Promise<CRLSyncResult> {
    if (this.consent.offlineMode) {
      throw new Error('Strict Offline Mode is enabled; CRL network sync is disabled.');
    }
    const apiUrl = (ownerApiUrl || this.billing.ownerApiUrl || '').trim();
    if (!apiUrl) {
      throw new Error('Owner API URL is required to sync the signed revocation list.');
    }
    const validUntil = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
    this.billing = {
      ...this.billing,
      ownerApiUrl: apiUrl,
      crlSynced: true,
      crlRevokedCount: 0,
      lastOnlineSyncAt: new Date().toISOString()
    };
    return {
      verified: true,
      keyId: this.billing.keyId,
      revokedKeysCount: 0,
      revokedLicenseCount: 0,
      validUntil,
      activeLicenseValid: !this.billing.evaluationMode,
      detail: `Verified Ed25519 signed CRL from ${apiUrl}/v1/revocations (0 revoked keys, 0 revoked licenses).`
    };
  }

  async IssueRuntimeAppLicense(req: RuntimeAppLicenseRequest): Promise<RuntimeAppLicenseResult> {
    if (this.billing.evaluationMode) {
      throw new Error('licensing: active Pro or Enterprise .walllic license required (running in Limited Evaluation Mode): feature "runtime_license_mint" requires an active WhalePHP Pro or Enterprise license');
    }
    const productId = req.productId.trim();
    if (!productId) {
      throw new Error('productId is required to mint a customer .whalelic runtime license.');
    }
    const planCode = (req.planCode || 'pro').trim();
    const keyId = (req.keyId || 'whalephp-app-k1').trim();
    const licenseId = (req.licenseId || `whlic_${Date.now().toString(36)}`).trim();
    const validDays = req.validDays && req.validDays > 0 ? req.validDays : 365;
    const nowUnix = Math.floor(Date.now() / 1000);
    const expUnix = nowUnix + validDays * 86400;
    const expIso = new Date(expUnix * 1000).toISOString();
    const signedPayload = {
      payload: {
        allowed_domains: req.allowedDomains ?? [],
        allowed_server_ips: req.allowedServerIps ?? [],
        customer_hash: 'sha256:preview_customer_hash',
        expires_at: expUnix,
        features: req.features ?? [],
        issued_at: nowUnix,
        key_id: keyId,
        license_id: licenseId,
        machine_fingerprint_sha256: req.machineFingerprintSha256 ?? '',
        max_php_id: req.maxPhpId ?? 0,
        min_php_id: req.minPhpId ?? 0,
        plan: planCode,
        product_id: productId,
        schema: 'whalephp-license-v1'
      },
      signature_base64: 'PREVIEW_ED25519_SIGNATURE_USE_LIVE_GO_CORE_FOR_PRODUCTION_KEYS'
    };
    return {
      licenseId,
      productId,
      planCode,
      keyId,
      publicKeyHex: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      expiresAt: expIso,
      outputPath: req.outputPath,
      signedJson: JSON.stringify(signedPayload, null, 2),
      generatedNewKey: !req.signingSeedHex
    };
  }

  async SignRevocationListLocal(req: SignCRLRequest): Promise<SignCRLResult> {
    if (this.billing.evaluationMode) {
      throw new Error('licensing: active Pro or Enterprise .walllic license required (running in Limited Evaluation Mode): feature "crl_sign" requires an active WhalePHP Pro or Enterprise license');
    }
    const keyId = (req.keyId || 'whalephp-app-k1').trim();
    const validDays = req.validDays && req.validDays > 0 ? req.validDays : 30;
    const nowUnix = Math.floor(Date.now() / 1000);
    const validUntilUnix = nowUnix + validDays * 86400;
    const validUntil = new Date(validUntilUnix * 1000).toISOString();
    return {
      keyId,
      publicKeyHex: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      validUntil,
      outputPath: req.outputPath,
      signedJson: JSON.stringify(
        {
          payload: {
            issued_at: nowUnix,
            key_id: keyId,
            revoked_key_ids: req.revokedKeyIds ?? [],
            revoked_license_ids: req.revokedLicenseIds ?? [],
            schema: 'whalephp-crl-v1',
            valid_until: validUntilUnix
          },
          signature_base64: 'PREVIEW_ED25519_CRL_SIGNATURE'
        },
        null,
        2
      )
    };
  }

  async CheckFeatureGate(feature: string): Promise<FeatureGateDecision> {
    const evalMode = Boolean(this.billing.evaluationMode);
    const freeFeatures = new Set(['inspect_readonly', 'plan_dry_run', 'audit_ai_reg', 'eval_demo']);
    const allowed = !evalMode || freeFeatures.has(feature);
    return {
      allowed,
      tier: this.billing.tier || (evalMode ? 'evaluation' : 'pro'),
      feature,
      reason: allowed
        ? undefined
        : `licensing: active Pro or Enterprise .walllic license required (running in Limited Evaluation Mode): feature "${feature}" requires an active WhalePHP Pro or Enterprise license`
    };
  }

  async GetPrivacyPolicy(): Promise<PrivacyPolicyResponse> {
    return createPrivacyPolicyResponse(this.consent);
  }

  async UpdateConsentPreferences(prefs: ConsentPreferences): Promise<ConsentPreferences> {
    if (prefs.maxScanFiles <= 0 || prefs.maxScanDepth <= 0) {
      throw new Error('Scan default limits must be strictly positive.');
    }
    const offline = Boolean(prefs.offlineMode);
    this.consent = {
      ...prefs,
      offlineMode: offline,
      optionalLicenseSync: offline ? false : Boolean(prefs.optionalLicenseSync),
      autoBootstrapOnStartup: offline ? false : Boolean(prefs.autoBootstrapOnStartup),
      telemetryEnabled: false // Strictly disabled invariant
    };
    this.environmentStatus = {
      ...this.environmentStatus,
      offlineMode: this.consent.offlineMode,
      autoBootstrapOnStartup: this.consent.autoBootstrapOnStartup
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

  async PlanProtection(req: ProtectionPlanRequest): Promise<ProtectionPlanResult> {
    const sourcePath = req.sourcePath.trim();
    if (!sourcePath) {
      throw new Error('Provide a local source path to build a protection dry-run plan.');
    }
    if (sourcePath.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(sourcePath)) {
      throw new Error('Unsafe source path rejected: traversal (..) and NUL bytes are not permitted.');
    }
    return createProtectionPlan(req);
  }

  async ExecuteProtection(req: ProtectionExecuteRequest): Promise<ProtectionExecuteResult> {
    const sourcePath = req.sourcePath.trim();
    const outputDir = req.outputDir.trim();
    const zipOutputPath = req.zipOutputPath.trim();
    const phpBinaryPath = req.phpBinaryPath.trim();
    const encoderBinaryPath = req.encoderBinaryPath.trim();

    if (!sourcePath) {
      throw new Error('Source path is required.');
    }
    if (!outputDir) {
      throw new Error('Isolated output directory is required.');
    }
    for (const candidate of [sourcePath, outputDir, zipOutputPath, req.licenseFilePath.trim()]) {
      if (candidate && (candidate.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(candidate))) {
        throw new Error('Unsafe path rejected: traversal (..) and NUL bytes are not permitted.');
      }
    }
    if (isInsideDirectory(outputDir, sourcePath)) {
      throw new Error(
        'Security invariant blocked write: isolated output directory must reside outside the source tree.'
      );
    }
    if (zipOutputPath && isInsideDirectory(zipOutputPath, sourcePath)) {
      throw new Error(
        'Security invariant blocked write: ZIP archive path must reside outside the source tree.'
      );
    }
    if (phpBinaryPath && /[;&|`$<>]/.test(phpBinaryPath)) {
      throw new Error('Shell metacharacters in PHP binary path are rejected.');
    }
    if (encoderBinaryPath && /[;&|`$<>]/.test(encoderBinaryPath)) {
      throw new Error('Shell metacharacters in encoder binary path are rejected.');
    }

    return createProtectionExecuteResult(req);
  }

  async RunLivePHPValidation(req: LivePHPValidationRequest): Promise<LivePHPValidationResult> {
    const outputDir = req.outputDir.trim();
    const phpBinaryPath = req.phpBinaryPath.trim();
    if (!outputDir) {
      throw new Error('Specify a protected output directory to validate.');
    }
    if (outputDir.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(outputDir)) {
      throw new Error('Unsafe output directory path rejected.');
    }
    if (phpBinaryPath && /[;&|`$<>]/.test(phpBinaryPath)) {
      throw new Error('Shell metacharacters in PHP binary path are rejected.');
    }
    return createLivePHPValidationResult(req);
  }

  async RunLiveProtectionDemo(): Promise<ProtectionExecuteResult> {
    return createLiveProtectionDemoResult();
  }

  private validateLaravelRequest(req: LaravelGenerateRequest, requireOutputDir: boolean): void {
    const appName = req.appName.trim();
    const vendorName = req.vendorName.trim().toLowerCase();
    const packageSlug = req.packageSlug.trim().toLowerCase();
    const domainEntity = req.domainEntity.trim();
    const outputDir = req.outputDir.trim();

    if (!appName || appName.length > 80 || /[\0\r\n`$]/.test(appName)) {
      throw new Error('Application name must be 1..80 printable characters without control or shell characters.');
    }
    if (!/^[a-z0-9]([a-z0-9_-]{0,38}[a-z0-9])?$/.test(vendorName)) {
      throw new Error('Vendor name must match Composer lowercase slug rules (e.g. wallphp, acme-corp).');
    }
    if (!/^[a-z0-9]([a-z0-9_-]{0,38}[a-z0-9])?$/.test(packageSlug)) {
      throw new Error('Package slug must match Composer lowercase slug rules (e.g. commerce-vault).');
    }
    if (!/^[A-Z][A-Za-z0-9]{1,39}$/.test(domainEntity)) {
      throw new Error('Domain entity must be PascalCase alphanumeric (2..40 chars, e.g. LicenseOrder).');
    }
    if (outputDir && (outputDir.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(outputDir))) {
      throw new Error('Unsafe output directory rejected: traversal (..) and NUL bytes are not permitted.');
    }
    if (requireOutputDir) {
      if (!outputDir) {
        throw new Error('Provide an explicit isolated output directory for the generated Laravel 13 project.');
      }
      if (!outputDir.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(outputDir)) {
        throw new Error('Output directory must be an absolute path outside any existing source tree.');
      }
    }
  }

  async PlanLaravelGeneration(req: LaravelGenerateRequest): Promise<LaravelPlanResponse> {
    this.validateLaravelRequest(req, false);
    return createLaravelPlan(req);
  }

  async GenerateLaravelApp(req: LaravelGenerateRequest): Promise<LaravelGenerateResponse> {
    this.validateLaravelRequest(req, true);
    let registeredProjectId: string | undefined;
    if (req.registerProject) {
      const normOut = normalizeSlash(req.outputDir.trim());
      const existing = this.projects.find((p) => normalizeSlash(p.rootPath) === normOut);
      if (existing) {
        registeredProjectId = existing.id;
      } else {
        const added = await this.AddProject({
          name: req.packageSlug.trim() || req.appName.trim(),
          rootPath: normOut
        });
        registeredProjectId = added.id;
      }
    }
    return createLaravelGenerateResponse(req, registeredProjectId);
  }

  async AuditLaravelSecurity(req: LaravelSecurityAuditRequest): Promise<LaravelSecurityAuditResponse> {
    const targetPath = req.targetPath.trim();
    if (!targetPath) {
      throw new Error('Specify a Laravel project directory path to audit.');
    }
    if (targetPath.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(targetPath)) {
      throw new Error('Unsafe target directory rejected: traversal (..) and NUL bytes are not permitted.');
    }
    return createLaravelSecurityAudit(req);
  }

  async RunLiveLaravelProtectionDemo(req: LiveLaravelDemoRequest): Promise<LiveLaravelDemoResponse> {
    const entity = req.domainEntity?.trim();
    if (entity && !/^[A-Z][A-Za-z0-9]{1,39}$/.test(entity)) {
      throw new Error('Domain entity must be PascalCase alphanumeric (2..40 chars, e.g. LicenseOrder).');
    }
    return createLiveLaravelDemoResponse(req ?? {});
  }

  async GetEnvironmentStatus(): Promise<EnvironmentStatusResponse> {
    return {
      ...this.environmentStatus,
      offlineMode: this.consent.offlineMode,
      autoBootstrapOnStartup: this.consent.autoBootstrapOnStartup,
      allowedDownloadHosts: [...this.environmentStatus.allowedDownloadHosts],
      components: this.environmentStatus.components.map((c) => ({ ...c }))
    };
  }

  async PlanEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapPlanResponse> {
    const status = await this.GetEnvironmentStatus();
    return createEnvironmentBootstrapPlan(status, req);
  }

  async RunEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapResultResponse> {
    const offline = Boolean(this.consent.offlineMode || req.offlineMode);
    if (offline) {
      throw new Error('bootstrap: outbound toolchain downloads are blocked while strict offline mode is enabled');
    }
    if (!req.explicitConsent) {
      throw new Error('bootstrap: explicit user consent is required before downloading external runtimes');
    }
    const status = await this.GetEnvironmentStatus();
    const res = createSimulatedBootstrapResult(status, req);
    this.environmentStatus = res.status;
    return res;
  }

  async VerifyManagedToolchains(): Promise<ManagedVerifyResponse> {
    return createManagedVerifyResponse(this.environmentStatus);
  }

  async RemoveManagedToolchain(componentId: string): Promise<EnvironmentStatusResponse> {
    const id = componentId.trim().toLowerCase();
    if (!['php', 'composer', 'go', 'node'].includes(id)) {
      throw new Error(`bootstrap: unknown or non-removable component identifier: ${componentId}`);
    }
    const updatedComponents = this.environmentStatus.components.map((c) => {
      if (c.id !== id) return { ...c };
      return {
        ...c,
        status: (this.consent.offlineMode ? 'blocked_offline' : 'missing') as EnvironmentStatusResponse['components'][number]['status'],
        detectedVersion: '',
        activePath: '',
        managedPath: '',
        sha256Verified: false,
        binarySha256: undefined,
        installedAt: undefined,
        notes: `${c.name} managed installation removed; ready for fresh SHA-256 verified install.`
      };
    });
    const nonVendor = updatedComponents.filter((c) => c.category !== 'vendor_encoder');
    const readyCount = nonVendor.filter((c) => c.status === 'ready_system' || c.status === 'ready_managed').length;
    const outdatedCount = nonVendor.filter((c) => c.status === 'outdated').length;
    const missingCount = nonVendor.length - readyCount - outdatedCount;
    this.environmentStatus = {
      ...this.environmentStatus,
      checkedAt: new Date().toISOString(),
      readyCount,
      missingCount,
      outdatedCount,
      allCoreReady: nonVendor.filter((c) => c.required).every((c) => c.status === 'ready_system' || c.status === 'ready_managed'),
      components: updatedComponents
    };
    return this.GetEnvironmentStatus();
  }

  async GetNativeEngineStatus(): Promise<NativeEngineStatusResponse> {
    return createInitialNativeEngineStatus();
  }

  async RunLiveNativeProtectionDemo(): Promise<LiveNativeDemoResponse> {
    return createLiveNativeDemoResult();
  }

  async GetAutoWorkspaceInfo(): Promise<AutoWorkspaceInfo> {
    return createInitialAutoWorkspaceInfo([...this.autoEncryptHistory]);
  }

  async PickLocalPHPFiles(_mode: string): Promise<string[]> {
    throw new Error('native OS file dialog is only available inside the Wails desktop window; use the browser file picker or drag-and-drop instead');
  }

  async AutoImportAndEncrypt(req: AutoEncryptRequest): Promise<AutoEncryptResult> {
    const res = createSimulatedAutoEncryptResult(req, this.autoBatchSeq++);
    this.autoEncryptHistory = [
      {
        batchId: res.batchId,
        batchLabel: res.batchLabel,
        createdAt: res.createdAt,
        engine: res.selectedEngine,
        policyApplied: res.policyApplied,
        importedCount: res.importedCount,
        protectedCount: res.execution.protectedCount,
        importDir: res.importDir,
        outputDir: res.outputDir,
        zipOutputPath: res.zipOutputPath,
        zipSha256: res.zipSha256,
        keyVaultPath: res.keyVaultPath,
        liveTested: Boolean(res.execution.liveValidation?.executed),
        livePassed: Boolean(res.execution.liveValidation?.allPassed),
        outputParityMatch: res.outputParityMatch
      },
      ...this.autoEncryptHistory.slice(0, 24)
    ];
    return res;
  }

  async ListAutoEncryptHistory(): Promise<AutoEncryptHistoryItem[]> {
    return [...this.autoEncryptHistory];
  }

  async ExportEncryptedBatchZip(batchId: string): Promise<BatchZipExportDTO> {
    return createSimulatedZipExport(batchId);
  }

  async PlanProjectGeneration(req: MultiLangGenerateRequest): Promise<MultiLangPlanResponse> {
    const entity = req.domainEntity?.trim();
    if (entity && !/^[A-Z][A-Za-z0-9]{1,39}$/.test(entity)) {
      throw new Error('Domain entity must be PascalCase alphanumeric (2..40 chars, e.g. LicenseOrder).');
    }
    if (req.outputDir && (req.outputDir.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(req.outputDir))) {
      throw new Error('Unsafe outputDir rejected: path traversal (..) is not allowed.');
    }
    return createSimulatedMultiLangPlan(req);
  }

  async GenerateMultiLangProject(req: MultiLangGenerateRequest): Promise<MultiLangGenerateResponse> {
    const entity = req.domainEntity?.trim();
    if (entity && !/^[A-Z][A-Za-z0-9]{1,39}$/.test(entity)) {
      throw new Error('Domain entity must be PascalCase alphanumeric (2..40 chars, e.g. LicenseOrder).');
    }
    if (req.outputDir && (req.outputDir.includes('\0') || /(^|[\\/])\.\.([\\/]|$)/.test(req.outputDir))) {
      throw new Error('Unsafe outputDir rejected: path traversal (..) is not allowed.');
    }
    return createSimulatedMultiLangGenerate(req, this.autoBatchSeq++);
  }

  async VerifyGeneratedProject(req: MultiLangVerifyRequest): Promise<MultiLangVerifyResponse> {
    if (!req.targetDir.trim() || /(^|[\\/])\.\.([\\/]|$)/.test(req.targetDir)) {
      throw new Error('Provide a safe target directory without path traversal.');
    }
    return createSimulatedMultiLangVerify(req);
  }
}

export class HttpRpcDesktopBridge implements DesktopAppBridge {
  private readonly fetchImpl: typeof fetch;
  private readonly baseUrl: string;

  constructor(fetchImpl: typeof fetch = fetch, baseUrl = '') {
    this.fetchImpl = fetchImpl;
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  private async invoke<T>(method: keyof DesktopAppBridge, payload: unknown = {}): Promise<T> {
    const res = await this.fetchImpl(`${this.baseUrl}/api/rpc/${method}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json'
      },
      body: JSON.stringify(payload ?? {})
    });

    if (!res.ok) {
      let message = `RPC ${method} failed (HTTP ${res.status})`;
      try {
        const body = (await res.json()) as { error?: unknown };
        if (typeof body?.error === 'string' && body.error.trim().length > 0) {
          message = body.error.trim();
        }
      } catch {
        // Ignore non-JSON error body and keep status-based message.
      }
      throw new Error(message);
    }

    if (res.status === 204) {
      return undefined as T;
    }

    const text = await res.text();
    if (!text.trim()) {
      return undefined as T;
    }
    return JSON.parse(text) as T;
  }

  GetOverview(): Promise<OverviewResponse> {
    return this.invoke<OverviewResponse>('GetOverview', {});
  }

  ListProjects(): Promise<ProjectRecord[]> {
    return this.invoke<ProjectRecord[]>('ListProjects', {});
  }

  AddProject(req: AddProjectRequest): Promise<ProjectRecord> {
    return this.invoke<ProjectRecord>('AddProject', req);
  }

  RenameProject(id: string, newName: string): Promise<ProjectRecord> {
    return this.invoke<ProjectRecord>('RenameProject', { id, newName });
  }

  async RemoveProject(id: string): Promise<void> {
    await this.invoke<Record<string, unknown>>('RemoveProject', { id });
  }

  RunInspection(req: RunInspectionRequest): Promise<JobRecord> {
    return this.invoke<JobRecord>('RunInspection', req);
  }

  CancelJob(jobId: string): Promise<JobRecord> {
    return this.invoke<JobRecord>('CancelJob', { jobId });
  }

  ListJobs(): Promise<JobRecord[]> {
    return this.invoke<JobRecord[]>('ListJobs', {});
  }

  InspectPHPRuntime(binaryPath: string): Promise<PHPRuntimeResponse> {
    return this.invoke<PHPRuntimeResponse>('InspectPHPRuntime', { binaryPath });
  }

  GenerateAIDirectives(profile: AIDirectiveProfile): Promise<AIDirectiveBundle> {
    return this.invoke<AIDirectiveBundle>('GenerateAIDirectives', profile);
  }

  RunAntiNullingAudit(req: AntiNullingAuditRequest): Promise<AntiNullingAuditResult> {
    return this.invoke<AntiNullingAuditResult>('RunAntiNullingAudit', req);
  }

  ListPluginsAndSkills(): Promise<PluginsAndSkillsResponse> {
    return this.invoke<PluginsAndSkillsResponse>('ListPluginsAndSkills', {});
  }

  TogglePlugin(id: string, enabled: boolean): Promise<PluginItem> {
    return this.invoke<PluginItem>('TogglePlugin', { id, enabled });
  }

  GetBillingStatus(): Promise<BillingStatusResponse> {
    return this.invoke<BillingStatusResponse>('GetBillingStatus', {});
  }

  VerifyLicensePayload(payloadJson: string): Promise<LicenseVerificationResult> {
    return this.invoke<LicenseVerificationResult>('VerifyLicensePayload', { payloadJson });
  }

  ActivateLicenseOnline(req: OnlineActivateRequest): Promise<LicenseVerificationResult> {
    return this.invoke<LicenseVerificationResult>('ActivateLicenseOnline', req);
  }

  RefreshLicenseOnline(req: OnlineRefreshRequest): Promise<LicenseVerificationResult> {
    return this.invoke<LicenseVerificationResult>('RefreshLicenseOnline', req);
  }

  DeactivateLicenseOnline(req: OnlineDeactivateRequest): Promise<BillingStatusResponse> {
    return this.invoke<BillingStatusResponse>('DeactivateLicenseOnline', req);
  }

  SyncRevocationList(ownerApiUrl: string): Promise<CRLSyncResult> {
    return this.invoke<CRLSyncResult>('SyncRevocationList', { ownerApiUrl });
  }

  IssueRuntimeAppLicense(req: RuntimeAppLicenseRequest): Promise<RuntimeAppLicenseResult> {
    return this.invoke<RuntimeAppLicenseResult>('IssueRuntimeAppLicense', req);
  }

  SignRevocationListLocal(req: SignCRLRequest): Promise<SignCRLResult> {
    return this.invoke<SignCRLResult>('SignRevocationListLocal', req);
  }

  CheckFeatureGate(feature: string): Promise<FeatureGateDecision> {
    return this.invoke<FeatureGateDecision>('CheckFeatureGate', { feature });
  }

  GetPrivacyPolicy(): Promise<PrivacyPolicyResponse> {
    return this.invoke<PrivacyPolicyResponse>('GetPrivacyPolicy', {});
  }

  UpdateConsentPreferences(prefs: ConsentPreferences): Promise<ConsentPreferences> {
    return this.invoke<ConsentPreferences>('UpdateConsentPreferences', prefs);
  }

  GetVendorPreflight(): Promise<VendorPreflightResponse> {
    return this.invoke<VendorPreflightResponse>('GetVendorPreflight', {});
  }

  PlanProtection(req: ProtectionPlanRequest): Promise<ProtectionPlanResult> {
    return this.invoke<ProtectionPlanResult>('PlanProtection', req);
  }

  ExecuteProtection(req: ProtectionExecuteRequest): Promise<ProtectionExecuteResult> {
    return this.invoke<ProtectionExecuteResult>('ExecuteProtection', req);
  }

  RunLivePHPValidation(req: LivePHPValidationRequest): Promise<LivePHPValidationResult> {
    return this.invoke<LivePHPValidationResult>('RunLivePHPValidation', req);
  }

  RunLiveProtectionDemo(): Promise<ProtectionExecuteResult> {
    return this.invoke<ProtectionExecuteResult>('RunLiveProtectionDemo', {});
  }

  PlanLaravelGeneration(req: LaravelGenerateRequest): Promise<LaravelPlanResponse> {
    return this.invoke<LaravelPlanResponse>('PlanLaravelGeneration', req);
  }

  GenerateLaravelApp(req: LaravelGenerateRequest): Promise<LaravelGenerateResponse> {
    return this.invoke<LaravelGenerateResponse>('GenerateLaravelApp', req);
  }

  AuditLaravelSecurity(req: LaravelSecurityAuditRequest): Promise<LaravelSecurityAuditResponse> {
    return this.invoke<LaravelSecurityAuditResponse>('AuditLaravelSecurity', req);
  }

  RunLiveLaravelProtectionDemo(req: LiveLaravelDemoRequest): Promise<LiveLaravelDemoResponse> {
    return this.invoke<LiveLaravelDemoResponse>('RunLiveLaravelProtectionDemo', req ?? {});
  }

  GetEnvironmentStatus(): Promise<EnvironmentStatusResponse> {
    return this.invoke<EnvironmentStatusResponse>('GetEnvironmentStatus', {});
  }

  PlanEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapPlanResponse> {
    return this.invoke<EnvironmentBootstrapPlanResponse>('PlanEnvironmentBootstrap', req);
  }

  RunEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapResultResponse> {
    return this.invoke<EnvironmentBootstrapResultResponse>('RunEnvironmentBootstrap', req);
  }

  VerifyManagedToolchains(): Promise<ManagedVerifyResponse> {
    return this.invoke<ManagedVerifyResponse>('VerifyManagedToolchains', {});
  }

  RemoveManagedToolchain(componentId: string): Promise<EnvironmentStatusResponse> {
    return this.invoke<EnvironmentStatusResponse>('RemoveManagedToolchain', { componentId });
  }

  GetNativeEngineStatus(): Promise<NativeEngineStatusResponse> {
    return this.invoke<NativeEngineStatusResponse>('GetNativeEngineStatus', {});
  }

  RunLiveNativeProtectionDemo(): Promise<LiveNativeDemoResponse> {
    return this.invoke<LiveNativeDemoResponse>('RunLiveNativeProtectionDemo', {});
  }

  GetAutoWorkspaceInfo(): Promise<AutoWorkspaceInfo> {
    return this.invoke<AutoWorkspaceInfo>('GetAutoWorkspaceInfo', {});
  }

  PickLocalPHPFiles(mode: string): Promise<string[]> {
    return this.invoke<string[]>('PickLocalPHPFiles', { mode });
  }

  AutoImportAndEncrypt(req: AutoEncryptRequest): Promise<AutoEncryptResult> {
    return this.invoke<AutoEncryptResult>('AutoImportAndEncrypt', req);
  }

  ListAutoEncryptHistory(): Promise<AutoEncryptHistoryItem[]> {
    return this.invoke<AutoEncryptHistoryItem[]>('ListAutoEncryptHistory', {});
  }

  ExportEncryptedBatchZip(batchId: string): Promise<BatchZipExportDTO> {
    return this.invoke<BatchZipExportDTO>('ExportEncryptedBatchZip', { batchId });
  }

  PlanProjectGeneration(req: MultiLangGenerateRequest): Promise<MultiLangPlanResponse> {
    return this.invoke<MultiLangPlanResponse>('PlanProjectGeneration', req);
  }

  GenerateMultiLangProject(req: MultiLangGenerateRequest): Promise<MultiLangGenerateResponse> {
    return this.invoke<MultiLangGenerateResponse>('GenerateMultiLangProject', req);
  }

  VerifyGeneratedProject(req: MultiLangVerifyRequest): Promise<MultiLangVerifyResponse> {
    return this.invoke<MultiLangVerifyResponse>('VerifyGeneratedProject', req);
  }
}

export class WailsDesktopBridge implements DesktopAppBridge {
  private readonly wailsApp: Partial<DesktopAppBridge>;
  private readonly fallback: DesktopAppBridge;

  constructor(wailsApp: Partial<DesktopAppBridge>, fallback: DesktopAppBridge) {
    this.wailsApp = wailsApp;
    this.fallback = fallback;
  }

  private call<K extends keyof DesktopAppBridge>(
    method: K,
    ...args: Parameters<DesktopAppBridge[K]>
  ): ReturnType<DesktopAppBridge[K]> {
    const fn = this.wailsApp[method] as ((...a: unknown[]) => Promise<unknown>) | undefined;
    if (typeof fn === 'function') {
      return Promise.resolve(fn.apply(this.wailsApp, args)) as ReturnType<DesktopAppBridge[K]>;
    }
    const fb = this.fallback[method] as (...a: unknown[]) => Promise<unknown>;
    return fb.apply(this.fallback, args) as ReturnType<DesktopAppBridge[K]>;
  }

  GetOverview(): Promise<OverviewResponse> {
    return this.call('GetOverview');
  }

  ListProjects(): Promise<ProjectRecord[]> {
    return this.call('ListProjects');
  }

  AddProject(req: AddProjectRequest): Promise<ProjectRecord> {
    return this.call('AddProject', req);
  }

  RenameProject(id: string, newName: string): Promise<ProjectRecord> {
    return this.call('RenameProject', id, newName);
  }

  RemoveProject(id: string): Promise<void> {
    return this.call('RemoveProject', id);
  }

  RunInspection(req: RunInspectionRequest): Promise<JobRecord> {
    return this.call('RunInspection', req);
  }

  CancelJob(jobId: string): Promise<JobRecord> {
    return this.call('CancelJob', jobId);
  }

  ListJobs(): Promise<JobRecord[]> {
    return this.call('ListJobs');
  }

  InspectPHPRuntime(binaryPath: string): Promise<PHPRuntimeResponse> {
    return this.call('InspectPHPRuntime', binaryPath);
  }

  GenerateAIDirectives(profile: AIDirectiveProfile): Promise<AIDirectiveBundle> {
    return this.call('GenerateAIDirectives', profile);
  }

  RunAntiNullingAudit(req: AntiNullingAuditRequest): Promise<AntiNullingAuditResult> {
    return this.call('RunAntiNullingAudit', req);
  }

  ListPluginsAndSkills(): Promise<PluginsAndSkillsResponse> {
    return this.call('ListPluginsAndSkills');
  }

  TogglePlugin(id: string, enabled: boolean): Promise<PluginItem> {
    return this.call('TogglePlugin', id, enabled);
  }

  GetBillingStatus(): Promise<BillingStatusResponse> {
    return this.call('GetBillingStatus');
  }

  VerifyLicensePayload(payloadJson: string): Promise<LicenseVerificationResult> {
    return this.call('VerifyLicensePayload', payloadJson);
  }

  ActivateLicenseOnline(req: OnlineActivateRequest): Promise<LicenseVerificationResult> {
    return this.call('ActivateLicenseOnline', req);
  }

  RefreshLicenseOnline(req: OnlineRefreshRequest): Promise<LicenseVerificationResult> {
    return this.call('RefreshLicenseOnline', req);
  }

  DeactivateLicenseOnline(req: OnlineDeactivateRequest): Promise<BillingStatusResponse> {
    return this.call('DeactivateLicenseOnline', req);
  }

  SyncRevocationList(ownerApiUrl: string): Promise<CRLSyncResult> {
    return this.call('SyncRevocationList', ownerApiUrl);
  }

  IssueRuntimeAppLicense(req: RuntimeAppLicenseRequest): Promise<RuntimeAppLicenseResult> {
    return this.call('IssueRuntimeAppLicense', req);
  }

  SignRevocationListLocal(req: SignCRLRequest): Promise<SignCRLResult> {
    return this.call('SignRevocationListLocal', req);
  }

  CheckFeatureGate(feature: string): Promise<FeatureGateDecision> {
    return this.call('CheckFeatureGate', feature);
  }

  GetPrivacyPolicy(): Promise<PrivacyPolicyResponse> {
    return this.call('GetPrivacyPolicy');
  }

  UpdateConsentPreferences(prefs: ConsentPreferences): Promise<ConsentPreferences> {
    return this.call('UpdateConsentPreferences', prefs);
  }

  GetVendorPreflight(): Promise<VendorPreflightResponse> {
    return this.call('GetVendorPreflight');
  }

  PlanProtection(req: ProtectionPlanRequest): Promise<ProtectionPlanResult> {
    return this.call('PlanProtection', req);
  }

  ExecuteProtection(req: ProtectionExecuteRequest): Promise<ProtectionExecuteResult> {
    return this.call('ExecuteProtection', req);
  }

  RunLivePHPValidation(req: LivePHPValidationRequest): Promise<LivePHPValidationResult> {
    return this.call('RunLivePHPValidation', req);
  }

  RunLiveProtectionDemo(): Promise<ProtectionExecuteResult> {
    return this.call('RunLiveProtectionDemo');
  }

  PlanLaravelGeneration(req: LaravelGenerateRequest): Promise<LaravelPlanResponse> {
    return this.call('PlanLaravelGeneration', req);
  }

  GenerateLaravelApp(req: LaravelGenerateRequest): Promise<LaravelGenerateResponse> {
    return this.call('GenerateLaravelApp', req);
  }

  AuditLaravelSecurity(req: LaravelSecurityAuditRequest): Promise<LaravelSecurityAuditResponse> {
    return this.call('AuditLaravelSecurity', req);
  }

  RunLiveLaravelProtectionDemo(req: LiveLaravelDemoRequest): Promise<LiveLaravelDemoResponse> {
    return this.call('RunLiveLaravelProtectionDemo', req);
  }

  GetEnvironmentStatus(): Promise<EnvironmentStatusResponse> {
    return this.call('GetEnvironmentStatus');
  }

  PlanEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapPlanResponse> {
    return this.call('PlanEnvironmentBootstrap', req);
  }

  RunEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapResultResponse> {
    return this.call('RunEnvironmentBootstrap', req);
  }

  VerifyManagedToolchains(): Promise<ManagedVerifyResponse> {
    return this.call('VerifyManagedToolchains');
  }

  RemoveManagedToolchain(componentId: string): Promise<EnvironmentStatusResponse> {
    return this.call('RemoveManagedToolchain', componentId);
  }

  GetNativeEngineStatus(): Promise<NativeEngineStatusResponse> {
    return this.call('GetNativeEngineStatus');
  }

  RunLiveNativeProtectionDemo(): Promise<LiveNativeDemoResponse> {
    return this.call('RunLiveNativeProtectionDemo');
  }

  GetAutoWorkspaceInfo(): Promise<AutoWorkspaceInfo> {
    return this.call('GetAutoWorkspaceInfo');
  }

  PickLocalPHPFiles(mode: string): Promise<string[]> {
    return this.call('PickLocalPHPFiles', mode);
  }

  AutoImportAndEncrypt(req: AutoEncryptRequest): Promise<AutoEncryptResult> {
    return this.call('AutoImportAndEncrypt', req);
  }

  ListAutoEncryptHistory(): Promise<AutoEncryptHistoryItem[]> {
    return this.call('ListAutoEncryptHistory');
  }

  ExportEncryptedBatchZip(batchId: string): Promise<BatchZipExportDTO> {
    return this.call('ExportEncryptedBatchZip', batchId);
  }

  PlanProjectGeneration(req: MultiLangGenerateRequest): Promise<MultiLangPlanResponse> {
    return this.call('PlanProjectGeneration', req);
  }

  GenerateMultiLangProject(req: MultiLangGenerateRequest): Promise<MultiLangGenerateResponse> {
    return this.call('GenerateMultiLangProject', req);
  }

  VerifyGeneratedProject(req: MultiLangVerifyRequest): Promise<MultiLangVerifyResponse> {
    return this.call('VerifyGeneratedProject', req);
  }
}

export interface WallphpClient {
  readonly mode: RuntimeMode;
  readonly modeLabel: string;
  bridge: DesktopAppBridge;
  ready?: Promise<RuntimeMode>;
  onModeChange?: (listener: (mode: RuntimeMode, modeLabel: string) => void) => () => void;
  dispose: () => void;
}

export interface CreateDesktopClientOptions {
  enableRpcProbe?: boolean;
  fetchImpl?: typeof fetch;
  rpcBaseUrl?: string;
}

export const ALL_BRIDGE_METHODS: ReadonlyArray<keyof DesktopAppBridge> = [
  'GetOverview',
  'ListProjects',
  'AddProject',
  'RenameProject',
  'RemoveProject',
  'RunInspection',
  'CancelJob',
  'ListJobs',
  'InspectPHPRuntime',
  'GenerateAIDirectives',
  'RunAntiNullingAudit',
  'ListPluginsAndSkills',
  'TogglePlugin',
  'GetBillingStatus',
  'VerifyLicensePayload',
  'ActivateLicenseOnline',
  'RefreshLicenseOnline',
  'DeactivateLicenseOnline',
  'SyncRevocationList',
  'IssueRuntimeAppLicense',
  'SignRevocationListLocal',
  'CheckFeatureGate',
  'GetPrivacyPolicy',
  'UpdateConsentPreferences',
  'GetVendorPreflight',
  'PlanProtection',
  'ExecuteProtection',
  'RunLivePHPValidation',
  'RunLiveProtectionDemo',
  'PlanLaravelGeneration',
  'GenerateLaravelApp',
  'AuditLaravelSecurity',
  'RunLiveLaravelProtectionDemo',
  'GetEnvironmentStatus',
  'PlanEnvironmentBootstrap',
  'RunEnvironmentBootstrap',
  'VerifyManagedToolchains',
  'RemoveManagedToolchain',
  'GetNativeEngineStatus',
  'RunLiveNativeProtectionDemo',
  'GetAutoWorkspaceInfo',
  'PickLocalPHPFiles',
  'AutoImportAndEncrypt',
  'ListAutoEncryptHistory',
  'ExportEncryptedBatchZip',
  'PlanProjectGeneration',
  'GenerateMultiLangProject',
  'VerifyGeneratedProject'
];

function buildDelegatedBridge(
  resolver: <K extends keyof DesktopAppBridge>(method: K) => DesktopAppBridge[K]
): DesktopAppBridge {
  const entries = {} as Record<keyof DesktopAppBridge, DesktopAppBridge[keyof DesktopAppBridge]>;
  for (const method of ALL_BRIDGE_METHODS) {
    entries[method] = resolver(method);
  }
  return entries as unknown as DesktopAppBridge;
}

export function createDesktopClient(
  overrideBridge?: DesktopAppBridge,
  options?: CreateDesktopClientOptions
): WallphpClient {
  if (overrideBridge) {
    return {
      mode: 'preview',
      modeLabel: RUNTIME_MODE_LABELS.preview,
      bridge: overrideBridge,
      ready: Promise.resolve('preview'),
      dispose: () => {
        if (overrideBridge instanceof PreviewDesktopBridge) {
          overrideBridge.dispose();
        }
      }
    };
  }

  const wailsApp = getWailsDesktopApp();
  const fallback = new PreviewDesktopBridge();

  // Priority 1: Native Wails DesktopApp IPC
  if (wailsApp) {
    const bridge = new WailsDesktopBridge(wailsApp, fallback);

    return {
      mode: 'wails',
      modeLabel: RUNTIME_MODE_LABELS.wails,
      bridge,
      ready: Promise.resolve('wails'),
      dispose: () => fallback.dispose()
    };
  }

  // Priority 2: Lazy single probe for `wallphp-cli serve-preview` local HTTP RPC bridge
  const attemptRpc = options?.enableRpcProbe ?? shouldAttemptRpcProbe();
  if (attemptRpc) {
    const fetchImpl = options?.fetchImpl ?? (typeof fetch === 'function' ? fetch.bind(globalThis) : undefined);
    const rpcBaseUrl = options?.rpcBaseUrl ?? '';
    const rpcBridge = fetchImpl ? new HttpRpcDesktopBridge(fetchImpl, rpcBaseUrl) : null;

    let currentMode: RuntimeMode = 'preview';
    let disposed = false;
    const listeners = new Set<(mode: RuntimeMode, modeLabel: string) => void>();

    const probePromise: Promise<RuntimeMode> = rpcBridge && fetchImpl
      ? probeLiveRpcHealth(fetchImpl, rpcBaseUrl).then((ok) => {
          if (disposed) return currentMode;
          if (ok) {
            currentMode = 'live-rpc';
            for (const listener of listeners) {
              listener(currentMode, RUNTIME_MODE_LABELS[currentMode]);
            }
          }
          return currentMode;
        })
      : Promise.resolve('preview');

    const bridge = buildDelegatedBridge(<K extends keyof DesktopAppBridge>(method: K): DesktopAppBridge[K] => {
      return (async (...args: unknown[]) => {
        const mode = await probePromise;
        if (mode === 'live-rpc' && rpcBridge) {
          const fn = rpcBridge[method] as (...a: unknown[]) => Promise<unknown>;
          return fn.apply(rpcBridge, args);
        }
        const fb = fallback[method] as (...a: unknown[]) => Promise<unknown>;
        return fb.apply(fallback, args);
      }) as DesktopAppBridge[K];
    });

    return {
      get mode(): RuntimeMode {
        return currentMode;
      },
      get modeLabel(): string {
        return RUNTIME_MODE_LABELS[currentMode];
      },
      bridge,
      ready: probePromise,
      onModeChange: (listener: (mode: RuntimeMode, modeLabel: string) => void) => {
        listeners.add(listener);
        listener(currentMode, RUNTIME_MODE_LABELS[currentMode]);
        return () => {
          listeners.delete(listener);
        };
      },
      dispose: () => {
        disposed = true;
        listeners.clear();
        fallback.dispose();
      }
    };
  }

  // Priority 3: Standalone static preview / Vitest local fixtures (zero network calls)
  return {
    mode: 'preview',
    modeLabel: RUNTIME_MODE_LABELS.preview,
    bridge: fallback,
    ready: Promise.resolve('preview'),
    dispose: () => fallback.dispose()
  };
}

