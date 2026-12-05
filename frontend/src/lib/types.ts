export type ViewId =
  | 'overview'
  | 'projects'
  | 'inspect'
  | 'protection'
  | 'ai-policy'
  | 'skills'
  | 'runtime'
  | 'billing'
  | 'settings';

export type CompatibilityStatus =
  | 'Verified'
  | 'Vendor-stated'
  | 'Planned'
  | 'Blocked'
  | 'Unsupported'
  | 'Unknown';

export type JobState =
  | 'queued'
  | 'preflight'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled';

export type ProjectStack = 'Laravel' | 'PHP' | 'Go' | 'Rust' | 'Unknown';

export interface WorkspaceWarning {
  id: string;
  severity: 'warning' | 'error' | 'info';
  title: string;
  detail: string;
  actionLabel?: string;
  targetView?: ViewId;
}

export interface ProjectRecord {
  id: string;
  name: string;
  rootPath: string;
  stack: ProjectStack;
  phpConstraint: string;
  composerLockPresent: boolean;
  readOnlyLocked: boolean;
  lastScanAt: string | null;
  lastScanDigest: string | null;
  lastScanStatus: CompatibilityStatus | JobState;
  fileCount: number;
  totalBytes: number;
}

export interface AddProjectRequest {
  name: string;
  rootPath: string;
}

export interface ScanProfile {
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
  maxDepth: number;
  timeoutSeconds: number;
  followSymlinks: false; // Strictly locked OFF per security invariant
  excludeDirs: string[];
}

export interface RunInspectionRequest {
  projectId: string;
  outputDir: string;
  profile: ScanProfile;
}

export interface JobEvent {
  timestamp: string;
  stage: JobState;
  message: string;
}

export interface InspectionFileSummary {
  relPath: string;
  category: 'protected-candidate' | 'intentionally-readable' | 'excluded' | 'warning';
  sizeBytes: number;
  sha256Prefix: string;
  note: string;
}

export interface InspectionReport {
  reportId: string;
  projectId: string;
  projectName: string;
  generatedAt: string;
  outputDir: string;
  reportSha256: string;
  sourceTreeSha256: string;
  digestVerified: boolean;
  filesScanned: number;
  totalBytes: number;
  excludedCount: number;
  excludedPaths: string[];
  warnings: string[];
  actionPlan: InspectionFileSummary[];
  jsonPreview: string;
  markdownPreview: string;
}

export interface JobRecord {
  id: string;
  projectId: string;
  projectName: string;
  kind: 'inspection-dry-run' | 'php-runtime-probe' | 'anti-nulling-audit';
  state: JobState;
  startedAt: string;
  finishedAt: string | null;
  elapsedSeconds: number;
  filesProcessed: number;
  cancellable: boolean;
  events: JobEvent[];
  report?: InspectionReport;
  error?: string;
}

export interface OverviewResponse {
  workspaceName: string;
  workspaceDir: string;
  sqlitePath: string;
  localFirstOnly: boolean;
  aiEgressBlocked: boolean;
  offlineMode: boolean;
  appVersion: string;
  projectCount: number;
  activeJobCount: number;
  lastInspectionAt: string | null;
  lastInspectionStatus: JobState | 'Unknown';
  phpCliVersion: string;
  webSapiStatus: CompatibilityStatus;
  vendorStatusSummary: string;
  licenseStatus: string;
  warnings: WorkspaceWarning[];
  recentProjects: ProjectRecord[];
  recentJobs: JobRecord[];
}

export interface PHPCLIFingerprint {
  executablePath: string;
  phpVersion: string;
  phpMinor: string;
  zendModuleApiNo: string;
  architecture: string;
  threadSafety: 'NTS' | 'ZTS' | 'Unknown';
  buildMode: 'Release' | 'Debug' | 'Unknown';
  osAndLibc: string;
  loadedIni: string;
  scanIniDirs: string;
  extensionDir: string;
  loadedModules: string[];
  inspectedAt: string;
  status: CompatibilityStatus;
}

export interface PHPWebSAPIFingerprint {
  status: CompatibilityStatus;
  sapi: string;
  note: string;
  inspectedAt: string | null;
}

export interface PHPRuntimeResponse {
  cli: PHPCLIFingerprint;
  webSapi: PHPWebSAPIFingerprint;
}

export interface VendorCapabilityRow {
  target: string;
  capability: string;
  status: CompatibilityStatus;
  notes: string;
}

export interface VendorPreflightCard {
  id: 'phpcube' | 'ioncube';
  name: string;
  versionLabel: string;
  installStatus: 'Not Detected' | 'Detected — Unverified' | 'Ready';
  licensePrerequisiteState: string;
  overallStatus: CompatibilityStatus;
  architectureNotes: string;
  capabilities: VendorCapabilityRow[];
}

export interface HostingPreflightItem {
  platform: string;
  check: string;
  status: CompatibilityStatus;
  remediation: string;
}

export interface VendorPreflightResponse {
  honestyNotice: string;
  vendors: VendorPreflightCard[];
  hostingChecks: HostingPreflightItem[];
}

export interface AIDirectiveProfile {
  domain: string;
  contactEmail: string;
  policyUrl: string;
  outputDir: string;
  includeRobotsTxt: boolean;
  includeWellKnown: boolean;
  includeHttpHeaders: boolean;
  includeIdeIgnores: boolean;
  protectedDirs: string[];
}

export interface GeneratedDirectiveFile {
  id: string;
  filename: string;
  standard: string;
  sha256Prefix: string;
  content: string;
}

export interface AIDirectiveBundle {
  generatedAt: string;
  outputDir: string;
  honestLimitsNotice: string;
  egressGuardActive: boolean;
  crawlerCount: number;
  files: GeneratedDirectiveFile[];
}

export interface AntiNullingFinding {
  ruleId: 'AN-001' | 'AN-002' | 'AN-003' | 'AN-004' | 'AN-005';
  severity: 'error' | 'warning';
  relPath: string;
  title: string;
  detail: string;
}

export interface AntiNullingAuditRequest {
  targetPath: string;
  verifyManifestSignature: boolean;
  simulateTamper?: boolean;
}

export interface AntiNullingAuditResult {
  auditedAt: string;
  targetPath: string;
  verdict: 'PASS' | 'TAMPERED / UNSIGNED — BLOCKED';
  signatureStatus: CompatibilityStatus;
  keyId: string;
  filesVerified: number;
  manifestSha256: string;
  egressGuardStatus: string;
  honestLimitsNotice: string;
  findings: AntiNullingFinding[];
}

export interface PluginItem {
  id: string;
  name: string;
  version: string;
  kind: 'built-in-plugin' | 'signed-skill-pack';
  description: string;
  trustLevel: 'Built-in' | 'Ed25519 Verified' | 'Unverified — Blocked';
  sha256Prefix: string;
  keyId: string;
  capabilities: string[];
  enabled: boolean;
  canToggle: boolean;
}

export interface WorkspaceAgentSkill {
  name: string;
  path: string;
  description: string;
  lineCount: number;
  frontmatterValid: boolean;
}

export interface PluginsAndSkillsResponse {
  plugins: PluginItem[];
  skillPacks: PluginItem[];
  agentSkills: WorkspaceAgentSkill[];
  wasmTierStatus: CompatibilityStatus;
  wasmTierNote: string;
}

export interface MoRProviderSummary {
  id: 'paddle' | 'polar' | 'stripe' | 'lemon_squeezy';
  name: string;
  role: string;
  status: CompatibilityStatus | 'Deprecated';
  pciBoundary: string;
  notes: string;
}

export interface BillingStatusResponse {
  licenseStatus: 'Active' | 'Offline Grace' | 'Expired' | 'Unlicensed / Free Tier' | 'Revoked';
  planTier: string;
  keyId: string;
  signatureVerified: boolean;
  seatsUsed: number;
  seatsMax: number;
  issuedAt: string;
  expiresAt: string;
  offlineGraceDaysRemaining: number;
  deviceHashPrefix: string;
  unlockedSkills: string[];
  activeProvider: 'paddle' | 'polar' | 'stripe';
  portalUrl: string;
  pciNotice: string;
  sunsetNotice: string;
  providers: MoRProviderSummary[];
}

export interface LicenseVerificationResult {
  valid: boolean;
  verdict: string;
  keyId: string;
  planCode: string;
  status: string;
  expiresAt: string;
  unlockedSkills: string[];
  detail: string;
}

export interface PrivacyPolicySection {
  id: string;
  heading: string;
  citation: string;
  body: string;
  bullets: string[];
}

export interface ConsentPreferences {
  localFirstOnly: boolean;
  blockAIEgress: boolean;
  offlineMode: boolean;
  optionalLicenseSync: boolean;
  telemetryEnabled: false; // Strictly off in WALLPHP desktop
  defaultOutputDir: string;
  defaultPhpBinary: string;
  maxScanFiles: number;
  maxScanDepth: number;
}

export interface PrivacyPolicyResponse {
  policyVersion: string;
  effectiveDate: string;
  summary: string;
  gdprCompliance: string;
  ccpaCompliance: string;
  redactionPatterns: string[];
  sections: PrivacyPolicySection[];
  preferences: ConsentPreferences;
}

export type ProtectionInputMode = 'directory' | 'single_file' | 'zip';
export type ProtectionEngine = 'sealed-envelope' | 'phpcube' | 'ioncube';
export type ProtectionDisposition =
  | 'protected'
  | 'intentionally_readable'
  | 'excluded'
  | 'generated'
  | 'runtime_dependency';

export interface ProtectionPlanRequest {
  sourcePath: string;
  inputMode: ProtectionInputMode;
  engine: ProtectionEngine;
  productId: string;
  protectRoutes: boolean;
}

export interface ProtectionFilePlanDTO {
  relPath: string;
  disposition: ProtectionDisposition;
  sizeBytes: number;
  sha256: string;
  reason: string;
}

export interface ProtectionPlanResult {
  sourcePath: string;
  inputMode: string;
  engine: string;
  productId: string;
  sourceTreeDigestSha256: string;
  protectedCount: number;
  readableCount: number;
  excludedCount: number;
  files: ProtectionFilePlanDTO[];
  warnings: string[];
  honestyNotice: string;
}

export interface ProtectionExecuteRequest {
  sourcePath: string;
  outputDir: string;
  zipOutputPath: string;
  inputMode: ProtectionInputMode;
  engine: ProtectionEngine;
  productId: string;
  protectRoutes: boolean;
  attachAiDirectives: boolean;
  runLiveTest: boolean;
  liveEntryRelPath: string;
  runHttpTest: boolean;
  phpBinaryPath: string;
  encoderBinaryPath: string;
  licenseFilePath: string;
}

export interface TamperTestResultDTO {
  name: string;
  passed: boolean;
  exitCode: number;
  errorOutput: string;
  summary: string;
}

export interface LivePHPValidationResult {
  executed: boolean;
  skippedReason: string;
  hostOs: string;
  hostArch: string;
  phpVersion: string;
  threadSafety: string;
  webSapiStatus: string;
  zeroPlaintextPass: boolean;
  cliSuccess: boolean;
  cliExitCode: number;
  cliOutput: string;
  cliDurationMs: number;
  httpTested: boolean;
  httpSuccess: boolean;
  httpStatus: number;
  httpOutput: string;
  httpDurationMs: number;
  tamperTests: TamperTestResultDTO[];
  allPassed: boolean;
}

export interface LivePHPValidationRequest {
  outputDir: string;
  entryRelPath: string;
  phpBinaryPath: string;
  runHttpTest: boolean;
  productId: string;
}

export interface ProtectionExecuteResult {
  engine: string;
  productId: string;
  outputDir: string;
  zipOutputPath: string;
  zipVerified: boolean;
  zipSha256: string;
  sourceUnchanged: boolean;
  sourceTreeDigestSha256: string;
  protectedCount: number;
  readableCount: number;
  excludedCount: number;
  generatedCount: number;
  manifestVerified: boolean;
  manifestKeyId: string;
  antiNullErrorCount: number;
  aiDirectivesAttached: boolean;
  files: ProtectionFilePlanDTO[];
  warnings: string[];
  honestyNotice: string;
  liveValidation?: LivePHPValidationResult;
}

export interface DesktopAppBridge {
  GetOverview(): Promise<OverviewResponse>;
  ListProjects(): Promise<ProjectRecord[]>;
  AddProject(req: AddProjectRequest): Promise<ProjectRecord>;
  RenameProject(id: string, newName: string): Promise<ProjectRecord>;
  RemoveProject(id: string): Promise<void>;
  RunInspection(req: RunInspectionRequest): Promise<JobRecord>;
  CancelJob(jobId: string): Promise<JobRecord>;
  ListJobs(): Promise<JobRecord[]>;
  InspectPHPRuntime(binaryPath: string): Promise<PHPRuntimeResponse>;
  GenerateAIDirectives(profile: AIDirectiveProfile): Promise<AIDirectiveBundle>;
  RunAntiNullingAudit(req: AntiNullingAuditRequest): Promise<AntiNullingAuditResult>;
  ListPluginsAndSkills(): Promise<PluginsAndSkillsResponse>;
  TogglePlugin(id: string, enabled: boolean): Promise<PluginItem>;
  GetBillingStatus(): Promise<BillingStatusResponse>;
  VerifyLicensePayload(payloadJson: string): Promise<LicenseVerificationResult>;
  GetPrivacyPolicy(): Promise<PrivacyPolicyResponse>;
  UpdateConsentPreferences(prefs: ConsentPreferences): Promise<ConsentPreferences>;
  GetVendorPreflight(): Promise<VendorPreflightResponse>;
  PlanProtection(req: ProtectionPlanRequest): Promise<ProtectionPlanResult>;
  ExecuteProtection(req: ProtectionExecuteRequest): Promise<ProtectionExecuteResult>;
  RunLivePHPValidation(req: LivePHPValidationRequest): Promise<LivePHPValidationResult>;
  RunLiveProtectionDemo(): Promise<ProtectionExecuteResult>;
}

export type RuntimeMode = 'wails' | 'live-rpc' | 'preview';
