export type ViewId =
  | 'overview'
  | 'projects'
  | 'inspect'
  | 'code-studio'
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
  id: string;
  name: string;
  versionLabel: string;
  installStatus: string;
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
  licenseStatus:
    | 'Active'
    | 'Offline Grace'
    | 'Expired'
    | 'Unlicensed / Free Tier'
    | 'Limited Evaluation Mode'
    | 'Revoked'
    | string;
  tier?: 'evaluation' | 'pro' | 'enterprise' | string;
  evaluationMode?: boolean;
  licenseId?: string;
  planTier: string;
  keyId: string;
  signatureVerified: boolean;
  seatsUsed: number;
  seatsMax: number;
  issuedAt: string;
  expiresAt: string;
  offlineGraceDaysRemaining: number;
  deviceHashPrefix: string;
  machineFingerprintPrefix?: string;
  ownerApiUrl?: string;
  lastOnlineSyncAt?: string;
  crlSynced?: boolean;
  crlRevokedCount?: number;
  clockWatermarkUnix?: number;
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
  tier?: string;
  licenseId?: string;
  keyId: string;
  planCode: string;
  status: string;
  expiresAt: string;
  unlockedSkills: string[];
  detail: string;
}

export interface OnlineActivateRequest {
  ownerApiUrl: string;
  licenseKey: string;
  deviceLabel?: string;
}

export interface OnlineRefreshRequest {
  ownerApiUrl?: string;
  licenseKey?: string;
}

export interface OnlineDeactivateRequest {
  ownerApiUrl?: string;
  licenseKey?: string;
}

export interface CRLSyncResult {
  verified: boolean;
  keyId: string;
  revokedKeysCount: number;
  revokedLicenseCount: number;
  validUntil: string;
  activeLicenseValid: boolean;
  detail: string;
}

export interface RuntimeAppLicenseRequest {
  licenseId?: string;
  productId: string;
  planCode: string;
  customerIdentifier?: string;
  allowedDomains?: string[];
  allowedServerIps?: string[];
  features?: string[];
  machineFingerprintSha256?: string;
  minPhpId?: number;
  maxPhpId?: number;
  validDays?: number;
  keyId?: string;
  signingSeedHex?: string;
  outputPath?: string;
}

export interface RuntimeAppLicenseResult {
  licenseId: string;
  productId: string;
  planCode: string;
  keyId: string;
  publicKeyHex: string;
  expiresAt: string;
  outputPath?: string;
  signedJson: string;
  generatedNewKey: boolean;
}

export interface SignCRLRequest {
  keyId: string;
  signingSeedHex: string;
  revokedKeyIds?: string[];
  revokedLicenseIds?: string[];
  validDays?: number;
  outputPath?: string;
}

export interface SignCRLResult {
  keyId: string;
  publicKeyHex: string;
  validUntil: string;
  outputPath?: string;
  signedJson: string;
}

export interface FeatureGateDecision {
  allowed: boolean;
  tier: string;
  feature: string;
  reason?: string;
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
  autoBootstrapOnStartup: boolean;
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
export type ProtectionEngine = 'whalephp-native' | 'wallphp-native' | 'sealed-envelope';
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
  allowedDomain?: string;
  expiresAtUnix?: number;
  strictRuntime?: boolean;
  stringVault?: boolean;
  stripPrivateSymbols?: boolean;
  requireRuntimeLicense?: boolean;
  evaluationDemo?: boolean;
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

export type LaravelScaffoldMode = 'official_composer' | 'blueprint';
export type LaravelLayerProfile = 'minimal' | 'standard' | 'enterprise';
export type CodeQualityLabel =
  | 'Planned'
  | 'Scaffolded'
  | 'Buildable'
  | 'Tested'
  | 'Security-reviewed'
  | 'Deployment-validated';

export interface LaravelGenerateRequest {
  appName: string;
  vendorName: string;
  packageSlug: string;
  domainEntity: string;
  phpConstraint: string;
  laravelConstraint: string;
  scaffoldMode: LaravelScaffoldMode;
  layerProfile: LaravelLayerProfile;
  includeApi: boolean;
  includeAuthPolicies: boolean;
  includeQueuesEvents: boolean;
  includeAiDirectives: boolean;
  includeNginxConfig: boolean;
  outputDir: string;
  registerProject: boolean;
}

export interface LaravelExtensionCheckDTO {
  name: string;
  required: boolean;
  category: string;
  present: boolean;
}

export interface LaravelLayerSummaryDTO {
  number: number;
  name: string;
  included: boolean;
  rationale: string;
  fileCount: number;
}

export interface LaravelPlannedFileDTO {
  relPath: string;
  layer: string;
  protectionDisposition: string;
  purpose: string;
}

export interface LaravelPlanResponse {
  plannedAt: string;
  composerPackageName: string;
  qualityLabel: CodeQualityLabel;
  phpCliVersion: string;
  phpCompatible: boolean;
  composerAvailable: boolean;
  composerVersion: string;
  allLaravel13ExtsOk: boolean;
  extensionChecks: LaravelExtensionCheckDTO[];
  layers: LaravelLayerSummaryDTO[];
  plannedFiles: LaravelPlannedFileDTO[];
  protectedTargetCount: number;
  readableTargetCount: number;
  warnings: string[];
  honestQualityNotice: string;
}

export interface LaravelSecurityFindingDTO {
  ruleId: string;
  severity: 'error' | 'warning' | 'info';
  category: string;
  relPath: string;
  line: number;
  title: string;
  detail: string;
  remediation: string;
}

export interface LaravelSecurityAuditRequest {
  targetPath: string;
}

export interface LaravelSecurityAuditResponse {
  auditedAt: string;
  targetPath: string;
  passed: boolean;
  score: number;
  filesScanned: number;
  errorCount: number;
  warningCount: number;
  rulesEvaluated: string[];
  findings: LaravelSecurityFindingDTO[];
  aiDirectivesPresent: boolean;
  honestLimitsNotice: string;
}

export interface LaravelGenerateResponse {
  generatedAt: string;
  outputDir: string;
  scaffoldModeUsed: LaravelScaffoldMode;
  laravelVersion: string;
  qualityLabel: CodeQualityLabel;
  filesWrittenCount: number;
  filesWritten: string[];
  projectTreeSha256: string;
  aiDirectivesAttached: boolean;
  registeredProjectId?: string;
  securityAudit: LaravelSecurityAuditResponse;
  plan: LaravelPlanResponse;
  warnings: string[];
  honestQualityNotice: string;
}

export interface LaravelGateStepDTO {
  name: string;
  command: string;
  executed: boolean;
  passed: boolean;
  skipped: boolean;
  exitCode: number;
  durationMs: number;
  summary: string;
  output: string;
}

export interface LaravelHTTPProbeDTO {
  path: string;
  method: string;
  passed: boolean;
  statusCode: number;
  bodyPreview: string;
  securityHeadersOk: boolean;
  aiDirectiveHeaders: boolean;
  durationMs: number;
  error?: string;
}

export interface LiveLaravelDemoRequest {
  appName?: string;
  domainEntity?: string;
  scaffoldMode?: LaravelScaffoldMode;
  layerProfile?: LaravelLayerProfile;
  runHttpTest?: boolean;
}

export interface LiveLaravelDemoResponse {
  validatedAt: string;
  hostOs: string;
  hostArch: string;
  phpVersion: string;
  laravelVersion: string;
  scaffoldMode: LaravelScaffoldMode;
  vendorInstalled: boolean;
  qualityLabel: CodeQualityLabel;
  passed: boolean;
  sourceUnchanged: boolean;
  zeroPlaintextPass: boolean;
  manifestVerified: boolean;
  securityAudit: LaravelSecurityAuditResponse;
  nativeGateSteps: LaravelGateStepDTO[];
  protectedBusinessFiles: string[];
  preservedLaravelEntrypoints: string[];
  protectedCliSteps: LaravelGateStepDTO[];
  protectedHttpProbes: LaravelHTTPProbeDTO[];
  tamperChecks: TamperTestResultDTO[];
  allTamperChecksPassed: boolean;
  strictRuntimeRejectedXdebug: boolean;
  warnings: string[];
  honestQualityNotice: string;
  honestProtectionBoundary: string;
}

export type EnvironmentComponentState =
  | 'ready_system'
  | 'ready_managed'
  | 'outdated'
  | 'missing'
  | 'guided_system_only'
  | 'vendor_licensed_required'
  | 'blocked_offline';

export interface EnvironmentComponentStatus {
  id: string;
  name: string;
  category: 'runtime' | 'compiler' | 'package_manager' | 'vcs' | 'vendor_encoder';
  required: boolean;
  status: EnvironmentComponentState;
  detectedVersion: string;
  requiredVersion: string;
  activePath: string;
  managedPath: string;
  sourceOrigin: string;
  autoDownloadable: boolean;
  canInstallNow: boolean;
  missingExtensions?: string[];
  sha256Verified: boolean;
  binarySha256?: string;
  installedAt?: string;
  notes: string;
  guidedCommand?: string;
}

export interface EnvironmentStatusResponse {
  hostOs: string;
  hostArch: string;
  toolchainsDir: string;
  checkedAt: string;
  offlineMode: boolean;
  autoBootstrapOnStartup: boolean;
  allCoreReady: boolean;
  readyCount: number;
  missingCount: number;
  outdatedCount: number;
  activePhpPath: string;
  allowedDownloadHosts: string[];
  components: EnvironmentComponentStatus[];
  honestyNotice: string;
}

export interface EnvironmentBootstrapRequest {
  components?: string[];
  forceReinstall?: boolean;
  explicitConsent: boolean;
  offlineMode?: boolean;
}

export interface EnvironmentPlanItem {
  componentId: string;
  name: string;
  action:
    | 'download_install'
    | 'already_ready'
    | 'guided_system_install'
    | 'vendor_license_required'
    | 'blocked_offline';
  targetVersion: string;
  officialOrigin: string;
  verificationMethod: string;
  targetDir: string;
  reason: string;
}

export interface EnvironmentBootstrapPlanResponse {
  hostOs: string;
  hostArch: string;
  toolchainsDir: string;
  plannedAt: string;
  offlineBlocked: boolean;
  consentRequired: boolean;
  downloadCount: number;
  allowedDownloadHosts: string[];
  items: EnvironmentPlanItem[];
  honestyNotice: string;
}

export interface ComponentInstallResult {
  componentId: string;
  name: string;
  status: 'installed' | 'skipped_ready' | 'guided_only' | 'vendor_blocked' | 'failed';
  version?: string;
  downloadUrl?: string;
  archiveSha256?: string;
  binaryPath?: string;
  binarySha256?: string;
  configPath?: string;
  smokeVerifyOutput?: string;
  durationMs: number;
  error?: string;
  note?: string;
}

export interface EnvironmentBootstrapResultResponse {
  startedAt: string;
  finishedAt: string;
  success: boolean;
  toolchainsDir: string;
  activePhpPath: string;
  results: ComponentInstallResult[];
  status: EnvironmentStatusResponse;
  honestyNotice: string;
}

export interface VerifiedComponentRecord {
  componentId: string;
  version: string;
  binaryPath: string;
  expectedSha256: string;
  actualSha256: string;
  passed: boolean;
  detail: string;
}

export interface ManagedVerifyResponse {
  checkedAt: string;
  allPassed: boolean;
  totalCount: number;
  records: VerifiedComponentRecord[];
}

export interface NativeEngineStatusResponse {
  ready: boolean;
  encoderReady: boolean;
  encoderPath: string;
  encoderVersion: string;
  loaderReady: boolean;
  loaderPath: string;
  loaderVersion: string;
  buildProfile?: string;
  builderReady?: boolean;
  builderPath?: string;
  coreVersion: string;
  format: string;
  bytecodeSupported?: boolean;
  bytecodeFormat?: string;
  stringVaultSupported?: boolean;
  runtimeLicensingSupported?: boolean;
  signedCrlSupported?: boolean;
  phpBinary: string;
  phpVersion: string;
  phpVersionId: number;
  zendModuleApiNo: number;
  threadSafety: string;
  sapi: string;
  strictRuntimeDefault: boolean;
  usesUserlandEval: boolean;
  verifiedPhpVersions: string[];
  plannedPhpVersions: string[];
  notes: string;
  honestyNotice: string;
}

export interface NativeSecurityCheckDTO {
  name: string;
  passed: boolean;
  exitCode: number;
  httpStatus?: number;
  detail: string;
}

export interface LiveNativeDemoResponse {
  passed: boolean;
  engine: string;
  format: string;
  bytecodeMode?: boolean;
  bytecodeFormat?: string;
  encoderVersion: string;
  loaderPath: string;
  loaderVersion: string;
  phpVersion: string;
  zendModuleApiNo: number;
  protectedFilesCount: number;
  sourceUnchanged: boolean;
  zeroPlaintextOnDisk: boolean;
  usesUserlandEval: boolean;
  cliDurationMs: number;
  cliOutput: string;
  httpStatus: number;
  httpDurationMs: number;
  httpOutput: string;
  opcacheCompatible: boolean;
  securityChecks: NativeSecurityCheckDTO[];
  securityChecksPassed: number;
  securityChecksTotal: number;
  protectedPreviewHeader: string;
  honestyNotice: string;
}

export interface AutoWorkspaceInfo {
  hostOs: string;
  hostArch: string;
  dataDir: string;
  importsDir: string;
  encryptedDir: string;
  exportsDir: string;
  vaultDir: string;
  activePhpBinary: string;
  activePhpVersion: string;
  nativeEncoderReady: boolean;
  nativeLoaderReady: boolean;
  nativeLoaderPath: string;
  recommendedEngine: string;
  recommendedEngineReason: string;
  nativeDialogsAvailable: boolean;
  recentBatches: AutoEncryptHistoryItem[];
}

export interface UploadedFileDTO {
  relPath: string;
  contentBase64: string;
}

export type AutoEngineChoice = 'auto' | 'wallphp-native' | 'sealed-envelope';

export interface AutoEncryptRequest {
  batchLabel?: string;
  uploadedFiles?: UploadedFileDTO[];
  localPaths?: string[];
  engine?: AutoEngineChoice;
  productId?: string;
  allowedDomain?: string;
  expiresAtUnix?: number;
  strictRuntime?: boolean;
  attachAiDirectives?: boolean;
  runLiveTest?: boolean;
  runHttpTest?: boolean;
  liveEntryRelPath?: string;
  stringVault?: boolean;
  stripPrivateSymbols?: boolean;
  requireRuntimeLicense?: boolean;
  evaluationDemo?: boolean;
}

export interface AutoEncryptHistoryItem {
  batchId: string;
  batchLabel: string;
  createdAt: string;
  engine: string;
  policyApplied: string;
  importedCount: number;
  protectedCount: number;
  importDir: string;
  outputDir: string;
  zipOutputPath: string;
  zipSha256: string;
  keyVaultPath: string;
  liveTested: boolean;
  livePassed: boolean;
  outputParityMatch: boolean;
}

export interface AutoEncryptResult {
  batchId: string;
  batchLabel: string;
  createdAt: string;
  requestedEngine: string;
  selectedEngine: string;
  engineSelectionReason: string;
  policyApplied: string;
  importedCount: number;
  importDir: string;
  outputDir: string;
  zipOutputPath: string;
  zipFileName: string;
  zipSha256: string;
  zipVerified: boolean;
  keyVaultPath: string;
  deployGuidePath: string;
  runCommandHint: string;
  entryRelPath: string;
  plaintextBaselineRan: boolean;
  plaintextBaselineOutput: string;
  outputParityMatch: boolean;
  zeroPlaintextVerified: boolean;
  encryptedPreviewPath: string;
  encryptedPreviewSnippet: string;
  execution: ProtectionExecuteResult;
}

export interface BatchZipExportDTO {
  batchId: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  contentBase64: string;
}

export type CodeStudioLanguage = 'laravel' | 'php' | 'go' | 'rust';

export interface MultiLangGenerateRequest {
  language: CodeStudioLanguage;
  projectName: string;
  vendorName: string;
  packageSlug: string;
  modulePath: string;
  domainEntity: string;
  layerProfile: LaravelLayerProfile;
  outputDir: string;
  includeDocker: boolean;
  includeCi: boolean;
  includeAiDirectives: boolean;
  runNativeGates: boolean;
  autoProtectBytecode: boolean;
  registerProject: boolean;
}

export interface MultiLangPlanResponse {
  plannedAt: string;
  language: CodeStudioLanguage;
  runtimeTarget: string;
  toolchainName: string;
  toolchainReady: boolean;
  toolchainVersion: string;
  supportsNativeBytecode: boolean;
  plannedFiles: LaravelPlannedFileDTO[];
  protectedTargetCount: number;
  readableTargetCount: number;
  qualityLabel: CodeQualityLabel;
  warnings: string[];
  honestQualityNotice: string;
  honestProtectionBoundary: string;
}

export interface NativeGateCheckDTO {
  name: string;
  command: string;
  passed: boolean;
  skipped: boolean;
  durationMs: number;
  detail: string;
}

export interface MultiLangVerifyRequest {
  language: CodeStudioLanguage;
  targetDir: string;
}

export interface MultiLangVerifyResponse {
  verifiedAt: string;
  language: CodeStudioLanguage;
  outputDir: string;
  qualityLabel: CodeQualityLabel;
  allPassed: boolean;
  passedCount: number;
  totalCount: number;
  gates: NativeGateCheckDTO[];
  antiNullingCount: number;
  laravelAudit?: LaravelSecurityAuditResponse;
  honestQualityNotice: string;
}

export interface MultiLangGenerateResponse {
  generatedAt: string;
  language: CodeStudioLanguage;
  outputDir: string;
  qualityLabel: CodeQualityLabel;
  filesWrittenCount: number;
  filesWritten: string[];
  registeredProjectId?: string;
  plan: MultiLangPlanResponse;
  verification?: MultiLangVerifyResponse;
  autoProtection?: AutoEncryptResult;
  warnings: string[];
  honestQualityNotice: string;
  honestProtectionBoundary: string;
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
  ActivateLicenseOnline(req: OnlineActivateRequest): Promise<LicenseVerificationResult>;
  RefreshLicenseOnline(req: OnlineRefreshRequest): Promise<LicenseVerificationResult>;
  DeactivateLicenseOnline(req: OnlineDeactivateRequest): Promise<BillingStatusResponse>;
  SyncRevocationList(ownerApiUrl: string): Promise<CRLSyncResult>;
  IssueRuntimeAppLicense(req: RuntimeAppLicenseRequest): Promise<RuntimeAppLicenseResult>;
  SignRevocationListLocal(req: SignCRLRequest): Promise<SignCRLResult>;
  CheckFeatureGate(feature: string): Promise<FeatureGateDecision>;
  GetPrivacyPolicy(): Promise<PrivacyPolicyResponse>;
  UpdateConsentPreferences(prefs: ConsentPreferences): Promise<ConsentPreferences>;
  GetVendorPreflight(): Promise<VendorPreflightResponse>;
  PlanProtection(req: ProtectionPlanRequest): Promise<ProtectionPlanResult>;
  ExecuteProtection(req: ProtectionExecuteRequest): Promise<ProtectionExecuteResult>;
  RunLivePHPValidation(req: LivePHPValidationRequest): Promise<LivePHPValidationResult>;
  RunLiveProtectionDemo(): Promise<ProtectionExecuteResult>;
  PlanLaravelGeneration(req: LaravelGenerateRequest): Promise<LaravelPlanResponse>;
  GenerateLaravelApp(req: LaravelGenerateRequest): Promise<LaravelGenerateResponse>;
  AuditLaravelSecurity(req: LaravelSecurityAuditRequest): Promise<LaravelSecurityAuditResponse>;
  RunLiveLaravelProtectionDemo(req: LiveLaravelDemoRequest): Promise<LiveLaravelDemoResponse>;
  GetEnvironmentStatus(): Promise<EnvironmentStatusResponse>;
  PlanEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapPlanResponse>;
  RunEnvironmentBootstrap(req: EnvironmentBootstrapRequest): Promise<EnvironmentBootstrapResultResponse>;
  VerifyManagedToolchains(): Promise<ManagedVerifyResponse>;
  RemoveManagedToolchain(componentId: string): Promise<EnvironmentStatusResponse>;
  GetNativeEngineStatus(): Promise<NativeEngineStatusResponse>;
  RunLiveNativeProtectionDemo(): Promise<LiveNativeDemoResponse>;
  GetAutoWorkspaceInfo(): Promise<AutoWorkspaceInfo>;
  PickLocalPHPFiles(mode: string): Promise<string[]>;
  AutoImportAndEncrypt(req: AutoEncryptRequest): Promise<AutoEncryptResult>;
  ListAutoEncryptHistory(): Promise<AutoEncryptHistoryItem[]>;
  ExportEncryptedBatchZip(batchId: string): Promise<BatchZipExportDTO>;
  PlanProjectGeneration(req: MultiLangGenerateRequest): Promise<MultiLangPlanResponse>;
  GenerateMultiLangProject(req: MultiLangGenerateRequest): Promise<MultiLangGenerateResponse>;
  VerifyGeneratedProject(req: MultiLangVerifyRequest): Promise<MultiLangVerifyResponse>;
}

export type RuntimeMode = 'wails' | 'live-rpc' | 'preview';
