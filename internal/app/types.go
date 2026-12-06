package app

import "github.com/fastunlocker2016/whalephp/internal/version"

// AppVersion is the current WALLPHP desktop core version injected via internal/version.
var AppVersion = version.Version

// WorkspaceWarning represents an actionable posture or compatibility notice displayed on Overview.
type WorkspaceWarning struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	ActionLabel string `json:"actionLabel,omitempty"`
	TargetView  string `json:"targetView,omitempty"`
}

// ProjectRecord mirrors frontend/src/lib/types.ts ProjectRecord.
type ProjectRecord struct {
	ID                  string  `json:"id"`
	Name                string  `json:"name"`
	RootPath            string  `json:"rootPath"`
	Stack               string  `json:"stack"`
	PHPConstraint       string  `json:"phpConstraint"`
	ComposerLockPresent bool    `json:"composerLockPresent"`
	ReadOnlyLocked      bool    `json:"readOnlyLocked"`
	LastScanAt          *string `json:"lastScanAt"`
	LastScanDigest      *string `json:"lastScanDigest"`
	LastScanStatus      string  `json:"lastScanStatus"`
	FileCount           int     `json:"fileCount"`
	TotalBytes          int64   `json:"totalBytes"`
}

// AddProjectRequest mirrors frontend/src/lib/types.ts AddProjectRequest.
type AddProjectRequest struct {
	Name     string `json:"name"`
	RootPath string `json:"rootPath"`
}

// ScanProfile mirrors frontend/src/lib/types.ts ScanProfile.
type ScanProfile struct {
	MaxFiles       int      `json:"maxFiles"`
	MaxFileBytes   int64    `json:"maxFileBytes"`
	MaxTotalBytes  int64    `json:"maxTotalBytes"`
	MaxDepth       int      `json:"maxDepth"`
	TimeoutSeconds int      `json:"timeoutSeconds"`
	FollowSymlinks bool     `json:"followSymlinks"`
	ExcludeDirs    []string `json:"excludeDirs"`
}

// RunInspectionRequest mirrors frontend/src/lib/types.ts RunInspectionRequest.
type RunInspectionRequest struct {
	ProjectID string      `json:"projectId"`
	OutputDir string      `json:"outputDir"`
	Profile   ScanProfile `json:"profile"`
}

// JobEvent mirrors frontend/src/lib/types.ts JobEvent.
type JobEvent struct {
	Timestamp string `json:"timestamp"`
	Stage     string `json:"stage"`
	Message   string `json:"message"`
}

// InspectionFileSummary mirrors frontend/src/lib/types.ts InspectionFileSummary.
type InspectionFileSummary struct {
	RelPath      string `json:"relPath"`
	Category     string `json:"category"`
	SizeBytes    int64  `json:"sizeBytes"`
	SHA256Prefix string `json:"sha256Prefix"`
	Note         string `json:"note"`
}

// InspectionReport mirrors frontend/src/lib/types.ts InspectionReport.
type InspectionReport struct {
	ReportID         string                  `json:"reportId"`
	ProjectID        string                  `json:"projectId"`
	ProjectName      string                  `json:"projectName"`
	GeneratedAt      string                  `json:"generatedAt"`
	OutputDir        string                  `json:"outputDir"`
	ReportSHA256     string                  `json:"reportSha256"`
	SourceTreeSHA256 string                  `json:"sourceTreeSha256"`
	DigestVerified   bool                    `json:"digestVerified"`
	FilesScanned     int                     `json:"filesScanned"`
	TotalBytes       int64                   `json:"totalBytes"`
	ExcludedCount    int                     `json:"excludedCount"`
	ExcludedPaths    []string                `json:"excludedPaths"`
	Warnings         []string                `json:"warnings"`
	ActionPlan       []InspectionFileSummary `json:"actionPlan"`
	JSONPreview      string                  `json:"jsonPreview"`
	MarkdownPreview  string                  `json:"markdownPreview"`
}

// JobRecord mirrors frontend/src/lib/types.ts JobRecord.
type JobRecord struct {
	ID             string            `json:"id"`
	ProjectID      string            `json:"projectId"`
	ProjectName    string            `json:"projectName"`
	Kind           string            `json:"kind"`
	State          string            `json:"state"`
	StartedAt      string            `json:"startedAt"`
	FinishedAt     *string           `json:"finishedAt"`
	ElapsedSeconds int64             `json:"elapsedSeconds"`
	FilesProcessed int               `json:"filesProcessed"`
	Cancellable    bool              `json:"cancellable"`
	Events         []JobEvent        `json:"events"`
	Report         *InspectionReport `json:"report,omitempty"`
	Error          string            `json:"error,omitempty"`
}

// OverviewResponse mirrors frontend/src/lib/types.ts OverviewResponse.
type OverviewResponse struct {
	WorkspaceName        string             `json:"workspaceName"`
	WorkspaceDir         string             `json:"workspaceDir"`
	SQLitePath           string             `json:"sqlitePath"`
	LocalFirstOnly       bool               `json:"localFirstOnly"`
	AIEgressBlocked      bool               `json:"aiEgressBlocked"`
	OfflineMode          bool               `json:"offlineMode"`
	AppVersion           string             `json:"appVersion"`
	ProjectCount         int                `json:"projectCount"`
	ActiveJobCount       int                `json:"activeJobCount"`
	LastInspectionAt     *string            `json:"lastInspectionAt"`
	LastInspectionStatus string             `json:"lastInspectionStatus"`
	PHPCLIVersion        string             `json:"phpCliVersion"`
	WebSAPIStatus        string             `json:"webSapiStatus"`
	VendorStatusSummary  string             `json:"vendorStatusSummary"`
	LicenseStatus        string             `json:"licenseStatus"`
	Warnings             []WorkspaceWarning `json:"warnings"`
	RecentProjects       []ProjectRecord    `json:"recentProjects"`
	RecentJobs           []JobRecord        `json:"recentJobs"`
}

// PHPCLIFingerprint mirrors frontend/src/lib/types.ts PHPCLIFingerprint.
type PHPCLIFingerprint struct {
	ExecutablePath  string   `json:"executablePath"`
	PHPVersion      string   `json:"phpVersion"`
	PHPMinor        string   `json:"phpMinor"`
	ZendModuleAPINo string   `json:"zendModuleApiNo"`
	Architecture    string   `json:"architecture"`
	ThreadSafety    string   `json:"threadSafety"`
	BuildMode       string   `json:"buildMode"`
	OSAndLibc       string   `json:"osAndLibc"`
	LoadedIni       string   `json:"loadedIni"`
	ScanIniDirs     string   `json:"scanIniDirs"`
	ExtensionDir    string   `json:"extensionDir"`
	LoadedModules   []string `json:"loadedModules"`
	InspectedAt     string   `json:"inspectedAt"`
	Status          string   `json:"status"`
}

// PHPWebSAPIFingerprint mirrors frontend/src/lib/types.ts PHPWebSAPIFingerprint.
type PHPWebSAPIFingerprint struct {
	Status      string  `json:"status"`
	SAPI        string  `json:"sapi"`
	Note        string  `json:"note"`
	InspectedAt *string `json:"inspectedAt"`
}

// PHPRuntimeResponse mirrors frontend/src/lib/types.ts PHPRuntimeResponse.
type PHPRuntimeResponse struct {
	CLI     PHPCLIFingerprint     `json:"cli"`
	WebSAPI PHPWebSAPIFingerprint `json:"webSapi"`
}

// VendorCapabilityRow mirrors frontend/src/lib/types.ts VendorCapabilityRow.
type VendorCapabilityRow struct {
	Target     string `json:"target"`
	Capability string `json:"capability"`
	Status     string `json:"status"`
	Notes      string `json:"notes"`
}

// VendorPreflightCard mirrors frontend/src/lib/types.ts VendorPreflightCard.
type VendorPreflightCard struct {
	ID                       string                `json:"id"`
	Name                     string                `json:"name"`
	VersionLabel             string                `json:"versionLabel"`
	InstallStatus            string                `json:"installStatus"`
	LicensePrerequisiteState string                `json:"licensePrerequisiteState"`
	OverallStatus            string                `json:"overallStatus"`
	ArchitectureNotes        string                `json:"architectureNotes"`
	Capabilities             []VendorCapabilityRow `json:"capabilities"`
}

// HostingPreflightItem mirrors frontend/src/lib/types.ts HostingPreflightItem.
type HostingPreflightItem struct {
	Platform    string `json:"platform"`
	Check       string `json:"check"`
	Status      string `json:"status"`
	Remediation string `json:"remediation"`
}

// VendorPreflightResponse mirrors frontend/src/lib/types.ts VendorPreflightResponse.
type VendorPreflightResponse struct {
	HonestyNotice string                 `json:"honestyNotice"`
	Vendors       []VendorPreflightCard  `json:"vendors"`
	HostingChecks []HostingPreflightItem `json:"hostingChecks"`
}

// AIDirectiveProfile mirrors frontend/src/lib/types.ts AIDirectiveProfile.
type AIDirectiveProfile struct {
	Domain             string   `json:"domain"`
	ContactEmail       string   `json:"contactEmail"`
	PolicyURL          string   `json:"policyUrl"`
	OutputDir          string   `json:"outputDir"`
	IncludeRobotsTxt   bool     `json:"includeRobotsTxt"`
	IncludeWellKnown   bool     `json:"includeWellKnown"`
	IncludeHttpHeaders bool     `json:"includeHttpHeaders"`
	IncludeIdeIgnores  bool     `json:"includeIdeIgnores"`
	ProtectedDirs      []string `json:"protectedDirs"`
}

// GeneratedDirectiveFile mirrors frontend/src/lib/types.ts GeneratedDirectiveFile.
type GeneratedDirectiveFile struct {
	ID           string `json:"id"`
	Filename     string `json:"filename"`
	Standard     string `json:"standard"`
	SHA256Prefix string `json:"sha256Prefix"`
	Content      string `json:"content"`
}

// AIDirectiveBundle mirrors frontend/src/lib/types.ts AIDirectiveBundle.
type AIDirectiveBundle struct {
	GeneratedAt        string                   `json:"generatedAt"`
	OutputDir          string                   `json:"outputDir"`
	HonestLimitsNotice string                   `json:"honestLimitsNotice"`
	EgressGuardActive  bool                     `json:"egressGuardActive"`
	CrawlerCount       int                      `json:"crawlerCount"`
	Files              []GeneratedDirectiveFile `json:"files"`
}

// AntiNullingFinding mirrors frontend/src/lib/types.ts AntiNullingFinding.
type AntiNullingFinding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	RelPath  string `json:"relPath"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// AntiNullingAuditRequest mirrors frontend/src/lib/types.ts AntiNullingAuditRequest.
type AntiNullingAuditRequest struct {
	TargetPath              string `json:"targetPath"`
	VerifyManifestSignature bool   `json:"verifyManifestSignature"`
	SimulateTamper          bool   `json:"simulateTamper,omitempty"`
}

// AntiNullingAuditResult mirrors frontend/src/lib/types.ts AntiNullingAuditResult.
type AntiNullingAuditResult struct {
	AuditedAt          string               `json:"auditedAt"`
	TargetPath         string               `json:"targetPath"`
	Verdict            string               `json:"verdict"`
	SignatureStatus    string               `json:"signatureStatus"`
	KeyID              string               `json:"keyId"`
	FilesVerified      int                  `json:"filesVerified"`
	ManifestSHA256     string               `json:"manifestSha256"`
	EgressGuardStatus  string               `json:"egressGuardStatus"`
	HonestLimitsNotice string               `json:"honestLimitsNotice"`
	Findings           []AntiNullingFinding `json:"findings"`
}

// PluginItem mirrors frontend/src/lib/types.ts PluginItem.
type PluginItem struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Kind         string   `json:"kind"`
	Description  string   `json:"description"`
	TrustLevel   string   `json:"trustLevel"`
	SHA256Prefix string   `json:"sha256Prefix"`
	KeyID        string   `json:"keyId"`
	Capabilities []string `json:"capabilities"`
	Enabled      bool     `json:"enabled"`
	CanToggle    bool     `json:"canToggle"`
}

// WorkspaceAgentSkill mirrors frontend/src/lib/types.ts WorkspaceAgentSkill.
type WorkspaceAgentSkill struct {
	Name             string `json:"name"`
	Path             string `json:"path"`
	Description      string `json:"description"`
	LineCount        int    `json:"lineCount"`
	FrontmatterValid bool   `json:"frontmatterValid"`
}

// PluginsAndSkillsResponse mirrors frontend/src/lib/types.ts PluginsAndSkillsResponse.
type PluginsAndSkillsResponse struct {
	Plugins        []PluginItem          `json:"plugins"`
	SkillPacks     []PluginItem          `json:"skillPacks"`
	AgentSkills    []WorkspaceAgentSkill `json:"agentSkills"`
	WasmTierStatus string                `json:"wasmTierStatus"`
	WasmTierNote   string                `json:"wasmTierNote"`
}

// MoRProviderSummary mirrors frontend/src/lib/types.ts MoRProviderSummary.
type MoRProviderSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Status      string `json:"status"`
	PCIBoundary string `json:"pciBoundary"`
	Notes       string `json:"notes"`
}

// BillingStatusResponse mirrors frontend/src/lib/types.ts BillingStatusResponse.
type BillingStatusResponse struct {
	LicenseStatus             string               `json:"licenseStatus"`
	Tier                      string               `json:"tier"`
	EvaluationMode            bool                 `json:"evaluationMode"`
	LicenseID                 string               `json:"licenseId,omitempty"`
	PlanTier                  string               `json:"planTier"`
	KeyID                     string               `json:"keyId"`
	SignatureVerified         bool                 `json:"signatureVerified"`
	SeatsUsed                 int                  `json:"seatsUsed"`
	SeatsMax                  int                  `json:"seatsMax"`
	IssuedAt                  string               `json:"issuedAt"`
	ExpiresAt                 string               `json:"expiresAt"`
	OfflineGraceDaysRemaining int                  `json:"offlineGraceDaysRemaining"`
	DeviceHashPrefix          string               `json:"deviceHashPrefix"`
	MachineFingerprintPrefix  string               `json:"machineFingerprintPrefix,omitempty"`
	OwnerAPIURL               string               `json:"ownerApiUrl,omitempty"`
	LastOnlineSyncAt          string               `json:"lastOnlineSyncAt,omitempty"`
	CRLSynced                 bool                 `json:"crlSynced"`
	CRLRevokedCount           int                  `json:"crlRevokedCount"`
	ClockWatermarkUnix        int64                `json:"clockWatermarkUnix"`
	UnlockedSkills            []string             `json:"unlockedSkills"`
	ActiveProvider            string               `json:"activeProvider"`
	PortalURL                 string               `json:"portalUrl"`
	PCINotice                 string               `json:"pciNotice"`
	SunsetNotice              string               `json:"sunsetNotice"`
	Providers                 []MoRProviderSummary `json:"providers"`
}

// LicenseVerificationResult mirrors frontend/src/lib/types.ts LicenseVerificationResult.
type LicenseVerificationResult struct {
	Valid          bool     `json:"valid"`
	Verdict        string   `json:"verdict"`
	Tier           string   `json:"tier,omitempty"`
	LicenseID      string   `json:"licenseId,omitempty"`
	KeyID          string   `json:"keyId"`
	PlanCode       string   `json:"planCode"`
	Status         string   `json:"status"`
	ExpiresAt      string   `json:"expiresAt"`
	UnlockedSkills []string `json:"unlockedSkills"`
	Detail         string   `json:"detail"`
}

// OnlineActivateRequest activates a workstation against the WALLPHP Owner API.
type OnlineActivateRequest struct {
	OwnerAPIURL string `json:"ownerApiUrl"`
	LicenseKey  string `json:"licenseKey"`
	DeviceLabel string `json:"deviceLabel,omitempty"`
}

// OnlineRefreshRequest refreshes the active workstation entitlement and signed CRL.
type OnlineRefreshRequest struct {
	OwnerAPIURL string `json:"ownerApiUrl,omitempty"`
	LicenseKey  string `json:"licenseKey,omitempty"`
}

// OnlineDeactivateRequest deactivates the current workstation seat.
type OnlineDeactivateRequest struct {
	OwnerAPIURL string `json:"ownerApiUrl,omitempty"`
	LicenseKey  string `json:"licenseKey,omitempty"`
}

// CRLSyncResult reports the outcome of fetching & verifying GET /v1/revocations.
type CRLSyncResult struct {
	Verified            bool   `json:"verified"`
	KeyID               string `json:"keyId"`
	RevokedKeysCount    int    `json:"revokedKeysCount"`
	RevokedLicenseCount int    `json:"revokedLicenseCount"`
	ValidUntil          string `json:"validUntil"`
	ActiveLicenseValid  bool   `json:"activeLicenseValid"`
	Detail              string `json:"detail"`
}

// RuntimeAppLicenseRequest mints a signed `.whalelic` customer PHP server license.
type RuntimeAppLicenseRequest struct {
	LicenseID                string   `json:"licenseId,omitempty"`
	ProductID                string   `json:"productId"`
	PlanCode                 string   `json:"planCode"`
	CustomerIdentifier       string   `json:"customerIdentifier,omitempty"`
	AllowedDomains           []string `json:"allowedDomains,omitempty"`
	AllowedServerIPs         []string `json:"allowedServerIps,omitempty"`
	Features                 []string `json:"features,omitempty"`
	MachineFingerprintSHA256 string   `json:"machineFingerprintSha256,omitempty"`
	MinPHPID                 uint32   `json:"minPhpId,omitempty"`
	MaxPHPID                 uint32   `json:"maxPhpId,omitempty"`
	ValidDays                int      `json:"validDays,omitempty"`
	KeyID                    string   `json:"keyId,omitempty"`
	SigningSeedHex           string   `json:"signingSeedHex,omitempty"`
	OutputPath               string   `json:"outputPath,omitempty"`
}

// RuntimeAppLicenseResult returns a newly minted Ed25519 `.whalelic` license.
type RuntimeAppLicenseResult struct {
	LicenseID       string `json:"licenseId"`
	ProductID       string `json:"productId"`
	PlanCode        string `json:"planCode"`
	KeyID           string `json:"keyId"`
	PublicKeyHex    string `json:"publicKeyHex"`
	ExpiresAt       string `json:"expiresAt"`
	OutputPath      string `json:"outputPath,omitempty"`
	SignedJSON      string `json:"signedJson"`
	GeneratedNewKey bool   `json:"generatedNewKey"`
}

// SignCRLRequest signs a customer `revocations.sig.json` CRL.
type SignCRLRequest struct {
	KeyID             string   `json:"keyId"`
	SigningSeedHex    string   `json:"signingSeedHex"`
	RevokedKeyIDs     []string `json:"revokedKeyIds,omitempty"`
	RevokedLicenseIDs []string `json:"revokedLicenseIds,omitempty"`
	ValidDays         int      `json:"validDays,omitempty"`
	OutputPath        string   `json:"outputPath,omitempty"`
}

// SignCRLResult returns a signed CRL JSON payload and optional saved file path.
type SignCRLResult struct {
	KeyID        string `json:"keyId"`
	PublicKeyHex string `json:"publicKeyHex"`
	ValidUntil   string `json:"validUntil"`
	OutputPath   string `json:"outputPath,omitempty"`
	SignedJSON   string `json:"signedJson"`
}

// PrivacyPolicySection mirrors frontend/src/lib/types.ts PrivacyPolicySection.
type PrivacyPolicySection struct {
	ID       string   `json:"id"`
	Heading  string   `json:"heading"`
	Citation string   `json:"citation"`
	Body     string   `json:"body"`
	Bullets  []string `json:"bullets"`
}

// ConsentPreferences mirrors frontend/src/lib/types.ts ConsentPreferences.
type ConsentPreferences struct {
	LocalFirstOnly         bool   `json:"localFirstOnly"`
	BlockAIEgress          bool   `json:"blockAIEgress"`
	OfflineMode            bool   `json:"offlineMode"`
	OptionalLicenseSync    bool   `json:"optionalLicenseSync"`
	AutoBootstrapOnStartup bool   `json:"autoBootstrapOnStartup"`
	TelemetryEnabled       bool   `json:"telemetryEnabled"`
	DefaultOutputDir       string `json:"defaultOutputDir"`
	DefaultPHPBinary       string `json:"defaultPhpBinary"`
	MaxScanFiles           int    `json:"maxScanFiles"`
	MaxScanDepth           int    `json:"maxScanDepth"`
}

// PrivacyPolicyResponse mirrors frontend/src/lib/types.ts PrivacyPolicyResponse.
type PrivacyPolicyResponse struct {
	PolicyVersion     string                 `json:"policyVersion"`
	EffectiveDate     string                 `json:"effectiveDate"`
	Summary           string                 `json:"summary"`
	GDPRCompliance    string                 `json:"gdprCompliance"`
	CCPACompliance    string                 `json:"ccpaCompliance"`
	RedactionPatterns []string               `json:"redactionPatterns"`
	Sections          []PrivacyPolicySection `json:"sections"`
	Preferences       ConsentPreferences     `json:"preferences"`
}

// ProtectionPlanRequest mirrors frontend/src/lib/types.ts ProtectionPlanRequest.
type ProtectionPlanRequest struct {
	SourcePath    string `json:"sourcePath"`
	InputMode     string `json:"inputMode"` // "directory" | "single_file" | "zip"
	Engine        string `json:"engine"`    // "whalephp-native" | "wallphp-native" | "sealed-envelope"
	ProductID     string `json:"productId"`
	ProtectRoutes bool   `json:"protectRoutes"`
}

// ProtectionFilePlanDTO mirrors frontend/src/lib/types.ts ProtectionFilePlanDTO.
type ProtectionFilePlanDTO struct {
	RelPath     string `json:"relPath"`
	Disposition string `json:"disposition"` // "protected" | "intentionally_readable" | "excluded" | "generated" | "runtime_dependency"
	SizeBytes   int64  `json:"sizeBytes"`
	SHA256      string `json:"sha256"`
	Reason      string `json:"reason"`
}

// ProtectionPlanResult mirrors frontend/src/lib/types.ts ProtectionPlanResult.
type ProtectionPlanResult struct {
	SourcePath             string                  `json:"sourcePath"`
	InputMode              string                  `json:"inputMode"`
	Engine                 string                  `json:"engine"`
	ProductID              string                  `json:"productId"`
	SourceTreeDigestSHA256 string                  `json:"sourceTreeDigestSha256"`
	ProtectedCount         int                     `json:"protectedCount"`
	ReadableCount          int                     `json:"readableCount"`
	ExcludedCount          int                     `json:"excludedCount"`
	Files                  []ProtectionFilePlanDTO `json:"files"`
	Warnings               []string                `json:"warnings"`
	HonestyNotice          string                  `json:"honestyNotice"`
}

// ProtectionExecuteRequest mirrors frontend/src/lib/types.ts ProtectionExecuteRequest.
type ProtectionExecuteRequest struct {
	SourcePath            string `json:"sourcePath"`
	OutputDir             string `json:"outputDir"`
	ZipOutputPath         string `json:"zipOutputPath"`
	InputMode             string `json:"inputMode"`
	Engine                string `json:"engine"`
	ProductID             string `json:"productId"`
	ProtectRoutes         bool   `json:"protectRoutes"`
	AttachAIDirectives    bool   `json:"attachAiDirectives"`
	RunLiveTest           bool   `json:"runLiveTest"`
	LiveEntryRelPath      string `json:"liveEntryRelPath"`
	RunHTTPTest           bool   `json:"runHttpTest"`
	PHPBinaryPath         string `json:"phpBinaryPath"`
	EncoderBinaryPath     string `json:"encoderBinaryPath"`
	LicenseFilePath       string `json:"licenseFilePath"`
	AllowedDomain         string `json:"allowedDomain,omitempty"`
	ExpiresAtUnix         int64  `json:"expiresAtUnix,omitempty"`
	StrictRuntime         *bool  `json:"strictRuntime,omitempty"`
	StringVault           *bool  `json:"stringVault,omitempty"`
	StripPrivateSymbols   bool   `json:"stripPrivateSymbols,omitempty"`
	RequireRuntimeLicense bool   `json:"requireRuntimeLicense,omitempty"`
	EvaluationDemo        bool   `json:"evaluationDemo,omitempty"`
}

// TamperTestResultDTO mirrors frontend/src/lib/types.ts TamperTestResultDTO.
type TamperTestResultDTO struct {
	Name        string `json:"name"`
	Passed      bool   `json:"passed"`
	ExitCode    int    `json:"exitCode"`
	ErrorOutput string `json:"errorOutput"`
	Summary     string `json:"summary"`
}

// LivePHPValidationResult mirrors frontend/src/lib/types.ts LivePHPValidationResult.
type LivePHPValidationResult struct {
	Executed          bool                  `json:"executed"`
	SkippedReason     string                `json:"skippedReason"`
	HostOS            string                `json:"hostOs"`
	HostArch          string                `json:"hostArch"`
	PHPVersion        string                `json:"phpVersion"`
	ThreadSafety      string                `json:"threadSafety"`
	WebSAPIStatus     string                `json:"webSapiStatus"`
	ZeroPlaintextPass bool                  `json:"zeroPlaintextPass"`
	CLISuccess        bool                  `json:"cliSuccess"`
	CLIExitCode       int                   `json:"cliExitCode"`
	CLIOutput         string                `json:"cliOutput"`
	CLIDurationMS     int64                 `json:"cliDurationMs"`
	HTTPTested        bool                  `json:"httpTested"`
	HTTPSuccess       bool                  `json:"httpSuccess"`
	HTTPStatus        int                   `json:"httpStatus"`
	HTTPOutput        string                `json:"httpOutput"`
	HTTPDurationMS    int64                 `json:"httpDurationMs"`
	TamperTests       []TamperTestResultDTO `json:"tamperTests"`
	AllPassed         bool                  `json:"allPassed"`
}

// LivePHPValidationRequest mirrors frontend/src/lib/types.ts LivePHPValidationRequest.
type LivePHPValidationRequest struct {
	OutputDir     string `json:"outputDir"`
	EntryRelPath  string `json:"entryRelPath"`
	PHPBinaryPath string `json:"phpBinaryPath"`
	RunHTTPTest   bool   `json:"runHttpTest"`
	ProductID     string `json:"productId"`
}

// ProtectionExecuteResult mirrors frontend/src/lib/types.ts ProtectionExecuteResult.
type ProtectionExecuteResult struct {
	Engine                 string                   `json:"engine"`
	ProductID              string                   `json:"productId"`
	OutputDir              string                   `json:"outputDir"`
	ZipOutputPath          string                   `json:"zipOutputPath"`
	ZipVerified            bool                     `json:"zipVerified"`
	ZipSHA256              string                   `json:"zipSha256"`
	SourceUnchanged        bool                     `json:"sourceUnchanged"`
	SourceTreeDigestSHA256 string                   `json:"sourceTreeDigestSha256"`
	ProtectedCount         int                      `json:"protectedCount"`
	ReadableCount          int                      `json:"readableCount"`
	ExcludedCount          int                      `json:"excludedCount"`
	GeneratedCount         int                      `json:"generatedCount"`
	ManifestVerified       bool                     `json:"manifestVerified"`
	ManifestKeyID          string                   `json:"manifestKeyId"`
	AntiNullErrorCount     int                      `json:"antiNullErrorCount"`
	AIDirectivesAttached   bool                     `json:"aiDirectivesAttached"`
	Files                  []ProtectionFilePlanDTO  `json:"files"`
	Warnings               []string                 `json:"warnings"`
	HonestyNotice          string                   `json:"honestyNotice"`
	LiveValidation         *LivePHPValidationResult `json:"liveValidation,omitempty"`
}

// LaravelGenerateRequest mirrors frontend/src/lib/types.ts LaravelGenerateRequest.
type LaravelGenerateRequest struct {
	AppName             string `json:"appName"`
	VendorName          string `json:"vendorName"`
	PackageSlug         string `json:"packageSlug"`
	DomainEntity        string `json:"domainEntity"`
	PHPConstraint       string `json:"phpConstraint"`
	LaravelConstraint   string `json:"laravelConstraint"`
	ScaffoldMode        string `json:"scaffoldMode"` // "official_composer" | "blueprint"
	LayerProfile        string `json:"layerProfile"` // "minimal" | "standard" | "enterprise"
	IncludeAPI          bool   `json:"includeApi"`
	IncludeAuthPolicies bool   `json:"includeAuthPolicies"`
	IncludeQueuesEvents bool   `json:"includeQueuesEvents"`
	IncludeAIDirectives bool   `json:"includeAiDirectives"`
	IncludeNginxConfig  bool   `json:"includeNginxConfig"`
	OutputDir           string `json:"outputDir"`
	RegisterProject     bool   `json:"registerProject"`
}

// LaravelExtensionCheckDTO mirrors frontend/src/lib/types.ts LaravelExtensionCheckDTO.
type LaravelExtensionCheckDTO struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Category string `json:"category"`
	Present  bool   `json:"present"`
}

// LaravelLayerSummaryDTO mirrors frontend/src/lib/types.ts LaravelLayerSummaryDTO.
type LaravelLayerSummaryDTO struct {
	Number    int    `json:"number"`
	Name      string `json:"name"`
	Included  bool   `json:"included"`
	Rationale string `json:"rationale"`
	FileCount int    `json:"fileCount"`
}

// LaravelPlannedFileDTO mirrors frontend/src/lib/types.ts LaravelPlannedFileDTO.
type LaravelPlannedFileDTO struct {
	RelPath               string `json:"relPath"`
	Layer                 string `json:"layer"`
	ProtectionDisposition string `json:"protectionDisposition"`
	Purpose               string `json:"purpose"`
}

// LaravelPlanResponse mirrors frontend/src/lib/types.ts LaravelPlanResponse.
type LaravelPlanResponse struct {
	PlannedAt            string                     `json:"plannedAt"`
	ComposerPackageName  string                     `json:"composerPackageName"`
	QualityLabel         string                     `json:"qualityLabel"`
	PHPCLIVersion        string                     `json:"phpCliVersion"`
	PHPCompatible        bool                       `json:"phpCompatible"`
	ComposerAvailable    bool                       `json:"composerAvailable"`
	ComposerVersion      string                     `json:"composerVersion"`
	AllLaravel13ExtsOK   bool                       `json:"allLaravel13ExtsOk"`
	ExtensionChecks      []LaravelExtensionCheckDTO `json:"extensionChecks"`
	Layers               []LaravelLayerSummaryDTO   `json:"layers"`
	PlannedFiles         []LaravelPlannedFileDTO    `json:"plannedFiles"`
	ProtectedTargetCount int                        `json:"protectedTargetCount"`
	ReadableTargetCount  int                        `json:"readableTargetCount"`
	Warnings             []string                   `json:"warnings"`
	HonestQualityNotice  string                     `json:"honestQualityNotice"`
}

// LaravelSecurityFindingDTO mirrors frontend/src/lib/types.ts LaravelSecurityFindingDTO.
type LaravelSecurityFindingDTO struct {
	RuleID      string `json:"ruleId"`
	Severity    string `json:"severity"` // "error" | "warning" | "info"
	Category    string `json:"category"`
	RelPath     string `json:"relPath"`
	Line        int    `json:"line"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// LaravelSecurityAuditRequest mirrors frontend/src/lib/types.ts LaravelSecurityAuditRequest.
type LaravelSecurityAuditRequest struct {
	TargetPath string `json:"targetPath"`
}

// LaravelSecurityAuditResponse mirrors frontend/src/lib/types.ts LaravelSecurityAuditResponse.
type LaravelSecurityAuditResponse struct {
	AuditedAt           string                      `json:"auditedAt"`
	TargetPath          string                      `json:"targetPath"`
	Passed              bool                        `json:"passed"`
	Score               int                         `json:"score"`
	FilesScanned        int                         `json:"filesScanned"`
	ErrorCount          int                         `json:"errorCount"`
	WarningCount        int                         `json:"warningCount"`
	RulesEvaluated      []string                    `json:"rulesEvaluated"`
	Findings            []LaravelSecurityFindingDTO `json:"findings"`
	AIDirectivesPresent bool                        `json:"aiDirectivesPresent"`
	HonestLimitsNotice  string                      `json:"honestLimitsNotice"`
}

// LaravelGenerateResponse mirrors frontend/src/lib/types.ts LaravelGenerateResponse.
type LaravelGenerateResponse struct {
	GeneratedAt          string                       `json:"generatedAt"`
	OutputDir            string                       `json:"outputDir"`
	ScaffoldModeUsed     string                       `json:"scaffoldModeUsed"`
	LaravelVersion       string                       `json:"laravelVersion"`
	QualityLabel         string                       `json:"qualityLabel"`
	FilesWrittenCount    int                          `json:"filesWrittenCount"`
	FilesWritten         []string                     `json:"filesWritten"`
	ProjectTreeSHA256    string                       `json:"projectTreeSha256"`
	AIDirectivesAttached bool                         `json:"aiDirectivesAttached"`
	RegisteredProjectID  string                       `json:"registeredProjectId,omitempty"`
	SecurityAudit        LaravelSecurityAuditResponse `json:"securityAudit"`
	Plan                 LaravelPlanResponse          `json:"plan"`
	Warnings             []string                     `json:"warnings"`
	HonestQualityNotice  string                       `json:"honestQualityNotice"`
}

// LaravelGateStepDTO mirrors frontend/src/lib/types.ts LaravelGateStepDTO.
type LaravelGateStepDTO struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	Executed   bool   `json:"executed"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped"`
	ExitCode   int    `json:"exitCode"`
	DurationMS int64  `json:"durationMs"`
	Summary    string `json:"summary"`
	Output     string `json:"output"`
}

// LaravelHTTPProbeDTO mirrors frontend/src/lib/types.ts LaravelHTTPProbeDTO.
type LaravelHTTPProbeDTO struct {
	Path               string `json:"path"`
	Method             string `json:"method"`
	Passed             bool   `json:"passed"`
	StatusCode         int    `json:"statusCode"`
	BodyPreview        string `json:"bodyPreview"`
	SecurityHeadersOK  bool   `json:"securityHeadersOk"`
	AIDirectiveHeaders bool   `json:"aiDirectiveHeaders"`
	DurationMS         int64  `json:"durationMs"`
	Error              string `json:"error,omitempty"`
}

// LiveLaravelDemoRequest mirrors frontend/src/lib/types.ts LiveLaravelDemoRequest.
type LiveLaravelDemoRequest struct {
	AppName      string `json:"appName,omitempty"`
	DomainEntity string `json:"domainEntity,omitempty"`
	ScaffoldMode string `json:"scaffoldMode,omitempty"`
	LayerProfile string `json:"layerProfile,omitempty"`
	RunHTTPTest  *bool  `json:"runHttpTest,omitempty"`
}

// LiveLaravelDemoResponse mirrors frontend/src/lib/types.ts LiveLaravelDemoResponse.
type LiveLaravelDemoResponse struct {
	ValidatedAt                 string                       `json:"validatedAt"`
	HostOS                      string                       `json:"hostOs"`
	HostArch                    string                       `json:"hostArch"`
	PHPVersion                  string                       `json:"phpVersion"`
	LaravelVersion              string                       `json:"laravelVersion"`
	ScaffoldMode                string                       `json:"scaffoldMode"`
	VendorInstalled             bool                         `json:"vendorInstalled"`
	QualityLabel                string                       `json:"qualityLabel"`
	Passed                      bool                         `json:"passed"`
	SourceUnchanged             bool                         `json:"sourceUnchanged"`
	ZeroPlaintextPass           bool                         `json:"zeroPlaintextPass"`
	ManifestVerified            bool                         `json:"manifestVerified"`
	SecurityAudit               LaravelSecurityAuditResponse `json:"securityAudit"`
	NativeGateSteps             []LaravelGateStepDTO         `json:"nativeGateSteps"`
	ProtectedBusinessFiles      []string                     `json:"protectedBusinessFiles"`
	PreservedLaravelEntrypoints []string                     `json:"preservedLaravelEntrypoints"`
	ProtectedCLISteps           []LaravelGateStepDTO         `json:"protectedCliSteps"`
	ProtectedHTTPProbes         []LaravelHTTPProbeDTO        `json:"protectedHttpProbes"`
	TamperChecks                []TamperTestResultDTO        `json:"tamperChecks"`
	AllTamperChecksPassed       bool                         `json:"allTamperChecksPassed"`
	StrictRuntimeRejectedXdebug bool                         `json:"strictRuntimeRejectedXdebug"`
	Warnings                    []string                     `json:"warnings"`
	HonestQualityNotice         string                       `json:"honestQualityNotice"`
	HonestProtectionBoundary    string                       `json:"honestProtectionBoundary"`
}

// AutoWorkspaceInfo describes WALLPHP's automatically managed local folders, detected PHP/native engine,
// and persisted secret-free history so users never have to type manual paths.
type AutoWorkspaceInfo struct {
	HostOS                  string                   `json:"hostOs"`
	HostArch                string                   `json:"hostArch"`
	DataDir                 string                   `json:"dataDir"`
	ImportsDir              string                   `json:"importsDir"`
	EncryptedDir            string                   `json:"encryptedDir"`
	ExportsDir              string                   `json:"exportsDir"`
	VaultDir                string                   `json:"vaultDir"`
	ActivePHPBinary         string                   `json:"activePhpBinary"`
	ActivePHPVersion        string                   `json:"activePhpVersion"`
	NativeEncoderReady      bool                     `json:"nativeEncoderReady"`
	NativeLoaderReady       bool                     `json:"nativeLoaderReady"`
	NativeLoaderPath        string                   `json:"nativeLoaderPath"`
	RecommendedEngine       string                   `json:"recommendedEngine"`
	RecommendedEngineReason string                   `json:"recommendedEngineReason"`
	NativeDialogsAvailable  bool                     `json:"nativeDialogsAvailable"`
	RecentBatches           []AutoEncryptHistoryItem `json:"recentBatches"`
}

// UploadedFileDTO represents a single file imported via drag-and-drop or multi-file picker.
type UploadedFileDTO struct {
	RelPath       string `json:"relPath"`
	ContentBase64 string `json:"contentBase64"`
}

// AutoEncryptRequest configures 1-click automated multi-file PHP import and encryption.
type AutoEncryptRequest struct {
	BatchLabel            string            `json:"batchLabel,omitempty"`
	UploadedFiles         []UploadedFileDTO `json:"uploadedFiles,omitempty"`
	LocalPaths            []string          `json:"localPaths,omitempty"`
	Engine                string            `json:"engine,omitempty"` // "auto" | "wallphp-native" | "sealed-envelope"
	ProductID             string            `json:"productId,omitempty"`
	AllowedDomain         string            `json:"allowedDomain,omitempty"`
	ExpiresAtUnix         int64             `json:"expiresAtUnix,omitempty"`
	StrictRuntime         *bool             `json:"strictRuntime,omitempty"`
	AttachAIDirectives    *bool             `json:"attachAiDirectives,omitempty"`
	RunLiveTest           *bool             `json:"runLiveTest,omitempty"`
	RunHTTPTest           *bool             `json:"runHttpTest,omitempty"`
	LiveEntryRelPath      string            `json:"liveEntryRelPath,omitempty"`
	StringVault           *bool             `json:"stringVault,omitempty"`
	StripPrivateSymbols   bool              `json:"stripPrivateSymbols,omitempty"`
	RequireRuntimeLicense bool              `json:"requireRuntimeLicense,omitempty"`
	EvaluationDemo        bool              `json:"evaluationDemo,omitempty"`
}

// AutoEncryptHistoryItem stores a secret-free summary of a completed automated encryption batch.
type AutoEncryptHistoryItem struct {
	BatchID           string `json:"batchId"`
	BatchLabel        string `json:"batchLabel"`
	CreatedAt         string `json:"createdAt"`
	Engine            string `json:"engine"`
	PolicyApplied     string `json:"policyApplied"`
	ImportedCount     int    `json:"importedCount"`
	ProtectedCount    int    `json:"protectedCount"`
	ImportDir         string `json:"importDir"`
	OutputDir         string `json:"outputDir"`
	ZipOutputPath     string `json:"zipOutputPath"`
	ZipSHA256         string `json:"zipSha256"`
	KeyVaultPath      string `json:"keyVaultPath"`
	LiveTested        bool   `json:"liveTested"`
	LivePassed        bool   `json:"livePassed"`
	OutputParityMatch bool   `json:"outputParityMatch"`
}

// AutoEncryptResult returns full automated paths, verification proof, and deployment guidance.
type AutoEncryptResult struct {
	BatchID                 string                  `json:"batchId"`
	BatchLabel              string                  `json:"batchLabel"`
	CreatedAt               string                  `json:"createdAt"`
	RequestedEngine         string                  `json:"requestedEngine"`
	SelectedEngine          string                  `json:"selectedEngine"`
	EngineSelectionReason   string                  `json:"engineSelectionReason"`
	PolicyApplied           string                  `json:"policyApplied"`
	ImportedCount           int                     `json:"importedCount"`
	ImportDir               string                  `json:"importDir"`
	OutputDir               string                  `json:"outputDir"`
	ZipOutputPath           string                  `json:"zipOutputPath"`
	ZipFileName             string                  `json:"zipFileName"`
	ZipSHA256               string                  `json:"zipSha256"`
	ZipVerified             bool                    `json:"zipVerified"`
	KeyVaultPath            string                  `json:"keyVaultPath"`
	DeployGuidePath         string                  `json:"deployGuidePath"`
	RunCommandHint          string                  `json:"runCommandHint"`
	EntryRelPath            string                  `json:"entryRelPath"`
	PlaintextBaselineRan    bool                    `json:"plaintextBaselineRan"`
	PlaintextBaselineOutput string                  `json:"plaintextBaselineOutput"`
	OutputParityMatch       bool                    `json:"outputParityMatch"`
	ZeroPlaintextVerified   bool                    `json:"zeroPlaintextVerified"`
	EncryptedPreviewPath    string                  `json:"encryptedPreviewPath"`
	EncryptedPreviewSnippet string                  `json:"encryptedPreviewSnippet"`
	Execution               ProtectionExecuteResult `json:"execution"`
}

// BatchZipExportDTO returns a verified encrypted ZIP archive for 1-click UI download.
type BatchZipExportDTO struct {
	BatchID       string `json:"batchId"`
	FileName      string `json:"fileName"`
	SizeBytes     int64  `json:"sizeBytes"`
	SHA256        string `json:"sha256"`
	ContentBase64 string `json:"contentBase64"`
}

// MultiLangGenerateRequest configures 4-language Code Studio planning & generation (laravel, php, go, rust).
type MultiLangGenerateRequest struct {
	Language            string `json:"language"` // "laravel" | "php" | "go" | "rust"
	ProjectName         string `json:"projectName"`
	VendorName          string `json:"vendorName"`
	PackageSlug         string `json:"packageSlug"`
	ModulePath          string `json:"modulePath"`
	DomainEntity        string `json:"domainEntity"`
	LayerProfile        string `json:"layerProfile"`
	OutputDir           string `json:"outputDir"`
	IncludeDocker       bool   `json:"includeDocker"`
	IncludeCI           bool   `json:"includeCi"`
	IncludeAIDirectives bool   `json:"includeAiDirectives"`
	RunNativeGates      bool   `json:"runNativeGates"`
	AutoProtectBytecode bool   `json:"autoProtectBytecode"`
	RegisterProject     bool   `json:"registerProject"`
}

// MultiLangPlanResponse returns a read-only dry-run plan for Laravel 13, Pure Modern PHP, Go, or Rust.
type MultiLangPlanResponse struct {
	PlannedAt                string                  `json:"plannedAt"`
	Language                 string                  `json:"language"`
	RuntimeTarget            string                  `json:"runtimeTarget"`
	ToolchainName            string                  `json:"toolchainName"`
	ToolchainReady           bool                    `json:"toolchainReady"`
	ToolchainVersion         string                  `json:"toolchainVersion"`
	SupportsNativeBytecode   bool                    `json:"supportsNativeBytecode"`
	PlannedFiles             []LaravelPlannedFileDTO `json:"plannedFiles"`
	ProtectedTargetCount     int                     `json:"protectedTargetCount"`
	ReadableTargetCount      int                     `json:"readableTargetCount"`
	QualityLabel             string                  `json:"qualityLabel"`
	Warnings                 []string                `json:"warnings"`
	HonestQualityNotice      string                  `json:"honestQualityNotice"`
	HonestProtectionBoundary string                  `json:"honestProtectionBoundary"`
}

// NativeGateCheckDTO mirrors one executed compiler, formatter, test, or security gate.
type NativeGateCheckDTO struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped"`
	DurationMs int64  `json:"durationMs"`
	Detail     string `json:"detail"`
}

// MultiLangVerifyRequest targets an existing generated directory for native compiler/test/security verification.
type MultiLangVerifyRequest struct {
	Language  string `json:"language"`
	TargetDir string `json:"targetDir"`
}

// MultiLangVerifyResponse returns native gate results and honest quality progression.
type MultiLangVerifyResponse struct {
	VerifiedAt          string                        `json:"verifiedAt"`
	Language            string                        `json:"language"`
	OutputDir           string                        `json:"outputDir"`
	QualityLabel        string                        `json:"qualityLabel"`
	AllPassed           bool                          `json:"allPassed"`
	PassedCount         int                           `json:"passedCount"`
	TotalCount          int                           `json:"totalCount"`
	Gates               []NativeGateCheckDTO          `json:"gates"`
	AntiNullingCount    int                           `json:"antiNullingCount"`
	LaravelAudit        *LaravelSecurityAuditResponse `json:"laravelAudit,omitempty"`
	HonestQualityNotice string                        `json:"honestQualityNotice"`
}

// MultiLangGenerateResponse returns generated files, native verification results, and optional WPHP02 bytecode auto-protection.
type MultiLangGenerateResponse struct {
	GeneratedAt              string                   `json:"generatedAt"`
	Language                 string                   `json:"language"`
	OutputDir                string                   `json:"outputDir"`
	QualityLabel             string                   `json:"qualityLabel"`
	FilesWrittenCount        int                      `json:"filesWrittenCount"`
	FilesWritten             []string                 `json:"filesWritten"`
	RegisteredProjectID      string                   `json:"registeredProjectId,omitempty"`
	Plan                     MultiLangPlanResponse    `json:"plan"`
	Verification             *MultiLangVerifyResponse `json:"verification,omitempty"`
	AutoProtection           *AutoEncryptResult       `json:"autoProtection,omitempty"`
	Warnings                 []string                 `json:"warnings"`
	HonestQualityNotice      string                   `json:"honestQualityNotice"`
	HonestProtectionBoundary string                   `json:"honestProtectionBoundary"`
}
