package app

// AppVersion is the current WALLPHP desktop core version.
const AppVersion = "0.1.0-dev"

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
	PlanTier                  string               `json:"planTier"`
	KeyID                     string               `json:"keyId"`
	SignatureVerified         bool                 `json:"signatureVerified"`
	SeatsUsed                 int                  `json:"seatsUsed"`
	SeatsMax                  int                  `json:"seatsMax"`
	IssuedAt                  string               `json:"issuedAt"`
	ExpiresAt                 string               `json:"expiresAt"`
	OfflineGraceDaysRemaining int                  `json:"offlineGraceDaysRemaining"`
	DeviceHashPrefix          string               `json:"deviceHashPrefix"`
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
	KeyID          string   `json:"keyId"`
	PlanCode       string   `json:"planCode"`
	Status         string   `json:"status"`
	ExpiresAt      string   `json:"expiresAt"`
	UnlockedSkills []string `json:"unlockedSkills"`
	Detail         string   `json:"detail"`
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
	LocalFirstOnly      bool   `json:"localFirstOnly"`
	BlockAIEgress       bool   `json:"blockAIEgress"`
	OfflineMode         bool   `json:"offlineMode"`
	OptionalLicenseSync bool   `json:"optionalLicenseSync"`
	TelemetryEnabled    bool   `json:"telemetryEnabled"`
	DefaultOutputDir    string `json:"defaultOutputDir"`
	DefaultPHPBinary    string `json:"defaultPhpBinary"`
	MaxScanFiles        int    `json:"maxScanFiles"`
	MaxScanDepth        int    `json:"maxScanDepth"`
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
	Engine        string `json:"engine"`    // "sealed-envelope" | "phpcube" | "ioncube"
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
	SourcePath         string `json:"sourcePath"`
	OutputDir          string `json:"outputDir"`
	ZipOutputPath      string `json:"zipOutputPath"`
	InputMode          string `json:"inputMode"`
	Engine             string `json:"engine"`
	ProductID          string `json:"productId"`
	ProtectRoutes      bool   `json:"protectRoutes"`
	AttachAIDirectives bool   `json:"attachAiDirectives"`
	RunLiveTest        bool   `json:"runLiveTest"`
	LiveEntryRelPath   string `json:"liveEntryRelPath"`
	RunHTTPTest        bool   `json:"runHttpTest"`
	PHPBinaryPath      string `json:"phpBinaryPath"`
	EncoderBinaryPath  string `json:"encoderBinaryPath"`
	LicenseFilePath    string `json:"licenseFilePath"`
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
