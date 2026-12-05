package bootstrap

import "errors"

const (
	ComponentPHP          = "php"
	ComponentComposer     = "composer"
	ComponentGo           = "go"
	ComponentRust         = "rust"
	ComponentNode         = "node"
	ComponentNativeEngine = "wallphp-native"
	ComponentGit          = "git"
	ComponentPHPcube      = "phpcube"
	ComponentIonCube      = "ioncube"
)

const (
	StatusReadySystem    = "ready_system"
	StatusReadyManaged   = "ready_managed"
	StatusOutdated       = "outdated"
	StatusMissing        = "missing"
	StatusGuidedSystem   = "guided_system_only"
	StatusVendorLicensed = "vendor_licensed_required"
	StatusBlockedOffline = "blocked_offline"
)

var (
	// ErrOfflineBlocked is returned when strict offline mode prohibits outbound toolchain downloads.
	ErrOfflineBlocked = errors.New("bootstrap: outbound toolchain downloads are blocked while strict offline mode is enabled")
	// ErrConsentRequired is returned when explicit user consent for official HTTPS downloads was not provided.
	ErrConsentRequired = errors.New("bootstrap: explicit user consent is required before downloading external runtimes")
	// ErrDisallowedOrigin is returned when a URL or redirect hop leaves the strict official HTTPS allowlist.
	ErrDisallowedOrigin = errors.New("bootstrap: download URL or redirect target is outside the official HTTPS host allowlist")
	// ErrChecksumMismatch is returned when a downloaded archive/binary does not match its expected SHA-256 digest.
	ErrChecksumMismatch = errors.New("bootstrap: SHA-256 integrity verification failed")
	// ErrDownloadTooLarge is returned when a remote payload exceeds the hard byte cap.
	ErrDownloadTooLarge = errors.New("bootstrap: remote payload exceeded hard download size limit")
	// ErrUnknownComponent is returned when an unsupported component ID is requested.
	ErrUnknownComponent = errors.New("bootstrap: unknown or non-removable component identifier")
)

// ComponentStatus describes the detected local and managed state of one toolchain component.
type ComponentStatus struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Category          string   `json:"category"` // runtime | compiler | package_manager | vcs | vendor_encoder
	Required          bool     `json:"required"`
	Status            string   `json:"status"`
	DetectedVersion   string   `json:"detectedVersion"`
	RequiredVersion   string   `json:"requiredVersion"`
	ActivePath        string   `json:"activePath"`
	ManagedPath       string   `json:"managedPath"`
	SourceOrigin      string   `json:"sourceOrigin"`
	AutoDownloadable  bool     `json:"autoDownloadable"`
	CanInstallNow     bool     `json:"canInstallNow"`
	MissingExtensions []string `json:"missingExtensions,omitempty"`
	SHA256Verified    bool     `json:"sha256Verified"`
	BinarySHA256      string   `json:"binarySha256,omitempty"`
	InstalledAt       string   `json:"installedAt,omitempty"`
	Notes             string   `json:"notes"`
	GuidedCommand     string   `json:"guidedCommand,omitempty"`
}

// EnvironmentStatus summarizes the host environment and WALLPHP's isolated managed toolchains.
type EnvironmentStatus struct {
	HostOS                 string            `json:"hostOs"`
	HostArch               string            `json:"hostArch"`
	ToolchainsDir          string            `json:"toolchainsDir"`
	CheckedAt              string            `json:"checkedAt"`
	OfflineMode            bool              `json:"offlineMode"`
	AutoBootstrapOnStartup bool              `json:"autoBootstrapOnStartup"`
	AllCoreReady           bool              `json:"allCoreReady"`
	ReadyCount             int               `json:"readyCount"`
	MissingCount           int               `json:"missingCount"`
	OutdatedCount          int               `json:"outdatedCount"`
	ActivePHPPath          string            `json:"activePhpPath"`
	AllowedDownloadHosts   []string          `json:"allowedDownloadHosts"`
	Components             []ComponentStatus `json:"components"`
	HonestyNotice          string            `json:"honestyNotice"`
}

// BootstrapRequest configures a dry-run plan or verified download/install execution.
type BootstrapRequest struct {
	Components      []string `json:"components,omitempty"` // Empty selects all missing/outdated auto-downloadable components
	ForceReinstall  bool     `json:"forceReinstall"`
	ExplicitConsent bool     `json:"explicitConsent"`
	OfflineMode     bool     `json:"offlineMode"`
}

// PlanItem describes a single planned action without modifying disk or downloading binaries.
type PlanItem struct {
	ComponentID        string `json:"componentId"`
	Name               string `json:"name"`
	Action             string `json:"action"` // download_install | already_ready | guided_system_install | vendor_license_required | blocked_offline
	TargetVersion      string `json:"targetVersion"`
	OfficialOrigin     string `json:"officialOrigin"`
	VerificationMethod string `json:"verificationMethod"`
	TargetDir          string `json:"targetDir"`
	Reason             string `json:"reason"`
}

// BootstrapPlan is the non-mutating preview returned before downloading any toolchain.
type BootstrapPlan struct {
	HostOS               string     `json:"hostOs"`
	HostArch             string     `json:"hostArch"`
	ToolchainsDir        string     `json:"toolchainsDir"`
	PlannedAt            string     `json:"plannedAt"`
	OfflineBlocked       bool       `json:"offlineBlocked"`
	ConsentRequired      bool       `json:"consentRequired"`
	DownloadCount        int        `json:"downloadCount"`
	AllowedDownloadHosts []string   `json:"allowedDownloadHosts"`
	Items                []PlanItem `json:"items"`
	HonestyNotice        string     `json:"honestyNotice"`
}

// ComponentInstallResult records the outcome of bootstrapping one component.
type ComponentInstallResult struct {
	ComponentID       string `json:"componentId"`
	Name              string `json:"name"`
	Status            string `json:"status"` // installed | skipped_ready | guided_only | vendor_blocked | failed
	Version           string `json:"version,omitempty"`
	DownloadURL       string `json:"downloadUrl,omitempty"`
	ArchiveSHA256     string `json:"archiveSha256,omitempty"`
	BinaryPath        string `json:"binaryPath,omitempty"`
	BinarySHA256      string `json:"binarySha256,omitempty"`
	ConfigPath        string `json:"configPath,omitempty"`
	SmokeVerifyOutput string `json:"smokeVerifyOutput,omitempty"`
	DurationMs        int64  `json:"durationMs"`
	Error             string `json:"error,omitempty"`
	Note              string `json:"note,omitempty"`
}

// BootstrapResult summarizes an executed verified environment bootstrap run.
type BootstrapResult struct {
	StartedAt     string                   `json:"startedAt"`
	FinishedAt    string                   `json:"finishedAt"`
	Success       bool                     `json:"success"`
	ToolchainsDir string                   `json:"toolchainsDir"`
	ActivePHPPath string                   `json:"activePhpPath"`
	Results       []ComponentInstallResult `json:"results"`
	Status        EnvironmentStatus        `json:"status"`
	HonestyNotice string                   `json:"honestyNotice"`
}

// ManagedManifest is persisted alongside each WALLPHP-managed portable toolchain for integrity checks.
type ManagedManifest struct {
	SchemaVersion       string `json:"schema_version"`
	ComponentID         string `json:"component_id"`
	Version             string `json:"version"`
	OS                  string `json:"os"`
	Arch                string `json:"arch"`
	SourceURL           string `json:"source_url"`
	ChecksumSourceURL   string `json:"checksum_source_url"`
	ArchiveSHA256       string `json:"archive_sha256"`
	BinaryRelPath       string `json:"binary_rel_path"`
	BinarySHA256        string `json:"binary_sha256"`
	ConfigRelPath       string `json:"config_rel_path,omitempty"`
	InstalledAtUTC      string `json:"installed_at_utc"`
	VerifiedVersionLine string `json:"verified_version_line"`
}

// VerifiedComponentRecord reports live SHA-256 verification of one managed toolchain binary.
type VerifiedComponentRecord struct {
	ComponentID    string `json:"componentId"`
	Version        string `json:"version"`
	BinaryPath     string `json:"binaryPath"`
	ExpectedSHA256 string `json:"expectedSha256"`
	ActualSHA256   string `json:"actualSha256"`
	Passed         bool   `json:"passed"`
	Detail         string `json:"detail"`
}

// VerifyResult reports SHA-256 verification across all WALLPHP-managed portable toolchains.
type VerifyResult struct {
	CheckedAt  string                    `json:"checkedAt"`
	AllPassed  bool                      `json:"allPassed"`
	TotalCount int                       `json:"totalCount"`
	Records    []VerifiedComponentRecord `json:"records"`
}

// ToolchainRelease describes a single official downloadable release artifact with mandatory SHA-256.
type ToolchainRelease struct {
	ComponentID       string
	Version           string
	Filename          string
	DownloadURL       string
	ChecksumSourceURL string
	ExpectedSHA256    string
	Format            string // zip | targz | phar
	ExpectedBytes     int64
}

// HonestyBoundaryNotice returns the mandatory security, privacy, and first-party toolchain disclosure.
func HonestyBoundaryNotice() string {
	return "WALLPHP is 100% self-contained and does not require any third-party PHPcube or ionCube licenses. The Environment Bootstrapper inspects local compilers & runtimes (PHP CLI, Composer, Go, Rust, Node.js LTS, Git, and WALLPHP's own Native Engine) and downloads only verified open-source toolchains from strict HTTPS allowlisted origins with mandatory SHA-256 checksum verification into your isolated .wallphp/toolchains folder. Zero project source code, secrets, or telemetry are ever transmitted."
}
