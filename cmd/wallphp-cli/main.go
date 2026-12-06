package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/plugins"
	"github.com/fastunlocker2016/whalephp/internal/privacy"
	"github.com/fastunlocker2016/whalephp/internal/project"
	"github.com/fastunlocker2016/whalephp/internal/report"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
	"github.com/fastunlocker2016/whalephp/internal/skills"
	"github.com/fastunlocker2016/whalephp/internal/version"
)

const (
	maxCLIReadBytes   int64 = 2 * 1024 * 1024
	exitOK                  = 0
	exitError               = 1
	exitPolicyBlocked       = 2
	exitViolation           = exitPolicyBlocked
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitError
	}

	sub := strings.TrimSpace(args[0])
	rest := args[1:]

	switch sub {
	case "inspect":
		return cmdInspect(rest, stdout, stderr)
	case "protect":
		return cmdProtect(rest, stdout, stderr)
	case "auto-encrypt":
		return cmdAutoEncrypt(rest, stdout, stderr)
	case "demo-live-native":
		return cmdDemoLiveNative(rest, stdout, stderr)
	case "native-status":
		return cmdNativeStatus(rest, stdout, stderr)
	case "demo-live-php":
		return cmdDemoLivePHP(rest, stdout, stderr)
	case "generate":
		return cmdGenerate(rest, stdout, stderr)
	case "generate-laravel":
		return cmdGenerateLaravel(rest, stdout, stderr)
	case "audit-laravel":
		return cmdAuditLaravel(rest, stdout, stderr)
	case "demo-live-laravel":
		return cmdDemoLiveLaravel(rest, stdout, stderr)
	case "serve-preview":
		return cmdServePreview(rest, stdout, stderr)
	case "bootstrap":
		return cmdBootstrap(rest, stdout, stderr)
	case "php-info":
		return cmdPHPInfo(rest, stdout, stderr)
	case "ai-directives":
		return cmdAIDirectives(rest, stdout, stderr)
	case "anti-null":
		return cmdAntiNull(rest, stdout, stderr)
	case "audit-regulations":
		return cmdAuditRegulations(rest, stdout, stderr)
	case "plugins":
		return cmdPlugins(rest, stdout, stderr)
	case "skills":
		return cmdSkills(rest, stdout, stderr)
	case "privacy":
		return cmdPrivacy(rest, stdout, stderr)
	case "license":
		return cmdLicense(rest, stdout, stderr)
	case "verify-license":
		return cmdVerifyLicense(rest, stdout, stderr)
	case "version", "-v", "--version":
		return cmdVersion(rest, stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return exitError
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "WhalePHP v2.0.0 Headless CLI (WPHP04 String-Vault Bytecode, .whalelic Runtime Licensing & Signed CRL)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  wallphp-cli <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  license            Manage workstation license & customer .whalelic/CRL (status|activate|import|verify|refresh|deactivate|sync-crl|issue-app-license|sign-crl)")
	fmt.Fprintln(w, "  inspect            Run bounded read-only scan and write SHA-256 verified JSON/Markdown reports")
	fmt.Fprintln(w, "  protect            Run isolated protection build (whalephp-native WPHP04 or sealed-envelope) with ZIP & live test")
	fmt.Fprintln(w, "  auto-encrypt       1-click automated multi-file/folder/ZIP import, WPHP04 string-vault bytecode encryption & ZIP export")
	fmt.Fprintln(w, "  native-status      Inspect WhalePHP first-party Rust encoder & hardened runtime-only/builder PHP Zend extensions")
	fmt.Fprintln(w, "  demo-live-native   Compile & encrypt PHP app to WPHP04 licensed bytecode, run live HTTP server & 12-vector red-team suite")
	fmt.Fprintln(w, "  demo-live-php      Run portable zero-extension PHP encryption, HTTP 200 & 4-vector anti-tamper demo")
	fmt.Fprintln(w, "  audit-regulations  Verify a protected release directory against REG-01..REG-12 Anti-AI & Anti-RE controls")
	fmt.Fprintln(w, "  generate           Generate & natively verify a Laravel 13, Pure Modern PHP, Go, or Rust project (+ optional WPHP04 protect)")
	fmt.Fprintln(w, "  generate-laravel   Scaffold a hardened modular Laravel 13 project into an isolated output directory")
	fmt.Fprintln(w, "  audit-laravel      Run read-only Laravel Security Guard (LSG-001..LSG-012 + AN-001..AN-007) audit")
	fmt.Fprintln(w, "  demo-live-laravel  Run end-to-end Laravel 13 generation, protection, live CLI/Artisan/HTTP & 4/4 tamper demo")
	fmt.Fprintln(w, "  bootstrap          Probe local compilers/runtimes (PHP/Composer/Go/Rust/Node) & verify SHA-256 toolchains")
	fmt.Fprintln(w, "  serve-preview      Serve Svelte SPA + loopback-only live Go RPC bridge (127.0.0.1 / localhost only)")
	fmt.Fprintln(w, "  php-info           Inspect an allowlisted PHP CLI binary (Web/FPM SAPI explicitly Unknown)")
	fmt.Fprintln(w, "  ai-directives      Generate and write multi-standard static AI opt-out directive bundle")
	fmt.Fprintln(w, "  anti-null          Run static anti-nulling scanner (AN-001..AN-007) & optional Ed25519 manifest check")
	fmt.Fprintln(w, "  plugins            List built-in verified plugins and deny-by-default capability scopes")
	fmt.Fprintln(w, "  skills             Validate and list Workspace Agent Skills and WhalePHP Skill Packs")
	fmt.Fprintln(w, "  privacy            Display formal GDPR & 2026 CCPA/CPRA privacy summary and local-first defaults")
	fmt.Fprintln(w, "  verify-license     Verify an Ed25519-signed WhalePHP entitlement JSON payload offline")
	fmt.Fprintln(w, "  version            Print WhalePHP CLI version and runtime info")
}

func cmdInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaults := config.DefaultScanLimits()
	rootDir := fs.String("root", "", "Project source directory to inspect read-only (required)")
	outDir := fs.String("out", "", "Isolated output directory outside --root for report.json and report.md (required)")
	asJSON := fs.Bool("json", false, "Emit structured JSON summary to stdout")
	maxFiles := fs.Int("max-files", defaults.MaxFiles, "Maximum number of files to inventory")
	maxDepth := fs.Int("max-depth", defaults.MaxDepth, "Maximum directory traversal depth")
	timeout := fs.Duration("timeout", defaults.Timeout, "Maximum wall-clock scan duration")
	phpBin := fs.String("php-bin", "", "Optional allowlisted PHP CLI binary path to include in report")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*rootDir) == "" || strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "error: --root and --out are required")
		return exitError
	}
	if err := rejectTraversalOrNUL(*rootDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --root: %v\n", err)
		return exitError
	}
	if err := rejectTraversalOrNUL(*outDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --out: %v\n", err)
		return exitError
	}

	limits := defaults
	limits.MaxFiles = *maxFiles
	limits.MaxDepth = *maxDepth
	limits.Timeout = *timeout
	limits.FollowSymlinks = false
	if err := limits.Validate(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	clk := clock.SystemClock{}
	ctx := context.Background()

	stack, err := project.DetectStack(*rootDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: inspect project stack: %v\n", err)
		return exitError
	}

	sc := scanner.New(clk)
	scanRes, err := sc.Scan(ctx, *rootDir, limits)
	if err != nil {
		fmt.Fprintf(stderr, "error: bounded scan failed: %v\n", err)
		return exitError
	}

	var rtFP *runtimephp.RuntimeFingerprint
	if strings.TrimSpace(*phpBin) != "" {
		fp, rtErr := runtimephp.NewInspector(runtimephp.WithClock(clk)).Inspect(ctx, *phpBin)
		if rtErr != nil {
			fmt.Fprintf(stderr, "error: php runtime inspection failed: %v\n", rtErr)
			return exitError
		}
		rtFP = &fp
	}

	ids := clock.CryptoIDGenerator{}
	projID, err := ids.NewID("proj")
	if err != nil {
		fmt.Fprintf(stderr, "error: generate project id: %v\n", err)
		return exitError
	}
	reportID, err := ids.NewID("rpt")
	if err != nil {
		fmt.Fprintf(stderr, "error: generate report id: %v\n", err)
		return exitError
	}

	now := clk.Now().UTC()
	proj := project.Project{
		ID:            projID,
		Name:          filepath.Base(scanRes.RootPath),
		RootPath:      scanRes.RootPath,
		DetectedStack: stack.Framework,
		PHPConstraint: stack.PHPConstraint,
		Stack:         stack,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	builtRep, err := report.BuildReport(report.BuildInput{
		ReportID: reportID,
		Project:  proj,
		Scan:     scanRes,
		Runtime:  rtFP,
		Clock:    clk,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: build report: %v\n", err)
		return exitError
	}

	writer := report.NewWriter()
	writeRes, err := writer.WriteArtifacts(*outDir, builtRep)
	if err != nil {
		fmt.Fprintf(stderr, "error: write report artifacts: %v\n", err)
		return exitError
	}

	if err := report.VerifyReportDigest(writeRes.JSONArtifact.Path, writeRes.JSONArtifact.SHA256); err != nil {
		fmt.Fprintf(stderr, "error: report.json SHA-256 verification failed: %v\n", err)
		return exitError
	}
	if err := report.VerifyReportDigest(writeRes.MarkdownArtifact.Path, writeRes.MarkdownArtifact.SHA256); err != nil {
		fmt.Fprintf(stderr, "error: report.md SHA-256 verification failed: %v\n", err)
		return exitError
	}

	summary := struct {
		ReportID           string   `json:"report_id"`
		Mode               string   `json:"mode"`
		SourceMutated      bool     `json:"source_mutated"`
		SourceRoot         string   `json:"source_root"`
		DetectedStack      string   `json:"detected_stack"`
		PHPConstraint      string   `json:"php_constraint,omitempty"`
		OutputDir          string   `json:"output_dir"`
		JSONReportPath     string   `json:"json_report_path"`
		JSONSHA256         string   `json:"json_sha256"`
		MarkdownReportPath string   `json:"markdown_report_path"`
		MarkdownSHA256     string   `json:"markdown_sha256"`
		DigestVerified     bool     `json:"digest_verified"`
		FilesScanned       int      `json:"files_scanned"`
		TotalBytes         int64    `json:"total_bytes"`
		ExcludedCount      int      `json:"excluded_count"`
		SourceTreeSHA256   string   `json:"source_tree_sha256"`
		WebSAPIStatus      string   `json:"web_sapi_status"`
		Warnings           []string `json:"warnings"`
	}{
		ReportID:           builtRep.ReportID,
		Mode:               builtRep.Mode,
		SourceMutated:      false,
		SourceRoot:         scanRes.RootPath,
		DetectedStack:      stack.Framework,
		PHPConstraint:      stack.PHPConstraint,
		OutputDir:          writeRes.OutputDir,
		JSONReportPath:     writeRes.JSONArtifact.Path,
		JSONSHA256:         writeRes.JSONArtifact.SHA256,
		MarkdownReportPath: writeRes.MarkdownArtifact.Path,
		MarkdownSHA256:     writeRes.MarkdownArtifact.SHA256,
		DigestVerified:     true,
		FilesScanned:       scanRes.FileCount,
		TotalBytes:         scanRes.TotalBytes,
		ExcludedCount:      scanRes.ExcludedCount,
		SourceTreeSHA256:   scanRes.TreeDigestSHA256,
		WebSAPIStatus:      runtimephp.WebSAPIUnknownStatus,
		Warnings:           builtRep.Warnings,
	}

	if *asJSON {
		return writeJSON(stdout, stderr, summary)
	}

	fmt.Fprintf(stdout, "WALLPHP Read-Only Inspection Complete (%s)\n", summary.ReportID)
	fmt.Fprintf(stdout, "  Source Root:    %s (read-only; mutated=false)\n", summary.SourceRoot)
	fmt.Fprintf(stdout, "  Detected Stack: %s (PHP constraint: %s)\n", summary.DetectedStack, emptyFallback(summary.PHPConstraint, "unspecified"))
	fmt.Fprintf(stdout, "  Files Scanned:  %d (%d bytes, %d excluded)\n", summary.FilesScanned, summary.TotalBytes, summary.ExcludedCount)
	fmt.Fprintf(stdout, "  Tree SHA-256:   %s\n", summary.SourceTreeSHA256)
	fmt.Fprintf(stdout, "  JSON Report:    %s (sha256=%s, verified=true)\n", summary.JSONReportPath, summary.JSONSHA256)
	fmt.Fprintf(stdout, "  MD Report:      %s (sha256=%s, verified=true)\n", summary.MarkdownReportPath, summary.MarkdownSHA256)
	fmt.Fprintf(stdout, "  Web/FPM SAPI:   %s\n", summary.WebSAPIStatus)
	return exitOK
}

func cmdProtect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	src := fs.String("src", "", "Source directory, single PHP file, or .zip archive (required)")
	outDir := fs.String("out", "", "Fresh isolated output directory outside --src (required)")
	zipOut := fs.String("zip-out", "", "Optional verified output .zip archive path")
	engine := fs.String("engine", "sealed-envelope", "Protection engine: wallphp-native | sealed-envelope")
	mode := fs.String("mode", "directory", "Input mode: directory | single_file | zip")
	product := fs.String("product", "wallphp-app", "Product identifier bound into AAD and signed manifest")
	domainLock := fs.String("domain", "", "Optional comma-separated domain lock for wallphp-native (e.g. localhost,127.0.0.1,*.example.com)")
	expiresAt := fs.Int64("expires-at", 0, "Optional UTC Unix expiry timestamp for wallphp-native (0 = perpetual)")
	protectRoutes := fs.Bool("protect-routes", false, "Protect routes/** PHP files instead of keeping Laravel routes readable")
	attachAI := fs.Bool("attach-ai-directives", false, "Attach WALLPHP static AI opt-out directive pack")
	liveTest := fs.Bool("live-test", false, "Run live PHP CLI (+ optional HTTP) and 4-vector anti-tamper validation")
	entry := fs.String("entry", "", "Relative entry PHP path for --live-test (auto-detected if omitted)")
	httpTest := fs.Bool("http-test", false, "Include local loopback php -S HTTP validation during --live-test")
	phpBin := fs.String("php-bin", "php", "Allowlisted PHP CLI binary path")
	encoderBin := fs.String("encoder-bin", "", "Optional explicit wallphp-encoder binary path")
	licenseFile := fs.String("license-file", "", "Optional license file path")
	stringVault := fs.Bool("string-vault", true, "Enable WPHPBC04 per-file keyed string-literal vault")
	stripPrivate := fs.Bool("strip-private-symbols", false, "Enable opt-in WPHPBC04 final-class private-symbol alpha-renaming")
	requireLic := fs.Bool("require-license", false, "Require verified customer .whalelic runtime license in whalephp.so")
	evalDemo := fs.Bool("eval-demo", false, "Run as a 7-day watermarked Limited Evaluation Mode demo build")
	dataDir := fs.String("data-dir", "", "Optional WALLPHP managed workspace directory (defaults to ~/.wallphp)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*src) == "" || strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "error: --src and --out are required")
		return exitError
	}
	if err := rejectTraversalOrNUL(*src); err != nil {
		fmt.Fprintf(stderr, "error: invalid --src: %v\n", err)
		return exitError
	}
	if err := rejectTraversalOrNUL(*outDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --out: %v\n", err)
		return exitError
	}
	if strings.TrimSpace(*zipOut) != "" {
		if err := rejectTraversalOrNUL(*zipOut); err != nil {
			fmt.Fprintf(stderr, "error: invalid --zip-out: %v\n", err)
			return exitError
		}
	}

	cfg := config.DefaultDesktopConfig(strings.TrimSpace(*dataDir))
	if strings.TrimSpace(*phpBin) != "" {
		cfg.DefaultPHPPath = strings.TrimSpace(*phpBin)
	}
	repoRoot, _ := os.Getwd()
	desktop, err := app.NewDesktopApp(cfg, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "error: initialize WALLPHP core: %v\n", err)
		return exitError
	}
	desktop.Startup(context.Background())
	defer desktop.Shutdown(context.Background())

	useVault := *stringVault
	res, err := desktop.ExecuteProtection(app.ProtectionExecuteRequest{
		SourcePath:            strings.TrimSpace(*src),
		OutputDir:             strings.TrimSpace(*outDir),
		ZipOutputPath:         strings.TrimSpace(*zipOut),
		InputMode:             strings.TrimSpace(*mode),
		Engine:                strings.TrimSpace(*engine),
		ProductID:             strings.TrimSpace(*product),
		ProtectRoutes:         *protectRoutes,
		AttachAIDirectives:    *attachAI,
		RunLiveTest:           *liveTest,
		LiveEntryRelPath:      strings.TrimSpace(*entry),
		RunHTTPTest:           *httpTest,
		PHPBinaryPath:         strings.TrimSpace(*phpBin),
		EncoderBinaryPath:     strings.TrimSpace(*encoderBin),
		LicenseFilePath:       strings.TrimSpace(*licenseFile),
		AllowedDomain:         strings.TrimSpace(*domainLock),
		ExpiresAtUnix:         *expiresAt,
		StringVault:           &useVault,
		StripPrivateSymbols:   *stripPrivate,
		RequireRuntimeLicense: *requireLic,
		EvaluationDemo:        *evalDemo,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: protection build failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, res); code != exitOK {
			return code
		}
	} else {
		printProtectionResult(stdout, "WALLPHP Protection Build Complete", res)
	}

	if *liveTest && (res.LiveValidation == nil || !res.LiveValidation.AllPassed) {
		return exitPolicyBlocked
	}
	return exitOK
}

func cmdDemoLivePHP(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo-live-php", flag.ContinueOnError)
	fs.SetOutput(stderr)

	phpBin := fs.String("php-bin", "php", "Allowlisted PHP CLI binary path")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*phpBin) != "" {
		if err := rejectTraversalOrNUL(*phpBin); err != nil {
			fmt.Fprintf(stderr, "error: invalid --php-bin: %v\n", err)
			return exitError
		}
	}

	tmpDataDir, err := os.MkdirTemp("", "wallphp-cli-demo-*")
	if err != nil {
		fmt.Fprintf(stderr, "error: create temporary workspace: %v\n", err)
		return exitError
	}
	defer func() { _ = os.RemoveAll(tmpDataDir) }()

	cfg := config.DefaultDesktopConfig(tmpDataDir)
	if strings.TrimSpace(*phpBin) != "" {
		cfg.DefaultPHPPath = strings.TrimSpace(*phpBin)
	}
	repoRoot, _ := os.Getwd()
	desktop, err := app.NewDesktopApp(cfg, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "error: initialize WALLPHP core: %v\n", err)
		return exitError
	}
	desktop.Startup(context.Background())
	defer desktop.Shutdown(context.Background())

	res, err := desktop.RunLiveProtectionDemo()
	if err != nil {
		fmt.Fprintf(stderr, "error: live PHP encryption demo failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, res); code != exitOK {
			return code
		}
	} else {
		printProtectionResult(stdout, "WALLPHP Live PHP Encryption Demo Complete", res)
	}

	if res.LiveValidation == nil || !res.LiveValidation.AllPassed {
		return exitPolicyBlocked
	}
	return exitOK
}

func printProtectionResult(w io.Writer, heading string, res app.ProtectionExecuteResult) {
	fmt.Fprintf(w, "%s\n", heading)
	fmt.Fprintf(w, "  Engine:           %s (product=%s)\n", res.Engine, res.ProductID)
	fmt.Fprintf(w, "  Output Dir:       %s\n", res.OutputDir)
	if res.ZipOutputPath != "" {
		fmt.Fprintf(w, "  Verified ZIP:     %s (verified=%t sha256=%s)\n", res.ZipOutputPath, res.ZipVerified, res.ZipSHA256)
	}
	fmt.Fprintf(w, "  Source Unchanged: %t (tree_sha256=%s)\n", res.SourceUnchanged, res.SourceTreeDigestSHA256)
	fmt.Fprintf(w, "  File Counts:      protected=%d readable=%d excluded=%d generated=%d\n",
		res.ProtectedCount, res.ReadableCount, res.ExcludedCount, res.GeneratedCount)
	fmt.Fprintf(w, "  Signed Manifest:  verified=%t key_id=%s anti_null_errors=%d ai_directives=%t\n",
		res.ManifestVerified, res.ManifestKeyID, res.AntiNullErrorCount, res.AIDirectivesAttached)
	if lv := res.LiveValidation; lv != nil {
		if !lv.Executed {
			fmt.Fprintf(w, "  Live Validation:  SKIPPED (%s)\n", lv.SkippedReason)
		} else {
			fmt.Fprintf(w, "  Live Validation:  all_passed=%t php=%s (%s) host=%s/%s web_sapi=%s\n",
				lv.AllPassed, lv.PHPVersion, lv.ThreadSafety, lv.HostOS, lv.HostArch, lv.WebSAPIStatus)
			fmt.Fprintf(w, "  Zero Plaintext:   %t\n", lv.ZeroPlaintextPass)
			fmt.Fprintf(w, "  Live CLI:         passed=%t exit=%d duration_ms=%d output=%s\n",
				lv.CLISuccess, lv.CLIExitCode, lv.CLIDurationMS, lv.CLIOutput)
			if lv.HTTPTested {
				fmt.Fprintf(w, "  Live HTTP:        passed=%t status=%d duration_ms=%d output=%s\n",
					lv.HTTPSuccess, lv.HTTPStatus, lv.HTTPDurationMS, lv.HTTPOutput)
			}
			for _, tt := range lv.TamperTests {
				state := "FAIL"
				if tt.Passed {
					state = "PASS"
				}
				fmt.Fprintf(w, "  Anti-Tamper [%s]: %s (exit=%d) %s\n", tt.Name, state, tt.ExitCode, tt.Summary)
			}
		}
	}
	fmt.Fprintf(w, "\nNotice: %s\n", res.HonestyNotice)
}

func cmdGenerateLaravel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("generate-laravel", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outDir := fs.String("out", "", "Fresh isolated output directory for generated Laravel 13 project (required)")
	name := fs.String("name", "WALLPHP Commerce Vault", "Application display name")
	vendor := fs.String("vendor", "wallphp", "Composer vendor slug")
	slug := fs.String("slug", "commerce-vault", "Composer package slug")
	entity := fs.String("entity", "LicenseOrder", "PascalCase domain entity name")
	mode := fs.String("mode", "blueprint", "Scaffold mode: blueprint | official_composer")
	profile := fs.String("profile", "enterprise", "Layer profile: minimal | standard | enterprise")
	phpConstraint := fs.String("php-constraint", "^8.3", "Composer PHP version constraint")
	laravelConstraint := fs.String("laravel-constraint", "^13.0", "Composer Laravel framework version constraint")
	noAPI := fs.Bool("no-api", false, "Exclude stateless /api routes")
	noAuthPolicies := fs.Bool("no-auth-policies", false, "Exclude authorization policies")
	noQueuesEvents := fs.Bool("no-queues-events", false, "Exclude domain events and queue jobs")
	noAIDirectives := fs.Bool("no-ai-directives", false, "Exclude static AI opt-out directives")
	noNginxConfig := fs.Bool("no-nginx-config", false, "Exclude hardened Nginx vhost template")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "error: --out is required")
		return exitError
	}
	if err := rejectTraversalOrNUL(*outDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --out: %v\n", err)
		return exitError
	}

	desktop, cleanup, err := initEphemeralDesktopApp("wallphp-cli-gen-laravel-*", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer cleanup()

	res, err := desktop.GenerateLaravelApp(app.LaravelGenerateRequest{
		AppName:             strings.TrimSpace(*name),
		VendorName:          strings.ToLower(strings.TrimSpace(*vendor)),
		PackageSlug:         strings.ToLower(strings.TrimSpace(*slug)),
		DomainEntity:        strings.TrimSpace(*entity),
		PHPConstraint:       strings.TrimSpace(*phpConstraint),
		LaravelConstraint:   strings.TrimSpace(*laravelConstraint),
		ScaffoldMode:        strings.TrimSpace(*mode),
		LayerProfile:        strings.TrimSpace(*profile),
		IncludeAPI:          !*noAPI,
		IncludeAuthPolicies: !*noAuthPolicies,
		IncludeQueuesEvents: !*noQueuesEvents,
		IncludeAIDirectives: !*noAIDirectives,
		IncludeNginxConfig:  !*noNginxConfig,
		OutputDir:           strings.TrimSpace(*outDir),
		RegisterProject:     false,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: laravel generation failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, res); code != exitOK {
			return code
		}
	} else {
		printLaravelGenerateResult(stdout, res)
	}

	if !res.SecurityAudit.Passed {
		return exitViolation
	}
	return exitOK
}

func cmdAuditLaravel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-laravel", flag.ContinueOnError)
	fs.SetOutput(stderr)

	targetPath := fs.String("path", "", "Laravel project directory to audit read-only (required)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*targetPath) == "" {
		fmt.Fprintln(stderr, "error: --path is required")
		return exitError
	}
	if err := rejectTraversalOrNUL(*targetPath); err != nil {
		fmt.Fprintf(stderr, "error: invalid --path: %v\n", err)
		return exitError
	}

	desktop, cleanup, err := initEphemeralDesktopApp("wallphp-cli-audit-laravel-*", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer cleanup()

	res, err := desktop.AuditLaravelSecurity(app.LaravelSecurityAuditRequest{
		TargetPath: strings.TrimSpace(*targetPath),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: laravel security audit failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, res); code != exitOK {
			return code
		}
	} else {
		printLaravelSecurityAuditResult(stdout, res)
	}

	if !res.Passed {
		return exitViolation
	}
	return exitOK
}

func cmdDemoLiveLaravel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo-live-laravel", flag.ContinueOnError)
	fs.SetOutput(stderr)

	mode := fs.String("mode", "blueprint", "Scaffold mode: blueprint | official_composer")
	profile := fs.String("profile", "enterprise", "Layer profile: minimal | standard | enterprise")
	entity := fs.String("entity", "LicenseOrder", "PascalCase domain entity name")
	name := fs.String("name", "WALLPHP Commerce Vault", "Application display name")
	noHTTP := fs.Bool("no-http", false, "Skip live loopback php -S HTTP endpoint probes")
	phpBin := fs.String("php-bin", "", "Optional allowlisted PHP CLI binary path")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	trimmedPHP := strings.TrimSpace(*phpBin)
	if trimmedPHP != "" {
		if err := rejectTraversalOrNUL(trimmedPHP); err != nil {
			fmt.Fprintf(stderr, "error: invalid --php-bin: %v\n", err)
			return exitError
		}
		if _, err := runtimephp.ValidateBinary(trimmedPHP); err != nil {
			fmt.Fprintf(stderr, "error: invalid --php-bin: %v\n", err)
			return exitError
		}
	}

	desktop, cleanup, err := initEphemeralDesktopApp("wallphp-cli-demo-laravel-*", trimmedPHP)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer cleanup()

	runHTTP := !*noHTTP
	res, err := desktop.RunLiveLaravelProtectionDemo(app.LiveLaravelDemoRequest{
		AppName:      strings.TrimSpace(*name),
		DomainEntity: strings.TrimSpace(*entity),
		ScaffoldMode: strings.TrimSpace(*mode),
		LayerProfile: strings.TrimSpace(*profile),
		RunHTTPTest:  &runHTTP,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: live protected laravel demo failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, res); code != exitOK {
			return code
		}
	} else {
		printLiveLaravelDemoResult(stdout, res)
	}

	if !res.Passed {
		return exitViolation
	}
	return exitOK
}

func initEphemeralDesktopApp(tempPrefix, phpBin string) (*app.DesktopApp, func(), error) {
	tmpDataDir, err := os.MkdirTemp("", tempPrefix)
	if err != nil {
		return nil, nil, fmt.Errorf("create temporary workspace: %w", err)
	}
	cfg := config.DefaultDesktopConfig(tmpDataDir)
	if strings.TrimSpace(phpBin) != "" {
		cfg.DefaultPHPPath = strings.TrimSpace(phpBin)
	}
	repoRoot, _ := os.Getwd()
	desktop, err := app.NewDesktopApp(cfg, repoRoot)
	if err != nil {
		_ = os.RemoveAll(tmpDataDir)
		return nil, nil, fmt.Errorf("initialize WALLPHP core: %w", err)
	}
	desktop.Startup(context.Background())
	cleanup := func() {
		desktop.Shutdown(context.Background())
		_ = os.RemoveAll(tmpDataDir)
	}
	return desktop, cleanup, nil
}

func printLaravelGenerateResult(w io.Writer, res app.LaravelGenerateResponse) {
	fmt.Fprintln(w, "WALLPHP Laravel 13 Generation Complete")
	fmt.Fprintf(w, "  Output Dir:      %s\n", res.OutputDir)
	fmt.Fprintf(w, "  Package:         %s (mode=%s)\n", res.Plan.ComposerPackageName, res.ScaffoldModeUsed)
	fmt.Fprintf(w, "  Laravel Version: %s\n", res.LaravelVersion)
	fmt.Fprintf(w, "  Quality Label:   %s\n", res.QualityLabel)
	fmt.Fprintf(w, "  Files Written:   %d (protected_targets=%d, readable_targets=%d)\n",
		res.FilesWrittenCount, res.Plan.ProtectedTargetCount, res.Plan.ReadableTargetCount)
	fmt.Fprintf(w, "  Tree SHA-256:    %s\n", res.ProjectTreeSHA256)
	fmt.Fprintf(w, "  AI Directives:   attached=%t\n", res.AIDirectivesAttached)
	fmt.Fprintf(w, "  Security Guard:  passed=%t score=%d/100 (errors=%d, warnings=%d)\n",
		res.SecurityAudit.Passed, res.SecurityAudit.Score, res.SecurityAudit.ErrorCount, res.SecurityAudit.WarningCount)
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "  Warning:         %s\n", warn)
	}
	fmt.Fprintf(w, "\nNotice: %s\n", res.HonestQualityNotice)
}

func printLaravelSecurityAuditResult(w io.Writer, res app.LaravelSecurityAuditResponse) {
	verdict := "PASS"
	if !res.Passed {
		verdict = "BLOCKED"
	}
	fmt.Fprintf(w, "WALLPHP Laravel Security Guard Audit: %s\n", verdict)
	fmt.Fprintf(w, "  Target Path:     %s\n", res.TargetPath)
	fmt.Fprintf(w, "  Score:           %d/100 (files_scanned=%d, errors=%d, warnings=%d)\n",
		res.Score, res.FilesScanned, res.ErrorCount, res.WarningCount)
	fmt.Fprintf(w, "  AI Directives:   present=%t\n", res.AIDirectivesPresent)
	fmt.Fprintf(w, "  Rules Evaluated: %d (%s)\n", len(res.RulesEvaluated), strings.Join(res.RulesEvaluated, ", "))
	for _, f := range res.Findings {
		loc := f.RelPath
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.RelPath, f.Line)
		}
		fmt.Fprintf(w, "  [%s] (%s) %s — %s: %s\n", f.RuleID, f.Severity, loc, f.Title, f.Detail)
		if strings.TrimSpace(f.Remediation) != "" {
			fmt.Fprintf(w, "    Remediation: %s\n", f.Remediation)
		}
	}
	fmt.Fprintf(w, "\nNotice: %s\n", res.HonestLimitsNotice)
}

func printLiveLaravelDemoResult(w io.Writer, res app.LiveLaravelDemoResponse) {
	verdict := "FAIL"
	if res.Passed {
		verdict = "PASS"
	}
	fmt.Fprintf(w, "WALLPHP Live Protected Laravel 13 Demo: %s\n", verdict)
	fmt.Fprintf(w, "  Platform:        %s/%s · PHP %s · Laravel %s\n",
		res.HostOS, res.HostArch, emptyFallback(res.PHPVersion, "unavailable"), res.LaravelVersion)
	fmt.Fprintf(w, "  Scaffold Mode:   %s (vendor_installed=%t)\n", res.ScaffoldMode, res.VendorInstalled)
	fmt.Fprintf(w, "  Quality Label:   %s\n", res.QualityLabel)
	fmt.Fprintf(w, "  Integrity:       source_unchanged=%t zero_plaintext=%t manifest_verified=%t\n",
		res.SourceUnchanged, res.ZeroPlaintextPass, res.ManifestVerified)
	fmt.Fprintf(w, "  Security Guard:  passed=%t score=%d/100 (errors=%d, warnings=%d)\n",
		res.SecurityAudit.Passed, res.SecurityAudit.Score, res.SecurityAudit.ErrorCount, res.SecurityAudit.WarningCount)
	fmt.Fprintf(w, "  Protection Map:  %d business files encrypted; %d Laravel entrypoints preserved\n",
		len(res.ProtectedBusinessFiles), len(res.PreservedLaravelEntrypoints))

	printGateSteps := func(label string, steps []app.LaravelGateStepDTO) {
		passedCount := 0
		for _, st := range steps {
			if st.Passed {
				passedCount++
			}
		}
		fmt.Fprintf(w, "  %s: %d/%d passed\n", label, passedCount, len(steps))
		for _, st := range steps {
			state := "FAIL"
			if st.Skipped {
				state = "SKIP"
			} else if st.Passed {
				state = "PASS"
			}
			fmt.Fprintf(w, "    - [%s] %s (exit=%d, %dms): %s\n", state, st.Name, st.ExitCode, st.DurationMS, st.Summary)
		}
	}

	printGateSteps("Native Gates", res.NativeGateSteps)
	printGateSteps("Protected CLI", res.ProtectedCLISteps)

	httpPassed := 0
	for _, p := range res.ProtectedHTTPProbes {
		if p.Passed {
			httpPassed++
		}
	}
	fmt.Fprintf(w, "  Protected HTTP:  %d/%d passed\n", httpPassed, len(res.ProtectedHTTPProbes))
	for _, p := range res.ProtectedHTTPProbes {
		state := "FAIL"
		if p.Passed {
			state = "PASS"
		}
		fmt.Fprintf(w, "    - [%s] %s %s -> HTTP %d (sec_headers=%t, ai_headers=%t, %dms)\n",
			state, p.Method, p.Path, p.StatusCode, p.SecurityHeadersOK, p.AIDirectiveHeaders, p.DurationMS)
	}

	tamperPassed := 0
	for _, tt := range res.TamperChecks {
		if tt.Passed {
			tamperPassed++
		}
	}
	fmt.Fprintf(w, "  Anti-Tamper:     %d/%d passed (all_passed=%t, strict_rejected_xdebug=%t)\n",
		tamperPassed, len(res.TamperChecks), res.AllTamperChecksPassed, res.StrictRuntimeRejectedXdebug)
	for _, tt := range res.TamperChecks {
		state := "FAIL"
		if tt.Passed {
			state = "PASS"
		}
		fmt.Fprintf(w, "    - [%s] %s (exit=%d): %s\n", state, tt.Name, tt.ExitCode, tt.Summary)
	}
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "  Warning:         %s\n", warn)
	}
	fmt.Fprintf(w, "\nNotice: %s\n", res.HonestQualityNotice)
	fmt.Fprintf(w, "Boundary: %s\n", res.HonestProtectionBoundary)
}

func cmdPHPInfo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("php-info", flag.ContinueOnError)
	fs.SetOutput(stderr)

	binPath := fs.String("bin", "php", "Allowlisted PHP CLI executable path or name")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	fp, err := runtimephp.NewInspector().Inspect(context.Background(), *binPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: php runtime inspection failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		return writeJSON(stdout, stderr, fp)
	}

	fmt.Fprintln(stdout, "WALLPHP PHP Runtime Fingerprint (Read-Only)")
	fmt.Fprintf(stdout, "  CLI Executable:  %s\n", fp.CLI.ExecutablePath)
	fmt.Fprintf(stdout, "  CLI Version:     %s (major.minor=%s, version_id=%d)\n", fp.CLI.Version, fp.CLI.MajorMinor, fp.CLI.VersionID)
	fmt.Fprintf(stdout, "  CLI SAPI:        %s\n", fp.CLI.SAPI)
	fmt.Fprintf(stdout, "  Architecture:    %s (host=%s/%s)\n", fp.CLI.Architecture, fp.HostOS, fp.HostArch)
	fmt.Fprintf(stdout, "  Thread Safety:   %s\n", fp.CLI.ThreadSafety)
	fmt.Fprintf(stdout, "  Debug Mode:      %s\n", fp.CLI.DebugMode)
	fmt.Fprintf(stdout, "  Loaded php.ini:  %s\n", fp.CLI.LoadedIniFile)
	fmt.Fprintf(stdout, "  Scanned INI Dir: %s\n", fp.CLI.ScannedIniDir)
	fmt.Fprintf(stdout, "  Loaded Modules:  %d\n", len(fp.CLI.LoadedModules))
	fmt.Fprintf(stdout, "  Web/FPM SAPI:    %s (%s)\n", fp.WebSAPI.Status, fp.WebSAPI.Note)
	return exitOK
}

func cmdAIDirectives(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai-directives", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outDir := fs.String("out", "", "Isolated output directory for static AI directive bundle (required)")
	siteName := fs.String("site-name", "WALLPHP Application", "Application or site name")
	siteURL := fs.String("site-url", "https://example.com", "Public site URL used to derive default policy URL and contact")
	policyURL := fs.String("policy-url", "", "Explicit policy URL (optional; derived from --site-url if omitted)")
	contact := fs.String("contact", "", "Contact email (optional; derived from --site-url host if omitted)")
	disallowAll := fs.Bool("disallow-all", false, "Disallow all paths for User-agent: * in robots.txt")
	asJSON := fs.Bool("json", false, "Emit structured JSON summary")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "error: --out is required")
		return exitError
	}
	if err := rejectTraversalOrNUL(*outDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --out: %v\n", err)
		return exitError
	}

	resolvedPolicyURL := strings.TrimSpace(*policyURL)
	resolvedContact := strings.TrimSpace(*contact)
	trimmedSiteURL := strings.TrimRight(strings.TrimSpace(*siteURL), "/")

	if trimmedSiteURL != "" {
		parsed, err := url.Parse(trimmedSiteURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" {
			fmt.Fprintf(stderr, "error: invalid --site-url %q (must use http:// or https:// with hostname)\n", *siteURL)
			return exitError
		}
		if resolvedPolicyURL == "" {
			resolvedPolicyURL = trimmedSiteURL + "/policies/ai-protection"
		}
		if resolvedContact == "" {
			resolvedContact = "security@" + parsed.Hostname()
		}
	}

	bundle, err := aipolicy.GenerateDirectives(aipolicy.DirectiveProfile{
		SiteName:         strings.TrimSpace(*siteName),
		ContactEmail:     resolvedContact,
		PolicyURL:        resolvedPolicyURL,
		EffectiveDate:    time.Now().UTC().Format("2006-01-02"),
		DisallowAllPaths: *disallowAll,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: generate AI directives: %v\n", err)
		return exitError
	}

	if err := aipolicy.WriteDirectives(*outDir, bundle); err != nil {
		fmt.Fprintf(stderr, "error: write AI directives: %v\n", err)
		return exitError
	}

	written := make([]string, 0, len(bundle.Files))
	for k := range bundle.Files {
		written = append(written, k)
	}
	sort.Strings(written)

	if *asJSON {
		return writeJSON(stdout, stderr, struct {
			OutputDir    string            `json:"output_dir"`
			FilesWritten []string          `json:"files_written"`
			HTTPHeaders  map[string]string `json:"http_headers"`
			HonestLimits string            `json:"honest_limits"`
		}{
			OutputDir:    *outDir,
			FilesWritten: written,
			HTTPHeaders:  bundle.HTTPHeaders,
			HonestLimits: bundle.HonestLimits,
		})
	}

	fmt.Fprintf(stdout, "WALLPHP Static AI Directive Bundle Written to %s (%d files)\n", *outDir, len(written))
	for _, rel := range written {
		fmt.Fprintf(stdout, "  - %s\n", rel)
	}
	fmt.Fprintf(stdout, "\nNotice: %s\n", bundle.HonestLimits)
	return exitOK
}

func cmdAntiNull(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("anti-null", flag.ContinueOnError)
	fs.SetOutput(stderr)

	rootDir := fs.String("root", "", "Target directory to audit statically (required)")
	manifestPath := fs.String("manifest", "", "Optional Ed25519 SignedManifest JSON file to verify")
	pubKeyB64 := fs.String("pubkey", "", "Base64-encoded 32-byte Ed25519 public key (required when --manifest is set)")
	asJSON := fs.Bool("json", false, "Emit structured JSON audit output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*rootDir) == "" {
		fmt.Fprintln(stderr, "error: --root is required")
		return exitError
	}
	if err := rejectTraversalOrNUL(*rootDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --root: %v\n", err)
		return exitError
	}
	if (strings.TrimSpace(*manifestPath) != "") != (strings.TrimSpace(*pubKeyB64) != "") {
		fmt.Fprintln(stderr, "error: --manifest and --pubkey must both be provided together")
		return exitError
	}

	limits := config.DefaultScanLimits()
	sc := scanner.New(clock.SystemClock{})
	scanRes, err := sc.Scan(context.Background(), *rootDir, limits)
	if err != nil {
		fmt.Fprintf(stderr, "error: scan target directory: %v\n", err)
		return exitError
	}

	findings := make([]aipolicy.Finding, 0)
	criticalCount := 0
	warningCount := 0

	for _, f := range scanRes.Files {
		full := filepath.Join(scanRes.RootPath, filepath.FromSlash(f.RelPath))
		raw, rErr := readBoundedFile(full, maxCLIReadBytes)
		if rErr != nil {
			continue
		}
		for _, hit := range aipolicy.ScanForNullingIndicators(f.RelPath, raw) {
			findings = append(findings, hit)
			if hit.Severity == "error" {
				criticalCount++
			} else {
				warningCount++
			}
		}
	}

	if aiWarn, aiErr := aipolicy.AuditProjectAIProtection(scanRes.RootPath); aiErr == nil {
		for _, w := range aiWarn {
			findings = append(findings, w)
			warningCount++
		}
	}

	var manifestReport *aipolicy.IntegrityReport
	manifestFailed := false

	if strings.TrimSpace(*manifestPath) != "" {
		pubKey, err := decodeEd25519PublicKey(*pubKeyB64)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --pubkey: %v\n", err)
			return exitError
		}
		mRaw, err := readBoundedFile(*manifestPath, maxCLIReadBytes)
		if err != nil {
			fmt.Fprintf(stderr, "error: read --manifest: %v\n", err)
			return exitError
		}
		var signed aipolicy.SignedManifest
		if err := json.Unmarshal(mRaw, &signed); err != nil {
			fmt.Fprintf(stderr, "error: parse --manifest JSON: %v\n", err)
			return exitPolicyBlocked
		}
		intRep, vErr := aipolicy.VerifyManifest(scanRes.RootPath, signed, pubKey)
		manifestReport = &intRep
		if vErr != nil || !intRep.Valid {
			manifestFailed = true
		}
	}

	passed := criticalCount == 0 && !manifestFailed
	verdict := "PASS"
	if !passed {
		verdict = "TAMPERED / CRITICAL FINDINGS — BLOCKED"
	}

	out := struct {
		TargetPath     string                    `json:"target_path"`
		Verdict        string                    `json:"verdict"`
		Passed         bool                      `json:"passed"`
		FilesScanned   int                       `json:"files_scanned"`
		CriticalCount  int                       `json:"critical_count"`
		WarningCount   int                       `json:"warning_count"`
		ManifestReport *aipolicy.IntegrityReport `json:"manifest_report,omitempty"`
		Findings       []aipolicy.Finding        `json:"findings"`
		HonestLimits   string                    `json:"honest_limits"`
	}{
		TargetPath:     scanRes.RootPath,
		Verdict:        verdict,
		Passed:         passed,
		FilesScanned:   scanRes.FileCount,
		CriticalCount:  criticalCount,
		WarningCount:   warningCount,
		ManifestReport: manifestReport,
		Findings:       findings,
		HonestLimits:   aipolicy.HonestLimitsNotice(),
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, out); code != exitOK {
			return code
		}
	} else {
		fmt.Fprintf(stdout, "WALLPHP Anti-Nulling Audit: %s\n", verdict)
		fmt.Fprintf(stdout, "  Target:    %s\n", out.TargetPath)
		fmt.Fprintf(stdout, "  Scanned:   %d files\n", out.FilesScanned)
		fmt.Fprintf(stdout, "  Critical:  %d  Warnings: %d\n", out.CriticalCount, out.WarningCount)
		if manifestReport != nil {
			fmt.Fprintf(stdout, "  Manifest:  valid=%t checked_files=%d key_id=%s\n", manifestReport.Valid, manifestReport.CheckedFiles, manifestReport.KeyID)
			if len(manifestReport.Errors) > 0 {
				fmt.Fprintf(stdout, "  Manifest Errors: %s\n", strings.Join(manifestReport.Errors, "; "))
			}
		}
		for _, f := range findings {
			fmt.Fprintf(stdout, "  [%s] (%s) %s: %s\n", f.RuleID, f.Severity, f.FilePath, f.Summary)
		}
	}

	if !passed {
		return exitPolicyBlocked
	}
	return exitOK
}

func cmdPlugins(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plugins", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	reg := plugins.NewRegistry(nil)
	items := reg.List()

	if *asJSON {
		return writeJSON(stdout, stderr, items)
	}

	fmt.Fprintf(stdout, "WALLPHP Built-In Verified Plugins (%d)\n", len(items))
	for _, st := range items {
		caps := make([]string, 0, len(st.Manifest.Capabilities))
		for _, c := range st.Manifest.Capabilities {
			caps = append(caps, string(c))
		}
		sort.Strings(caps)
		fmt.Fprintf(stdout, "  - %s v%s [%s] enabled=%t caps=[%s]\n",
			st.Manifest.ID, st.Manifest.Version, st.Manifest.TrustLevel, st.Enabled, strings.Join(caps, ", "))
	}
	return exitOK
}

func cmdSkills(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skills", flag.ContinueOnError)
	fs.SetOutput(stderr)

	workspaceDir := fs.String("workspace", ".agents/skills", "Directory containing agentskills.io Workspace Agent Skills")
	packsDir := fs.String("packs", "skills", "Directory containing WALLPHP Declarative Skill Packs")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	agentSkills, err := skills.LoadAgentSkillsRoot(*workspaceDir)
	if err != nil {
		fmt.Fprintf(stderr, "error: validate workspace agent skills (%s): %v\n", *workspaceDir, err)
		return exitError
	}

	skillPacks, err := skills.LoadSkillPacksRoot(*packsDir, nil, skills.LoadOptions{})
	if err != nil {
		fmt.Fprintf(stderr, "error: validate WALLPHP skill packs (%s): %v\n", *packsDir, err)
		return exitError
	}

	if *asJSON {
		return writeJSON(stdout, stderr, struct {
			WorkspaceAgentSkills []skills.AgentSkill      `json:"workspace_agent_skills"`
			SkillPacks           []skills.LoadedSkillPack `json:"skill_packs"`
		}{
			WorkspaceAgentSkills: agentSkills,
			SkillPacks:           skillPacks,
		})
	}

	fmt.Fprintf(stdout, "Workspace Agent Skills (%d validated from %s):\n", len(agentSkills), *workspaceDir)
	for _, sk := range agentSkills {
		fmt.Fprintf(stdout, "  - %s (%d lines): %s\n", sk.Name, sk.LineCount, sk.Description)
	}
	fmt.Fprintf(stdout, "\nWALLPHP Declarative Skill Packs (%d validated from %s):\n", len(skillPacks), *packsDir)
	for _, p := range skillPacks {
		fmt.Fprintf(stdout, "  - %s v%s [host=%s trust=%s]: %s\n",
			p.Manifest.SkillID, p.Manifest.Version, p.Manifest.RuntimeHost, p.TrustLevel, p.Manifest.Name)
	}
	return exitOK
}

func cmdPrivacy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("privacy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	policy := privacy.CurrentPolicy()
	consent := privacy.DefaultConsentState()

	if *asJSON {
		return writeJSON(stdout, stderr, struct {
			Policy          privacy.PolicyDocument `json:"policy"`
			DefaultConsent  privacy.ConsentState   `json:"default_consent"`
			CanUploadSource bool                   `json:"can_upload_source"`
		}{
			Policy:          policy,
			DefaultConsent:  consent,
			CanUploadSource: consent.CanUploadSource(),
		})
	}

	fmt.Fprintf(stdout, "%s (v%s, effective %s)\n", policy.Title, policy.Version, policy.EffectiveDate)
	fmt.Fprintf(stdout, "  Local-First Default:  %t\n", consent.LocalFirstOnly)
	fmt.Fprintf(stdout, "  Block AI Egress:      %t\n", consent.BlockAIEgress)
	fmt.Fprintf(stdout, "  Telemetry Enabled:    %t\n", consent.TelemetryEnabled)
	fmt.Fprintf(stdout, "  Allow Source Upload:  %t\n", consent.CanUploadSource())
	fmt.Fprintf(stdout, "  PCI-DSS Boundary:     %s\n", policy.PCIDSSBoundary)
	fmt.Fprintf(stdout, "  GDPR Coverage:        %s\n", strings.Join(policy.GDPRArticles, ", "))
	fmt.Fprintln(stdout, "  2026 CCPA/CPRA:")
	for _, item := range policy.CCPACPRADisclosures {
		fmt.Fprintf(stdout, "    - %s\n", item)
	}
	return exitOK
}

func cmdVerifyLicense(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-license", flag.ContinueOnError)
	fs.SetOutput(stderr)

	payloadPath := fs.String("payload", "", "Path to signed WALLPHP entitlement JSON file (required)")
	pubKeyB64 := fs.String("pubkey", "", "Base64-encoded 32-byte Ed25519 public key (required)")
	keyIDFlag := fs.String("key-id", "", "Optional expected Key ID (defaults to payload.key_id)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*payloadPath) == "" || strings.TrimSpace(*pubKeyB64) == "" {
		fmt.Fprintln(stderr, "error: --payload and --pubkey are required")
		return exitError
	}

	pubKey, err := decodeEd25519PublicKey(*pubKeyB64)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid --pubkey: %v\n", err)
		return exitError
	}

	raw, err := readBoundedFile(*payloadPath, maxCLIReadBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: read --payload: %v\n", err)
		return exitError
	}

	var envelope struct {
		Payload         licensing.Entitlement `json:"payload"`
		SignatureB64    string                `json:"signature_b64"`
		SignatureBase64 string                `json:"signature_base64"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		fmt.Fprintf(stderr, "error: malformed entitlement JSON: %v\n", err)
		return exitPolicyBlocked
	}
	sig := strings.TrimSpace(envelope.SignatureB64)
	if sig == "" {
		sig = strings.TrimSpace(envelope.SignatureBase64)
	}
	signed := licensing.SignedEntitlement{
		Payload:         envelope.Payload,
		SignatureBase64: sig,
	}

	kid := strings.TrimSpace(*keyIDFlag)
	if kid == "" {
		kid = strings.TrimSpace(signed.Payload.KeyID)
	}
	if kid == "" {
		fmt.Fprintln(stderr, "error: entitlement missing key_id")
		return exitPolicyBlocked
	}

	ring := licensing.NewKeyRing()
	if err := ring.AddPublicKey(kid, pubKey, licensing.KeyStatusActive); err != nil {
		fmt.Fprintf(stderr, "error: register public key: %v\n", err)
		return exitError
	}
	verifier, err := licensing.NewVerifier(ring)
	if err != nil {
		fmt.Fprintf(stderr, "error: create verifier: %v\n", err)
		return exitError
	}

	vErr := verifier.Verify(signed, time.Now().UTC())
	valid := vErr == nil

	res := struct {
		Valid          bool     `json:"valid"`
		KeyID          string   `json:"key_id"`
		LicenseID      string   `json:"license_id"`
		PlanCode       string   `json:"plan_code"`
		Status         string   `json:"status"`
		ExpiresAt      string   `json:"expires_at"`
		UnlockedSkills []string `json:"unlocked_skills"`
		Error          string   `json:"error,omitempty"`
	}{
		Valid:          valid,
		KeyID:          signed.Payload.KeyID,
		LicenseID:      signed.Payload.LicenseID,
		PlanCode:       signed.Payload.PlanCode,
		Status:         signed.Payload.Status,
		ExpiresAt:      signed.Payload.ExpiresAt.UTC().Format(time.RFC3339),
		UnlockedSkills: signed.Payload.Skills,
	}
	if vErr != nil {
		res.Error = vErr.Error()
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, res); code != exitOK {
			return code
		}
	} else if valid {
		fmt.Fprintf(stdout, "VALID: Ed25519 entitlement verified (license=%s plan=%s key_id=%s expires=%s)\n",
			res.LicenseID, res.PlanCode, res.KeyID, res.ExpiresAt)
	} else {
		fmt.Fprintf(stdout, "INVALID: Ed25519 entitlement verification failed closed: %v\n", vErr)
	}

	if !valid {
		return exitPolicyBlocked
	}
	return exitOK
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	build := version.Current()
	info := struct {
		Product   string `json:"product"`
		Version   string `json:"version"`
		Commit    string `json:"commit"`
		BuildDate string `json:"build_date"`
		GoVersion string `json:"go_version"`
		Platform  string `json:"platform"`
	}{
		Product:   "wallphp-cli",
		Version:   build.Version,
		Commit:    build.Commit,
		BuildDate: build.BuildDate,
		GoVersion: build.GoVersion,
		Platform:  build.Platform,
	}
	if *asJSON {
		return writeJSON(stdout, stderr, info)
	}
	fmt.Fprintf(stdout, "%s %s (commit %s, built %s, %s %s)\n",
		info.Product, info.Version, info.Commit, info.BuildDate, info.GoVersion, info.Platform)
	return exitOK
}

func decodeEd25519PublicKey(b64 string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(b64)
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil, errors.New("invalid base64 encoding")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("expected %d-byte Ed25519 public key, got %d bytes", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("file must be a regular non-symlink file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds max size %d bytes", maxBytes)
	}
	return data, nil
}

func rejectTraversalOrNUL(p string) error {
	if strings.ContainsRune(p, '\x00') {
		return errors.New("NUL byte rejected")
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return errors.New("path traversal segment (..) rejected")
		}
	}
	return nil
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "error: encode json: %v\n", err)
		return exitError
	}
	return exitOK
}

func emptyFallback(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
