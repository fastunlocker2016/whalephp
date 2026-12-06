package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/config"
)

func cmdAutoEncrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auto-encrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)

	engine := fs.String("engine", "auto", "Protection engine: auto | wallphp-native | sealed-envelope")
	productID := fs.String("product-id", "", "Optional product identifier bound into keys/AAD")
	domain := fs.String("domain", "", "Optional allowed domain lock for wallphp-native (e.g. localhost,127.0.0.1,*.example.com)")
	expiresUnix := fs.Int64("expires-unix", 0, "Optional UTC Unix expiry timestamp for wallphp-native (0 = perpetual)")
	noLive := fs.Bool("no-live-test", false, "Skip live PHP execution verification after encryption")
	noHTTP := fs.Bool("no-http-test", false, "Skip live loopback HTTP verification after encryption")
	stringVault := fs.Bool("string-vault", true, "Enable WPHPBC04 per-file keyed string-literal vault")
	stripPrivate := fs.Bool("strip-private-symbols", false, "Enable opt-in WPHPBC04 final-class private-symbol alpha-renaming")
	requireLic := fs.Bool("require-license", false, "Require verified customer .whalelic runtime license in whalephp.so")
	evalDemo := fs.Bool("eval-demo", false, "Run as a 7-day watermarked Limited Evaluation Mode demo build")
	dataDir := fs.String("data-dir", "", "Optional WALLPHP managed workspace directory (defaults to ~/.wallphp)")
	asJSON := fs.Bool("json", false, "Output machine-readable JSON")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	inputs := fs.Args()
	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "Usage: wallphp-cli auto-encrypt [--engine auto|whalephp-native|sealed-envelope] [--domain ...] [--eval-demo] [--json] <file1.php> [file2.php ... | folder | archive.zip]")
		return exitError
	}

	repoRoot, _ := os.Getwd()
	cfg := config.DefaultDesktopConfig(strings.TrimSpace(*dataDir))
	desktop, err := app.NewDesktopApp(cfg, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "error: initialize WALLPHP core: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	runLive := !*noLive
	runHTTP := !*noHTTP
	useVault := *stringVault
	res, err := desktop.AutoImportAndEncrypt(app.AutoEncryptRequest{
		LocalPaths:            inputs,
		Engine:                strings.TrimSpace(*engine),
		ProductID:             strings.TrimSpace(*productID),
		AllowedDomain:         strings.TrimSpace(*domain),
		ExpiresAtUnix:         *expiresUnix,
		RunLiveTest:           &runLive,
		RunHTTPTest:           &runHTTP,
		StringVault:           &useVault,
		StripPrivateSymbols:   *stripPrivate,
		RequireRuntimeLicense: *requireLic,
		EvaluationDemo:        *evalDemo,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: auto-encrypt failed: %v\n", err)
		return exitError
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return exitOK
	}

	fmt.Fprintln(stdout, "WALLPHP Automated Multi-File PHP Import & Encryption")
	fmt.Fprintf(stdout, "  Batch ID             : %s\n", res.BatchID)
	fmt.Fprintf(stdout, "  Selected Engine      : %s (%s)\n", res.SelectedEngine, res.EngineSelectionReason)
	fmt.Fprintf(stdout, "  Policy Applied       : %s\n", res.PolicyApplied)
	fmt.Fprintf(stdout, "  Files Imported       : %d -> Protected: %d (Readable: %d, Excluded: %d)\n",
		res.ImportedCount, res.Execution.ProtectedCount, res.Execution.ReadableCount, res.Execution.ExcludedCount)
	fmt.Fprintf(stdout, "  Auto Import Dir      : %s\n", res.ImportDir)
	fmt.Fprintf(stdout, "  Auto Encrypted Dir   : %s\n", res.OutputDir)
	fmt.Fprintf(stdout, "  Verified Export ZIP  : %s (SHA-256: %s)\n", res.ZipOutputPath, res.ZipSHA256)
	fmt.Fprintf(stdout, "  Key Vault (0600)     : %s\n", res.KeyVaultPath)
	fmt.Fprintf(stdout, "  Zero Plaintext Disk  : %v\n", res.ZeroPlaintextVerified)
	fmt.Fprintf(stdout, "  Ed25519 Manifest     : verified=%v (anti-null errors=%d)\n", res.Execution.ManifestVerified, res.Execution.AntiNullErrorCount)
	if res.Execution.LiveValidation != nil {
		lv := res.Execution.LiveValidation
		if lv.Executed {
			fmt.Fprintf(stdout, "  Live PHP (%s)   : CLI=%v (%dms) HTTP=%d (%dms) Parity=%v AllPassed=%v\n",
				lv.PHPVersion, lv.CLISuccess, lv.CLIDurationMS, lv.HTTPStatus, lv.HTTPDurationMS, res.OutputParityMatch, lv.AllPassed)
			if lv.CLIOutput != "" {
				fmt.Fprintf(stdout, "  Live Encrypted Output: %s\n", lv.CLIOutput)
			}
			for _, t := range lv.TamperTests {
				mark := "PASS"
				if !t.Passed {
					mark = "FAIL"
				}
				fmt.Fprintf(stdout, "    [%s] %-30s (exit=%d)\n", mark, t.Name, t.ExitCode)
			}
		} else if lv.SkippedReason != "" {
			fmt.Fprintf(stdout, "  Live PHP Verification: skipped (%s)\n", lv.SkippedReason)
		}
	}
	fmt.Fprintf(stdout, "  Quick Run Command    : %s\n", res.RunCommandHint)
	return exitOK
}
