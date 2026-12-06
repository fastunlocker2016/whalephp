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

func cmdGenerate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	lang := fs.String("lang", "php", "Target language: laravel, php, go, or rust")
	name := fs.String("name", "WALLPHP Service", "Human-readable project name")
	vendor := fs.String("vendor", "wallphp", "Vendor/org lowercase slug")
	slug := fs.String("slug", "", "Package/module lowercase slug (auto-derived if blank)")
	modulePath := fs.String("module", "", "Go module path (e.g. github.com/acme/service)")
	entity := fs.String("entity", "LicenseOrder", "Primary PascalCase domain entity")
	profile := fs.String("profile", "standard", "Architecture profile: minimal, standard, or enterprise")
	outDir := fs.String("out", "", "Isolated output directory (auto-managed inside ~/.wallphp/generated if blank)")
	dataDir := fs.String("data-dir", "", "Optional WALLPHP managed workspace directory (defaults to ~/.wallphp)")
	verify := fs.Bool("verify", true, "Run native compiler, formatter, test, and security gates")
	protectBC := fs.Bool("protect-bytecode", false, "For php/laravel: automatically protect generated app with WALLPHP WPHP02 bytecode")
	includeDocker := fs.Bool("docker", true, "Include Dockerfile")
	includeCI := fs.Bool("ci", true, "Include GitHub Actions CI workflow")
	includeAI := fs.Bool("ai-directives", true, "Include static AI opt-out directives")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	repoRoot, _ := os.Getwd()
	cfg := config.DefaultDesktopConfig(strings.TrimSpace(*dataDir))
	desktop, err := app.NewDesktopApp(cfg, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "error: initialize desktop core: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.GenerateMultiLangProject(app.MultiLangGenerateRequest{
		Language:            strings.TrimSpace(*lang),
		ProjectName:         strings.TrimSpace(*name),
		VendorName:          strings.TrimSpace(*vendor),
		PackageSlug:         strings.TrimSpace(*slug),
		ModulePath:          strings.TrimSpace(*modulePath),
		DomainEntity:        strings.TrimSpace(*entity),
		LayerProfile:        strings.TrimSpace(*profile),
		OutputDir:           strings.TrimSpace(*outDir),
		IncludeDocker:       *includeDocker,
		IncludeCI:           *includeCI,
		IncludeAIDirectives: *includeAI,
		RunNativeGates:      *verify,
		AutoProtectBytecode: *protectBC,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: generate %s project: %v\n", *lang, err)
		return exitError
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return exitOK
	}

	fmt.Fprintf(stdout, "Generated %s project in %s (%d files · Quality: %s)\n", strings.ToUpper(res.Language), res.OutputDir, res.FilesWrittenCount, res.QualityLabel)
	if res.Verification != nil {
		fmt.Fprintf(stdout, "Native Gates: %d/%d passed (allPassed=%v)\n", res.Verification.PassedCount, res.Verification.TotalCount, res.Verification.AllPassed)
		for _, g := range res.Verification.Gates {
			state := "FAIL"
			if g.Skipped {
				state = "SKIP"
			} else if g.Passed {
				state = "PASS"
			}
			fmt.Fprintf(stdout, "  [%s] %s (%s): %s\n", state, g.Name, g.Command, g.Detail)
		}
	}
	if res.AutoProtection != nil {
		fmt.Fprintf(stdout, "Auto-Protected (%s): %s | ZIP: %s | Vault: %s\n",
			res.AutoProtection.SelectedEngine,
			res.AutoProtection.OutputDir,
			res.AutoProtection.ZipOutputPath,
			res.AutoProtection.KeyVaultPath,
		)
	}
	return exitOK
}
