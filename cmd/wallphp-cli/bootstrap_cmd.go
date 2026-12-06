package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/bootstrap"
	"github.com/fastunlocker2016/whalephp/internal/config"
)

func cmdBootstrap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	fs.SetOutput(stderr)

	statusOnly := fs.Bool("status", false, "Inspect local PATH and WALLPHP-managed toolchains (zero network egress)")
	dryRun := fs.Bool("dry-run", false, "Preview official HTTPS origins, SHA-256 policy, and target directories without downloading")
	autoInstall := fs.Bool("auto", false, "Download, SHA-256-verify, and install missing/outdated official portable components")
	acceptDownloads := fs.Bool("accept-official-downloads", false, "Explicit user consent for SHA-256-verified HTTPS downloads from official toolchain origins")
	force := fs.Bool("force", false, "Re-download and reinstall specified components even if already ready")
	verifyOnly := fs.Bool("verify", false, "Re-hash all WALLPHP-managed portable toolchain binaries against their manifests")
	cleanID := fs.String("clean", "", "Remove a single WALLPHP-managed portable toolchain (php|composer|go|node)")
	componentsCSV := fs.String("components", "", "Comma-separated components (php,composer,go,node); empty targets missing/outdated")
	offline := fs.Bool("offline", false, "Enforce Strict Offline Mode (blocks all outbound downloads fail-closed)")
	dataDir := fs.String("data-dir", "", "WALLPHP data directory (defaults to ~/.wallphp)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	effectiveDataDir := strings.TrimSpace(*dataDir)
	if effectiveDataDir != "" {
		if err := rejectTraversalOrNUL(effectiveDataDir); err != nil {
			fmt.Fprintf(stderr, "error: invalid --data-dir: %v\n", err)
			return exitError
		}
	}
	cfg := config.DefaultDesktopConfig(effectiveDataDir)
	mgr := bootstrap.NewManager(bootstrap.Options{
		ToolchainsDir: filepath.Join(cfg.DataDir, "toolchains"),
	})
	ctx := context.Background()

	var comps []string
	if strings.TrimSpace(*componentsCSV) != "" {
		for _, part := range strings.Split(*componentsCSV, ",") {
			if p := strings.TrimSpace(part); p != "" {
				comps = append(comps, p)
			}
		}
	}

	// 1. Clean managed toolchain.
	if strings.TrimSpace(*cleanID) != "" {
		if err := mgr.CleanManaged(*cleanID); err != nil {
			fmt.Fprintf(stderr, "error: clean managed toolchain: %v\n", err)
			return exitError
		}
		st := mgr.Probe(ctx, *offline, false)
		if *asJSON {
			_ = writeBootstrapJSON(stdout, st)
			return exitOK
		}
		fmt.Fprintf(stdout, "Removed WALLPHP-managed toolchain %q under %s\n", strings.TrimSpace(*cleanID), mgr.ToolchainsDir())
		return exitOK
	}

	// 2. Re-verify SHA-256 digests of managed toolchains.
	if *verifyOnly {
		vr := mgr.VerifyManaged(ctx)
		if *asJSON {
			_ = writeBootstrapJSON(stdout, vr)
			if !vr.AllPassed {
				return exitViolation
			}
			return exitOK
		}
		fmt.Fprintf(stdout, "WALLPHP Managed Toolchain SHA-256 Verification (%d installed, all_passed=%v)\n", vr.TotalCount, vr.AllPassed)
		for _, rec := range vr.Records {
			tag := "PASS"
			if !rec.Passed {
				tag = "FAIL"
			}
			fmt.Fprintf(stdout, "  [%s] %s %s -> %s (%s)\n", tag, rec.ComponentID, rec.Version, rec.BinaryPath, rec.Detail)
		}
		if !vr.AllPassed {
			return exitViolation
		}
		return exitOK
	}

	// 3. Dry-run download plan.
	if *dryRun {
		plan := mgr.Plan(ctx, bootstrap.BootstrapRequest{
			Components:      comps,
			ForceReinstall:  *force,
			ExplicitConsent: *acceptDownloads,
			OfflineMode:     *offline,
		})
		if *asJSON {
			_ = writeBootstrapJSON(stdout, plan)
			return exitOK
		}
		fmt.Fprintf(stdout, "WALLPHP Environment Bootstrap Dry-Run Plan (%s/%s)\n", plan.HostOS, plan.HostArch)
		fmt.Fprintf(stdout, "  Toolchains Dir:  %s\n", plan.ToolchainsDir)
		fmt.Fprintf(stdout, "  Downloads:       %d (offline_blocked=%v, consent_required=%v)\n", plan.DownloadCount, plan.OfflineBlocked, plan.ConsentRequired)
		fmt.Fprintf(stdout, "  Allowed Hosts:   %s\n", strings.Join(plan.AllowedDownloadHosts, ", "))
		for _, item := range plan.Items {
			fmt.Fprintf(stdout, "  - [%s] %s (%s): %s\n", item.Action, item.Name, item.OfficialOrigin, item.Reason)
		}
		fmt.Fprintf(stdout, "\nNotice: %s\n", plan.HonestyNotice)
		return exitOK
	}

	// 4. Verified auto-download & install.
	if *autoInstall {
		res, err := mgr.Bootstrap(ctx, bootstrap.BootstrapRequest{
			Components:      comps,
			ForceReinstall:  *force,
			ExplicitConsent: *acceptDownloads,
			OfflineMode:     *offline,
		})
		if *asJSON {
			_ = writeBootstrapJSON(stdout, res)
		} else {
			fmt.Fprintf(stdout, "WALLPHP Environment Bootstrap Result (success=%v)\n", res.Success)
			fmt.Fprintf(stdout, "  Toolchains Dir: %s\n", res.ToolchainsDir)
			if res.ActivePHPPath != "" {
				fmt.Fprintf(stdout, "  Active PHP CLI: %s\n", res.ActivePHPPath)
			}
			for _, r := range res.Results {
				fmt.Fprintf(stdout, "  - [%s] %s", r.Status, r.Name)
				if r.Version != "" {
					fmt.Fprintf(stdout, " %s", r.Version)
				}
				if r.BinaryPath != "" {
					fmt.Fprintf(stdout, " -> %s", r.BinaryPath)
				}
				if r.Error != "" {
					fmt.Fprintf(stdout, " (error: %s)", r.Error)
				} else if r.Note != "" {
					fmt.Fprintf(stdout, " (%s)", r.Note)
				}
				fmt.Fprintln(stdout)
			}
		}
		if err != nil {
			if errors.Is(err, bootstrap.ErrOfflineBlocked) || errors.Is(err, bootstrap.ErrConsentRequired) {
				if !*asJSON {
					fmt.Fprintf(stderr, "blocked: %v\n", err)
				}
				return exitPolicyBlocked
			}
			if !*asJSON {
				fmt.Fprintf(stderr, "error: %v\n", err)
			}
			return exitError
		}
		return exitOK
	}

	// Default (--status or bare `wallphp-cli bootstrap`): local read-only probe with zero network egress.
	_ = statusOnly
	st := mgr.Probe(ctx, *offline, false)
	if *asJSON {
		_ = writeBootstrapJSON(stdout, st)
		return exitOK
	}
	fmt.Fprintf(stdout, "WALLPHP Local Environment & Toolchain Status (%s/%s)\n", st.HostOS, st.HostArch)
	fmt.Fprintf(stdout, "  Toolchains Dir:  %s\n", st.ToolchainsDir)
	fmt.Fprintf(stdout, "  Core Ready:      %v (ready=%d, missing=%d, outdated=%d)\n", st.AllCoreReady, st.ReadyCount, st.MissingCount, st.OutdatedCount)
	if st.ActivePHPPath != "" {
		fmt.Fprintf(stdout, "  Active PHP CLI:  %s\n", st.ActivePHPPath)
	}
	fmt.Fprintf(stdout, "  Allowed Hosts:   %s\n", strings.Join(st.AllowedDownloadHosts, ", "))
	for _, c := range st.Components {
		ver := c.DetectedVersion
		if ver == "" {
			ver = "not detected"
		}
		fmt.Fprintf(stdout, "  - [%-24s] %-28s version=%-14s path=%s\n", c.Status, c.Name, ver, c.ActivePath)
		if len(c.MissingExtensions) > 0 {
			fmt.Fprintf(stdout, "      missing PHP extensions: %s\n", strings.Join(c.MissingExtensions, ", "))
		}
		if c.Notes != "" {
			fmt.Fprintf(stdout, "      note: %s\n", c.Notes)
		}
	}
	fmt.Fprintf(stdout, "\nNotice: %s\n", st.HonestyNotice)
	return exitOK
}

func writeBootstrapJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
