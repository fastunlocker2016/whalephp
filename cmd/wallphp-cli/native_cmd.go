package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/nativeengine"
)

func cmdNativeStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("native-status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	phpBin := fs.String("php-bin", "", "Optional explicit PHP CLI binary path")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	cwd, _ := os.Getwd()
	st := nativeengine.Discover(context.Background(), cwd, strings.TrimSpace(*phpBin))
	if *jsonOut {
		return writeJSON(stdout, stderr, st)
	}

	fmt.Fprintln(stdout, "WALLPHP First-Party Native Engine Status (100% Proprietary — Zero Third-Party Licenses)")
	fmt.Fprintf(stdout, "  Ready          : %v\n", st.Ready)
	fmt.Fprintf(stdout, "  Format         : %s\n", st.Format)
	fmt.Fprintf(stdout, "  Rust Encoder   : %v (%s) [%s]\n", st.EncoderReady, st.EncoderVersion, st.EncoderPath)
	fmt.Fprintf(stdout, "  Zend Loader    : %v (v%s · PHP %s · Zend API %d) [%s]\n", st.LoaderReady, st.LoaderVersion, st.PHPVersion, st.ZendModuleAPINo, st.LoaderPath)
	fmt.Fprintf(stdout, "  Userland eval(): %v\n", st.UsesUserlandEval)
	fmt.Fprintf(stdout, "  Strict Runtime : %v\n", st.StrictRuntimeDefault)
	fmt.Fprintf(stdout, "  Notes          : %s\n", st.Notes)
	return exitOK
}

func cmdDemoLiveNative(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo-live-native", flag.ContinueOnError)
	fs.SetOutput(stderr)
	phpBin := fs.String("php-bin", "", "Optional explicit PHP CLI binary path")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	cwd, _ := os.Getwd()
	res, err := nativeengine.RunLiveNativeDemo(context.Background(), cwd, strings.TrimSpace(*phpBin))
	if err != nil {
		fmt.Fprintf(stderr, "error: native live demo failed: %v\n", err)
		return exitError
	}
	if *jsonOut {
		return writeJSON(stdout, stderr, res)
	}

	fmt.Fprintln(stdout, "WALLPHP First-Party Native PHP Encryption & Live Server Demo")
	fmt.Fprintf(stdout, "  Overall Passed     : %v\n", res.Passed)
	fmt.Fprintf(stdout, "  Engine / Format    : %s (%s)\n", res.Engine, res.Format)
	fmt.Fprintf(stdout, "  Rust Encoder       : %s\n", res.EncoderVersion)
	fmt.Fprintf(stdout, "  Native Zend Loader : %s (v%s · PHP %s · Zend API %d)\n", res.LoaderPath, res.LoaderVersion, res.PHPVersion, res.ZendModuleAPINo)
	fmt.Fprintf(stdout, "  Source Unchanged   : %v\n", res.SourceUnchanged)
	fmt.Fprintf(stdout, "  Zero Plaintext Disk: %v\n", res.ZeroPlaintextOnDisk)
	fmt.Fprintf(stdout, "  Userland eval()    : %v\n", res.UsesUserlandEval)
	fmt.Fprintf(stdout, "  OPcache Compatible : %v\n", res.OPcacheCompatible)
	fmt.Fprintf(stdout, "  Live CLI (%dms)    : %s\n", res.CLIDurationMs, res.CLIOutput)
	fmt.Fprintf(stdout, "  Live HTTP %d (%dms): %s\n", res.HTTPStatus, res.HTTPDurationMs, res.HTTPOutput)
	fmt.Fprintf(stdout, "  Fail-Closed Checks : %d/%d passed\n", res.SecurityChecksPassed, res.SecurityChecksTotal)
	for _, sc := range res.SecurityChecks {
		mark := "PASS"
		if !sc.Passed {
			mark = "FAIL"
		}
		fmt.Fprintf(stdout, "    [%s] %-30s (exit=%d http=%d) %s\n", mark, sc.Name, sc.ExitCode, sc.HTTPStatus, sc.Detail)
	}
	if !res.Passed {
		return exitError
	}
	return exitOK
}
