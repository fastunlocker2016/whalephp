package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
)

func cmdAuditRegulations(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-regulations", flag.ContinueOnError)
	fs.SetOutput(stderr)

	target := fs.String("target", "", "Protected release directory to audit against REG-01..REG-12")
	asJSON := fs.Bool("json", false, "Emit JSON report")

	if err := fs.Parse(args); err != nil {
		return exitError
	}
	dir := strings.TrimSpace(*target)
	if dir == "" && fs.NArg() > 0 {
		dir = strings.TrimSpace(fs.Arg(0))
	}
	if dir == "" {
		fmt.Fprintln(stderr, "audit-regulations error: --target <protected-dir> is required")
		return exitError
	}

	rep, err := aipolicy.AuditRegulations(dir)
	if err != nil {
		fmt.Fprintf(stderr, "audit-regulations error: %v\n", err)
		return exitError
	}

	if *asJSON {
		writeJSON(stdout, stderr, rep)
	} else {
		fmt.Fprintf(stdout, "WhalePHP Anti-AI & Anti-RE Regulations Audit (REG-01..REG-12)\n")
		fmt.Fprintf(stdout, "  Target Dir     : %s\n", rep.TargetDir)
		fmt.Fprintf(stdout, "  Protected PHP  : %d (%d WPHP03 armored)\n", rep.ProtectedFiles, rep.WPHP03Armored)
		fmt.Fprintf(stdout, "  Score          : %d/%d checks passed\n", rep.PassedCount, rep.TotalCount)
		fmt.Fprintf(stdout, "  Verdict        : %s\n", map[bool]string{true: "PASS", false: "FAIL-CLOSED"}[rep.Passed])
		for _, c := range rep.Checks {
			mark := "PASS"
			if !c.Passed {
				mark = strings.ToUpper(c.Severity)
			}
			fmt.Fprintf(stdout, "  [%s] %s — %s: %s\n", mark, c.ID, c.Title, c.Detail)
		}
	}

	if !rep.Passed {
		return exitViolation
	}
	return exitOK
}
