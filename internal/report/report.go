package report

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/project"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

const (
	// SchemaVersion identifies the deterministic InspectionReport JSON format.
	SchemaVersion = "1.0.0"
	// ModeReadOnlyDryRun marks Phase 1 inspection outputs as strictly non-mutating.
	ModeReadOnlyDryRun = "read_only_dry_run"
	// HonestLimitsNotice documents scope and compatibility boundaries per WALLPHP invariants.
	HonestLimitsNotice = "Phase 1 performs strictly read-only inspection and dry-run planning without modifying source files, invoking vendor encoders, or transmitting source externally. PHP CLI facts do not prove Web/FPM/Apache parity, and compatibility requires exact-environment reproducible test evidence."
)

var (
	// ErrInvalidReport indicates required report fields (such as project ID or root path) are missing.
	ErrInvalidReport = errors.New("invalid inspection report input")
)

// PlannedAction describes a proposed read-only dry-run recommendation.
// Actions are advisory only; Phase 1 never executes mutating actions automatically.
type PlannedAction struct {
	Order    int    `json:"order"`
	ID       string `json:"id"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	ReadOnly bool   `json:"read_only"`
}

// InspectionReport is the deterministic Phase 1 dry-run inspection report.
type InspectionReport struct {
	SchemaVersion      string                         `json:"schema_version"`
	ReportID           string                         `json:"report_id"`
	GeneratedAt        time.Time                      `json:"generated_at"`
	Mode               string                         `json:"mode"`
	Project            project.Project                `json:"project"`
	Scan               scanner.ScanResult             `json:"scan"`
	Runtime            *runtimephp.RuntimeFingerprint `json:"runtime,omitempty"`
	ActionPlan         []PlannedAction                `json:"action_plan"`
	Warnings           []string                       `json:"warnings"`
	HonestLimitsNotice string                         `json:"honest_limits_notice"`
}

// BuildInput groups inputs required to construct a deterministic InspectionReport.
type BuildInput struct {
	ReportID string
	Project  project.Project
	Scan     scanner.ScanResult
	Runtime  *runtimephp.RuntimeFingerprint
	Clock    clock.Clock
}

// BuildReport constructs a deterministic InspectionReport and proposed read-only dry-run action plan.
func BuildReport(in BuildInput) (InspectionReport, error) {
	if strings.TrimSpace(in.Project.ID) == "" || strings.TrimSpace(in.Project.RootPath) == "" {
		return InspectionReport{}, fmt.Errorf("%w: project id and root_path are required", ErrInvalidReport)
	}
	clk := in.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}
	reportID := strings.TrimSpace(in.ReportID)
	if reportID == "" {
		reportID = fmt.Sprintf("rep_%s_%d", in.Project.ID, clk.Now().UTC().Unix())
	}

	// Copy and sort slices defensively for strict determinism.
	scanCopy := in.Scan
	if len(scanCopy.Files) > 0 {
		scanCopy.Files = append([]scanner.FileEntry(nil), in.Scan.Files...)
		sort.Slice(scanCopy.Files, func(i, j int) bool {
			return scanCopy.Files[i].RelPath < scanCopy.Files[j].RelPath
		})
	}
	if len(scanCopy.ExcludedEntries) > 0 {
		scanCopy.ExcludedEntries = append([]scanner.ExcludedEntry(nil), in.Scan.ExcludedEntries...)
		sort.Slice(scanCopy.ExcludedEntries, func(i, j int) bool {
			if scanCopy.ExcludedEntries[i].RelPath == scanCopy.ExcludedEntries[j].RelPath {
				return scanCopy.ExcludedEntries[i].Reason < scanCopy.ExcludedEntries[j].Reason
			}
			return scanCopy.ExcludedEntries[i].RelPath < scanCopy.ExcludedEntries[j].RelPath
		})
	}
	if len(scanCopy.LimitsHit) > 0 {
		scanCopy.LimitsHit = append([]string(nil), in.Scan.LimitsHit...)
		sort.Strings(scanCopy.LimitsHit)
	}

	warnings := collectDeterministicWarnings(in.Project, scanCopy, in.Runtime)
	actions := buildActionPlan(in.Project, scanCopy, in.Runtime)

	return InspectionReport{
		SchemaVersion:      SchemaVersion,
		ReportID:           reportID,
		GeneratedAt:        clk.Now().UTC(),
		Mode:               ModeReadOnlyDryRun,
		Project:            in.Project,
		Scan:               scanCopy,
		Runtime:            in.Runtime,
		ActionPlan:         actions,
		Warnings:           warnings,
		HonestLimitsNotice: HonestLimitsNotice,
	}, nil
}

func collectDeterministicWarnings(p project.Project, scan scanner.ScanResult, rt *runtimephp.RuntimeFingerprint) []string {
	seen := make(map[string]struct{})
	add := func(msg string) {
		trimmed := strings.TrimSpace(msg)
		if trimmed == "" {
			return
		}
		seen[trimmed] = struct{}{}
	}

	for _, w := range p.Stack.Warnings {
		add("project: " + w)
	}
	for _, w := range scan.Warnings {
		if w.RelPath != "" {
			add(fmt.Sprintf("scan[%s] %s: %s", w.Code, w.RelPath, w.Message))
		} else {
			add(fmt.Sprintf("scan[%s]: %s", w.Code, w.Message))
		}
	}
	if rt == nil {
		add("runtime: PHP CLI runtime fingerprint was not collected")
	} else {
		for _, w := range rt.Warnings {
			add("runtime: " + w)
		}
		if rt.WebSAPI.Status == "" || strings.EqualFold(rt.WebSAPI.Status, runtimephp.WebSAPIUnknownStatus) {
			add("runtime: Web/FPM SAPI status is Unknown; CLI facts must not be assumed to match web server SAPI")
		}
	}

	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func buildActionPlan(p project.Project, scan scanner.ScanResult, rt *runtimephp.RuntimeFingerprint) []PlannedAction {
	var actions []PlannedAction
	add := func(id, category, severity, title, detail string) {
		actions = append(actions, PlannedAction{
			Order:    len(actions) + 1,
			ID:       id,
			Category: category,
			Severity: severity,
			Title:    title,
			Detail:   detail,
			ReadOnly: true,
		})
	}

	add(
		"verify-source-inventory",
		"inventory",
		"info",
		"Review bounded read-only file inventory and tree digest",
		fmt.Sprintf("Inventoried %d files (%d bytes, tree digest %s) with %d excluded entries; original source tree was not modified.",
			scan.FileCount, scan.TotalBytes, scan.TreeDigestSHA256, scan.ExcludedCount),
	)

	if scan.LimitReached {
		add(
			"review-scan-limits",
			"inventory",
			"warn",
			"Review scan resource limits reached during inspection",
			fmt.Sprintf("Scan hit configured limits (%s). Adjust scan profile bounds if full coverage is needed.",
				strings.Join(scan.LimitsHit, ", ")),
		)
	}

	if rt == nil {
		add(
			"configure-php-cli",
			"runtime",
			"warn",
			"Configure a local allowlisted PHP CLI executable",
			"No PHP CLI fingerprint was collected. Configure an explicit PHP binary path to collect read-only CLI version, INI, and module facts.",
		)
	} else {
		add(
			"verify-web-sapi-parity",
			"runtime",
			"warn",
			"Verify target Web/FPM/Apache SAPI independently on host",
			fmt.Sprintf("CLI detected PHP %s (%s, %s, %d modules), while Web SAPI is %s. Confirm exact PHP API, minor version, architecture, NTS/ZTS, debug mode, and libc on the target web host before future protection phases.",
				rt.CLI.Version, rt.CLI.ThreadSafety, rt.CLI.Architecture, len(rt.CLI.LoadedModules), rt.WebSAPI.Status),
		)
	}

	if p.PHPConstraint != "" {
		add(
			"check-composer-php-constraint",
			"compatibility",
			"info",
			"Compare composer.json PHP constraint against target deployment runtime",
			fmt.Sprintf("Project declares PHP constraint %q for detected stack %q. Verify compatibility matrix evidence on the exact target OS and PHP minor version.",
				p.PHPConstraint, p.DetectedStack),
		)
	}

	hasSymlinkWarn := false
	for _, w := range scan.Warnings {
		if w.Code == "symlink_escape_rejected" || w.Code == "symlink_skipped" {
			hasSymlinkWarn = true
			break
		}
	}
	if hasSymlinkWarn {
		add(
			"audit-symlinks",
			"security",
			"warn",
			"Audit symbolic links skipped during inspection",
			"One or more symbolic links were encountered and intentionally not followed. Confirm no symlink targets outside the project root are required for future isolated builds.",
		)
	}

	add(
		"plan-isolated-build-workspace",
		"protection-readiness",
		"info",
		"Prepare explicit isolated output directory for future protection phases",
		"When moving past Phase 1 inspection, keep original source read-only and write generated AI directives, manifests, and licensed encoder outputs exclusively to an isolated WALLPHP-managed output directory.",
	)

	return actions
}

// RenderMarkdown produces a deterministic, human-readable Markdown rendering of InspectionReport.
func RenderMarkdown(rep InspectionReport) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# WALLPHP Inspection Report (%s)\n\n", mdSafe(rep.ReportID))
	fmt.Fprintf(&b, "- **Schema Version:** `%s`\n", mdSafe(rep.SchemaVersion))
	fmt.Fprintf(&b, "- **Mode:** `%s`\n", mdSafe(rep.Mode))
	fmt.Fprintf(&b, "- **Generated At (UTC):** `%s`\n\n", rep.GeneratedAt.UTC().Format(time.RFC3339))

	b.WriteString("## Project Summary\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Project ID | `%s` |\n", mdSafe(rep.Project.ID))
	fmt.Fprintf(&b, "| Name | %s |\n", mdSafe(rep.Project.Name))
	fmt.Fprintf(&b, "| Source Root | `%s` |\n", mdSafe(rep.Project.RootPath))
	fmt.Fprintf(&b, "| Detected Stack | `%s` |\n", mdSafe(rep.Project.DetectedStack))
	phpConstraint := rep.Project.PHPConstraint
	if phpConstraint == "" {
		phpConstraint = "(unspecified)"
	}
	fmt.Fprintf(&b, "| PHP Constraint | `%s` |\n\n", mdSafe(phpConstraint))

	b.WriteString("## Source Inventory (Read-Only)\n\n")
	b.WriteString("| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Files Scanned | %d |\n", rep.Scan.FileCount)
	fmt.Fprintf(&b, "| Total Bytes | %d |\n", rep.Scan.TotalBytes)
	fmt.Fprintf(&b, "| Excluded Entries | %d |\n", rep.Scan.ExcludedCount)
	fmt.Fprintf(&b, "| Limit Reached | %t |\n", rep.Scan.LimitReached)
	fmt.Fprintf(&b, "| Tree Digest (SHA-256) | `%s` |\n\n", mdSafe(rep.Scan.TreeDigestSHA256))

	b.WriteString("### File Breakdown by Class\n\n")
	b.WriteString("| Class | Count |\n|---|---|\n")
	classes := []scanner.FileClass{
		scanner.ClassPHP,
		scanner.ClassComposer,
		scanner.ClassConfig,
		scanner.ClassAsset,
		scanner.ClassOther,
	}
	for _, cls := range classes {
		fmt.Fprintf(&b, "| `%s` | %d |\n", cls, rep.Scan.ClassCounts[cls])
	}
	b.WriteString("\n")

	b.WriteString("## PHP Runtime Fingerprint\n\n")
	if rep.Runtime == nil {
		b.WriteString("- **CLI:** Not inspected\n")
		fmt.Fprintf(&b, "- **Web / FPM SAPI:** `%s` — %s\n\n", runtimephp.WebSAPIUnknownStatus, runtimephp.WebSAPIUnknownNote)
	} else {
		b.WriteString("### CLI Facts\n\n")
		b.WriteString("| Property | Value |\n|---|---|\n")
		fmt.Fprintf(&b, "| Executable | `%s` |\n", mdSafe(rep.Runtime.CLI.ExecutablePath))
		fmt.Fprintf(&b, "| Version | `%s` (ID `%d`) |\n", mdSafe(rep.Runtime.CLI.Version), rep.Runtime.CLI.VersionID)
		fmt.Fprintf(&b, "| SAPI | `%s` |\n", mdSafe(rep.Runtime.CLI.SAPI))
		fmt.Fprintf(&b, "| Architecture | `%s` (host: `%s/%s`) |\n", mdSafe(rep.Runtime.CLI.Architecture), mdSafe(rep.Runtime.HostOS), mdSafe(rep.Runtime.HostArch))
		fmt.Fprintf(&b, "| Thread Safety | `%s` |\n", mdSafe(rep.Runtime.CLI.ThreadSafety))
		fmt.Fprintf(&b, "| Debug Mode | `%s` |\n", mdSafe(rep.Runtime.CLI.DebugMode))
		fmt.Fprintf(&b, "| Loaded php.ini | `%s` |\n", mdSafe(rep.Runtime.CLI.LoadedIniFile))
		fmt.Fprintf(&b, "| Scanned INI Dir | `%s` |\n", mdSafe(rep.Runtime.CLI.ScannedIniDir))
		fmt.Fprintf(&b, "| Loaded Modules | %d |\n\n", len(rep.Runtime.CLI.LoadedModules))

		b.WriteString("### Web / FPM SAPI\n\n")
		fmt.Fprintf(&b, "- **Status:** `%s`\n", mdSafe(rep.Runtime.WebSAPI.Status))
		fmt.Fprintf(&b, "- **Note:** %s\n\n", mdSafe(rep.Runtime.WebSAPI.Note))
	}

	b.WriteString("## Proposed Read-Only Action Plan\n\n")
	if len(rep.ActionPlan) == 0 {
		b.WriteString("_No actions proposed._\n\n")
	} else {
		for _, act := range rep.ActionPlan {
			fmt.Fprintf(&b, "%d. **[%s] %s** (`%s`)\n   %s\n",
				act.Order, strings.ToUpper(mdSafe(act.Severity)), mdSafe(act.Title), mdSafe(act.ID), mdSafe(act.Detail))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Warnings\n\n")
	if len(rep.Warnings) == 0 {
		b.WriteString("_None._\n\n")
	} else {
		for _, w := range rep.Warnings {
			fmt.Fprintf(&b, "- %s\n", mdSafe(w))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Honest Limits Notice\n\n")
	fmt.Fprintf(&b, "> %s\n", mdSafe(rep.HonestLimitsNotice))

	return b.String()
}

func mdSafe(s string) string {
	r := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", "\\|")
	return r.Replace(s)
}
