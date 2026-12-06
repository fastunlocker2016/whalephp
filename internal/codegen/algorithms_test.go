package codegen

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

func TestSnakeCaseAndPluralSnakeCaseEdgeMatrix(t *testing.T) {
	cases := []struct {
		entity     string
		wantSnake  string
		wantPlural string
	}{
		{"LicenseOrder", "license_order", "license_orders"},
		{"APIKey", "api_key", "api_keys"},
		{"HTTPClient", "http_client", "http_clients"},
		{"BillingCategory", "billing_category", "billing_categories"},
		{"OrderStatus", "order_status", "order_statuses"},
		{"LicenseBox", "license_box", "license_boxes"},
		{"Batch", "batch", "batches"},
		{"Mesh", "mesh", "meshes"},
		{"Tax", "tax", "taxes"},
		{"Key", "key", "keys"},
		{"Policy", "policy", "policies"},
		{"Day", "day", "days"},
		{"Alloy", "alloy", "alloys"},
		{"Proxy", "proxy", "proxies"},
		{"URL", "url", "urls"},
	}

	for _, tc := range cases {
		t.Run(tc.entity, func(t *testing.T) {
			if got := SnakeCase(tc.entity); got != tc.wantSnake {
				t.Errorf("SnakeCase(%q) = %q, want %q", tc.entity, got, tc.wantSnake)
			}
			if got := PluralSnakeCase(tc.entity); got != tc.wantPlural {
				t.Errorf("PluralSnakeCase(%q) = %q, want %q", tc.entity, got, tc.wantPlural)
			}
		})
	}
}

func TestLaravelSecurityGuardParserEdgeAndScoring(t *testing.T) {
	t.Run("multiline_comments_fake_sinks_zero_false_positives_and_exact_line_numbers", func(t *testing.T) {
		safeCommentedPHP := []byte(`<?php

declare(strict_types=1);

namespace App\Services;

/*
 * Multi-line block comment with fake dangerous sinks that MUST be ignored:
 *   protected $guarded = [];
 *   Model::unguard();
 *   DB::raw("SELECT * FROM users WHERE id = $userId");
 *   DB::table('orders')->whereRaw('status = ' . $status);
 *   shell_exec($command);
 *   passthru($command);
 *   unserialize($payload);
 *   env('APP_ENV');
 */
// Single-line comment fake sinks: shell_exec($x); DB::raw($y); $guarded = [];
# Hash comment fake sinks: proc_open($z); env('DB_HOST');
#[SensitiveParameter]
final class SafeCommentedService
{
    public function describe(): string
    {
        return 'Comments containing shell_exec($cmd) or DB::raw($x) are never executed.';
    }
}
`)
		findings := AuditLaravelContent("app/Services/SafeCommentedService.php", safeCommentedPHP)
		if len(findings) != 0 {
			t.Fatalf("expected 0 false-positive findings on commented fake sinks, got %+v", findings)
		}

		// Verify line numbers remain exact AFTER a multiline /* ... */ comment block.
		realSinkAfterComment := []byte("<?php\n" +
			"/*\n" +
			" * line 3 fake: shell_exec($ignored);\n" +
			" * line 4 fake: DB::raw($ignored);\n" +
			" * line 5 fake: $guarded = [];\n" +
			" */\n" +
			"class RealSink {\n" +
			"    public function run(string $cmd): void {\n" +
			"        shell_exec($cmd);\n" + // line 9
			"    }\n" +
			"}\n")
		sinkFindings := AuditLaravelContent("app/Services/RealSink.php", realSinkAfterComment)
		if len(sinkFindings) != 1 {
			t.Fatalf("expected exactly 1 finding after multiline comment, got %+v", sinkFindings)
		}
		if sinkFindings[0].RuleID != "LSG-006" || sinkFindings[0].Line != 9 {
			t.Fatalf("got (%s, line %d), want (LSG-006, line 9)", sinkFindings[0].RuleID, sinkFindings[0].Line)
		}
	})

	t.Run("raw_sql_parameterized_vs_unsafe_and_escaped_quotes", func(t *testing.T) {
		safeSQL := []byte(`<?php

declare(strict_types=1);

namespace App\Services;

use Illuminate\Support\Facades\DB;

final class SafeQueryService
{
    public function safeQueries(string $status, int $seats, string $name): array
    {
        $a = DB::table('license_orders')
            ->whereRaw('status = ? AND seats > ?', [$status, $seats])
            ->get();

        // Escaped single quotes, comma, and literal $ inside single-quoted SQL must not false-positive.
        $b = DB::table('license_orders')
            ->whereRaw('label = \'cost $100\' AND note = \'O\'Brien, Jr.\' AND status = ?', [$status])
            ->get();

        // Escaped double quotes, comma, and escaped \$ inside double-quoted SQL must not false-positive.
        $c = DB::table('license_orders')
            ->whereRaw("label = \"tier, gold\" AND price = \"\$100\" AND name = ?", [$name])
            ->get();

        return [$a, $b, $c];
    }
}
`)
		if findings := AuditLaravelContent("app/Services/SafeQueryService.php", safeSQL); len(findings) != 0 {
			t.Fatalf("expected 0 findings on safe parameterized/escaped raw SQL, got %+v", findings)
		}

		unsafeCases := []struct {
			name string
			stmt string
		}{
			{
				name: "double_quoted_interpolation",
				stmt: `DB::table('orders')->whereRaw("status = '$status'")->get();`,
			},
			{
				name: "double_quoted_brace_interpolation_after_escaped_quotes_and_comma",
				stmt: `DB::table('orders')->whereRaw("note = \"O'Brien, Jr.\" AND id = {$id}")->get();`,
			},
			{
				name: "concatenated_variable_after_escaped_single_quotes_and_comma",
				stmt: `DB::table('orders')->whereRaw('note = \'O\'Brien, Jr.\' AND status = ' . $status)->get();`,
			},
			{
				name: "db_raw_interpolation",
				stmt: `DB::raw("COUNT($col)");`,
			},
			{
				name: "orderByRaw_dynamic_var",
				stmt: `DB::table('orders')->orderByRaw($sortExpr)->get();`,
			},
			{
				name: "selectRaw_concatenation",
				stmt: `DB::table('orders')->selectRaw('SUM(' . $col . ')')->get();`,
			},
			{
				name: "havingRaw_interpolation",
				stmt: `DB::table('orders')->havingRaw("COUNT(*) > $minCount")->get();`,
			},
			{
				name: "orWhereRaw_concatenation",
				stmt: `DB::table('orders')->orWhereRaw('tier = ' . $tier)->get();`,
			},
		}

		for _, tc := range unsafeCases {
			t.Run(tc.name, func(t *testing.T) {
				src := []byte("<?php\n" + tc.stmt + "\n")
				findings := AuditLaravelContent("app/Services/UnsafeQuery.php", src)
				if !hasFinding(findings, "LSG-004", "error") {
					t.Fatalf("expected LSG-004 error for %s, got %+v", tc.stmt, findings)
				}
			})
		}
	})

	t.Run("score_clamping_0_to_100_and_monotonicity_under_10_errors", func(t *testing.T) {
		ctx := context.Background()
		fixedClk := clock.FixedClock{Current: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
		root := buildCleanHardenedLaravel13Fixture(t)

		// Stage 0: clean hardened project -> 100
		rep0, err := AuditLaravelProjectWithClock(ctx, root, fixedClk)
		if err != nil {
			t.Fatalf("stage 0 audit failed: %v", err)
		}
		if rep0.Score != 100 || rep0.ErrorCount != 0 || rep0.WarningCount != 0 || !rep0.Passed {
			t.Fatalf("stage 0 expected clean score=100, got score=%d errors=%d warnings=%d passed=%v",
				rep0.Score, rep0.ErrorCount, rep0.WarningCount, rep0.Passed)
		}

		// Stage 1: introduce 1 warning (remove composer.lock -> LSG-011) -> 95
		if err := os.Remove(filepath.Join(root, "composer.lock")); err != nil {
			t.Fatalf("remove composer.lock: %v", err)
		}
		rep1, err := AuditLaravelProjectWithClock(ctx, root, fixedClk)
		if err != nil {
			t.Fatalf("stage 1 audit failed: %v", err)
		}
		if rep1.Score != 95 || rep1.WarningCount != 1 || rep1.ErrorCount != 0 || !rep1.Passed {
			t.Fatalf("stage 1 expected score=95 warnings=1 passed=true, got score=%d errors=%d warnings=%d passed=%v",
				rep1.Score, rep1.ErrorCount, rep1.WarningCount, rep1.Passed)
		}

		// Stage 2: introduce 1 error ($guarded = [] -> LSG-003) -> 75
		writeFixtureFile(t, root, "app/Models/UnsafeModel.php", "<?php\nclass UnsafeModel {\n    protected $guarded = [];\n}\n")
		rep2, err := AuditLaravelProjectWithClock(ctx, root, fixedClk)
		if err != nil {
			t.Fatalf("stage 2 audit failed: %v", err)
		}
		if rep2.Score != 75 || rep2.ErrorCount != 1 || rep2.Passed {
			t.Fatalf("stage 2 expected score=75 errors=1 passed=false, got score=%d errors=%d warnings=%d passed=%v",
				rep2.Score, rep2.ErrorCount, rep2.WarningCount, rep2.Passed)
		}

		// Stage 3: introduce 10 additional distinct errors (stray public PHP files) -> clamped to 0, never negative
		for i := 1; i <= 10; i++ {
			rel := fmt.Sprintf("public/stray_%02d.php", i)
			writeFixtureFile(t, root, rel, "<?php\n// stray public entrypoint\n")
		}
		rep3, err := AuditLaravelProjectWithClock(ctx, root, fixedClk)
		if err != nil {
			t.Fatalf("stage 3 audit failed: %v", err)
		}
		if rep3.ErrorCount < 10 {
			t.Fatalf("stage 3 expected ErrorCount >= 10, got %d", rep3.ErrorCount)
		}
		if rep3.Score != 0 {
			t.Fatalf("stage 3 expected score clamped to 0 under %d errors, got %d", rep3.ErrorCount, rep3.Score)
		}
		if rep3.Passed {
			t.Fatal("stage 3 expected Passed=false")
		}

		// Assert strict monotonic non-increasing progression within [0, 100].
		scores := []int{rep0.Score, rep1.Score, rep2.Score, rep3.Score}
		for i, sc := range scores {
			if sc < 0 || sc > 100 {
				t.Fatalf("score[%d] = %d outside [0, 100]", i, sc)
			}
			if i > 0 && sc > scores[i-1] {
				t.Fatalf("score monotonicity violated: scores=%v", scores)
			}
		}
	})

	t.Run("deterministic_finding_sort_order", func(t *testing.T) {
		scrambled := []SecurityFinding{
			{RuleID: "LSG-012", Severity: "info", RelPath: "app/A.php", Line: 1, Title: "Info A"},
			{RuleID: "LSG-007", Severity: "warning", RelPath: "routes/web.php", Line: 5, Title: "Warn routes"},
			{RuleID: "LSG-006", Severity: "error", RelPath: "app/B.php", Line: 10, Title: "Err B line 10"},
			{RuleID: "LSG-003", Severity: "error", RelPath: "app/A.php", Line: 20, Title: "Err A line 20"},
			{RuleID: "LSG-006", Severity: "error", RelPath: "app/A.php", Line: 5, Title: "Err A line 5 LSG-006"},
			{RuleID: "LSG-004", Severity: "error", RelPath: "app/A.php", Line: 5, Title: "Err A line 5 LSG-004"},
			{RuleID: "LSG-011", Severity: "warning", RelPath: "composer.lock", Line: 0, Title: "Warn lock"},
			{RuleID: "LSG-012", Severity: "info", RelPath: "app/B.php", Line: 2, Title: "Info B"},
		}
		sortSecurityFindings(scrambled)

		wantOrder := []struct {
			sev     string
			relPath string
			line    int
			ruleID  string
		}{
			{"error", "app/A.php", 5, "LSG-004"},
			{"error", "app/A.php", 5, "LSG-006"},
			{"error", "app/A.php", 20, "LSG-003"},
			{"error", "app/B.php", 10, "LSG-006"},
			{"warning", "composer.lock", 0, "LSG-011"},
			{"warning", "routes/web.php", 5, "LSG-007"},
			{"info", "app/A.php", 1, "LSG-012"},
			{"info", "app/B.php", 2, "LSG-012"},
		}
		if len(scrambled) != len(wantOrder) {
			t.Fatalf("finding count mismatch: got %d, want %d", len(scrambled), len(wantOrder))
		}
		for i, want := range wantOrder {
			got := scrambled[i]
			if got.Severity != want.sev || got.RelPath != want.relPath || got.Line != want.line || got.RuleID != want.ruleID {
				t.Errorf("index %d = (%s, %s, %d, %s), want (%s, %s, %d, %s)",
					i, got.Severity, got.RelPath, got.Line, got.RuleID,
					want.sev, want.relPath, want.line, want.ruleID)
			}
		}

		// End-to-end determinism across repeated full directory audits.
		root := buildCleanHardenedLaravel13Fixture(t)
		_ = os.Remove(filepath.Join(root, "composer.lock"))
		writeFixtureFile(t, root, "routes/web.php", "<?php\n$x = env('APP_URL');\n")
		writeFixtureFile(t, root, "app/Z.php", "<?php\nshell_exec($cmd);\n")
		writeFixtureFile(t, root, "app/A.php", "<?php\n$guarded = [];\nDB::raw($q);\n")

		ctx := context.Background()
		clk := clock.FixedClock{Current: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
		first, err := AuditLaravelProjectWithClock(ctx, root, clk)
		if err != nil {
			t.Fatalf("first audit: %v", err)
		}
		if len(first.Findings) < 4 {
			t.Fatalf("expected >= 4 findings, got %d", len(first.Findings))
		}
		for i := 1; i < len(first.Findings); i++ {
			a, b := first.Findings[i-1], first.Findings[i]
			ra, rb := severityRank(a.Severity), severityRank(b.Severity)
			if ra > rb || (ra == rb && a.RelPath > b.RelPath) ||
				(ra == rb && a.RelPath == b.RelPath && a.Line > b.Line) ||
				(ra == rb && a.RelPath == b.RelPath && a.Line == b.Line && a.RuleID > b.RuleID) {
				t.Fatalf("unsorted findings at %d..%d: %+v then %+v", i-1, i, a, b)
			}
		}
		for run := 0; run < 3; run++ {
			again, err := AuditLaravelProjectWithClock(ctx, root, clk)
			if err != nil {
				t.Fatalf("repeat audit %d: %v", run, err)
			}
			b1, _ := json.Marshal(first.Findings)
			b2, _ := json.Marshal(again.Findings)
			if string(b1) != string(b2) {
				t.Fatalf("non-deterministic finding order on run %d:\nwant: %s\ngot:  %s", run, b1, b2)
			}
		}
	})
}

func TestLivePricingAndPolicyMathematicalInvariants(t *testing.T) {
	phpBin := ResolvePHPBinary("")
	if phpBin == "" {
		t.Skip("skipping live PHP pricing invariants test: PHP CLI not found on PATH")
	}

	ctx := context.Background()
	outDir := filepath.Join(t.TempDir(), "pricing-blueprint")
	spec := DefaultLaravelSpec(outDir)
	spec.ScaffoldMode = ScaffoldModeBlueprint
	spec.LayerProfile = LayerProfileEnterprise

	genRes, err := GenerateLaravelProject(ctx, spec)
	if err != nil {
		t.Fatalf("GenerateLaravelProject(blueprint) failed: %v", err)
	}
	if !genRes.SecurityAudit.Passed {
		t.Fatalf("generated blueprint failed security audit: %+v", genRes.SecurityAudit.Findings)
	}

	probeScript := `<?php
declare(strict_types=1);

$projectDir = $argv[1] ?? '';
require_once $projectDir . '/app/Domain/LicenseOrderPolicyEngine.php';
require_once $projectDir . '/app/Services/LicenseOrderPricingService.php';
require_once $projectDir . '/app/Policies/LicenseOrderPolicy.php';

$engine = new \App\Domain\LicenseOrderPolicyEngine();
$pricing = new \App\Services\LicenseOrderPricingService($engine);
$policy = new \App\Policies\LicenseOrderPolicy();

$tiers = ['starter', 'pro-workstation', 'enterprise-fleet'];
$seatMatrix = [1, 4, 5, 19, 20, 49, 50, 500];

$matrixResults = [];
foreach ($tiers as $tier) {
    foreach ($seatMatrix as $seats) {
        $eval = $engine->evaluate($tier, $seats);
        $entry = [
            'tier' => $tier,
            'seats' => $seats,
            'policy_allowed' => $eval['policy_allowed'],
            'reason' => $eval['reason'],
            'quote' => null,
            'repeat_fingerprint' => null,
            'normalized_tier_fingerprint' => null,
            'exception_class' => null,
        ];
        try {
            $q1 = $pricing->calculateQuote($tier, $seats);
            $q2 = $pricing->calculateQuote($tier, $seats);
            $qNorm = $pricing->calculateQuote('  ' . strtoupper($tier) . '  ', $seats);
            $entry['quote'] = $q1;
            $entry['repeat_fingerprint'] = $q2['quote_fingerprint'];
            $entry['normalized_tier_fingerprint'] = $qNorm['quote_fingerprint'];
        } catch (\Throwable $e) {
            $entry['exception_class'] = get_class($e);
        }
        $matrixResults[] = $entry;
    }
}

$invalidCases = [
    ['tier' => 'starter', 'seats' => 0],
    ['tier' => 'starter', 'seats' => -1],
    ['tier' => 'starter', 'seats' => 501],
    ['tier' => 'pro-workstation', 'seats' => 0],
    ['tier' => 'pro-workstation', 'seats' => -1],
    ['tier' => 'pro-workstation', 'seats' => 501],
    ['tier' => 'enterprise-fleet', 'seats' => 0],
    ['tier' => 'enterprise-fleet', 'seats' => -1],
    ['tier' => 'enterprise-fleet', 'seats' => 501],
    ['tier' => 'unknown-tier', 'seats' => 5],
    ['tier' => '', 'seats' => 5],
];

$invalidResults = [];
foreach ($invalidCases as $case) {
    $eval = $engine->evaluate($case['tier'], $case['seats']);
    $exc = null;
    try {
        $pricing->calculateQuote($case['tier'], $case['seats']);
    } catch (\Throwable $e) {
        $exc = get_class($e);
    }
    $invalidResults[] = [
        'tier' => $case['tier'],
        'seats' => $case['seats'],
        'policy_allowed' => $eval['policy_allowed'],
        'exception_class' => $exc,
    ];
}

$suspendedUser = (object) ['is_suspended' => true, 'email' => 'blocked@example.com'];
$activeUser = (object) ['is_suspended' => false, 'email' => 'ok@example.com'];
$policyChecks = [
    'seats_0' => $policy->create($activeUser, 0),
    'seats_neg1' => $policy->create($activeUser, -1),
    'seats_501' => $policy->create($activeUser, 501),
    'seats_1' => $policy->create($activeUser, 1),
    'seats_500' => $policy->create($activeUser, 500),
    'suspended_user' => $policy->create($suspendedUser, 5),
];

echo json_encode([
    'supported_tiers' => $engine->supportedTiers(),
    'matrix' => $matrixResults,
    'invalid' => $invalidResults,
    'policy_checks' => $policyChecks,
], JSON_THROW_ON_ERROR);
`

	probePath := filepath.Join(t.TempDir(), "pricing_invariants_probe.php")
	if err := os.WriteFile(probePath, []byte(probeScript), 0o644); err != nil {
		t.Fatalf("write probe script: %v", err)
	}

	execRes, err := runBoundedCommand(ctx, "", phpBin, []string{probePath, genRes.OutputDir}, nil, 15*time.Second, 256*1024)
	if err != nil {
		t.Fatalf("execute PHP pricing probe failed: %v", err)
	}
	if execRes.ExitCode != 0 {
		t.Fatalf("PHP pricing probe exited with code %d\nstdout: %s\nstderr: %s",
			execRes.ExitCode, string(execRes.Stdout), string(execRes.Stderr))
	}

	type phpQuote struct {
		Tier             string `json:"tier"`
		Seats            int    `json:"seats"`
		PolicyAllowed    bool   `json:"policy_allowed"`
		UnitPriceCents   int    `json:"unit_price_cents"`
		SubtotalCents    int    `json:"subtotal_cents"`
		DiscountBps      int    `json:"discount_bps"`
		DiscountCents    int    `json:"discount_cents"`
		TotalCents       int    `json:"total_cents"`
		Currency         string `json:"currency"`
		QuoteFingerprint string `json:"quote_fingerprint"`
	}
	type matrixEntry struct {
		Tier                      string    `json:"tier"`
		Seats                     int       `json:"seats"`
		PolicyAllowed             bool      `json:"policy_allowed"`
		Reason                    string    `json:"reason"`
		Quote                     *phpQuote `json:"quote"`
		RepeatFingerprint         *string   `json:"repeat_fingerprint"`
		NormalizedTierFingerprint *string   `json:"normalized_tier_fingerprint"`
		ExceptionClass            *string   `json:"exception_class"`
	}
	type invalidEntry struct {
		Tier           string  `json:"tier"`
		Seats          int     `json:"seats"`
		PolicyAllowed  bool    `json:"policy_allowed"`
		ExceptionClass *string `json:"exception_class"`
	}
	var payload struct {
		SupportedTiers []string        `json:"supported_tiers"`
		Matrix         []matrixEntry   `json:"matrix"`
		Invalid        []invalidEntry  `json:"invalid"`
		PolicyChecks   map[string]bool `json:"policy_checks"`
	}
	if err := json.Unmarshal(execRes.Stdout, &payload); err != nil {
		t.Fatalf("decode PHP probe JSON: %v\nraw: %s", err, string(execRes.Stdout))
	}

	tierMaxSeats := map[string]int{
		"starter":          25,
		"pro-workstation":  200,
		"enterprise-fleet": 500,
	}
	reHex16 := regexp.MustCompile(`^[0-9a-f]{16}$`)

	prevTotalByTier := map[string]int{}
	prevDiscountBpsByTier := map[string]int{}
	seenFingerprints := map[string]string{}

	if len(payload.Matrix) != 3*8 {
		t.Fatalf("expected 24 matrix entries (3 tiers x 8 seat counts), got %d", len(payload.Matrix))
	}

	for _, entry := range payload.Matrix {
		maxSeats, ok := tierMaxSeats[entry.Tier]
		if !ok {
			t.Fatalf("unexpected tier in matrix: %q", entry.Tier)
		}
		wantAllowed := entry.Seats <= maxSeats
		if entry.PolicyAllowed != wantAllowed {
			t.Errorf("(%s, seats=%d) policy_allowed=%v, want %v (reason=%q)",
				entry.Tier, entry.Seats, entry.PolicyAllowed, wantAllowed, entry.Reason)
			continue
		}

		if !wantAllowed {
			if entry.Quote != nil {
				t.Errorf("(%s, seats=%d) exceeded tier cap %d but returned quote %+v", entry.Tier, entry.Seats, maxSeats, entry.Quote)
			}
			if entry.ExceptionClass == nil || *entry.ExceptionClass != "InvalidArgumentException" {
				t.Errorf("(%s, seats=%d) expected InvalidArgumentException, got %v", entry.Tier, entry.Seats, entry.ExceptionClass)
			}
			continue
		}

		if entry.Quote == nil {
			t.Fatalf("(%s, seats=%d) expected quote, got nil (exc=%v)", entry.Tier, entry.Seats, entry.ExceptionClass)
		}
		q := entry.Quote

		// Exact arithmetic invariants.
		if q.SubtotalCents != q.UnitPriceCents*q.Seats {
			t.Errorf("(%s, seats=%d) subtotal_cents=%d != unit_price(%d)*seats(%d)",
				entry.Tier, entry.Seats, q.SubtotalCents, q.UnitPriceCents, q.Seats)
		}
		wantDiscount := (q.SubtotalCents * q.DiscountBps) / 10000
		if q.DiscountCents != wantDiscount {
			t.Errorf("(%s, seats=%d) discount_cents=%d != intdiv(%d*%d, 10000)=%d",
				entry.Tier, entry.Seats, q.DiscountCents, q.SubtotalCents, q.DiscountBps, wantDiscount)
		}
		if q.TotalCents != q.SubtotalCents-q.DiscountCents {
			t.Errorf("(%s, seats=%d) total_cents=%d != subtotal(%d)-discount(%d)",
				entry.Tier, entry.Seats, q.TotalCents, q.SubtotalCents, q.DiscountCents)
		}
		if q.TotalCents <= 0 {
			t.Errorf("(%s, seats=%d) total_cents must be positive, got %d", entry.Tier, entry.Seats, q.TotalCents)
		}

		// Strictly increasing total_cents with seats within a tier.
		if prevTotal, seen := prevTotalByTier[entry.Tier]; seen && q.TotalCents <= prevTotal {
			t.Errorf("(%s, seats=%d) total_cents=%d is not strictly greater than previous total=%d",
				entry.Tier, entry.Seats, q.TotalCents, prevTotal)
		}
		prevTotalByTier[entry.Tier] = q.TotalCents

		// Non-decreasing discount_bps with seat volume within a tier.
		if prevBps, seen := prevDiscountBpsByTier[entry.Tier]; seen && q.DiscountBps < prevBps {
			t.Errorf("(%s, seats=%d) discount_bps=%d decreased from previous %d",
				entry.Tier, entry.Seats, q.DiscountBps, prevBps)
		}
		prevDiscountBpsByTier[entry.Tier] = q.DiscountBps

		// Volume threshold sanity check: seats < 5 => 0 bps, seats >= 5 => > 0 bps.
		if entry.Seats < 5 && q.DiscountBps != 0 {
			t.Errorf("(%s, seats=%d) expected 0 discount_bps below volume threshold, got %d", entry.Tier, entry.Seats, q.DiscountBps)
		}
		if entry.Seats >= 5 && q.DiscountBps <= 0 {
			t.Errorf("(%s, seats=%d) expected positive discount_bps at/above volume threshold, got %d", entry.Tier, entry.Seats, q.DiscountBps)
		}

		// Deterministic, 16-hex, collision-free quote_fingerprint.
		if !reHex16.MatchString(q.QuoteFingerprint) {
			t.Errorf("(%s, seats=%d) quote_fingerprint %q is not 16 lowercase hex chars", entry.Tier, entry.Seats, q.QuoteFingerprint)
		}
		if entry.RepeatFingerprint == nil || *entry.RepeatFingerprint != q.QuoteFingerprint {
			t.Errorf("(%s, seats=%d) quote_fingerprint not deterministic across repeat call", entry.Tier, entry.Seats)
		}
		if entry.NormalizedTierFingerprint == nil || *entry.NormalizedTierFingerprint != q.QuoteFingerprint {
			t.Errorf("(%s, seats=%d) quote_fingerprint differed for normalized tier casing/whitespace", entry.Tier, entry.Seats)
		}
		keyLabel := fmt.Sprintf("%s:%d", entry.Tier, entry.Seats)
		if prevKey, dup := seenFingerprints[q.QuoteFingerprint]; dup {
			t.Errorf("quote_fingerprint collision %q between %s and %s", q.QuoteFingerprint, prevKey, keyLabel)
		}
		seenFingerprints[q.QuoteFingerprint] = keyLabel
	}

	// Verify rejection of seats 0, -1, 501 and unknown tiers.
	for _, inv := range payload.Invalid {
		if inv.PolicyAllowed {
			t.Errorf("invalid case (%q, seats=%d) unexpectedly allowed", inv.Tier, inv.Seats)
		}
		if inv.ExceptionClass == nil || *inv.ExceptionClass != "InvalidArgumentException" {
			t.Errorf("invalid case (%q, seats=%d) expected InvalidArgumentException, got %v",
				inv.Tier, inv.Seats, inv.ExceptionClass)
		}
	}

	// Verify LicenseOrderPolicy seat bounds & suspended user guard.
	wantPolicyChecks := map[string]bool{
		"seats_0":        false,
		"seats_neg1":     false,
		"seats_501":      false,
		"seats_1":        true,
		"seats_500":      true,
		"suspended_user": false,
	}
	for k, want := range wantPolicyChecks {
		if got := payload.PolicyChecks[k]; got != want {
			t.Errorf("LicenseOrderPolicy check %q = %v, want %v", k, got, want)
		}
	}

	if !strings.Contains(strings.Join(payload.SupportedTiers, ","), "enterprise-fleet") {
		t.Errorf("unexpected supported tiers: %v", payload.SupportedTiers)
	}
}
