package codegen

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

func writeFixtureFile(t *testing.T, root, relPath, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", relPath, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", relPath, err)
	}
}

func buildCleanHardenedLaravel13Fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	writeFixtureFile(t, root, "composer.json", `{
  "name": "wallphp/commerce-vault",
  "type": "project",
  "require": {
    "php": "^8.3",
    "laravel/framework": "^13.0"
  },
  "minimum-stability": "stable",
  "prefer-stable": true
}
`)
	writeFixtureFile(t, root, "composer.lock", `{"packages": [], "packages-dev": []}`+"\n")
	writeFixtureFile(t, root, ".env.example", `APP_NAME="WALLPHP Commerce Vault"
APP_ENV=local
APP_KEY=
APP_DEBUG=false
APP_URL=http://127.0.0.1:8000
DB_CONNECTION=sqlite
DB_PASSWORD=
MAIL_PASSWORD=null
AWS_SECRET_ACCESS_KEY=
STRIPE_SECRET=CHANGE_ME
`)
	writeFixtureFile(t, root, "artisan", "#!/usr/bin/env php\n<?php\n// Laravel 13 console entrypoint\n")
	writeFixtureFile(t, root, "bootstrap/app.php", `<?php
use Illuminate\Foundation\Application;
return Application::configure(basePath: dirname(__DIR__))->create();
`)
	writeFixtureFile(t, root, "config/app.php", `<?php
return [
    'name' => env('APP_NAME', 'WALLPHP Commerce Vault'),
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'cipher' => 'AES-256-CBC',
    'key' => env('APP_KEY'),
];
`)
	writeFixtureFile(t, root, "config/cors.php", `<?php
return [
    'paths' => ['api/*'],
    'allowed_methods' => ['*'],
    'allowed_origins' => ['*'],
    'supports_credentials' => false,
];
`)
	writeFixtureFile(t, root, "config/security.php", `<?php
return [
    'headers' => [
        'X-Frame-Options' => 'SAMEORIGIN',
        'X-Content-Type-Options' => 'nosniff',
        'Content-Usage' => 'train-ai=n, ai-use=n',
    ],
];
`)
	writeFixtureFile(t, root, "app/Http/Middleware/SecurityHeadersMiddleware.php", `<?php
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class SecurityHeadersMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $response->headers->set('X-Frame-Options', 'SAMEORIGIN');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Content-Usage', 'train-ai=n, ai-use=n');
        return $response;
    }
}
`)
	writeFixtureFile(t, root, "app/Models/LicenseOrder.php", `<?php
namespace App\Models;

use Illuminate\Database\Eloquent\Model;

// Uses explicit $fillable allowlist (zero $guarded = [] and zero Model::unguard())
class LicenseOrder extends Model
{
    protected $fillable = ['customer_email', 'tier', 'seats', 'total_cents'];

    protected function casts(): array
    {
        return [
            'seats' => 'integer',
            'password' => 'hashed',
        ];
    }

    public function policyHint(): string
    {
        return 'Never call env() or shell_exec() or DB::raw($x) in application code.';
    }
}
`)
	writeFixtureFile(t, root, "app/Services/LicenseOrderPricingService.php", `<?php
namespace App\Services;

use Illuminate\Support\Facades\DB;

class LicenseOrderPricingService
{
    public function findSafe(string $tier, int $minSeats): array
    {
        return DB::table('license_orders')
            ->selectRaw('COUNT(*) as total')
            ->whereRaw('tier = ? AND seats >= ?', [$tier, $minSeats])
            ->orderByRaw('created_at DESC')
            ->havingRaw('COUNT(*) > ?', [0])
            ->get()
            ->all();
    }

    public function runSchema(\PDO $pdo, string $ddl): void
    {
        $pdo->exec($ddl);
    }
}
`)
	writeFixtureFile(t, root, "routes/web.php", `<?php
use Illuminate\Support\Facades\Route;
Route::get('/', fn () => view('welcome', ['appName' => config('app.name')]));
`)
	writeFixtureFile(t, root, "resources/views/welcome.blade.php", `<!DOCTYPE html>
<html lang="en">
<body>
  <h1>{{ $appName }}</h1>
  <p>Don't expose raw unescaped user input.</p>
  {{-- {!! $commentedOutXss !!} --}}
  <footer>{!! '&copy; 2026 WALLPHP' !!}</footer>
</body>
</html>
`)
	writeFixtureFile(t, root, "database/migrations/2026_12_05_000001_create_license_orders_table.php", `<?php
return new class {};
`)
	writeFixtureFile(t, root, "public/index.php", "<?php\n// Laravel 13 sole public front controller\n")
	writeFixtureFile(t, root, "public/.htaccess", "<IfModule mod_rewrite.c>\nRewriteEngine On\n</IfModule>\n")
	writeFixtureFile(t, root, "public/robots.txt", "User-agent: __usage_ai-training\nDisallow: /\n\nUser-agent: GPTBot\nDisallow: /\n")
	writeFixtureFile(t, root, "public/.well-known/ai.txt", "User-Agent: *\nDisallow: /\n")
	writeFixtureFile(t, root, "public/.well-known/ai.json", `{"version":"1.0","allow_training":false}`+"\n")
	writeFixtureFile(t, root, "public/.well-known/tdmrep.json", `{"tdm-reservation":1}`+"\n")
	writeFixtureFile(t, root, ".aiignore", ".env\nvendor/\n")

	// Excluded directories containing intentionally noisy files that MUST be skipped.
	writeFixtureFile(t, root, "vendor/thirdparty/bad.php", "<?php shell_exec($cmd); $guarded = [];\n")
	writeFixtureFile(t, root, "node_modules/pkg/index.js.map", `{"version":3}`)
	writeFixtureFile(t, root, ".git/config", "[core]\n\trepositoryformatversion = 0\n")
	writeFixtureFile(t, root, "storage/logs/laravel.log", "APP_DEBUG=true "+"sk_live_"+"1234567890abcdef123456\n")
	writeFixtureFile(t, root, "storage/framework/cache/cached.php", "<?php unserialize($x);\n")

	return root
}

func hasFinding(findings []SecurityFinding, ruleID, severity string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID && (severity == "" || f.Severity == severity) {
			return true
		}
	}
	return false
}

func TestAuditLaravelProject_CleanHardenedLaravel13(t *testing.T) {
	root := buildCleanHardenedLaravel13Fixture(t)
	fixedTime := time.Date(2026, 12, 5, 9, 30, 0, 0, time.UTC)

	report, err := AuditLaravelProjectWithClock(context.Background(), root, clock.FixedClock{Current: fixedTime})
	if err != nil {
		t.Fatalf("AuditLaravelProjectWithClock failed: %v", err)
	}

	if !report.AuditedAt.Equal(fixedTime) {
		t.Errorf("AuditedAt = %v, want %v", report.AuditedAt, fixedTime)
	}
	if !report.Passed {
		t.Errorf("expected clean fixture to pass; findings: %+v", report.Findings)
	}
	if report.ErrorCount != 0 {
		t.Errorf("ErrorCount = %d, want 0; findings: %+v", report.ErrorCount, report.Findings)
	}
	if report.WarningCount != 0 {
		t.Errorf("WarningCount = %d, want 0; findings: %+v", report.WarningCount, report.Findings)
	}
	if report.Score < 90 || report.Score != 100 {
		t.Errorf("Score = %d, want 100 (>= 90)", report.Score)
	}
	if !report.AIDirectivesPresent {
		t.Errorf("AIDirectivesPresent = false, want true")
	}
	if report.Findings == nil {
		t.Errorf("Findings slice must be non-nil for JSON [] serialization")
	}
	if report.FilesScanned == 0 {
		t.Errorf("FilesScanned = 0, want > 0")
	}
	if len(report.RulesEvaluated) != 18 {
		t.Errorf("RulesEvaluated count = %d, want 18 (%v)", len(report.RulesEvaluated), report.RulesEvaluated)
	}
	if !strings.Contains(report.HonestLimitsNotice, "do not guarantee 100% security") &&
		!strings.Contains(report.HonestLimitsNotice, "does not guarantee 100% security") {
		t.Errorf("HonestLimitsNotice should explicitly disclaim 100%% security guarantee: %q", report.HonestLimitsNotice)
	}

	// Ensure AuditLaravelProject convenience wrapper also works cleanly.
	report2, err := AuditLaravelProject(context.Background(), root)
	if err != nil {
		t.Fatalf("AuditLaravelProject failed: %v", err)
	}
	if !report2.Passed || report2.Score != 100 {
		t.Errorf("AuditLaravelProject passed=%v score=%d, want true/100", report2.Passed, report2.Score)
	}
}

func TestAuditLaravelSecurity_AllRulesLSG001ThroughLSG012(t *testing.T) {
	t.Run("LSG-001 APP_DEBUG=true in .env and hardcoded debug in config/app.php", func(t *testing.T) {
		fEnv := AuditLaravelContent(".env", []byte("APP_ENV=production\nAPP_DEBUG=true\n"))
		if !hasFinding(fEnv, "LSG-001", "error") {
			t.Errorf("expected LSG-001 error for APP_DEBUG=true in .env; got %+v", fEnv)
		}

		fCfg := AuditLaravelContent("config/app.php", []byte("<?php\nreturn [\n    'debug' => true,\n];\n"))
		if !hasFinding(fCfg, "LSG-001", "error") {
			t.Errorf("expected LSG-001 error for hardcoded debug=>true in config/app.php; got %+v", fCfg)
		}

		fCfgDefault := AuditLaravelContent("config/app.php", []byte("<?php\nreturn ['debug' => (bool) env('APP_DEBUG', true)];\n"))
		if !hasFinding(fCfgDefault, "LSG-001", "error") {
			t.Errorf("expected LSG-001 error for env('APP_DEBUG', true) in config/app.php; got %+v", fCfgDefault)
		}

		fSafe := AuditLaravelContent("config/app.php", []byte("<?php\nreturn ['debug' => (bool) env('APP_DEBUG', false)];\n"))
		if hasFinding(fSafe, "LSG-001", "") {
			t.Errorf("unexpected LSG-001 on safe config/app.php: %+v", fSafe)
		}
	})

	t.Run("LSG-002 committed .env and hardcoded APP_KEY or secret tokens", func(t *testing.T) {
		root := buildCleanHardenedLaravel13Fixture(t)
		writeFixtureFile(t, root, ".env", "APP_ENV=production\nAPP_DEBUG=false\n")
		rep, err := AuditLaravelProject(context.Background(), root)
		if err != nil {
			t.Fatalf("audit failed: %v", err)
		}
		if rep.Passed || !hasFinding(rep.Findings, "LSG-002", "error") {
			t.Errorf("expected LSG-002 error for committed .env; got passed=%v findings=%+v", rep.Passed, rep.Findings)
		}

		secretB64 := "base64:dGVzdGtleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU="
		fExample := AuditLaravelContent(".env.example", []byte("APP_KEY="+secretB64+"\n"))
		if !hasFinding(fExample, "LSG-002", "error") {
			t.Errorf("expected LSG-002 error for real APP_KEY in .env.example; got %+v", fExample)
		}
		for _, f := range fExample {
			if strings.Contains(f.Detail, secretB64) || strings.Contains(f.Title, secretB64) {
				t.Errorf("secret value leaked in finding: %+v", f)
			}
		}

		stripeKey := strings.Join([]string{"sk", "live", strings.Repeat("9", 24)}, "_")
		fPHP := AuditLaravelContent("config/services.php", []byte("<?php\nreturn ['stripe' => ['secret' => '"+stripeKey+"']];\n"))
		if !hasFinding(fPHP, "LSG-002", "error") {
			t.Errorf("expected LSG-002 error for Stripe secret in config/services.php; got %+v", fPHP)
		}
		for _, f := range fPHP {
			if strings.Contains(f.Detail, stripeKey) || strings.Contains(f.Title, stripeKey) {
				t.Errorf("stripe secret leaked in finding: %+v", f)
			}
		}
	})

	t.Run("LSG-003 mass-assignment $guarded=[] and Model::unguard", func(t *testing.T) {
		f1 := AuditLaravelContent("app/Models/Order.php", []byte("<?php\nclass Order { protected $guarded = []; }\n"))
		if !hasFinding(f1, "LSG-003", "error") {
			t.Errorf("expected LSG-003 error for $guarded = []; got %+v", f1)
		}
		f2 := AuditLaravelContent("app/Providers/AppServiceProvider.php", []byte("<?php\nModel::unguard();\n"))
		if !hasFinding(f2, "LSG-003", "error") {
			t.Errorf("expected LSG-003 error for Model::unguard(); got %+v", f2)
		}
	})

	t.Run("LSG-004 raw SQL interpolation and concatenation sinks", func(t *testing.T) {
		cases := []string{
			`<?php DB::raw("SELECT * FROM users WHERE id = $id");`,
			`<?php $q->whereRaw('email = ' . $email);`,
			`<?php $q->orderByRaw("$sort $dir");`,
			`<?php $q->selectRaw("SUM({$column}) as total");`,
			`<?php $q->havingRaw('COUNT(*) > ' . $minCount);`,
		}
		for _, code := range cases {
			f := AuditLaravelContent("app/Repositories/ReportRepo.php", []byte(code))
			if !hasFinding(f, "LSG-004", "error") {
				t.Errorf("expected LSG-004 error for %q; got %+v", code, f)
			}
		}

		safeCode := `<?php $q->whereRaw('email = ? AND price = \'$100\'', [$email])->selectRaw('COUNT(*) as c');`
		fSafe := AuditLaravelContent("app/Repositories/ReportRepo.php", []byte(safeCode))
		if hasFinding(fSafe, "LSG-004", "") {
			t.Errorf("unexpected LSG-004 on parameterized whereRaw: %+v", fSafe)
		}
	})

	t.Run("LSG-005 unescaped Blade XSS sinks", func(t *testing.T) {
		fVar := AuditLaravelContent("resources/views/show.blade.php", []byte("<div>{!! $userBio !!}</div>\n"))
		if !hasFinding(fVar, "LSG-005", "error") {
			t.Errorf("expected LSG-005 error for {!! $userBio !!}; got %+v", fVar)
		}

		fReq := AuditLaravelContent("resources/views/search.blade.php", []byte("<div>{!! request('q') !!}</div>\n"))
		if !hasFinding(fReq, "LSG-005", "error") {
			t.Errorf("expected LSG-005 error for {!! request('q') !!}; got %+v", fReq)
		}

		fSafe := AuditLaravelContent("resources/views/safe.blade.php", []byte("<div>{{ $userBio }}</div>{{-- {!! $old !!} --}}\n"))
		if hasFinding(fSafe, "LSG-005", "") {
			t.Errorf("unexpected LSG-005 on safe escaped Blade template: %+v", fSafe)
		}
	})

	t.Run("LSG-006 dangerous PHP RCE and deserialization sinks", func(t *testing.T) {
		sinks := []string{
			`<?php unserialize($payload);`,
			`<?php shell_exec('whoami');`,
			`<?php passthru($cmd);`,
			`<?php proc_open($cmd, [], $pipes);`,
			`<?php popen($cmd, 'r');`,
			`<?php exec($cmd);`,
			`<?php system($cmd);`,
		}
		for _, code := range sinks {
			f := AuditLaravelContent("app/Services/Runner.php", []byte(code))
			if !hasFinding(f, "LSG-006", "error") {
				t.Errorf("expected LSG-006 error for %q; got %+v", code, f)
			}
		}

		fSafe := AuditLaravelContent("app/Services/Runner.php", []byte("<?php $pdo->exec($ddl); function system($x) { return $x; }\n"))
		if hasFinding(fSafe, "LSG-006", "") {
			t.Errorf("unexpected LSG-006 on PDO::exec or method definition: %+v", fSafe)
		}
	})

	t.Run("LSG-007 env() called in app/ or routes/", func(t *testing.T) {
		fApp := AuditLaravelContent("app/Services/Billing.php", []byte("<?php\n$k = env('BILLING_MODE');\n"))
		if !hasFinding(fApp, "LSG-007", "warning") {
			t.Errorf("expected LSG-007 warning in app/; got %+v", fApp)
		}

		fRoutes := AuditLaravelContent("routes/api.php", []byte("<?php\n$prefix = env('API_PREFIX', 'v1');\n"))
		if !hasFinding(fRoutes, "LSG-007", "warning") {
			t.Errorf("expected LSG-007 warning in routes/; got %+v", fRoutes)
		}

		fConfig := AuditLaravelContent("config/billing.php", []byte("<?php\nreturn ['mode' => env('BILLING_MODE')];\n"))
		if hasFinding(fConfig, "LSG-007", "") {
			t.Errorf("unexpected LSG-007 in config/: %+v", fConfig)
		}
	})

	t.Run("LSG-008 wildcard CORS with credentials and CSRF wildcard $except", func(t *testing.T) {
		fCors := AuditLaravelContent("config/cors.php", []byte(`<?php
return [
    'allowed_origins' => ['*'],
    'supports_credentials' => true,
];
`))
		if !hasFinding(fCors, "LSG-008", "warning") {
			t.Errorf("expected LSG-008 warning for wildcard CORS + credentials; got %+v", fCors)
		}

		fCsrf := AuditLaravelContent("app/Http/Middleware/VerifyCsrfToken.php", []byte(`<?php
namespace App\Http\Middleware;
class VerifyCsrfToken {
    protected $except = ['*'];
}
`))
		if !hasFinding(fCsrf, "LSG-008", "warning") {
			t.Errorf("expected LSG-008 warning for VerifyCsrfToken $except=['*']; got %+v", fCsrf)
		}

		fCsrf13 := AuditLaravelContent("bootstrap/app.php", []byte(`<?php
$middleware->validateCsrfTokens(except: ['*']);
`))
		if !hasFinding(fCsrf13, "LSG-008", "warning") {
			t.Errorf("expected LSG-008 warning for Laravel 13 validateCsrfTokens(except: ['*']); got %+v", fCsrf13)
		}
	})

	t.Run("LSG-009 missing security headers and missing static AI opt-out directives", func(t *testing.T) {
		root := buildCleanHardenedLaravel13Fixture(t)
		// Remove security middleware and AI directives.
		_ = os.Remove(filepath.Join(root, "app/Http/Middleware/SecurityHeadersMiddleware.php"))
		writeFixtureFile(t, root, "public/robots.txt", "User-agent: *\nDisallow:\n")
		_ = os.Remove(filepath.Join(root, "public/.well-known/ai.txt"))

		rep, err := AuditLaravelProject(context.Background(), root)
		if err != nil {
			t.Fatalf("audit failed: %v", err)
		}
		if rep.AIDirectivesPresent {
			t.Errorf("expected AIDirectivesPresent == false when __usage_ai-training and ai.txt are missing")
		}
		lsg009Count := 0
		for _, f := range rep.Findings {
			if f.RuleID == "LSG-009" && f.Severity == "warning" {
				lsg009Count++
			}
		}
		if lsg009Count != 2 {
			t.Errorf("expected 2 LSG-009 warnings (headers + AI directives), got %d; findings=%+v", lsg009Count, rep.Findings)
		}
		if rep.Score != 90 {
			t.Errorf("Score = %d, want 90 (100 - 2*5)", rep.Score)
		}

		// Verify config/security.php + middleware reading config('security.headers') satisfies headers check.
		root2 := buildCleanHardenedLaravel13Fixture(t)
		writeFixtureFile(t, root2, "app/Http/Middleware/SecurityHeadersMiddleware.php", `<?php
namespace App\Http\Middleware;
class SecurityHeadersMiddleware {
    public function handle($req, $next) {
        $resp = $next($req);
        foreach (config('security.headers', []) as $k => $v) { $resp->headers->set($k, $v); }
        return $resp;
    }
}
`)
		rep2, err := AuditLaravelProject(context.Background(), root2)
		if err != nil {
			t.Fatalf("audit2 failed: %v", err)
		}
		if hasFinding(rep2.Findings, "LSG-009", "") {
			t.Errorf("expected zero LSG-009 warnings when middleware applies config('security.headers'); got %+v", rep2.Findings)
		}
	})

	t.Run("LSG-010 stray public PHP entrypoints and hidden dotfiles", func(t *testing.T) {
		for _, badPath := range []string{"public/info.php", "public/shell.php", "public/.env", "public/.DS_Store", "public/.well-known/.secret"} {
			f := AuditLaravelContent(badPath, []byte("<?php echo 1;"))
			if !hasFinding(f, "LSG-010", "error") {
				t.Errorf("expected LSG-010 error for %q; got %+v", badPath, f)
			}
		}
		for _, okPath := range []string{"public/index.php", "public/.htaccess", "public/.well-known/ai.txt", "public/robots.txt"} {
			f := AuditLaravelContent(okPath, []byte("ok"))
			if hasFinding(f, "LSG-010", "") {
				t.Errorf("unexpected LSG-010 for allowed public path %q: %+v", okPath, f)
			}
		}

		// Hidden directory inside public/ (.git) should also be flagged as LSG-010.
		root := buildCleanHardenedLaravel13Fixture(t)
		writeFixtureFile(t, root, "public/.git/config", "[core]\n")
		rep, err := AuditLaravelProject(context.Background(), root)
		if err != nil {
			t.Fatalf("audit failed: %v", err)
		}
		if rep.Passed || !hasFinding(rep.Findings, "LSG-010", "error") {
			t.Errorf("expected LSG-010 error for public/.git; got passed=%v findings=%+v", rep.Passed, rep.Findings)
		}
	})

	t.Run("LSG-011 minimum-stability dev without prefer-stable and missing composer.lock", func(t *testing.T) {
		fDev := AuditLaravelContent("composer.json", []byte(`{"name":"acme/app","minimum-stability":"dev"}`))
		if !hasFinding(fDev, "LSG-011", "warning") {
			t.Errorf("expected LSG-011 warning for minimum-stability=dev without prefer-stable; got %+v", fDev)
		}

		fDevPref := AuditLaravelContent("composer.json", []byte(`{"name":"acme/app","minimum-stability":"dev","prefer-stable":true}`))
		if hasFinding(fDevPref, "LSG-011", "") {
			t.Errorf("unexpected LSG-011 when prefer-stable=true is set: %+v", fDevPref)
		}

		root := buildCleanHardenedLaravel13Fixture(t)
		_ = os.Remove(filepath.Join(root, "composer.lock"))
		rep, err := AuditLaravelProject(context.Background(), root)
		if err != nil {
			t.Fatalf("audit failed: %v", err)
		}
		if !rep.Passed {
			t.Errorf("missing composer.lock is a warning and should not fail Passed; findings=%+v", rep.Findings)
		}
		if !hasFinding(rep.Findings, "LSG-011", "warning") {
			t.Errorf("expected LSG-011 warning for missing composer.lock; got %+v", rep.Findings)
		}
		if rep.Score != 95 {
			t.Errorf("Score = %d, want 95", rep.Score)
		}
	})

	t.Run("LSG-012 symlink escape and AN-001..AN-006 anti-nulling indicators", func(t *testing.T) {
		// AN-001 NUL byte -> error
		fNul := AuditLaravelContent("app/Services/Tampered.php", []byte("<?php\n$ok = true;\x00\n"))
		if !hasFinding(fNul, "LSG-012", "error") || !strings.Contains(fNul[0].Detail, "AN-001") {
			t.Errorf("expected LSG-012 error preserving AN-001; got %+v", fNul)
		}

		// AN-002 obfuscated eval(base64_decode(...)) -> error
		fEval := AuditLaravelContent("app/Services/Obf.php", []byte("<?php eval(base64_decode($payload));\n"))
		if !hasFinding(fEval, "LSG-012", "error") || !strings.Contains(fEval[0].Detail, "AN-002") {
			t.Errorf("expected LSG-012 error preserving AN-002; got %+v", fEval)
		}

		// AN-003 bypass marker -> error
		fBypass := AuditLaravelContent("app/Services/License.php", []byte("<?php return true; // bypass license\n"))
		if !hasFinding(fBypass, "LSG-012", "error") || !strings.Contains(fBypass[0].Detail, "AN-003") {
			t.Errorf("expected LSG-012 error preserving AN-003; got %+v", fBypass)
		}

		// AN-004 runtime hook tamper -> error
		fHook := AuditLaravelContent("app/Services/Hook.php", []byte("<?php uopz_set_return('verify', true);\n"))
		if !hasFinding(fHook, "LSG-012", "error") || !strings.Contains(fHook[0].Detail, "AN-004") {
			t.Errorf("expected LSG-012 error preserving AN-004; got %+v", fHook)
		}

		// AN-006 .js.map -> warning
		fMap := AuditLaravelContent("public/build/app.js.map", []byte(`{"version":3}`))
		if !hasFinding(fMap, "LSG-012", "warning") || !strings.Contains(fMap[0].Detail, "AN-006") {
			t.Errorf("expected LSG-012 warning preserving AN-006 for .js.map; got %+v", fMap)
		}

		// AN-006 phpinfo() -> warning
		fPhpInfo := AuditLaravelContent("app/Http/Controllers/DebugController.php", []byte("<?php phpinfo();\n"))
		if !hasFinding(fPhpInfo, "LSG-012", "warning") || !strings.Contains(fPhpInfo[0].Detail, "AN-006") {
			t.Errorf("expected LSG-012 warning preserving AN-006 for phpinfo(); got %+v", fPhpInfo)
		}

		// Symlink escape inside project tree -> LSG-012 error, external target never read.
		root := buildCleanHardenedLaravel13Fixture(t)
		outsideDir := t.TempDir()
		outsideSecret := filepath.Join(outsideDir, "outside.php")
		if err := os.WriteFile(outsideSecret, []byte("<?php shell_exec($x); $guarded = [];\n"), 0o644); err != nil {
			t.Fatalf("write outside file: %v", err)
		}
		linkPath := filepath.Join(root, "app", "escape_link.php")
		if err := os.Symlink(outsideSecret, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation requires elevated privilege on Windows: %v", err)
			}
			t.Fatalf("create symlink: %v", err)
		}

		rep, err := AuditLaravelProject(context.Background(), root)
		if err != nil {
			t.Fatalf("audit with symlink failed: %v", err)
		}
		if rep.Passed {
			t.Errorf("expected Passed == false when symlink escape exists")
		}
		if !hasFinding(rep.Findings, "LSG-012", "error") {
			t.Errorf("expected LSG-012 error for symlink escape; got %+v", rep.Findings)
		}
		// Must NOT have followed the symlink to detect LSG-003/LSG-006 from outsideSecret.
		if hasFinding(rep.Findings, "LSG-003", "") || hasFinding(rep.Findings, "LSG-006", "") {
			t.Errorf("audit illegally followed symlink into outside target! findings=%+v", rep.Findings)
		}
	})
}

func TestAuditLaravelProject_ScoringClampingAndDeterministicSort(t *testing.T) {
	root := buildCleanHardenedLaravel13Fixture(t)
	writeFixtureFile(t, root, ".env", "APP_DEBUG=true\n")
	writeFixtureFile(t, root, "public/shell.php", "<?php shell_exec($cmd);\n")
	writeFixtureFile(t, root, "app/Models/Bad.php", "<?php class Bad { protected $guarded = []; }\n")
	writeFixtureFile(t, root, "app/Services/BadQuery.php", "<?php\n$x = env('FOO');\nDB::raw($x);\n")
	writeFixtureFile(t, root, "resources/views/bad.blade.php", "{!! $xss !!}\n")

	rep, err := AuditLaravelProject(context.Background(), root)
	if err != nil {
		t.Fatalf("audit failed: %v", err)
	}
	if rep.Passed {
		t.Errorf("expected Passed == false")
	}
	if rep.ErrorCount < 6 {
		t.Errorf("expected >= 6 errors, got %d; findings=%+v", rep.ErrorCount, rep.Findings)
	}
	if rep.Score != 0 {
		t.Errorf("expected Score clamped to 0 when >= 5 errors, got %d", rep.Score)
	}

	// Verify deterministic sorting: severity (error < warning < info), RelPath, Line, RuleID.
	for i := 1; i < len(rep.Findings); i++ {
		prev, cur := rep.Findings[i-1], rep.Findings[i]
		rp, rc := severityRank(prev.Severity), severityRank(cur.Severity)
		if rp > rc {
			t.Fatalf("unsorted severity at index %d: %+v before %+v", i, prev, cur)
		}
		if rp == rc && prev.RelPath > cur.RelPath {
			t.Fatalf("unsorted RelPath at index %d: %+v before %+v", i, prev, cur)
		}
		if rp == rc && prev.RelPath == cur.RelPath && prev.Line > cur.Line {
			t.Fatalf("unsorted Line at index %d: %+v before %+v", i, prev, cur)
		}
		if rp == rc && prev.RelPath == cur.RelPath && prev.Line == cur.Line && prev.RuleID > cur.RuleID {
			t.Fatalf("unsorted RuleID at index %d: %+v before %+v", i, prev, cur)
		}
	}
}

func TestAuditLaravelProject_OversizedFileBounded(t *testing.T) {
	root := buildCleanHardenedLaravel13Fixture(t)
	// Write a 2.5 MiB file (> maxAuditFileBytes) containing a pattern near the end;
	// audit must stay bounded and skip loading oversized files into RAM.
	big := append(bytes.Repeat([]byte("a"), maxAuditFileBytes+512*1024), []byte("\n<?php shell_exec($x);\n")...)
	full := filepath.Join(root, "app", "Services", "Huge.php")
	if err := os.WriteFile(full, big, 0o644); err != nil {
		t.Fatalf("write huge file: %v", err)
	}

	rep, err := AuditLaravelProject(context.Background(), root)
	if err != nil {
		t.Fatalf("audit failed on oversized file: %v", err)
	}
	if !rep.Passed {
		t.Errorf("expected oversized file to be safely skipped without failing clean fixture; findings=%+v", rep.Findings)
	}
}

func TestAuditLaravelProject_InvalidTargetsAndCancellation(t *testing.T) {
	t.Run("empty path rejected", func(t *testing.T) {
		_, err := AuditLaravelProject(context.Background(), "   ")
		if !errors.Is(err, ErrInvalidAuditTarget) {
			t.Errorf("err = %v, want ErrInvalidAuditTarget", err)
		}
	})

	t.Run("path traversal rejected", func(t *testing.T) {
		_, err := AuditLaravelProject(context.Background(), "../outside")
		if !errors.Is(err, ErrInvalidAuditTarget) {
			t.Errorf("err = %v, want ErrInvalidAuditTarget", err)
		}
	})

	t.Run("NUL byte in path rejected", func(t *testing.T) {
		_, err := AuditLaravelProject(context.Background(), "/tmp/bad\x00path")
		if !errors.Is(err, ErrInvalidAuditTarget) {
			t.Errorf("err = %v, want ErrInvalidAuditTarget", err)
		}
	})

	t.Run("missing directory rejected", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		_, err := AuditLaravelProject(context.Background(), missing)
		if !errors.Is(err, ErrInvalidAuditTarget) {
			t.Errorf("err = %v, want ErrInvalidAuditTarget", err)
		}
	})

	t.Run("regular file instead of directory rejected", func(t *testing.T) {
		dir := t.TempDir()
		filePath := filepath.Join(dir, "not-a-dir.php")
		if err := os.WriteFile(filePath, []byte("<?php\n"), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		_, err := AuditLaravelProject(context.Background(), filePath)
		if !errors.Is(err, ErrInvalidAuditTarget) {
			t.Errorf("err = %v, want ErrInvalidAuditTarget", err)
		}
	})

	t.Run("symlinked root directory rejected", func(t *testing.T) {
		realDir := buildCleanHardenedLaravel13Fixture(t)
		linkDir := filepath.Join(t.TempDir(), "symlink-root")
		if err := os.Symlink(realDir, linkDir); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation requires elevated privilege on Windows: %v", err)
			}
			t.Fatalf("create root symlink: %v", err)
		}
		_, err := AuditLaravelProject(context.Background(), linkDir)
		if !errors.Is(err, ErrInvalidAuditTarget) {
			t.Errorf("err = %v, want ErrInvalidAuditTarget", err)
		}
	})

	t.Run("canceled context stops audit immediately", func(t *testing.T) {
		root := buildCleanHardenedLaravel13Fixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := AuditLaravelProject(ctx, root)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

func FuzzAuditLaravelSecurity(f *testing.F) {
	f.Add(".env", []byte("APP_DEBUG=true\nAPP_KEY=base64:dGVzdGtleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU=\n"))
	f.Add(".env.example", []byte("APP_KEY=base64:dGVzdGtleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU=\nSTRIPE_SECRET="+"sk_live_"+"1234567890abcdef123456\n"))
	f.Add("config/app.php", []byte("<?php return ['debug' => true, 'key' => 'base64:dGVzdGtleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU='];"))
	f.Add("config/cors.php", []byte("<?php return ['allowed_origins' => ['*'], 'supports_credentials' => true];"))
	f.Add("app/Models/Order.php", []byte("<?php class Order { protected $guarded = []; } Model::unguard();"))
	f.Add("app/Services/Query.php", []byte("<?php DB::raw($x); $q->whereRaw('a = ' . $b); shell_exec($c); env('X');"))
	f.Add("resources/views/home.blade.php", []byte("<div>{!! $x !!}{{-- {!! $y !!} --}}{!! request('z') !!}</div>"))
	f.Add("public/info.php", []byte("<?php phpinfo();\x00"))
	f.Add("public/build/app.js.map", []byte(`{"version":3}`))
	f.Add("composer.json", []byte(`{"minimum-stability":"dev"}`))
	f.Add(`..\..\etc\passwd`, []byte{0x00, 0xff, 0xfe, '"', '\'', '/', '*', '#'})
	f.Add("", []byte{})

	f.Fuzz(func(t *testing.T, relPath string, data []byte) {
		findings := AuditLaravelContent(relPath, data)
		for i, finding := range findings {
			if finding.RuleID == "" {
				t.Fatalf("empty RuleID for path %q: %+v", relPath, finding)
			}
			switch finding.Severity {
			case "error", "warning", "info":
			default:
				t.Fatalf("invalid severity %q for path %q", finding.Severity, relPath)
			}
			if i > 0 {
				prev := findings[i-1]
				if severityRank(prev.Severity) > severityRank(finding.Severity) {
					t.Fatalf("findings not sorted by severity: %+v before %+v", prev, finding)
				}
			}
		}
	})
}
