package protection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

const (
	defaultLiveTimeout    = 10 * time.Second
	defaultLiveMaxOut     = 256 * 1024
	defaultHTTPStartWait  = 4 * time.Second
	defaultHTTPReqTimeout = 3 * time.Second

	// Canonical names of the 4 automated live anti-tamper checks.
	TamperTestCiphertextFlip = "tamper_ciphertext_flip"
	TamperTestWrongKey       = "wrong_decryption_key"
	TamperTestMissingKey     = "missing_runtime_key"
	TamperTestCrossFileSwap  = "cross_file_aad_swap"
)

var (
	// ErrLiveValidationFailed indicates invalid inputs or missing PHP runtime prerequisites.
	ErrLiveValidationFailed = errors.New("protection: live php validation failed")
	// ErrMissingPHPExtension indicates required openssl or sodium extension is absent from PHP CLI.
	ErrMissingPHPExtension = errors.New("protection: required php extension missing")
)

// LiveValidationRequest configures live PHP CLI, optional HTTP, zero-plaintext, and anti-tamper validation.
type LiveValidationRequest struct {
	PHPBinary                 string        `json:"php_binary"`
	OutputDir                 string        `json:"output_dir"`
	EntryPoint                string        `json:"entry_point"`
	PublicDir                 string        `json:"public_dir,omitempty"`
	HTTPPath                  string        `json:"http_path,omitempty"`
	TestHTTP                  bool          `json:"test_http"`
	EnvelopeKey               []byte        `json:"-"`
	StrictRuntime             bool          `json:"strict_runtime"`
	TamperTargetFiles         []string      `json:"tamper_target_files,omitempty"`
	ForbiddenPlaintextStrings []string      `json:"forbidden_plaintext_strings,omitempty"`
	Engine                    EngineID      `json:"engine"`
	SourceTreeDigestSHA256    string        `json:"source_tree_digest_sha256,omitempty"`
	OutputTreeDigestSHA256    string        `json:"output_tree_digest_sha256,omitempty"`
	Timeout                   time.Duration `json:"timeout,omitempty"`
	MaxOutputBytes            int           `json:"max_output_bytes,omitempty"`
	Clock                     clock.Clock   `json:"-"`
}

// CLIExecutionResult captures bounded output from executing the protected entrypoint on PHP CLI.
type CLIExecutionResult struct {
	Passed          bool   `json:"passed"`
	EntryPoint      string `json:"entry_point"`
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	DurationMS      int64  `json:"duration_ms"`
}

// HTTPExecutionResult captures bounded results from serving the protected output over live local HTTP (php -S).
type HTTPExecutionResult struct {
	Tested      bool              `json:"tested"`
	Passed      bool              `json:"passed"`
	URL         string            `json:"url,omitempty"`
	StatusCode  int               `json:"status_code,omitempty"`
	Body        string            `json:"body,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	DurationMS  int64             `json:"duration_ms,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// TamperTestResult records the outcome of one fail-closed live anti-tamper probe.
type TamperTestResult struct {
	Name       string `json:"name"`
	TargetFile string `json:"target_file,omitempty"`
	Passed     bool   `json:"passed"`
	ExitCode   int    `json:"exit_code"`
	Stderr     string `json:"stderr,omitempty"`
	Detail     string `json:"detail"`
}

// ZeroPlaintextAudit confirms no plaintext business logic leaked into encrypted artifacts.
type ZeroPlaintextAudit struct {
	Passed             bool     `json:"passed"`
	ProtectedFileCount int      `json:"protected_file_count"`
	CheckedFiles       []string `json:"checked_files,omitempty"`
	Violations         []string `json:"violations,omitempty"`
}

// CompatibilityEvidenceRecord is a reproducible compatibility and security verification record.
type CompatibilityEvidenceRecord struct {
	RecordedAt              time.Time               `json:"recorded_at"`
	Status                  string                  `json:"status"`
	HostOS                  string                  `json:"host_os"`
	HostArch                string                  `json:"host_arch"`
	PHPVersion              string                  `json:"php_version"`
	PHPMajorMinor           string                  `json:"php_major_minor"`
	PHPCLISAPI              string                  `json:"php_cli_sapi"`
	PHPThreadSafety         string                  `json:"php_thread_safety"`
	PHPDebugMode            string                  `json:"php_debug_mode"`
	PHPArchitecture         string                  `json:"php_architecture"`
	WebSAPI                 runtimephp.WebSAPIFacts `json:"web_sapi"`
	BuiltInHTTPServerPassed bool                    `json:"built_in_http_server_passed"`
	Engine                  EngineID                `json:"engine"`
	SourceTreeDigestSHA256  string                  `json:"source_tree_digest_sha256,omitempty"`
	OutputTreeDigestSHA256  string                  `json:"output_tree_digest_sha256"`
	LiveCLIPassed           bool                    `json:"live_cli_passed"`
	LiveHTTPTested          bool                    `json:"live_http_tested"`
	LiveHTTPPassed          bool                    `json:"live_http_passed"`
	AllTamperChecksPassed   bool                    `json:"all_tamper_checks_passed"`
	TamperCheckResults      map[string]bool         `json:"tamper_check_results"`
	ZeroPlaintextPassed     bool                    `json:"zero_plaintext_passed"`
	HonestSecurityNotice    string                  `json:"honest_security_notice"`
}

// LiveValidationReport aggregates runtime fingerprint, live CLI/HTTP execution,
// zero-plaintext audit, all 4 anti-tamper tests, and reproducible evidence.
type LiveValidationReport struct {
	ValidatedAt        time.Time                     `json:"validated_at"`
	RuntimeFingerprint runtimephp.RuntimeFingerprint `json:"runtime_fingerprint"`
	CLI                CLIExecutionResult            `json:"cli"`
	HTTP               HTTPExecutionResult           `json:"http"`
	ZeroPlaintext      ZeroPlaintextAudit            `json:"zero_plaintext"`
	TamperTests        []TamperTestResult            `json:"tamper_tests"`
	Evidence           CompatibilityEvidenceRecord   `json:"evidence"`
}

// ValidateLivePHP executes real PHP CLI, optional local HTTP serving (`php -S`),
// zero-plaintext verification, and 4 isolated live anti-tamper checks against protected output.
func ValidateLivePHP(ctx context.Context, req LiveValidationRequest) (LiveValidationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return LiveValidationReport{}, err
	}

	clk := req.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultLiveTimeout
	}
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultLiveMaxOut
	}
	engine := req.Engine
	if engine == "" {
		engine = EngineSealedEnvelope
	}

	phpBin := strings.TrimSpace(req.PHPBinary)
	if phpBin == "" {
		phpBin = "php"
	}

	// 1. Validate allowlisted PHP binary and inspect CLI runtime fingerprint.
	resolvedPHP, err := runtimephp.ValidateBinary(phpBin)
	if err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: %v", ErrLiveValidationFailed, err)
	}
	inspector := runtimephp.NewInspector(runtimephp.WithClock(clk), runtimephp.WithTimeout(timeout))
	fp, err := inspector.Inspect(ctx, resolvedPHP)
	if err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: inspect php runtime: %v", ErrLiveValidationFailed, err)
	}

	if engine == EngineSealedEnvelope {
		if !hasPHPModule(fp.CLI.LoadedModules, "openssl") {
			return LiveValidationReport{}, fmt.Errorf("%w: openssl is required for WALLPHP-ENV-V1", ErrMissingPHPExtension)
		}
		if !hasPHPModule(fp.CLI.LoadedModules, "sodium") {
			return LiveValidationReport{}, fmt.Errorf("%w: sodium is required for WALLPHP-ENV-V1", ErrMissingPHPExtension)
		}
		if len(req.EnvelopeKey) != EnvelopeKeySize {
			return LiveValidationReport{}, fmt.Errorf("%w: valid 32-byte AES-256 envelope key is required", ErrInvalidEnvelopeKey)
		}
	}

	// 2. Validate OutputDir and EntryPoint containment safely.
	resolvedOut, err := resolveRegularDirectory(req.OutputDir)
	if err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: invalid output_dir: %v", ErrLiveValidationFailed, err)
	}
	validEntry, err := scanner.ValidateRelativePath(req.EntryPoint, 512)
	if err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: invalid entry_point %q: %v", ErrLiveValidationFailed, req.EntryPoint, err)
	}
	absEntry := filepath.Join(resolvedOut, filepath.FromSlash(validEntry))
	if _, err := scanner.VerifyContained(resolvedOut, absEntry, 512); err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: entry_point escapes output_dir: %v", ErrLiveValidationFailed, err)
	}
	if err := verifyNoSymlinkComponents(resolvedOut, absEntry); err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: entry_point symlink rejected: %v", ErrLiveValidationFailed, err)
	}
	if info, statErr := os.Lstat(absEntry); statErr != nil || !info.Mode().IsRegular() {
		return LiveValidationReport{}, fmt.Errorf("%w: entry_point %q is not a readable regular file", ErrLiveValidationFailed, validEntry)
	}

	outDigest := strings.TrimSpace(req.OutputTreeDigestSHA256)
	if outDigest == "" {
		computed, dErr := computeDirectoryTreeDigest(resolvedOut)
		if dErr != nil {
			return LiveValidationReport{}, fmt.Errorf("%w: digest output_dir: %v", ErrLiveValidationFailed, dErr)
		}
		outDigest = computed
	}

	keyHex := ""
	if len(req.EnvelopeKey) == EnvelopeKeySize {
		keyHex, err = EncodeEnvelopeKeyHex(req.EnvelopeKey)
		if err != nil {
			return LiveValidationReport{}, err
		}
	}

	// 3. Discover protected WALLPHP-ENV-V1 files & run zero-plaintext audit.
	protectedFiles, err := discoverProtectedStubFiles(resolvedOut, req.TamperTargetFiles)
	if err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: discover protected files: %v", ErrLiveValidationFailed, err)
	}
	zeroPlainAudit := auditZeroPlaintext(resolvedOut, protectedFiles, req.ForbiddenPlaintextStrings)

	// 4. Execute protected entrypoint live on PHP CLI.
	cliRes, err := executePHPCLI(ctx, resolvedPHP, resolvedOut, absEntry, validEntry, keyHex, req.StrictRuntime, timeout, maxOut)
	if err != nil {
		return LiveValidationReport{}, fmt.Errorf("%w: live CLI execution: %v", ErrLiveValidationFailed, err)
	}

	// 5. Optional live HTTP server verification (`php -S 127.0.0.1:<free_port> -t <public_dir>`).
	httpRes := HTTPExecutionResult{Tested: false}
	if req.TestHTTP {
		pubRel := strings.TrimSpace(req.PublicDir)
		if pubRel == "" {
			dir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(validEntry)))
			if dir == "." {
				pubRel = ""
			} else {
				pubRel = dir
			}
		}
		absPublicDir := resolvedOut
		if pubRel != "" {
			validPub, pErr := scanner.ValidateRelativePath(pubRel, 512)
			if pErr != nil {
				return LiveValidationReport{}, fmt.Errorf("%w: invalid public_dir %q: %v", ErrLiveValidationFailed, pubRel, pErr)
			}
			absPublicDir = filepath.Join(resolvedOut, filepath.FromSlash(validPub))
			if _, cErr := scanner.VerifyContained(resolvedOut, absPublicDir, 512); cErr != nil {
				return LiveValidationReport{}, fmt.Errorf("%w: public_dir escapes output_dir: %v", ErrLiveValidationFailed, cErr)
			}
			if sErr := verifyNoSymlinkComponents(resolvedOut, absPublicDir); sErr != nil {
				return LiveValidationReport{}, fmt.Errorf("%w: public_dir symlink rejected: %v", ErrLiveValidationFailed, sErr)
			}
		}
		httpPath := strings.TrimSpace(req.HTTPPath)
		if httpPath == "" {
			httpPath = "/"
		}
		if !strings.HasPrefix(httpPath, "/") {
			httpPath = "/" + httpPath
		}
		httpRes = executeLivePHPHTTP(ctx, resolvedPHP, resolvedOut, absPublicDir, httpPath, keyHex, req.StrictRuntime, timeout, maxOut)
	}

	// 6. Execute 4 automated live anti-tamper tests on fresh ephemeral copies of OutputDir.
	tamperResults := runAntiTamperMatrix(ctx, resolvedPHP, resolvedOut, validEntry, protectedFiles, req.EnvelopeKey, req.StrictRuntime, timeout, maxOut)

	tamperMap := make(map[string]bool, len(tamperResults))
	allTamperPassed := len(tamperResults) == 4
	for _, tr := range tamperResults {
		tamperMap[tr.Name] = tr.Passed
		if !tr.Passed {
			allTamperPassed = false
		}
	}

	// 7. Build honest, reproducible CompatibilityEvidenceRecord.
	webSAPI := fp.WebSAPI
	if req.TestHTTP {
		if httpRes.Passed {
			webSAPI = runtimephp.WebSAPIFacts{
				Status: runtimephp.WebSAPIUnknownStatus,
				Note:   "Verified on PHP built-in cli-server SAPI (127.0.0.1); production PHP-FPM/Apache Web SAPI remains Unknown / not inspected",
			}
		} else {
			webSAPI = runtimephp.WebSAPIFacts{
				Status: runtimephp.WebSAPIUnknownStatus,
				Note:   "PHP built-in cli-server HTTP check failed; production PHP-FPM/Apache Web SAPI remains Unknown / not inspected",
			}
		}
	}

	status := "Failed"
	if cliRes.Passed && allTamperPassed && zeroPlainAudit.Passed && (!req.TestHTTP || httpRes.Passed) {
		status = "Verified"
	}

	now := clk.Now().UTC()
	evidence := CompatibilityEvidenceRecord{
		RecordedAt:              now,
		Status:                  status,
		HostOS:                  runtime.GOOS,
		HostArch:                runtime.GOARCH,
		PHPVersion:              fp.CLI.Version,
		PHPMajorMinor:           fp.CLI.MajorMinor,
		PHPCLISAPI:              fp.CLI.SAPI,
		PHPThreadSafety:         fp.CLI.ThreadSafety,
		PHPDebugMode:            fp.CLI.DebugMode,
		PHPArchitecture:         fp.CLI.Architecture,
		WebSAPI:                 webSAPI,
		BuiltInHTTPServerPassed: httpRes.Tested && httpRes.Passed,
		Engine:                  engine,
		SourceTreeDigestSHA256:  req.SourceTreeDigestSHA256,
		OutputTreeDigestSHA256:  outDigest,
		LiveCLIPassed:           cliRes.Passed,
		LiveHTTPTested:          httpRes.Tested,
		LiveHTTPPassed:          httpRes.Passed,
		AllTamperChecksPassed:   allTamperPassed,
		TamperCheckResults:      tamperMap,
		ZeroPlaintextPassed:     zeroPlainAudit.Passed,
		HonestSecurityNotice:    SealedEnvelopeHonestyNotice,
	}

	return LiveValidationReport{
		ValidatedAt:        now,
		RuntimeFingerprint: fp,
		CLI:                cliRes,
		HTTP:               httpRes,
		ZeroPlaintext:      zeroPlainAudit,
		TamperTests:        tamperResults,
		Evidence:           evidence,
	}, nil
}

func executePHPCLI(
	ctx context.Context,
	resolvedPHP, workDir, absEntry, relEntry, keyHex string,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) (CLIExecutionResult, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(runCtx, resolvedPHP, absEntry)
	cmd.Dir = workDir
	cmd.Env = buildCleanPHPEnv(resolvedPHP, keyHex, strictRuntime)

	stdoutBuf := &lockedLimitedBuffer{limit: maxOut}
	stderrBuf := &lockedLimitedBuffer{limit: maxOut}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	durMS := time.Since(start).Milliseconds()

	exitCode := 0
	if err != nil {
		if runCtx.Err() != nil {
			return CLIExecutionResult{
				Passed:          false,
				EntryPoint:      relEntry,
				ExitCode:        -1,
				Stdout:          string(stdoutBuf.Bytes()),
				Stderr:          string(stderrBuf.Bytes()),
				StdoutTruncated: stdoutBuf.Truncated(),
				StderrTruncated: stderrBuf.Truncated(),
				DurationMS:      durMS,
			}, runCtx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return CLIExecutionResult{}, fmt.Errorf("execute php cli: %w", err)
		}
	}

	return CLIExecutionResult{
		Passed:          exitCode == 0,
		EntryPoint:      relEntry,
		ExitCode:        exitCode,
		Stdout:          string(stdoutBuf.Bytes()),
		Stderr:          string(stderrBuf.Bytes()),
		StdoutTruncated: stdoutBuf.Truncated(),
		StderrTruncated: stderrBuf.Truncated(),
		DurationMS:      durMS,
	}, nil
}

func executeLivePHPHTTP(
	ctx context.Context,
	resolvedPHP, workDir, absPublicDir, httpPath, keyHex string,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) HTTPExecutionResult {
	res := HTTPExecutionResult{Tested: true}
	start := time.Now()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		res.Error = fmt.Sprintf("allocate ephemeral loopback port: %v", err)
		return res
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
	targetURL := fmt.Sprintf("http://%s%s", listenAddr, httpPath)
	res.URL = targetURL

	serverCtx, cancelServer := context.WithTimeout(ctx, timeout)
	defer cancelServer()

	cmd := exec.CommandContext(serverCtx, resolvedPHP, "-S", listenAddr, "-t", absPublicDir)
	cmd.Dir = workDir
	cmd.Env = buildCleanPHPEnv(resolvedPHP, keyHex, strictRuntime)

	stdoutBuf := &lockedLimitedBuffer{limit: maxOut}
	stderrBuf := &lockedLimitedBuffer{limit: maxOut}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		res.Error = fmt.Sprintf("start php built-in server: %v", err)
		return res
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	defer func() {
		cancelServer()
		<-waitDone
	}()

	// Wait until 127.0.0.1:<port> accepts TCP connections or server exits early.
	readyDeadline := time.Now().Add(defaultHTTPStartWait)
	ready := false
	for time.Now().Before(readyDeadline) {
		select {
		case waitErr := <-waitDone:
			// Put sentinel back so defer won't block forever.
			waitDone <- waitErr
			res.Error = fmt.Sprintf("php -S exited before listening: %v", waitErr)
			res.DurationMS = time.Since(start).Milliseconds()
			return res
		case <-serverCtx.Done():
			res.Error = fmt.Sprintf("context cancelled waiting for php -S: %v", serverCtx.Err())
			res.DurationMS = time.Since(start).Milliseconds()
			return res
		default:
		}

		conn, dialErr := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		res.Error = "timed out waiting for php -S loopback listener"
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}

	client := &http.Client{
		Timeout: defaultHTTPReqTimeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	httpReq, err := http.NewRequestWithContext(serverCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.Error = fmt.Sprintf("create http request: %v", err)
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		res.Error = fmt.Sprintf("http GET %s: %v", targetURL, err)
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}
	defer resp.Body.Close()

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(maxOut)))
	res.DurationMS = time.Since(start).Milliseconds()
	if readErr != nil {
		res.Error = fmt.Sprintf("read http response body: %v", readErr)
		return res
	}

	headers := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		headers[k] = strings.Join(vals, ", ")
	}
	res.StatusCode = resp.StatusCode
	res.Body = string(bodyBytes)
	res.ContentType = resp.Header.Get("Content-Type")
	res.Headers = headers
	res.Passed = (resp.StatusCode == http.StatusOK)
	return res
}

func runAntiTamperMatrix(
	ctx context.Context,
	resolvedPHP, resolvedOut, relEntry string,
	protectedFiles []string,
	validKey []byte,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) []TamperTestResult {
	results := make([]TamperTestResult, 0, 4)

	validKeyHex, _ := EncodeEnvelopeKeyHex(validKey)

	// 1. tamper_ciphertext_flip: flip 1 bit in a protected file's envelope -> MUST fail closed.
	results = append(results, runTamperCiphertextFlip(ctx, resolvedPHP, resolvedOut, relEntry, protectedFiles, validKeyHex, strictRuntime, timeout, maxOut))

	// 2. wrong_decryption_key: supply a different 32-byte AES-256 key -> MUST fail closed.
	results = append(results, runTamperWrongKey(ctx, resolvedPHP, resolvedOut, relEntry, validKey, strictRuntime, timeout, maxOut))

	// 3. missing_runtime_key: omit WALLPHP_ENVELOPE_KEY -> MUST fail closed.
	results = append(results, runTamperMissingKey(ctx, resolvedPHP, resolvedOut, relEntry, strictRuntime, timeout, maxOut))

	// 4. cross_file_aad_swap: overwrite protected file B's envelope with file A's valid envelope -> MUST fail closed.
	results = append(results, runTamperCrossFileSwap(ctx, resolvedPHP, resolvedOut, relEntry, protectedFiles, validKeyHex, strictRuntime, timeout, maxOut))

	return results
}

func runTamperCiphertextFlip(
	ctx context.Context,
	resolvedPHP, resolvedOut, relEntry string,
	protectedFiles []string,
	validKeyHex string,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) TamperTestResult {
	res := TamperTestResult{Name: TamperTestCiphertextFlip}
	if len(protectedFiles) < 1 {
		res.Detail = "no WALLPHP-ENV-V1 protected file available for ciphertext bit-flip test"
		return res
	}
	targetRel := protectedFiles[0]
	res.TargetFile = targetRel

	tmpDir, err := copyOutputTreeToTemp(resolvedOut)
	if err != nil {
		res.Detail = fmt.Sprintf("prepare isolated tamper copy: %v", err)
		return res
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	targetPath := filepath.Join(tmpDir, filepath.FromSlash(targetRel))
	stubBytes, err := os.ReadFile(targetPath)
	if err != nil {
		res.Detail = fmt.Sprintf("read target stub: %v", err)
		return res
	}
	b64, err := ParseProtectedPHPStub(stubBytes)
	if err != nil {
		res.Detail = fmt.Sprintf("parse target stub: %v", err)
		return res
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 {
		res.Detail = "failed to decode envelope bytes for bit-flip"
		return res
	}
	// Flip 1 bit in the final byte of the ciphertext/payload.
	raw[len(raw)-1] ^= 0x01
	mutatedStub, err := RenderProtectedPHPStub(targetRel, base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		res.Detail = fmt.Sprintf("render mutated stub: %v", err)
		return res
	}
	if err := os.WriteFile(targetPath, mutatedStub, 0o644); err != nil {
		res.Detail = fmt.Sprintf("write mutated stub: %v", err)
		return res
	}

	absEntry := filepath.Join(tmpDir, filepath.FromSlash(relEntry))
	cliRes, runErr := executePHPCLI(ctx, resolvedPHP, tmpDir, absEntry, relEntry, validKeyHex, strictRuntime, timeout, maxOut)
	if runErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", runErr)
		return res
	}
	res.ExitCode = cliRes.ExitCode
	res.Stderr = truncateDiagnostic(cliRes.Stderr, 512)
	res.Passed = (cliRes.ExitCode != 0)
	if res.Passed {
		res.Detail = "1-bit ciphertext mutation rejected fail-closed by Ed25519/AES-GCM verification"
	} else {
		res.Detail = "FAILURE: mutated ciphertext unexpectedly exited with code 0"
	}
	return res
}

func runTamperWrongKey(
	ctx context.Context,
	resolvedPHP, resolvedOut, relEntry string,
	validKey []byte,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) TamperTestResult {
	res := TamperTestResult{Name: TamperTestWrongKey}

	tmpDir, err := copyOutputTreeToTemp(resolvedOut)
	if err != nil {
		res.Detail = fmt.Sprintf("prepare isolated tamper copy: %v", err)
		return res
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	wrongKey, err := GenerateEnvelopeKey()
	if err != nil {
		res.Detail = fmt.Sprintf("generate wrong key: %v", err)
		return res
	}
	if bytes.Equal(wrongKey, validKey) {
		wrongKey[0] ^= 0xFF
	}
	wrongHex, _ := EncodeEnvelopeKeyHex(wrongKey)

	absEntry := filepath.Join(tmpDir, filepath.FromSlash(relEntry))
	cliRes, runErr := executePHPCLI(ctx, resolvedPHP, tmpDir, absEntry, relEntry, wrongHex, strictRuntime, timeout, maxOut)
	if runErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", runErr)
		return res
	}
	res.ExitCode = cliRes.ExitCode
	res.Stderr = truncateDiagnostic(cliRes.Stderr, 512)
	res.Passed = (cliRes.ExitCode != 0)
	if res.Passed {
		res.Detail = "wrong 32-byte AES-256 runtime key rejected fail-closed by AES-GCM tag verification"
	} else {
		res.Detail = "FAILURE: wrong decryption key unexpectedly exited with code 0"
	}
	return res
}

func runTamperMissingKey(
	ctx context.Context,
	resolvedPHP, resolvedOut, relEntry string,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) TamperTestResult {
	res := TamperTestResult{Name: TamperTestMissingKey}

	tmpDir, err := copyOutputTreeToTemp(resolvedOut)
	if err != nil {
		res.Detail = fmt.Sprintf("prepare isolated tamper copy: %v", err)
		return res
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	absEntry := filepath.Join(tmpDir, filepath.FromSlash(relEntry))
	cliRes, runErr := executePHPCLI(ctx, resolvedPHP, tmpDir, absEntry, relEntry, "", strictRuntime, timeout, maxOut)
	if runErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", runErr)
		return res
	}
	res.ExitCode = cliRes.ExitCode
	res.Stderr = truncateDiagnostic(cliRes.Stderr, 512)
	res.Passed = (cliRes.ExitCode != 0)
	if res.Passed {
		res.Detail = "missing WALLPHP_ENVELOPE_KEY rejected fail-closed"
	} else {
		res.Detail = "FAILURE: missing runtime key unexpectedly exited with code 0"
	}
	return res
}

func runTamperCrossFileSwap(
	ctx context.Context,
	resolvedPHP, resolvedOut, relEntry string,
	protectedFiles []string,
	validKeyHex string,
	strictRuntime bool,
	timeout time.Duration,
	maxOut int,
) TamperTestResult {
	res := TamperTestResult{Name: TamperTestCrossFileSwap}
	if len(protectedFiles) == 0 {
		res.Detail = "requires at least 1 protected file to verify path-bound AAD enforcement"
		return res
	}

	tmpDir, err := copyOutputTreeToTemp(resolvedOut)
	if err != nil {
		res.Detail = fmt.Sprintf("prepare isolated tamper copy: %v", err)
		return res
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Single-file fallback: relocate the validly signed envelope to a different path
	// inside tmpDir and execute it directly. Because Ed25519 signature is valid for the
	// original path, path-bound AAD verification MUST fail closed on relocation.
	if len(protectedFiles) == 1 {
		fileA := protectedFiles[0]
		relMoved := "_wallphp_aad_relocated_probe.php"
		if fileA == relMoved {
			relMoved = "_wallphp_aad_relocated_probe_alt.php"
		}
		res.TargetFile = relMoved

		stubA, err := os.ReadFile(filepath.Join(tmpDir, filepath.FromSlash(fileA)))
		if err != nil {
			res.Detail = fmt.Sprintf("read source file %q: %v", fileA, err)
			return res
		}
		payloadA, err := ParseProtectedPHPStub(stubA)
		if err != nil {
			res.Detail = fmt.Sprintf("parse source file %q: %v", fileA, err)
			return res
		}
		movedStub, err := RenderProtectedPHPStub(relMoved, payloadA)
		if err != nil {
			res.Detail = fmt.Sprintf("render relocated stub %q: %v", relMoved, err)
			return res
		}
		absMoved := filepath.Join(tmpDir, filepath.FromSlash(relMoved))
		if err := os.WriteFile(absMoved, movedStub, 0o644); err != nil {
			res.Detail = fmt.Sprintf("write relocated stub %q: %v", relMoved, err)
			return res
		}

		cliRes, runErr := executePHPCLI(ctx, resolvedPHP, tmpDir, absMoved, relMoved, validKeyHex, strictRuntime, timeout, maxOut)
		if runErr != nil {
			res.Detail = fmt.Sprintf("execution error: %v", runErr)
			return res
		}
		res.ExitCode = cliRes.ExitCode
		res.Stderr = truncateDiagnostic(cliRes.Stderr, 512)
		res.Passed = (cliRes.ExitCode != 0)
		if res.Passed {
			res.Detail = fmt.Sprintf("valid envelope from %q relocated to %q rejected fail-closed by path-bound AAD check", fileA, relMoved)
		} else {
			res.Detail = "FAILURE: single-file AAD path relocation unexpectedly exited with code 0"
		}
		return res
	}

	fileA := protectedFiles[0]
	fileB := protectedFiles[1]
	res.TargetFile = fileB

	// Replace File B's envelope payload with File A's validly signed envelope payload:
	// Ed25519 signature for File A is valid, so path-bound AAD verification must reject it!
	stubA, err := os.ReadFile(filepath.Join(tmpDir, filepath.FromSlash(fileA)))
	if err != nil {
		res.Detail = fmt.Sprintf("read source file A %q: %v", fileA, err)
		return res
	}
	payloadA, err := ParseProtectedPHPStub(stubA)
	if err != nil {
		res.Detail = fmt.Sprintf("parse source file A %q: %v", fileA, err)
		return res
	}
	swappedStubB, err := RenderProtectedPHPStub(fileB, payloadA)
	if err != nil {
		res.Detail = fmt.Sprintf("render swapped stub B %q: %v", fileB, err)
		return res
	}
	if err := os.WriteFile(filepath.Join(tmpDir, filepath.FromSlash(fileB)), swappedStubB, 0o644); err != nil {
		res.Detail = fmt.Sprintf("write swapped file B %q: %v", fileB, err)
		return res
	}

	absEntry := filepath.Join(tmpDir, filepath.FromSlash(relEntry))
	cliRes, runErr := executePHPCLI(ctx, resolvedPHP, tmpDir, absEntry, relEntry, validKeyHex, strictRuntime, timeout, maxOut)
	if runErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", runErr)
		return res
	}
	res.ExitCode = cliRes.ExitCode
	res.Stderr = truncateDiagnostic(cliRes.Stderr, 512)
	res.Passed = (cliRes.ExitCode != 0)
	if res.Passed {
		res.Detail = fmt.Sprintf("valid envelope from %q swapped into %q rejected fail-closed by path-bound AAD check", fileA, fileB)
	} else {
		res.Detail = "FAILURE: cross-file AAD swap unexpectedly exited with code 0"
	}
	return res
}

func discoverProtectedStubFiles(resolvedOut string, explicit []string) ([]string, error) {
	if len(explicit) > 0 {
		out := make([]string, 0, len(explicit))
		for _, raw := range explicit {
			validRel, err := scanner.ValidateRelativePath(raw, 512)
			if err != nil {
				return nil, err
			}
			full := filepath.Join(resolvedOut, filepath.FromSlash(validRel))
			data, err := readRegularFileBounded(full, 10*1024*1024)
			if err != nil {
				return nil, err
			}
			if _, err := ParseProtectedPHPStub(data); err != nil {
				return nil, fmt.Errorf("%q is not a WALLPHP-ENV-V1 protected stub: %w", validRel, err)
			}
			out = append(out, validRel)
		}
		sort.Strings(out)
		return out, nil
	}

	var found []string
	err := filepath.WalkDir(resolvedOut, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == resolvedOut || d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".php") || d.Name() == RuntimeBootstrapFilename {
			return nil
		}
		relOS, err := filepath.Rel(resolvedOut, current)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(relOS)
		data, err := readRegularFileBounded(current, 10*1024*1024)
		if err != nil {
			return err
		}
		if _, parseErr := ParseProtectedPHPStub(data); parseErr == nil {
			found = append(found, relPOSIX)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(found)
	return found, nil
}

func auditZeroPlaintext(resolvedOut string, protectedFiles, forbidden []string) ZeroPlaintextAudit {
	audit := ZeroPlaintextAudit{
		Passed:             len(protectedFiles) > 0,
		ProtectedFileCount: len(protectedFiles),
		CheckedFiles:       append([]string(nil), protectedFiles...),
	}
	if len(protectedFiles) == 0 {
		audit.Violations = append(audit.Violations, "no WALLPHP-ENV-V1 protected PHP files discovered in output_dir")
		return audit
	}

	for _, rel := range protectedFiles {
		data, err := readRegularFileBounded(filepath.Join(resolvedOut, filepath.FromSlash(rel)), 10*1024*1024)
		if err != nil {
			audit.Passed = false
			audit.Violations = append(audit.Violations, fmt.Sprintf("%s: unable to read: %v", rel, err))
			continue
		}
		text := string(data)
		for _, secretToken := range forbidden {
			if secretToken == "" {
				continue
			}
			if strings.Contains(text, secretToken) {
				audit.Passed = false
				audit.Violations = append(audit.Violations, fmt.Sprintf("%s: plaintext token %q found in encrypted artifact", rel, secretToken))
			}
		}
	}
	return audit
}

func copyOutputTreeToTemp(srcRoot string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "wallphp-tamper-*")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(srcRoot, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == srcRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("refusing to copy symlink from output_dir")
		}
		relOS, err := filepath.Rel(srcRoot, current)
		if err != nil {
			return err
		}
		dst := filepath.Join(tmpDir, relOS)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if !d.Type().IsRegular() {
			return errors.New("refusing to copy non-regular file")
		}
		data, err := readRegularFileBounded(current, 32*1024*1024)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", err
	}
	return tmpDir, nil
}

func buildCleanPHPEnv(resolvedPHP, keyHex string, strictRuntime bool) []string {
	env := []string{
		"LC_ALL=C",
		"LANG=C",
		"PATH=" + filepath.Dir(resolvedPHP),
	}
	if runtime.GOOS == "windows" {
		if sr := os.Getenv("SYSTEMROOT"); sr != "" {
			env = append(env, "SYSTEMROOT="+sr)
		}
	}
	if keyHex != "" {
		env = append(env, EnvEnvelopeKey+"="+keyHex)
	}
	if strictRuntime {
		env = append(env, EnvStrictRuntime+"=1")
	}
	return env
}

func hasPHPModule(modules []string, target string) bool {
	for _, m := range modules {
		if strings.EqualFold(strings.TrimSpace(m), target) {
			return true
		}
	}
	return false
}

func truncateDiagnostic(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxLen {
		return trimmed
	}
	return trimmed[:maxLen] + "...[truncated]"
}

func computeDirectoryTreeDigest(rootDir string) (string, error) {
	type item struct {
		rel  string
		size int64
		sum  string
	}
	var items []item
	err := filepath.WalkDir(rootDir, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == rootDir || d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return fmt.Errorf("non-regular or symlink entry in %q", current)
		}
		relOS, err := filepath.Rel(rootDir, current)
		if err != nil {
			return err
		}
		size, sum, err := hashRegularFileBounded(current, 128*1024*1024)
		if err != nil {
			return err
		}
		items = append(items, item{
			rel:  filepath.ToSlash(relOS),
			size: size,
			sum:  sum,
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].rel < items[j].rel
	})
	h := sha256.New()
	for _, it := range items {
		_, _ = io.WriteString(h, it.rel)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, strconv.FormatInt(it.size, 10))
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, it.sum)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type lockedLimitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *lockedLimitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}

func (l *lockedLimitedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]byte, l.buf.Len())
	copy(out, l.buf.Bytes())
	return out
}

func (l *lockedLimitedBuffer) Truncated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncated
}
