package runtimephp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const (
	// DefaultTimeout bounds each read-only PHP CLI inspection command.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxOutputBytes caps stdout and stderr capture per command (256 KiB).
	DefaultMaxOutputBytes = 256 * 1024
	// WebSAPIUnknownStatus is the mandatory Phase 1 status for uninspected Web/FPM runtimes.
	WebSAPIUnknownStatus = "Unknown"
	// WebSAPIUnknownNote explicitly documents why desktop CLI inspection cannot certify FPM/Apache.
	WebSAPIUnknownNote = "Web/FPM SAPI not inspected from desktop CLI; CLI facts must not be assumed to match FPM/Apache"
)

var (
	// ErrInvalidBinary indicates the configured PHP executable path is empty, missing, or not executable.
	ErrInvalidBinary = errors.New("invalid php executable")
	// ErrDisallowedBinary indicates the configured executable does not match the PHP binary allowlist.
	ErrDisallowedBinary = errors.New("executable not allowlisted as a php binary")
	// ErrCommandFailed indicates the PHP CLI exited with a non-zero status code.
	ErrCommandFailed = errors.New("php cli command failed")
	// ErrMalformedOutput indicates PHP CLI output did not contain recognizable version/runtime facts.
	ErrMalformedOutput = errors.New("malformed php cli output")

	reAllowedPHPBase = regexp.MustCompile(`(?i)^php([0-9]+(\.[0-9]+)?)?(-cli)?(\.exe)?$`)
	reVersionHeader  = regexp.MustCompile(`^PHP\s+(\d+)\.(\d+)\.(\d+)[^\s]*\s+\(([^)]+)\)`)
	reZendEngine     = regexp.MustCompile(`Zend Engine\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s,]*)`)
)

// CLIFacts captures bounded, strictly non-mutating facts collected from a PHP CLI binary.
type CLIFacts struct {
	ExecutablePath string   `json:"executable_path"`
	Version        string   `json:"version"`
	MajorMinor     string   `json:"major_minor"`
	VersionID      int      `json:"version_id"`
	SAPI           string   `json:"sapi"`
	Architecture   string   `json:"architecture"`
	ThreadSafety   string   `json:"thread_safety"`
	DebugMode      string   `json:"debug_mode"`
	ZendVersion    string   `json:"zend_version,omitempty"`
	OPcacheEnabled bool     `json:"opcache_enabled"`
	ConfigFilePath string   `json:"config_file_path,omitempty"`
	LoadedIniFile  string   `json:"loaded_ini_file"`
	ScannedIniDir  string   `json:"scanned_ini_dir"`
	AdditionalInis []string `json:"additional_inis,omitempty"`
	LoadedModules  []string `json:"loaded_modules"`
	ZendModules    []string `json:"zend_modules,omitempty"`
	RawTruncated   bool     `json:"raw_truncated,omitempty"`
}

// WebSAPIFacts explicitly separates web/FPM SAPI status from desktop CLI inspection.
type WebSAPIFacts struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

// RuntimeFingerprint records PHP CLI facts alongside an explicit Unknown Web/FPM SAPI record.
type RuntimeFingerprint struct {
	InspectedAt time.Time    `json:"inspected_at"`
	HostOS      string       `json:"host_os"`
	HostArch    string       `json:"host_arch"`
	CLI         CLIFacts     `json:"cli"`
	WebSAPI     WebSAPIFacts `json:"web_sapi"`
	Warnings    []string     `json:"warnings,omitempty"`
}

// ExecResult contains bounded stdout/stderr and exit metadata from one subprocess call.
type ExecResult struct {
	Stdout          []byte
	Stderr          []byte
	ExitCode        int
	StdoutTruncated bool
	StderrTruncated bool
}

// CommandRunner executes an allowlisted binary with explicit argument arrays and bounded output.
type CommandRunner interface {
	Run(ctx context.Context, binary string, args []string, maxOutputBytes int) (ExecResult, error)
}

// OSCommandRunner executes real local subprocesses via exec.CommandContext without shell interpolation.
type OSCommandRunner struct{}

// Run executes binary with args using a minimal clean environment and bounded stdout/stderr buffers.
func (OSCommandRunner) Run(ctx context.Context, binary string, args []string, maxOutputBytes int) (ExecResult, error) {
	if maxOutputBytes <= 0 {
		maxOutputBytes = DefaultMaxOutputBytes
	}

	cmd := exec.CommandContext(ctx, binary, args...)
	safeDir := filepath.Dir(binary)
	cmd.Env = []string{
		"LC_ALL=C",
		"LANG=C",
		"PATH=" + safeDir,
	}

	stdoutBuf := &limitedBuffer{limit: maxOutputBytes}
	stderrBuf := &limitedBuffer{limit: maxOutputBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	res := ExecResult{
		Stdout:          stdoutBuf.Bytes(),
		Stderr:          stderrBuf.Bytes(),
		StdoutTruncated: stdoutBuf.truncated,
		StderrTruncated: stderrBuf.truncated,
	}

	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return res, ctxErr
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, fmt.Errorf("execute %s: %w", filepath.Base(binary), err)
	}
	return res, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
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

func (l *limitedBuffer) Bytes() []byte {
	out := make([]byte, l.buf.Len())
	copy(out, l.buf.Bytes())
	return out
}

// BinaryValidator validates and resolves a user-configured PHP binary path before execution.
type BinaryValidator func(phpPath string) (string, error)

// Inspector collects strictly read-only PHP CLI runtime fingerprints.
type Inspector struct {
	runner         CommandRunner
	validator      BinaryValidator
	clk            clock.Clock
	timeout        time.Duration
	maxOutputBytes int
}

// Option customizes an Inspector.
type Option func(*Inspector)

// WithRunner injects a custom CommandRunner for deterministic unit testing.
func WithRunner(r CommandRunner) Option {
	return func(i *Inspector) {
		if r != nil {
			i.runner = r
		}
	}
}

// WithBinaryValidator injects a custom binary validation function.
func WithBinaryValidator(v BinaryValidator) Option {
	return func(i *Inspector) {
		if v != nil {
			i.validator = v
		}
	}
}

// WithClock injects a deterministic clock.
func WithClock(clk clock.Clock) Option {
	return func(i *Inspector) {
		if clk != nil {
			i.clk = clk
		}
	}
}

// WithTimeout configures the per-inspection timeout.
func WithTimeout(d time.Duration) Option {
	return func(i *Inspector) {
		if d > 0 {
			i.timeout = d
		}
	}
}

// WithMaxOutputBytes configures the stdout/stderr byte cap per command.
func WithMaxOutputBytes(n int) Option {
	return func(i *Inspector) {
		if n > 0 {
			i.maxOutputBytes = n
		}
	}
}

// NewInspector constructs an Inspector with hardened defaults.
func NewInspector(opts ...Option) *Inspector {
	ins := &Inspector{
		runner:         OSCommandRunner{},
		validator:      ValidateBinary,
		clk:            clock.SystemClock{},
		timeout:        DefaultTimeout,
		maxOutputBytes: DefaultMaxOutputBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(ins)
		}
	}
	return ins
}

// ValidateBinary verifies that phpPath names an allowlisted, existing, regular executable PHP binary.
// Both the supplied basename and the symlink-resolved target basename must match the PHP allowlist.
func ValidateBinary(phpPath string) (string, error) {
	trimmed := strings.TrimSpace(phpPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: path must not be empty", ErrInvalidBinary)
	}
	for _, r := range trimmed {
		if r == '\x00' || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control characters rejected", ErrInvalidBinary)
		}
	}
	if strings.ContainsAny(trimmed, ";|&$`><") {
		return "", fmt.Errorf("%w: shell metacharacters rejected", ErrDisallowedBinary)
	}

	rawBase := filepath.Base(trimmed)
	if !reAllowedPHPBase.MatchString(rawBase) {
		return "", fmt.Errorf("%w: %q is not an allowlisted php binary name", ErrDisallowedBinary, rawBase)
	}

	var candidate string
	if strings.ContainsRune(trimmed, filepath.Separator) || strings.ContainsRune(trimmed, '/') || strings.ContainsRune(trimmed, '\\') {
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidBinary, err)
		}
		candidate = abs
	} else {
		looked, err := exec.LookPath(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidBinary, err)
		}
		candidate = looked
	}

	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBinary, err)
	}
	resolvedBase := filepath.Base(resolved)
	if !reAllowedPHPBase.MatchString(resolvedBase) {
		return "", fmt.Errorf("%w: symlink target %q is not an allowlisted php binary", ErrDisallowedBinary, resolvedBase)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBinary, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: target is not a regular file", ErrInvalidBinary)
	}
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(filepath.Ext(resolvedBase), ".exe") {
			return "", fmt.Errorf("%w: windows php binary must have .exe extension", ErrInvalidBinary)
		}
	} else if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%w: file is not executable", ErrInvalidBinary)
	}

	return resolved, nil
}

// Inspect invokes only non-executing PHP CLI flags (-v, -m, --ini) and returns a RuntimeFingerprint
// with WebSAPI always explicitly recorded as Unknown.
func (i *Inspector) Inspect(ctx context.Context, phpPath string) (RuntimeFingerprint, error) {
	resolvedPath, err := i.validator(phpPath)
	if err != nil {
		return RuntimeFingerprint{}, err
	}

	runCtx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()

	fp := RuntimeFingerprint{
		InspectedAt: i.clk.Now().UTC(),
		HostOS:      runtime.GOOS,
		HostArch:    runtime.GOARCH,
		CLI: CLIFacts{
			ExecutablePath: resolvedPath,
			Architecture:   detectBinaryArch(resolvedPath),
			ThreadSafety:   "Unknown",
			DebugMode:      "Unknown",
			LoadedIniFile:  "(none)",
			ScannedIniDir:  "(none)",
		},
		WebSAPI: WebSAPIFacts{
			Status: WebSAPIUnknownStatus,
			Note:   WebSAPIUnknownNote,
		},
	}

	// 1. php -v (version, SAPI, NTS/ZTS, debug, Zend Engine)
	vRes, err := i.runChecked(runCtx, resolvedPath, []string{"-v"})
	if err != nil {
		return RuntimeFingerprint{}, err
	}
	if vRes.StdoutTruncated || vRes.StderrTruncated {
		fp.CLI.RawTruncated = true
		fp.Warnings = append(fp.Warnings, "php -v output exceeded byte limit and was truncated")
	}
	if err := parseVersionOutput(string(vRes.Stdout), &fp.CLI); err != nil {
		return RuntimeFingerprint{}, err
	}

	// 2. php -m (loaded PHP and Zend modules)
	mRes, err := i.runChecked(runCtx, resolvedPath, []string{"-m"})
	if err != nil {
		return RuntimeFingerprint{}, err
	}
	if mRes.StdoutTruncated || mRes.StderrTruncated {
		fp.CLI.RawTruncated = true
		fp.Warnings = append(fp.Warnings, "php -m output exceeded byte limit and was truncated")
	}
	phpMods, zendMods := parseModulesOutput(string(mRes.Stdout))
	fp.CLI.LoadedModules = phpMods
	fp.CLI.ZendModules = zendMods
	for _, zm := range zendMods {
		if strings.EqualFold(zm, "Zend OPcache") {
			fp.CLI.OPcacheEnabled = true
		}
	}
	if risky := DetectIntrospectionModules(phpMods, zendMods); len(risky) > 0 {
		fp.Warnings = append(fp.Warnings, fmt.Sprintf(
			"Reverse-engineering / runtime-introspection risk: active debug or hook extension(s) loaded (%s); disable in production runtimes",
			strings.Join(risky, ", "),
		))
	}

	// 3. php --ini (configuration file and scanned .ini directories)
	iniRes, err := i.runChecked(runCtx, resolvedPath, []string{"--ini"})
	if err != nil {
		return RuntimeFingerprint{}, err
	}
	if iniRes.StdoutTruncated || iniRes.StderrTruncated {
		fp.CLI.RawTruncated = true
		fp.Warnings = append(fp.Warnings, "php --ini output exceeded byte limit and was truncated")
	}
	parseINIOutput(string(iniRes.Stdout), &fp.CLI)

	return fp, nil
}

var riskyIntrospectionModules = map[string]struct{}{
	"xdebug":          {},
	"vld":             {},
	"uopz":            {},
	"runkit":          {},
	"runkit7":         {},
	"spx":             {},
	"tideways":        {},
	"tideways_xhprof": {},
	"xhprof":          {},
	"dbg":             {},
	"zend debugger":   {},
}

// DetectIntrospectionModules returns deduplicated, sorted names of loaded PHP/Zend
// modules that facilitate live opcode dumping, debugging, or function hook tampering.
func DetectIntrospectionModules(phpMods, zendMods []string) []string {
	seen := make(map[string]struct{})
	found := make([]string, 0)
	check := func(list []string) {
		for _, mod := range list {
			trimmed := strings.TrimSpace(mod)
			lower := strings.ToLower(trimmed)
			if _, ok := riskyIntrospectionModules[lower]; ok {
				if _, dup := seen[lower]; !dup {
					seen[lower] = struct{}{}
					found = append(found, trimmed)
				}
			}
		}
	}
	check(phpMods)
	check(zendMods)
	sort.Strings(found)
	return found
}

func (i *Inspector) runChecked(ctx context.Context, binary string, args []string) (ExecResult, error) {
	res, err := i.runner.Run(ctx, binary, args, i.maxOutputBytes)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		errSnippet := strings.TrimSpace(string(res.Stderr))
		if len(errSnippet) > 256 {
			errSnippet = errSnippet[:256] + "...[truncated]"
		}
		if errSnippet == "" {
			return res, fmt.Errorf("%w: php %s exited with code %d", ErrCommandFailed, strings.Join(args, " "), res.ExitCode)
		}
		return res, fmt.Errorf("%w: php %s exited with code %d: %s", ErrCommandFailed, strings.Join(args, " "), res.ExitCode, errSnippet)
	}
	return res, nil
}

func parseVersionOutput(out string, facts *CLIFacts) error {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	header := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			header = trimmed
			break
		}
	}
	if header == "" {
		return fmt.Errorf("%w: empty php -v output", ErrMalformedOutput)
	}

	m := reVersionHeader.FindStringSubmatch(header)
	if m == nil {
		return fmt.Errorf("%w: unrecognized php -v header", ErrMalformedOutput)
	}

	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])

	facts.Version = fmt.Sprintf("%d.%d.%d", major, minor, patch)
	facts.MajorMinor = fmt.Sprintf("%d.%d", major, minor)
	facts.VersionID = major*10000 + minor*100 + patch
	facts.SAPI = strings.TrimSpace(m[4])

	upperHeader := strings.ToUpper(header)
	switch {
	case strings.Contains(upperHeader, "(NTS)") || strings.Contains(upperHeader, "(NTS ") || strings.Contains(upperHeader, " NTS)"):
		facts.ThreadSafety = "NTS"
	case strings.Contains(upperHeader, "(ZTS)") || strings.Contains(upperHeader, "(ZTS ") || strings.Contains(upperHeader, " ZTS)"):
		facts.ThreadSafety = "ZTS"
	}

	if strings.Contains(upperHeader, "(DEBUG)") || strings.Contains(upperHeader, " DEBUG)") || strings.Contains(upperHeader, "(DEBUG ") {
		facts.DebugMode = "Enabled"
	}

	if facts.Architecture == "Unknown" {
		switch {
		case strings.Contains(upperHeader, "(X64)"):
			facts.Architecture = "x86_64"
		case strings.Contains(upperHeader, "(X86)"):
			facts.Architecture = "x86"
		case strings.Contains(upperHeader, "(ARM64)"):
			facts.Architecture = "arm64"
		}
	}

	if zm := reZendEngine.FindStringSubmatch(out); zm != nil {
		facts.ZendVersion = zm[1]
	}
	if strings.Contains(out, "Zend OPcache") {
		facts.OPcacheEnabled = true
	}

	return nil
}

func parseModulesOutput(out string) (phpMods, zendMods []string) {
	phpSet := make(map[string]struct{})
	zendSet := make(map[string]struct{})
	section := ""

	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch line {
		case "[PHP Modules]":
			section = "php"
			continue
		case "[Zend Modules]":
			section = "zend"
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = ""
			continue
		}
		switch section {
		case "php":
			phpSet[line] = struct{}{}
		case "zend":
			zendSet[line] = struct{}{}
		}
	}

	phpMods = make([]string, 0, len(phpSet))
	for k := range phpSet {
		phpMods = append(phpMods, k)
	}
	sort.Strings(phpMods)

	zendMods = make([]string, 0, len(zendSet))
	for k := range zendSet {
		zendMods = append(zendMods, k)
	}
	sort.Strings(zendMods)
	return phpMods, zendMods
}

func parseINIOutput(out string, facts *CLIFacts) {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	var additional []string
	readingAdditional := false

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			readingAdditional = false
			continue
		}
		if val, ok := cutPrefixTrim(line, "Configuration File (php.ini) Path:"); ok {
			readingAdditional = false
			facts.ConfigFilePath = val
			continue
		}
		if val, ok := cutPrefixTrim(line, "Loaded Configuration File:"); ok {
			readingAdditional = false
			facts.LoadedIniFile = val
			continue
		}
		if val, ok := cutPrefixTrim(line, "Scan for additional .ini files in:"); ok {
			readingAdditional = false
			facts.ScannedIniDir = val
			continue
		}
		if val, ok := cutPrefixTrim(line, "Additional .ini files parsed:"); ok {
			readingAdditional = true
			additional = appendAdditionalINIs(additional, val)
			continue
		}
		if readingAdditional {
			additional = appendAdditionalINIs(additional, line)
		}
	}
	sort.Strings(additional)
	facts.AdditionalInis = additional
}

func cutPrefixTrim(s, prefix string) (string, bool) {
	if !strings.HasPrefix(s, prefix) {
		return "", false
	}
	return strings.TrimSpace(strings.TrimPrefix(s, prefix)), true
}

func appendAdditionalINIs(dst []string, raw string) []string {
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" || p == "(none)" {
			continue
		}
		dst = append(dst, p)
	}
	return dst
}

// detectBinaryArch reads only the 20-byte ELF header (when present on disk) to report executable architecture.
func detectBinaryArch(binPath string) string {
	f, err := os.Open(binPath)
	if err != nil {
		return "Unknown"
	}
	defer f.Close()

	var hdr [20]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return "Unknown"
	}
	// ELF magic: 0x7f 'E' 'L' 'F'
	if hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		var machine uint16
		if hdr[5] == 2 {
			machine = binary.BigEndian.Uint16(hdr[18:20])
		} else {
			machine = binary.LittleEndian.Uint16(hdr[18:20])
		}
		switch machine {
		case 0x3e:
			return "x86_64"
		case 0xb7:
			return "arm64"
		case 0x03:
			return "x86"
		case 0x28:
			return "arm"
		}
	}
	return "Unknown"
}
