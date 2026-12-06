import type {
  AIDirectiveBundle,
  AIDirectiveProfile,
  AntiNullingAuditRequest,
  AntiNullingAuditResult,
  BillingStatusResponse,
  CodeQualityLabel,
  ComponentInstallResult,
  ConsentPreferences,
  EnvironmentBootstrapPlanResponse,
  EnvironmentBootstrapRequest,
  EnvironmentBootstrapResultResponse,
  EnvironmentComponentStatus,
  EnvironmentPlanItem,
  EnvironmentStatusResponse,
  InspectionReport,
  JobRecord,
  ManagedVerifyResponse,
  LaravelExtensionCheckDTO,
  LaravelGateStepDTO,
  LaravelGenerateRequest,
  LaravelGenerateResponse,
  LaravelHTTPProbeDTO,
  LaravelLayerSummaryDTO,
  LaravelPlanResponse,
  LaravelPlannedFileDTO,
  LaravelSecurityAuditRequest,
  LaravelSecurityAuditResponse,
  LaravelSecurityFindingDTO,
  LiveLaravelDemoRequest,
  LiveLaravelDemoResponse,
  LivePHPValidationRequest,
  LivePHPValidationResult,
  PHPRuntimeResponse,
  PluginsAndSkillsResponse,
  PrivacyPolicyResponse,
  ProjectRecord,
  ProtectionExecuteRequest,
  ProtectionExecuteResult,
  ProtectionFilePlanDTO,
  ProtectionPlanRequest,
  ProtectionPlanResult,
  ScanProfile,
  TamperTestResultDTO,
  VendorPreflightResponse,
  WorkspaceWarning
} from './types';

export const HONEST_LIMITS_NOTICE =
  'Static AI directives (robots.txt, /.well-known/ai.txt, ai.json, tdmrep.json, HTTP headers, IDE ignore packs) govern compliant AI crawlers, platforms, and coding agents. Technical integrity checks (Ed25519 manifests, SHA-256 verification) and licensed vendor encoders raise attack cost and detect tampering, but cannot physically stop a non-compliant actor or privileged host administrator with full control over execution hardware.';

export const SEALED_ENVELOPE_HONESTY_NOTICE =
  'WALLPHP-ENV-V1 uses NIST AES-256-GCM authenticated encryption (confidentiality at rest) and RFC 8032 Ed25519 signatures with canonical path/product AAD binding (anti-tamper and anti-nulling verification), enabling live PHP 8.3 execution testing. It does NOT provide native in-RAM Zend bytecode compilation bypassing PHP userland hooks; native Zend bytecode compilation requires an official customer-licensed PHPcube or ionCube Encoder 15 installation and exact ABI-matching runtime loader. Technical protection raises attack cost and detects tampering, but cannot stop a privileged host administrator controlling the OS, PHP runtime, or memory from inspecting execution. WALLPHP never promises 100% security or 100% compatibility.';

export const NAMED_AI_CRAWLERS = [
  'GPTBot',
  'OAI-SearchBot',
  'ChatGPT-User',
  'ClaudeBot',
  'Claude-Web',
  'anthropic-ai',
  'Google-Extended',
  'CCBot',
  'Bytespider',
  'PerplexityBot',
  'Applebot-Extended',
  'Meta-ExternalAgent',
  'Amazonbot',
  'Diffbot',
  'cohere-ai'
] as const;

export const DEFAULT_SCAN_PROFILE: ScanProfile = {
  maxFiles: 25000,
  maxFileBytes: 10 * 1024 * 1024,
  maxTotalBytes: 512 * 1024 * 1024,
  maxDepth: 32,
  timeoutSeconds: 60,
  followSymlinks: false,
  excludeDirs: ['.git', 'vendor', 'node_modules', 'storage/framework/cache', 'storage/logs']
};

export function createInitialProjects(): ProjectRecord[] {
  return [
    {
      id: 'proj-laravel-billing',
      name: 'acme-laravel-commerce',
      rootPath: '/home/developer/projects/acme-laravel-commerce',
      stack: 'Laravel',
      phpConstraint: '^8.3',
      composerLockPresent: true,
      readOnlyLocked: true,
      lastScanAt: '2026-12-05T05:10:14Z',
      lastScanDigest: '9f4c2a18e7b0d314',
      lastScanStatus: 'succeeded',
      fileCount: 418,
      totalBytes: 3_421_840
    },
    {
      id: 'proj-php-sdk',
      name: 'enterprise-licensing-sdk',
      rootPath: '/home/developer/projects/enterprise-licensing-sdk',
      stack: 'PHP',
      phpConstraint: '>=8.2 <8.5',
      composerLockPresent: true,
      readOnlyLocked: true,
      lastScanAt: '2026-12-04T22:45:00Z',
      lastScanDigest: '4b7e91c0a3d5f802',
      lastScanStatus: 'succeeded',
      fileCount: 94,
      totalBytes: 618_290
    },
    {
      id: 'proj-go-agent',
      name: 'release-signing-worker',
      rootPath: '/home/developer/projects/release-signing-worker',
      stack: 'Go',
      phpConstraint: 'N/A',
      composerLockPresent: false,
      readOnlyLocked: true,
      lastScanAt: null,
      lastScanDigest: null,
      lastScanStatus: 'Unknown',
      fileCount: 52,
      totalBytes: 404_120
    }
  ];
}

export function createSampleReport(project: ProjectRecord, outputDir: string, generatedAt: string): InspectionReport {
  const reportId = `rpt-${project.id.slice(-6)}-${generatedAt.replace(/\D/g, '').slice(0, 12)}`;
  const reportSha256 = '9f4c2a18e7b0d314c15288a90e6412bb71d8a3f904e5a21d0c88412f6a9e33b7';
  const sourceTreeSha256 = '3e81bc44d019f7a61280c5b9e442f0186a7b3d29c4e15f80a2d9c6b411e0a5d2';
  const excludedPaths = ['.git/', 'vendor/', 'node_modules/', 'storage/logs/', '.env'];
  const warnings = [
    'Web/FPM SAPI: Unknown / not inspected from desktop CLI; confirm target server PHP API before encoding.',
    '1 symbolic link skipped (storage/app/public -> read-only symlink refusal policy active).'
  ];
  const actionPlan = [
    {
      relPath: 'app/Domain/Billing/EntitlementEngine.php',
      category: 'protected-candidate' as const,
      sizeBytes: 18420,
      sha256Prefix: '7c2e91f0a4b1',
      note: 'Proprietary business logic candidate for licensed encoder stage'
    },
    {
      relPath: 'app/Services/LicenseGuardService.php',
      category: 'protected-candidate' as const,
      sizeBytes: 12890,
      sha256Prefix: '3a81d4c90e22',
      note: 'Protected candidate; include in signed Ed25519 manifest'
    },
    {
      relPath: 'public/index.php',
      category: 'intentionally-readable' as const,
      sizeBytes: 1712,
      sha256Prefix: 'b510fe22c91a',
      note: 'Framework entrypoint kept readable by Laravel-safe exclusion profile'
    },
    {
      relPath: 'config/app.php',
      category: 'intentionally-readable' as const,
      sizeBytes: 6140,
      sha256Prefix: '88d21a4b7c0e',
      note: 'Deployment configuration kept readable for environment overrides'
    },
    {
      relPath: 'database/migrations/2026_01_01_000000_create_orders_table.php',
      category: 'intentionally-readable' as const,
      sizeBytes: 2430,
      sha256Prefix: '1f904c2a8b7d',
      note: 'Migrations kept readable for Artisan compatibility'
    },
    {
      relPath: 'storage/app/public',
      category: 'warning' as const,
      sizeBytes: 0,
      sha256Prefix: 'skipped-symlink',
      note: 'Symlink not followed (security invariant: follow_symlinks=false)'
    }
  ];

  const jsonObj = {
    report_id: reportId,
    project: project.name,
    source_root: project.rootPath,
    output_dir: outputDir,
    generated_at: generatedAt,
    mode: 'dry-run-read-only',
    source_mutated: false,
    follow_symlinks: false,
    files_scanned: project.fileCount || 128,
    total_bytes: project.totalBytes || 1_048_576,
    excluded_paths: excludedPaths,
    source_tree_sha256: sourceTreeSha256,
    report_sha256: reportSha256,
    warnings,
    web_sapi_status: 'Unknown'
  };

  const markdownPreview = [
    `# WALLPHP Dry-Run Inspection Report (${reportId})`,
    '',
    `- **Project:** \`${project.name}\``,
    `- **Source Root (Read-Only):** \`${project.rootPath}\``,
    `- **Isolated Output Directory:** \`${outputDir}\``,
    `- **Generated At (UTC):** \`${generatedAt}\``,
    `- **Source Mutated:** \`false\``,
    `- **Symlink Traversal:** \`Disabled (Locked ON)\``,
    `- **Report SHA-256:** \`${reportSha256}\``,
    '',
    '## Summary Counts',
    `- Files Scanned: ${jsonObj.files_scanned}`,
    `- Excluded Directories/Paths: ${excludedPaths.length} (${excludedPaths.join(', ')})`,
    `- Warnings: ${warnings.length}`,
    '',
    '## Compatibility & Runtime Note',
    '- PHP CLI facts do not prove Web/FPM SAPI parity (`Web/FPM SAPI: Unknown / not inspected`).'
  ].join('\n');

  return {
    reportId,
    projectId: project.id,
    projectName: project.name,
    generatedAt,
    outputDir,
    reportSha256,
    sourceTreeSha256,
    digestVerified: true,
    filesScanned: jsonObj.files_scanned,
    totalBytes: jsonObj.total_bytes,
    excludedCount: excludedPaths.length,
    excludedPaths,
    warnings,
    actionPlan,
    jsonPreview: JSON.stringify(jsonObj, null, 2),
    markdownPreview
  };
}

export function createInitialJobs(projects: ProjectRecord[]): JobRecord[] {
  const first = projects[0];
  const report = createSampleReport(first, '/home/developer/.wallphp/reports/acme-laravel-commerce', '2026-12-05T05:10:14Z');
  return [
    {
      id: 'job-20261205-001',
      projectId: first.id,
      projectName: first.name,
      kind: 'inspection-dry-run',
      state: 'succeeded',
      startedAt: '2026-12-05T05:10:06Z',
      finishedAt: '2026-12-05T05:10:14Z',
      elapsedSeconds: 8,
      filesProcessed: first.fileCount,
      cancellable: false,
      events: [
        { timestamp: '2026-12-05T05:10:06Z', stage: 'queued', message: 'Job persisted to local SQLite queue' },
        { timestamp: '2026-12-05T05:10:07Z', stage: 'preflight', message: 'Verified output directory is outside source root; symlink refusal active' },
        { timestamp: '2026-12-05T05:10:08Z', stage: 'running', message: 'Scanning 418 files with bounded resource limits (25,000 max files)' },
        { timestamp: '2026-12-05T05:10:14Z', stage: 'succeeded', message: 'Atomic JSON & Markdown reports written and SHA-256 verified' }
      ],
      report
    }
  ];
}

export function createInitialWarnings(): WorkspaceWarning[] {
  return [
    {
      id: 'warn-web-sapi-unknown',
      severity: 'warning',
      title: 'Web/FPM SAPI: Unknown / not inspected',
      detail:
        'Local PHP CLI (8.3.6 NTS) was inspected, but CLI facts never prove PHP-FPM or Apache module ABI parity. Inspect the target web runtime before deploying encoded artifacts.',
      actionLabel: 'Open Runtime & Engines',
      targetView: 'runtime'
    },
    {
      id: 'info-wallphp-native-engine',
      severity: 'info',
      title: '100% First-Party WhalePHP v2.0.0 Native Engine (WPHP04 Armored Bytecode & Licensing)',
      detail:
        'WhalePHP encrypts and loads PHP natively with its own Rust WPHP04 encoder and hardened runtime-only C Zend extension (whalephp, 1 exported ELF symbol) with WPHPBC04 String-Literal Vault, .whalelic licensing, and Signed CRL revocation — zero third-party licenses required.',
      actionLabel: 'Open Protection Studio',
      targetView: 'protection'
    }
  ];
}

export function createInitialPHPRuntime(binaryPath = '/usr/bin/php'): PHPRuntimeResponse {
  return {
    cli: {
      executablePath: binaryPath,
      phpVersion: '8.3.6',
      phpMinor: '8.3',
      zendModuleApiNo: '20230831',
      architecture: 'x86_64',
      threadSafety: 'NTS',
      buildMode: 'Release',
      osAndLibc: 'Linux x86_64 (Ubuntu 24.04 / glibc 2.39)',
      loadedIni: '/etc/php/8.3/cli/php.ini',
      scanIniDirs: '/etc/php/8.3/cli/conf.d',
      extensionDir: '/usr/lib/php/20230831',
      loadedModules: ['Core', 'ctype', 'curl', 'dom', 'fileinfo', 'hash', 'json', 'mbstring', 'openssl', 'PDO', 'pdo_sqlite', 'sodium', 'Zend OPcache'],
      inspectedAt: '2026-12-05T05:12:00Z',
      status: 'Verified'
    },
    webSapi: {
      status: 'Unknown',
      sapi: 'Web / PHP-FPM / Apache',
      note: 'Web/FPM SAPI: Unknown / not inspected. Desktop CLI probes inspect only the local CLI binary and must NEVER be assumed to match remote or local PHP-FPM / Apache SAPI, ini paths, or loaded Zend extensions.',
      inspectedAt: null
    }
  };
}

export function createInitialVendorPreflight(): VendorPreflightResponse {
  return {
    honestyNotice:
      'Executable detection never proves target runtime compatibility, and Ubuntu verification never proves Windows support. Capabilities remain Vendor-stated until an automated WALLPHP test passes on the exact target OS, architecture, PHP minor, ZEND_MODULE_API_NO, NTS/ZTS, debug mode, and libc/VC runtime.',
    vendors: [
      {
        id: 'phpcube',
        name: 'PHPcube V2',
        versionLabel: 'Format PHPCUBE\\x02 (AES-256 + HMAC-SHA256 + Ed25519)',
        installStatus: 'Not Detected',
        licensePrerequisiteState: 'No licensed PHPcube CLI path configured (keys are never displayed or committed)',
        overallStatus: 'Blocked',
        architectureNotes:
          'Native C extension (phpcube.so) executing Zend opcodes in RAM with zero temporary disk writes, TracerPid/ptrace checks, and explicit_bzero. Official licensed interface only.',
        capabilities: [
          {
            target: 'Linux x86_64 · PHP 8.3–8.5 NTS (glibc)',
            capability: 'Native phpcube.so loader & encoder CLI',
            status: 'Vendor-stated',
            notes: 'Documented by vendor; requires exact target verification record before claiming Verified.'
          },
          {
            target: 'Windows x64 · PHP 8.3–8.4 (VS16/VS17)',
            capability: 'Native Windows PHPcube loader DLL',
            status: 'Unknown',
            notes: 'Not verified by WALLPHP on Windows targets; do not assume Linux .so parity.'
          },
          {
            target: 'Linux .so packaged for Windows PHP host',
            capability: 'Cross-ABI loader substitution',
            status: 'Unsupported',
            notes: 'Explicitly refused; Zend native modules must match exact OS, ABI, and libc/VC runtime.'
          }
        ]
      },
      {
        id: 'ioncube',
        name: 'ionCube Encoder 15',
        versionLabel: 'Encoder 15 · Compiled Bytecode, Dynamic & External Keys',
        installStatus: 'Not Detected',
        licensePrerequisiteState: 'No licensed ionCube Encoder CLI configured (commercial vendor license required separately)',
        overallStatus: 'Blocked',
        architectureNotes:
          'Invoked strictly as an allowlisted external CLI via argument arrays with bounded output, timeout, and isolated build workspaces.',
        capabilities: [
          {
            target: 'PHP <= 8.4 syntax / PHP <= 8.5 Loader runtime',
            capability: 'Official ionCube Encoder 15 bytecode compilation',
            status: 'Vendor-stated',
            notes: 'Vendor-documented support range; requires reproducible target test record to promote to Verified.'
          },
          {
            target: 'Dynamic Keys & External Keys protection',
            capability: 'Keyed runtime decryption workflows',
            status: 'Vendor-stated',
            notes: 'Configured via official CLI options; WALLPHP never bypasses vendor license checks.'
          },
          {
            target: 'Shared hosting without ionCube Loader enabled',
            capability: 'Runtime execution without Zend extension',
            status: 'Blocked',
            notes: 'Target host must expose matching ionCube Loader for exact PHP minor & NTS/ZTS.'
          }
        ]
      }
    ],
    hostingChecks: [
      {
        platform: 'cPanel / WHM (MultiPHP)',
        check: 'Per-domain PHP minor, SAPI (FPM/LSAPI), and Zend loader presence',
        status: 'Unknown',
        remediation: 'Verify exact domain PHP version and phpinfo() SAPI from hosting panel before building.'
      },
      {
        platform: 'Hostinger Shared Hosting',
        check: 'Custom native Zend extension (.so) installation policy',
        status: 'Blocked',
        remediation: 'Shared plans disallow arbitrary custom .so extensions; confirm pre-installed loader or use VPS/dedicated target.'
      }
    ]
  };
}

export function generateAIDirectiveBundle(profile: AIDirectiveProfile): AIDirectiveBundle {
  const domain = profile.domain.trim() || 'example.com';
  const contact = profile.contactEmail.trim() || `security@${domain}`;
  const policyUrl = profile.policyUrl.trim() || `https://${domain}/policies/ai-protection`;
  const effectiveDate = '2026-12-05';
  const files: AIDirectiveBundle['files'] = [];

  if (profile.includeRobotsTxt) {
    const crawlerBlocks = NAMED_AI_CRAWLERS.map((bot) => `User-agent: ${bot}\nDisallow: /`).join('\n\n');
    const content = [
      '# WALLPHP Static AI Opt-Out Policy — robots.txt',
      '# Compliance directive for compliant crawlers; NOT a physical access control.',
      '',
      '# Unified IETF AIPREF AI-Training Opt-Out Signal (Oct 30, 2026)',
      '# Spec: draft-kelley-aipref-training-preference-signal',
      'User-agent: __usage_ai-training',
      'Disallow: /',
      '',
      '# Explicit Disallow Rules for 15 Named AI Crawlers & Assistants',
      crawlerBlocks,
      '',
      '# Sensitive Deployment Paths',
      'User-agent: *',
      'Disallow: /api/',
      'Disallow: /dist/',
      'Disallow: /licenses/',
      'Disallow: /manifests/',
      'Disallow: /protected/'
    ].join('\n');

    files.push({
      id: 'robots',
      filename: 'robots.txt',
      standard: 'IETF __usage_ai-training + 15 crawlers',
      sha256Prefix: 'e14b90c2a7d1',
      content
    });
  }

  if (profile.includeWellKnown) {
    const aiTxt = [
      '# WALLPHP Static AI Opt-Out Declaration — /.well-known/ai.txt',
      '# Spec: draft-car-ai-txt-wellknown-00',
      `Spec-Version: 1.0`,
      `Effective-Date: ${effectiveDate}`,
      `Contact: mailto:${contact}`,
      `Policy-URL: ${policyUrl}`,
      '',
      'Agent: *',
      'Training: deny',
      'Scraping: deny',
      'Indexing: deny',
      'Caching: deny'
    ].join('\n');

    const aiJson = JSON.stringify(
      {
        spec_version: '1.0',
        standard: 'draft-car-ai-txt-wellknown-00',
        effective_date: effectiveDate,
        contact: `mailto:${contact}`,
        policy_url: policyUrl,
        default_policy: {
          agent: '*',
          training: 'deny',
          scraping: 'deny',
          indexing: 'deny',
          caching: 'deny'
        },
        aipref: {
          vocab_draft: 'draft-ietf-aipref-vocab-08',
          attach_draft: 'draft-ietf-aipref-attach-05',
          robots_token: '__usage_ai-training',
          http_headers: {
            'Content-Usage': 'train-ai=n, ai-use=n',
            'X-Robots-Tag': 'noai, noimageai, noindex'
          }
        },
        tdm_reservation: {
          protocol: 'W3C TDM Reservation Protocol',
          legal_basis: 'EU Directive 2019/790 Art. 4(3)',
          'tdm-reservation': 1,
          well_known_path: '/.well-known/tdmrep.json'
        },
        compliance_notice: HONEST_LIMITS_NOTICE
      },
      null,
      2
    );

    const tdmrepJson = JSON.stringify(
      [
        { location: '/api/*', 'tdm-reservation': 1, 'tdm-policy': policyUrl },
        { location: '/dist/*', 'tdm-reservation': 1, 'tdm-policy': policyUrl },
        { location: '/manifests/*', 'tdm-reservation': 1, 'tdm-policy': policyUrl },
        { location: '/protected/*', 'tdm-reservation': 1, 'tdm-policy': policyUrl },
        { location: '/*', 'tdm-reservation': 1, 'tdm-policy': policyUrl }
      ],
      null,
      2
    );

    files.push(
      {
        id: 'ai-txt',
        filename: '/.well-known/ai.txt',
        standard: 'draft-car-ai-txt-wellknown-00',
        sha256Prefix: '5c81fa20e4b9',
        content: aiTxt
      },
      {
        id: 'ai-json',
        filename: '/.well-known/ai.json',
        standard: 'draft-car-ai-txt-wellknown-00 (JSON)',
        sha256Prefix: '8a30de41b2c7',
        content: aiJson
      },
      {
        id: 'tdmrep-json',
        filename: '/.well-known/tdmrep.json',
        standard: 'W3C TDMRep · EU 2019/790 Art. 4(3)',
        sha256Prefix: '19d7ce80f3a4',
        content: tdmrepJson
      }
    );
  }

  if (profile.includeHttpHeaders) {
    const headersSnippet = [
      '# Nginx / Reverse Proxy HTTP Headers',
      'add_header Content-Usage "train-ai=n, ai-use=n" always;',
      'add_header X-Robots-Tag "noai, noimageai, noindex" always;',
      'add_header tdm-reservation "1" always;',
      '',
      '# Apache (.htaccess / VirtualHost)',
      'Header always set Content-Usage "train-ai=n, ai-use=n"',
      'Header always set X-Robots-Tag "noai, noimageai, noindex"',
      'Header always set tdm-reservation "1"',
      '',
      '# PHP / Laravel Middleware',
      "$response->headers->set('Content-Usage', 'train-ai=n, ai-use=n');",
      "$response->headers->set('X-Robots-Tag', 'noai, noimageai, noindex');",
      "$response->headers->set('tdm-reservation', '1');"
    ].join('\n');

    files.push({
      id: 'http-headers',
      filename: 'http-headers.conf',
      standard: 'IETF draft-ietf-aipref-vocab-08 / attach-05',
      sha256Prefix: '6b420fe1d8a3',
      content: headersSnippet
    });
  }

  if (profile.includeIdeIgnores) {
    const customDirs = profile.protectedDirs.length
      ? profile.protectedDirs
      : ['app/Domain/', 'app/Services/Licensing/', 'protected/', 'manifests/', 'licenses/'];
    const ignoreContent = [
      '# WALLPHP IDE & Coding-Agent Ignore Pack',
      '# Export targets: .aiignore, .cursorignore, .claudeignore, .copilotignore, .geminiignore, .codeiumignore',
      '# Static compliance policy only — combine with OS permissions and signed manifests.',
      '',
      '# Protected build outputs & vendor artifacts',
      'dist/',
      'build/',
      'protected/',
      '*.wallphp',
      '*.phpcube',
      '*.encoded.php',
      '*.so',
      '*.dll',
      '',
      '# Signed manifests & license payloads',
      'manifest.json',
      'manifest.sig',
      '*.walllic',
      '*.lic',
      '*.pem',
      '*.key',
      '.env',
      '.env.*',
      '!.env.example',
      '',
      '# Proprietary application paths',
      ...customDirs
    ].join('\n');

    files.push({
      id: 'ide-ignore',
      filename: '.aiignore / .cursorignore / .claudeignore / .geminiignore',
      standard: 'IDE & Coding-Agent Ignore Pack (6 files)',
      sha256Prefix: '4f18ac93d0e6',
      content: ignoreContent
    });
  }

  return {
    generatedAt: new Date().toISOString(),
    outputDir: profile.outputDir.trim() || '/home/developer/.wallphp/policies/out',
    honestLimitsNotice: HONEST_LIMITS_NOTICE,
    egressGuardActive: true,
    crawlerCount: NAMED_AI_CRAWLERS.length,
    files
  };
}

export function createAntiNullingAudit(req: AntiNullingAuditRequest): AntiNullingAuditResult {
  const targetPath = req.targetPath.trim() || '/home/developer/.wallphp/builds/acme-laravel-commerce';
  if (req.simulateTamper) {
    return {
      auditedAt: new Date().toISOString(),
      targetPath,
      verdict: 'TAMPERED / UNSIGNED — BLOCKED',
      signatureStatus: 'Blocked',
      keyId: 'ed25519-2026-01',
      filesVerified: 416,
      manifestSha256: 'e01a774b92c08814d3f2a5b6091e4c77f801a2d9c6e4b3120f889a4c71d2e509',
      egressGuardStatus: 'Disabled (Local-First Zero-AI-Egress Active)',
      honestLimitsNotice: HONEST_LIMITS_NOTICE,
      findings: [
        {
          ruleId: 'AN-001',
          severity: 'error',
          relPath: 'app/Services/LicenseGuardService.php',
          title: 'Embedded NUL byte (\\x00) payload detected',
          detail: 'Static scanner found raw NUL byte injection inside PHP source file; release artifact blocked.'
        },
        {
          ruleId: 'AN-003',
          severity: 'error',
          relPath: 'app/Domain/Billing/EntitlementEngine.php',
          title: 'Suspicious license-bypass marker ("return true; // bypass license")',
          detail: 'File SHA-256 diverges from Ed25519 signed manifest.json (manifest.sig verification failed closed).'
        },
        {
          ruleId: 'AN-002',
          severity: 'warning',
          relPath: 'bootstrap/cache/injected_stub.php',
          title: 'Unexpected file with eval(base64_decode(...)) chain not in signed manifest',
          detail: 'Extra file absent from manifest.json triggers fail-closed tamper block.'
        }
      ]
    };
  }

  return {
    auditedAt: new Date().toISOString(),
    targetPath,
    verdict: 'PASS',
    signatureStatus: req.verifyManifestSignature ? 'Verified' : 'Unknown',
    keyId: 'ed25519-2026-01',
    filesVerified: 418,
    manifestSha256: 'c27f81d9a40e3b56129f88e4a7b2c0195d3e6f4a80b1c2d3e4f5061728394a5b',
    egressGuardStatus: 'Disabled (Local-First Zero-AI-Egress Active)',
    honestLimitsNotice: HONEST_LIMITS_NOTICE,
    findings: [
      {
        ruleId: 'AN-005',
        severity: 'warning',
        relPath: 'public/.well-known/tdmrep.json',
        title: 'Optional W3C TDMRep declaration not yet deployed to public root',
        detail: 'Generate and review the AI Policy Pack before publishing web-facing artifacts.'
      }
    ]
  };
}

export function createInitialPluginsAndSkills(): PluginsAndSkillsResponse {
  return {
    plugins: [
      {
        id: 'core.scanner.readonly',
        name: 'Safe Scanner & Path Confinement',
        version: '0.1.0',
        kind: 'built-in-plugin',
        description: 'Bounded read-only filesystem traversal with symlink refusal, depth/byte caps, and SHA-256 inventory.',
        trustLevel: 'Built-in',
        sha256Prefix: 'a19f44c0e821',
        keyId: 'wallphp-builtin',
        capabilities: ['fs:read', 'report:export'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'core.runtime.php-inspector',
        name: 'PHP Runtime ABI & SAPI Inspector',
        version: '0.1.0',
        kind: 'built-in-plugin',
        description: 'Allowlisted PHP CLI inspection via argument arrays; enforces strict CLI vs Web/FPM separation.',
        trustLevel: 'Built-in',
        sha256Prefix: 'b82c19d704a3',
        keyId: 'wallphp-builtin',
        capabilities: ['php:inspect'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'core.security.ai-policy-guard',
        name: 'AI Policy & Anti-Nulling Guard',
        version: '0.1.0',
        kind: 'built-in-plugin',
        description: 'Static AI opt-out directive generator, fail-closed Ed25519 manifest verifier, and AN-001..AN-005 scanner.',
        trustLevel: 'Built-in',
        sha256Prefix: 'd40e71b29f55',
        keyId: 'wallphp-builtin',
        capabilities: ['policy:ai', 'crypto:verify', 'fs:read'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'core.billing.mor-adapters',
        name: 'Payment MoR Adapter Registry',
        version: '0.1.0',
        kind: 'built-in-plugin',
        description: 'Provider-agnostic MoR billing handoff (Paddle Billing, Polar.sh, Stripe) with PCI SAQ-A separation.',
        trustLevel: 'Built-in',
        sha256Prefix: '9e53b8a10c64',
        keyId: 'wallphp-builtin',
        capabilities: ['payment:webhook', 'crypto:verify'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'core.vendor.preflight-contracts',
        name: 'PHPcube & ionCube Preflight Contracts',
        version: '0.1.0',
        kind: 'built-in-plugin',
        description: 'Read-only detection and honest Vendor-stated capability matrices for official licensed encoders.',
        trustLevel: 'Built-in',
        sha256Prefix: '7c10a4e82d39',
        keyId: 'wallphp-builtin',
        capabilities: ['vendor:preflight', 'php:inspect'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'core.privacy.compliance-pack',
        name: 'Privacy & Redaction Compliance Pack',
        version: '0.1.0',
        kind: 'built-in-plugin',
        description: 'GDPR/CCPA policy metadata, local-first consent validation, and secret redaction for diagnostics.',
        trustLevel: 'Built-in',
        sha256Prefix: '3f67c2d910ab',
        keyId: 'wallphp-builtin',
        capabilities: ['report:export'],
        enabled: true,
        canToggle: true
      }
    ],
    skillPacks: [
      {
        id: 'skill.laravel-architecture',
        name: 'Laravel Architecture & Safe Exclusions',
        version: '1.0.0',
        kind: 'signed-skill-pack',
        description: 'Declarative Laravel-safe exclusion rules keeping public/index.php, config/, migrations/, and vendor/ readable.',
        trustLevel: 'Ed25519 Verified',
        sha256Prefix: '44d9e1a0c7b2',
        keyId: 'ed25519-2026-01',
        capabilities: ['fs:read', 'report:export'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'skill.ai-policy-hardening',
        name: 'AI Policy Hardening Pack',
        version: '1.0.0',
        kind: 'signed-skill-pack',
        description: 'Multi-standard static opt-out bundle for AIPREF, ai.txt, TDMRep, HTTP headers, and 6 IDE ignore templates.',
        trustLevel: 'Ed25519 Verified',
        sha256Prefix: '61e8b3f4a209',
        keyId: 'ed25519-2026-01',
        capabilities: ['policy:ai'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'skill.payment-mor-integration',
        name: 'MoR Billing & Webhook Verification Pack',
        version: '1.0.0',
        kind: 'signed-skill-pack',
        description: 'Verification checklists for Paddle Billing, Polar.sh, Stripe webhooks and Lemon Squeezy migration guardrails.',
        trustLevel: 'Ed25519 Verified',
        sha256Prefix: '82a5c9d17e34',
        keyId: 'ed25519-2026-01',
        capabilities: ['payment:webhook', 'crypto:verify'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'skill.php-runtime-validation',
        name: 'PHP Runtime ABI Validation Pack',
        version: '1.0.0',
        kind: 'signed-skill-pack',
        description: 'Strict PHP minor, ZEND_MODULE_API_NO, NTS/ZTS, glibc/VC runtime, and hosting preflight rules.',
        trustLevel: 'Ed25519 Verified',
        sha256Prefix: '59b0f7c31d88',
        keyId: 'ed25519-2026-01',
        capabilities: ['php:inspect', 'vendor:preflight'],
        enabled: true,
        canToggle: true
      },
      {
        id: 'thirdparty.unverified.sample',
        name: 'Community Unsigned Pack (Blocked Example)',
        version: '0.2.0',
        kind: 'signed-skill-pack',
        description: 'Missing valid Ed25519 signature — fail-closed policy prohibits activation until signed by a trusted key.',
        trustLevel: 'Unverified — Blocked',
        sha256Prefix: '0000unsigned',
        keyId: 'untrusted',
        capabilities: ['fs:read'],
        enabled: false,
        canToggle: false
      }
    ],
    agentSkills: [
      {
        name: 'wallphp-architecture',
        path: '.agents/skills/wallphp-architecture/SKILL.md',
        description: 'Enforces Go + Wails + Svelte modular monolith boundaries, ADR rules, and SQLite/MySQL separation.',
        lineCount: 56,
        frontmatterValid: true
      },
      {
        name: 'wallphp-security-audit',
        path: '.agents/skills/wallphp-security-audit/SKILL.md',
        description: 'Verifies archive guards, zero shell interpolation, secret redaction, AI policy honesty, and fail-closed signatures.',
        lineCount: 58,
        frontmatterValid: true
      },
      {
        name: 'wallphp-php-compat',
        path: '.agents/skills/wallphp-php-compat/SKILL.md',
        description: 'Audits PHP ABI axes, CLI vs Web/FPM SAPI separation, and Vendor-stated vs Verified evidence gates.',
        lineCount: 54,
        frontmatterValid: true
      },
      {
        name: 'wallphp-billing-licensing',
        path: '.agents/skills/wallphp-billing-licensing/SKILL.md',
        description: 'Validates PCI SAQ-A MoR boundaries, Ed25519 public-key verification, and idempotent webhook handlers.',
        lineCount: 59,
        frontmatterValid: true
      },
      {
        name: 'wallphp-release-gate',
        path: '.agents/skills/wallphp-release-gate/SKILL.md',
        description: 'Executes Go/frontend static checks, race tests, fuzz tests, and honest release verification reporting.',
        lineCount: 52,
        frontmatterValid: true
      }
    ],
    wasmTierStatus: 'Planned',
    wasmTierNote:
      'Tier-2 WebAssembly Plugin Sandbox (pure-Go wazero runtime, zero-CGO memory isolation, capability-mediated host functions) is scoped for Phase 3+ behind an approved ADR. Go native .so plugins are permanently rejected.'
  };
}

export function createInitialBillingStatus(): BillingStatusResponse {
  return {
    licenseStatus: 'Active',
    tier: 'pro',
    evaluationMode: false,
    licenseId: 'lic_wallphp_2026_pro_001',
    planTier: 'WhalePHP Pro Workstation (v2.0.0)',
    keyId: 'ed25519-2026-01',
    signatureVerified: true,
    seatsUsed: 1,
    seatsMax: 3,
    issuedAt: '2026-11-01T00:00:00Z',
    expiresAt: '2027-11-01T00:00:00Z',
    offlineGraceDaysRemaining: 14,
    deviceHashPrefix: 'sha256:9c41e8b0a372...',
    machineFingerprintPrefix: 'sha256:4f89c1a2e017...',
    ownerApiUrl: 'https://api.whalephp.example',
    lastOnlineSyncAt: '2026-12-06T12:00:00Z',
    crlSynced: true,
    crlRevokedCount: 0,
    clockWatermarkUnix: 1796572800,
    unlockedSkills: [
      'skill.laravel-architecture',
      'skill.ai-policy-hardening',
      'skill.payment-mor-integration',
      'skill.php-runtime-validation'
    ],
    activeProvider: 'paddle',
    portalUrl: 'https://customer.paddle.example/wallphp-portal',
    pciNotice:
      'Payment cards, VAT/GST/Sales Tax remittance, and invoices are handled exclusively on the Merchant of Record hosted portal (PCI-DSS SAQ-A). WALLPHP desktop binaries and Owner API never collect, touch, or store raw payment card data.',
    sunsetNotice:
      'Lemon Squeezy Notice: New sign-ups closed November 16, 2026 and the service winds down March 31, 2027. WALLPHP explicitly deprecates Lemon Squeezy and routes commercial billing exclusively through Paddle Billing (primary), Polar.sh (secondary), or Stripe (enterprise).',
    providers: [
      {
        id: 'paddle',
        name: 'Paddle Billing',
        role: 'Primary B2B & Desktop MoR',
        status: 'Verified',
        pciBoundary: 'Hosted Checkout & Portal (SAQ-A) · Paddle-Signature HMAC-SHA256',
        notes: 'Global VAT/GST/Sales Tax remittance, B2B invoicing, and automated webhook entitlement sync.'
      },
      {
        id: 'polar',
        name: 'Polar.sh',
        role: 'Secondary Developer / GitHub-Native MoR',
        status: 'Verified',
        pciBoundary: 'Hosted Checkout (SAQ-A) · Standard Webhooks v1 verification',
        notes: 'Built-in license benefit grants and developer-friendly MoR tax handling.'
      },
      {
        id: 'stripe',
        name: 'Stripe',
        role: 'Optional Enterprise Billing Adapter',
        status: 'Verified',
        pciBoundary: 'Stripe Checkout & Billing Portal (SAQ-A) · Stripe-Signature HMAC',
        notes: 'Supports Stripe Tax and enterprise procurement workflows where direct merchant control is needed.'
      },
      {
        id: 'lemon_squeezy',
        name: 'Lemon Squeezy',
        role: 'Deprecated / Excluded Provider',
        status: 'Deprecated',
        pciBoundary: 'Blocked by Registry (ErrDeprecatedProvider)',
        notes: 'Closed new sign-ups Nov 16, 2026; sunset March 31, 2027. Do not configure for new deployments.'
      }
    ]
  };
}

export function createInitialConsentPreferences(): ConsentPreferences {
  return {
    localFirstOnly: true,
    blockAIEgress: true,
    offlineMode: false,
    optionalLicenseSync: false,
    autoBootstrapOnStartup: false,
    telemetryEnabled: false,
    defaultOutputDir: '/home/developer/.wallphp/reports',
    defaultPhpBinary: '/usr/bin/php',
    maxScanFiles: 25000,
    maxScanDepth: 32
  };
}

export function createPrivacyPolicyResponse(prefs: ConsentPreferences): PrivacyPolicyResponse {
  return {
    policyVersion: '1.0',
    effectiveDate: '2026-12-05',
    summary:
      'WALLPHP operates local-first with zero automatic source upload, zero AI model training egress, zero secret telemetry, and strict PCI-DSS SAQ-A separation via hosted Merchant of Record billing portals.',
    gdprCompliance: 'GDPR Articles 6(1), 13, 15–22, 32–34 (EU/UK GDPR & Swiss FADP)',
    ccpaCompliance: '2026 California CCPA/CPRA & CPPA ADMT Regulations (Zero Sale, Zero Sharing, Zero ADMT Profiling)',
    redactionPatterns: [
      'Authorization: Bearer <redacted>',
      'PEM Private Keys (-----BEGIN PRIVATE KEY-----)',
      'Provider API / Webhook Secrets (sk_*, pk_*, whsec_*, pdl_*, polar_*)',
      'Database DSN Passwords & Raw License Keys'
    ],
    sections: [
      {
        id: 'local-first',
        heading: '1. Local-First & Zero-AI-Egress Boundary',
        citation: 'Architectural Invariant · Zero Automatic Upload',
        body: 'All application source code, local paths, file inventories, dry-run reports, signed manifests, SQLite metadata, and vendor encoder installations remain exclusively on your workstation.',
        bullets: [
          'Zero silent uploads of PHP, Laravel, Go, or Rust source code.',
          'Zero submission of project artifacts or prompts to third-party AI providers or model training pipelines.',
          'Optional Owner API connectivity is disabled unless explicitly enabled for commercial license activation.'
        ]
      },
      {
        id: 'gdpr-lawful-basis',
        heading: '2. GDPR Lawful Bases & Transparency Disclosures',
        citation: 'GDPR Art. 6(1) & Art. 13',
        body: 'When you opt into commercial licensing via the optional WALLPHP Owner API, only minimized licensing data is processed (contact email, license status, one-way hashed license key, and salted irreversible device hash).',
        bullets: [
          'Art. 6(1)(b) Contract: Issuing, activating, verifying, and managing Ed25519-signed licenses.',
          'Art. 6(1)(c) Legal Obligation: Statutory tax/billing reconciliation identifiers from our Merchant of Record (never raw card data).',
          'Art. 6(1)(f) Legitimate Interests: Minimal short-retention Owner API rate-limiting and replay-attack prevention logs.',
          'Art. 6(1)(a) Explicit Consent: Any future opt-in diagnostic export displays exact redacted fields before transmission.'
        ]
      },
      {
        id: 'gdpr-rights',
        heading: '3. Data Subject Rights & Breach Notification',
        citation: 'GDPR Art. 15–22 & Art. 32–34',
        body: 'Users in the EEA, UK, and Switzerland retain full rights of Access (Art. 15), Rectification (Art. 16), Erasure (Art. 17), Restriction (Art. 18), Notification (Art. 19), Portability (Art. 20), Objection (Art. 21), and freedom from solely automated profiling (Art. 22).',
        bullets: [
          'Verified privacy rights requests are fulfilled within 1 month (GDPR Art. 12(3)).',
          '72-hour supervisory authority breach notification commitment under GDPR Art. 33 and prompt user notice under Art. 34.',
          'Server-side/offline KMS custody for Ed25519 private signing keys (GDPR Art. 32 technical safeguards).'
        ]
      },
      {
        id: 'ccpa-2026',
        heading: '4. 2026 California CCPA / CPRA & CPPA ADMT Disclosures',
        citation: 'Cal. Civ. Code § 1798.100 et seq. (2026 CPPA Regulations)',
        body: 'WALLPHP provides mandatory California transparency confirmations covering personal information collection, Automated Decision-Making Technology (ADMT), and consumer rights.',
        bullets: [
          'Zero Sale & Zero Sharing: WALLPHP does not sell personal information and does not share it for cross-context behavioral advertising (Global Privacy Control Sec-GPC: 1 honored).',
          'Zero AI Training & Zero ADMT Profiling: WALLPHP does not train AI models on customer data and deploys zero ADMT behavioral/eligibility profiling.',
          'Full Right to Know, Delete, Correct, and Non-Discrimination (§ 1798.125), fulfilled within 45 calendar days.'
        ]
      }
    ],
    preferences: { ...prefs }
  };
}

export function createLiveTamperMatrix(): TamperTestResultDTO[] {
  return [
    {
      name: 'tamper_ciphertext_flip',
      passed: true,
      exitCode: 255,
      errorOutput: 'WALLPHP envelope integrity error: Ed25519 envelope signature verification failed',
      summary: '1-byte ciphertext flip rejected before AES-256-GCM decryption (Ed25519 signature check failed closed).'
    },
    {
      name: 'wrong_decryption_key',
      passed: true,
      exitCode: 255,
      errorOutput: 'WALLPHP envelope integrity error: AES-256-GCM decryption failed',
      summary: 'Mismatched 32-byte AES-256 runtime key rejected by AEAD GCM authentication tag verification.'
    },
    {
      name: 'missing_runtime_key',
      passed: true,
      exitCode: 255,
      errorOutput: 'WALLPHP envelope integrity error: WALLPHP_ENVELOPE_KEY environment variable is missing',
      summary: 'Unset WALLPHP_ENVELOPE_KEY fails closed with zero plaintext execution.'
    },
    {
      name: 'cross_file_aad_swap',
      passed: true,
      exitCode: 255,
      errorOutput: 'WALLPHP envelope integrity error: Envelope AAD path/product binding verification failed',
      summary: 'Valid envelope transplanted from File A into File B rejected via canonical relative-path AAD mismatch.'
    },
    {
      name: 'whole_file_copy_swap',
      passed: true,
      exitCode: 255,
      errorOutput: 'WALLPHP envelope integrity error: Envelope AAD path/product binding verification failed',
      summary: 'Whole-file copy substitution across sibling paths rejected via runtime __FILE__ path AAD check.'
    }
  ];
}

export function createProtectionPlan(req: ProtectionPlanRequest): ProtectionPlanResult {
  const sourcePath = req.sourcePath.trim() || '/home/developer/projects/acme-laravel-commerce';
  const productId = req.productId.trim() || 'wallphp-app';
  const files: ProtectionFilePlanDTO[] =
    req.inputMode === 'single_file'
      ? [
          {
            relPath: sourcePath.split(/[\\/]/).pop() || 'PricingEngine.php',
            disposition: 'protected',
            sizeBytes: 4280,
            sha256: '7c2e91f0a4b19d2038f541c6b7e90a1234567890abcdef1234567890abcdef12',
            reason: 'Single-file protection target selected for envelope or licensed CLI encoding'
          }
        ]
      : [
          {
            relPath: 'app/Domain/LicensePolicy.php',
            disposition: 'protected',
            sizeBytes: 2140,
            sha256: '3a81d4c90e227b1048f6c2e39a40182b71d5c6e4f8a2b3c4d5e6f708192a3b4c',
            reason: 'First-party proprietary PHP domain logic under app/**'
          },
          {
            relPath: 'app/Services/PricingEngine.php',
            disposition: 'protected',
            sizeBytes: 3690,
            sha256: '7c2e91f0a4b19d2038f541c6b7e90a1234567890abcdef1234567890abcdef12',
            reason: 'First-party proprietary PHP service under app/**'
          },
          {
            relPath: 'routes/web.php',
            disposition: req.protectRoutes ? 'protected' : 'intentionally_readable',
            sizeBytes: 1180,
            sha256: '91b4c2e0f7a8193d5462b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8',
            reason: req.protectRoutes
              ? 'Protected because protectRoutes policy option is enabled'
              : 'Kept readable by Laravel-safe default policy (routes/**)'
          },
          {
            relPath: 'public/index.php',
            disposition: 'intentionally_readable',
            sizeBytes: 1712,
            sha256: 'b510fe22c91a44d7e80f3c2b1a9d8e7f605142332415069788796a5b4c3d2e1f',
            reason: 'Framework HTTP/CLI entrypoint kept readable by Laravel-safe default policy'
          },
          {
            relPath: 'config/app.php',
            disposition: 'intentionally_readable',
            sizeBytes: 940,
            sha256: '88d21a4b7c0e59f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819',
            reason: 'Deployment configuration kept readable for environment overrides'
          },
          {
            relPath: 'composer.json',
            disposition: 'intentionally_readable',
            sizeBytes: 612,
            sha256: '41e9a8b7c6d5e4f302192837465564738291a0b1c2d3e4f5061728394a5b6c7d',
            reason: 'Composer package metadata kept readable'
          },
          {
            relPath: 'vendor/autoload.php',
            disposition: 'excluded',
            sizeBytes: 1520,
            sha256: '52f0b9c8d7e6f504132231405968778695a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0',
            reason: 'Third-party vendor/** directory excluded by default'
          },
          {
            relPath: 'tests/PricingTest.php',
            disposition: 'excluded',
            sizeBytes: 1890,
            sha256: '63a1c0d9e8f706152433425160798897a6b5c4d3e2f10a9b8c7d6e5f4a3b2c1d',
            reason: 'Test suite tests/** excluded from release artifact'
          }
        ];

  const protectedCount = files.filter((f) => f.disposition === 'protected').length;
  const readableCount = files.filter((f) => f.disposition === 'intentionally_readable').length;
  const excludedCount = files.filter((f) => f.disposition === 'excluded').length;

  const warnings = [
    'Web/FPM SAPI: Unknown / not inspected from desktop CLI; confirm target hosting PHP API and whalephp.so loader before deployment.'
  ];
  const isNative = req.engine === 'whalephp-native' || req.engine === 'wallphp-native';

  return {
    sourcePath,
    inputMode: req.inputMode,
    engine: req.engine,
    productId,
    sourceTreeDigestSha256: '3e81bc44d019f7a61280c5b9e442f0186a7b3d29c4e15f80a2d9c6b411e0a5d2',
    protectedCount,
    readableCount,
    excludedCount,
    files,
    warnings,
    honestyNotice: isNative ? NATIVE_ENGINE_HONESTY_NOTICE : SEALED_ENVELOPE_HONESTY_NOTICE
  };
}

export function createLivePHPValidationResult(req: LivePHPValidationRequest): LivePHPValidationResult {
  const product = req.productId.trim() || 'wallphp-live-demo';
  const payload = JSON.stringify({
    product,
    total_cents: 19800,
    tier: 'enterprise',
    verified: true
  });
  return {
    executed: true,
    skippedReason: '',
    hostOs: 'linux',
    hostArch: 'amd64',
    phpVersion: '8.3.6',
    threadSafety: 'NTS',
    webSapiStatus: 'Unknown',
    zeroPlaintextPass: true,
    cliSuccess: true,
    cliExitCode: 0,
    cliOutput: payload,
    cliDurationMs: 42,
    httpTested: req.runHttpTest,
    httpSuccess: req.runHttpTest,
    httpStatus: req.runHttpTest ? 200 : 0,
    httpOutput: req.runHttpTest ? payload : '',
    httpDurationMs: req.runHttpTest ? 54 : 0,
    tamperTests: createLiveTamperMatrix(),
    allPassed: true
  };
}

export function createProtectionExecuteResult(req: ProtectionExecuteRequest): ProtectionExecuteResult {
  const plan = createProtectionPlan({
    sourcePath: req.sourcePath,
    inputMode: req.inputMode,
    engine: req.engine,
    productId: req.productId,
    protectRoutes: req.protectRoutes
  });

  const extraFiles: ProtectionFilePlanDTO[] = [
    {
      relPath: 'wallphp_runtime_bootstrap.php',
      disposition: 'runtime_dependency',
      sizeBytes: 5840,
      sha256: 'c4e2910a8b7d6f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6',
      reason: 'Generated WALLPHP-ENV-V1 Ed25519 + AES-256-GCM runtime verifier (embeds public key only)'
    }
  ];

  if (req.attachAiDirectives) {
    extraFiles.push(
      {
        relPath: 'robots.txt',
        disposition: 'generated',
        sizeBytes: 980,
        sha256: 'e14b90c2a7d10987654321fedcba0987654321fedcba0987654321fedcba0987',
        reason: 'Static AI opt-out directive (IETF __usage_ai-training + 15 crawlers)'
      },
      {
        relPath: '.well-known/ai.txt',
        disposition: 'generated',
        sizeBytes: 312,
        sha256: '5c81fa20e4b91234567890abcdef1234567890abcdef1234567890abcdef1234',
        reason: 'Static AI opt-out declaration (draft-car-ai-txt-wellknown-00)'
      },
      {
        relPath: '.aiignore',
        disposition: 'generated',
        sizeBytes: 540,
        sha256: '4f18ac93d0e6abcdef0123456789abcdef0123456789abcdef0123456789abcd',
        reason: 'Static IDE and coding-agent ignore pack'
      }
    );
  }

  const allFiles = [...plan.files, ...extraFiles];
  const hasZip = Boolean(req.zipOutputPath.trim());
  const liveValidation = req.runLiveTest
    ? createLivePHPValidationResult({
        outputDir: req.outputDir,
        entryRelPath: req.liveEntryRelPath || 'public/index.php',
        phpBinaryPath: req.phpBinaryPath || '/usr/bin/php',
        runHttpTest: req.runHttpTest,
        productId: plan.productId
      })
    : undefined;

  return {
    engine: req.engine,
    productId: plan.productId,
    outputDir: req.outputDir.trim() || '/home/developer/.wallphp/builds/acme-protected',
    zipOutputPath: req.zipOutputPath.trim(),
    zipVerified: hasZip,
    zipSha256: hasZip ? 'a7c1f908b2e3d4c5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9' : '',
    sourceUnchanged: true,
    sourceTreeDigestSha256: plan.sourceTreeDigestSha256,
    protectedCount: plan.protectedCount,
    readableCount: plan.readableCount,
    excludedCount: plan.excludedCount,
    generatedCount: extraFiles.length,
    manifestVerified: true,
    manifestKeyId: 'wallphp-ephemeral-ed25519',
    antiNullErrorCount: 0,
    aiDirectivesAttached: req.attachAiDirectives,
    files: allFiles,
    warnings: plan.warnings,
    honestyNotice: SEALED_ENVELOPE_HONESTY_NOTICE,
    liveValidation
  };
}

export function createLiveProtectionDemoResult(): ProtectionExecuteResult {
  return createProtectionExecuteResult({
    sourcePath: '/tmp/wallphp-live-demo-src',
    outputDir: '/tmp/wallphp-live-demo-out',
    zipOutputPath: '/tmp/wallphp-live-demo.zip',
    inputMode: 'directory',
    engine: 'sealed-envelope',
    productId: 'wallphp-live-demo',
    protectRoutes: false,
    attachAiDirectives: true,
    runLiveTest: true,
    liveEntryRelPath: 'public/index.php',
    runHttpTest: true,
    phpBinaryPath: '/usr/bin/php',
    encoderBinaryPath: '',
    licenseFilePath: ''
  });
}

export const CODE_QUALITY_LADDER: ReadonlyArray<CodeQualityLabel> = [
  'Planned',
  'Scaffolded',
  'Buildable',
  'Tested',
  'Security-reviewed',
  'Deployment-validated'
];

export const HONEST_QUALITY_NOTICE =
  'Generated code is a template output, not proof of correctness or 100% production readiness. Quality labels advance only when real Composer, PHP syntax, framework boot, migration, test, security audit, and live execution gates pass on the target platform.';

export const HONEST_PROTECTION_BOUNDARY_NOTICE =
  'WALLPHP Native Bytecode Engine (WPHP02/WPHPBC02) precompiles PHP into encrypted, Ed25519-signed binary Zend AST-bytecode executed in RAM via wallphp_loader.so with zero PHP source text on disk or in RAM and zero third-party licenses. WALLPHP-ENV-V1 provides portable AES-256-GCM confidentiality-at-rest and Ed25519 tamper verification in userland PHP for restricted shared hosts; neither mechanism can stop a privileged root host administrator inspecting runtime memory.';

export const LARAVEL_13_REQUIRED_EXTENSIONS = [
  'ctype',
  'curl',
  'dom',
  'fileinfo',
  'filter',
  'hash',
  'mbstring',
  'openssl',
  'pcre',
  'pdo',
  'session',
  'tokenizer',
  'xml'
] as const;

export const LARAVEL_SECURITY_RULES_EVALUATED = [
  'LSG-001',
  'LSG-002',
  'LSG-003',
  'LSG-004',
  'LSG-005',
  'LSG-006',
  'LSG-007',
  'LSG-008',
  'LSG-009',
  'LSG-010',
  'LSG-011',
  'LSG-012',
  'AN-001',
  'AN-002',
  'AN-003',
  'AN-004',
  'AN-005',
  'AN-006'
] as const;

export function createDefaultLaravelGenerateRequest(): LaravelGenerateRequest {
  return {
    appName: 'WALLPHP Commerce Vault',
    vendorName: 'wallphp',
    packageSlug: 'commerce-vault',
    domainEntity: 'LicenseOrder',
    phpConstraint: '^8.3',
    laravelConstraint: '^13.0',
    scaffoldMode: 'blueprint',
    layerProfile: 'enterprise',
    includeApi: true,
    includeAuthPolicies: true,
    includeQueuesEvents: true,
    includeAiDirectives: true,
    includeNginxConfig: true,
    outputDir: '/home/developer/.wallphp/generated/commerce-vault',
    registerProject: true
  };
}

function toPluralSnakeCase(entity: string): string {
  const snake = entity
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
  if (snake.endsWith('s')) return snake;
  if (snake.endsWith('y') && !/[aeiou]y$/.test(snake)) {
    return `${snake.slice(0, -1)}ies`;
  }
  return `${snake}s`;
}

export function createLaravelPlan(req: LaravelGenerateRequest): LaravelPlanResponse {
  const vendor = req.vendorName.trim().toLowerCase() || 'wallphp';
  const slug = req.packageSlug.trim().toLowerCase() || 'commerce-vault';
  const entity = req.domainEntity.trim() || 'LicenseOrder';
  const table = toPluralSnakeCase(entity);
  const includeStandard = req.layerProfile === 'standard' || req.layerProfile === 'enterprise';
  const includeEnterprise = req.layerProfile === 'enterprise';

  const extensionChecks: LaravelExtensionCheckDTO[] = [
    ...LARAVEL_13_REQUIRED_EXTENSIONS.map((name) => ({
      name,
      required: true,
      category: 'laravel13',
      present: true
    })),
    { name: 'pdo_sqlite', required: false, category: 'sqlite_tests', present: true },
    { name: 'sodium', required: false, category: 'wallphp_envelope', present: true }
  ];

  const plannedFiles: LaravelPlannedFileDTO[] = [
    {
      relPath: 'composer.json',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Laravel 13 (^13.0) & PHP (^8.3) dependency manifest with PSR-4 autoloading'
    },
    {
      relPath: 'artisan',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Laravel CLI console entrypoint (kept readable for framework boot)'
    },
    {
      relPath: 'public/index.php',
      layer: 'Presentation & Entrypoint',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Sole public HTTP front controller (Laravel 13 document root)'
    },
    {
      relPath: 'bootstrap/app.php',
      layer: 'Routing & Bootstrap',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Laravel 13 slim application configuration (routing, middleware, /up health)'
    },
    {
      relPath: 'bootstrap/providers.php',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Laravel 13 service provider registry'
    },
    {
      relPath: 'config/app.php',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Application config reading env() strictly inside config/ for config:cache safety'
    },
    {
      relPath: 'config/security.php',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Security headers and AI opt-out header configuration'
    },
    {
      relPath: 'routes/web.php',
      layer: 'Routing & API',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Web routes with CSRF/session boundary'
    },
    {
      relPath: 'routes/console.php',
      layer: 'Routing & API',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Artisan console command and schedule definitions'
    },
    {
      relPath: 'resources/views/welcome.blade.php',
      layer: 'Presentation & Entrypoint',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Escaped Blade landing view (zero raw unescaped sinks)'
    },
    {
      relPath: '.env.example',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Placeholder-only environment template (never real secrets or APP_KEY)'
    },
    {
      relPath: 'DEPLOYMENT.md',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Laravel 13 deployment & WALLPHP protection runbook'
    },
    {
      relPath: '.github/workflows/laravel-ci.yml',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'CI pipeline running composer validate, php -l, artisan migrate/cache/test, and composer audit'
    }
  ];

  if (req.includeApi) {
    plannedFiles.push({
      relPath: 'routes/api.php',
      layer: 'Routing & API',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Stateless versioned JSON API routes (/api/health, /api/orders/quote, CRUD)'
    });
  }
  if (req.includeNginxConfig) {
    plannedFiles.push({
      relPath: 'deploy/nginx.conf',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Hardened Nginx vhost (public/ root, security headers, dotfile deny preserving /.well-known/)'
    });
  }

  plannedFiles.push(
    {
      relPath: 'app/Http/Middleware/SecurityHeadersMiddleware.php',
      layer: 'Middleware',
      protectionDisposition: 'protected',
      purpose: 'Enforces X-Frame-Options, nosniff, Referrer-Policy, and IETF AIPREF Content-Usage headers'
    },
    {
      relPath: 'app/Http/Controllers/Controller.php',
      layer: 'Presentation & Entrypoint',
      protectionDisposition: 'protected',
      purpose: 'Base abstract controller'
    },
    {
      relPath: 'app/Http/Controllers/Api/HealthController.php',
      layer: 'Routing & API',
      protectionDisposition: 'protected',
      purpose: 'Structured health & runtime posture endpoint'
    },
    {
      relPath: `app/Http/Controllers/Api/${entity}Controller.php`,
      layer: 'Presentation & Entrypoint',
      protectionDisposition: 'protected',
      purpose: 'REST controller delegating to validated FormRequest & protected services'
    },
    {
      relPath: `app/Http/Requests/Store${entity}Request.php`,
      layer: 'Validation & DTO',
      protectionDisposition: 'protected',
      purpose: 'Strict Laravel FormRequest validation rules'
    },
    {
      relPath: `app/Domain/${entity}PolicyEngine.php`,
      layer: 'Domain Entities & Policies',
      protectionDisposition: 'protected',
      purpose: 'Proprietary tier/seat eligibility & policy rules (AES-256-GCM+Ed25519 target)'
    },
    {
      relPath: `app/Services/${entity}PricingService.php`,
      layer: 'Application Use Cases',
      protectionDisposition: 'protected',
      purpose: 'Proprietary pricing calculation & signed quote fingerprint service (encryption target)'
    },
    {
      relPath: 'app/Providers/AppServiceProvider.php',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'protected',
      purpose: 'IoC container bindings connecting repositories and protected services'
    },
    {
      relPath: `app/Models/${entity}.php`,
      layer: 'Persistence Adapters',
      protectionDisposition: 'protected',
      purpose: 'Eloquent model with explicit $fillable allowlist and typed casts (zero $guarded=[])'
    },
    {
      relPath: `database/migrations/2026_12_05_000001_create_${table}_table.php`,
      layer: 'Persistence Adapters',
      protectionDisposition: 'intentionally_readable',
      purpose: 'Reversible SQLite/MySQL migration (kept readable for artisan migrate)'
    }
  );

  if (req.includeAuthPolicies && includeStandard) {
    plannedFiles.push({
      relPath: `app/Policies/${entity}Policy.php`,
      layer: 'Domain Services & Policies',
      protectionDisposition: 'protected',
      purpose: 'Authorization policy enforcing tenant ownership and seat caps'
    });
  }
  if (includeEnterprise) {
    plannedFiles.push(
      {
        relPath: `app/Repositories/${entity}RepositoryInterface.php`,
        layer: 'Repository Interfaces',
        protectionDisposition: 'protected',
        purpose: 'Inward repository contract decoupling domain from Eloquent'
      },
      {
        relPath: `app/Repositories/Eloquent${entity}Repository.php`,
        layer: 'Persistence Adapters',
        protectionDisposition: 'protected',
        purpose: 'Parameterized Eloquent persistence adapter implementing repository contract'
      }
    );
  }
  if (req.includeQueuesEvents && includeStandard) {
    plannedFiles.push(
      {
        relPath: `app/Events/${entity}Quoted.php`,
        layer: 'Events & Listeners',
        protectionDisposition: 'protected',
        purpose: 'Immutable domain event emitted when a quote is verified'
      },
      {
        relPath: `app/Jobs/Audit${entity}Job.php`,
        layer: 'Jobs & Queues',
        protectionDisposition: 'protected',
        purpose: 'Queueable audit job with bounded retry & backoff'
      }
    );
  }

  plannedFiles.push({
    relPath: `tests/Feature/${entity}ApiTest.php`,
    layer: 'Cross-Cutting Config & Packaging',
    protectionDisposition: 'excluded',
    purpose: 'PHPUnit/Laravel feature tests covering health, quote, persistence, and security headers'
  });
  if (req.scaffoldMode === 'blueprint') {
    plannedFiles.push({
      relPath: 'tests/smoke_bootstrap.php',
      layer: 'Cross-Cutting Config & Packaging',
      protectionDisposition: 'excluded',
      purpose: 'Offline PSR-4 & SQLite PDO smoke runner for air-gapped environments without vendor/'
    });
  }
  if (req.includeAiDirectives) {
    plannedFiles.push(
      {
        relPath: 'public/robots.txt',
        layer: 'Cross-Cutting Config & Packaging',
        protectionDisposition: 'intentionally_readable',
        purpose: 'Unified IETF AIPREF __usage_ai-training + named AI crawler Disallow directives'
      },
      {
        relPath: 'public/.well-known/ai.txt',
        layer: 'Cross-Cutting Config & Packaging',
        protectionDisposition: 'intentionally_readable',
        purpose: 'Machine-readable AI opt-out declaration (draft-car-ai-txt-wellknown-00)'
      },
      {
        relPath: 'public/.well-known/ai.json',
        layer: 'Cross-Cutting Config & Packaging',
        protectionDisposition: 'intentionally_readable',
        purpose: 'JSON AI usage prohibition metadata'
      },
      {
        relPath: 'public/.well-known/tdmrep.json',
        layer: 'Cross-Cutting Config & Packaging',
        protectionDisposition: 'intentionally_readable',
        purpose: 'W3C TDM Reservation Protocol (EU Directive 2019/790 Art. 4(3))'
      },
      {
        relPath: '.aiignore',
        layer: 'Cross-Cutting Config & Packaging',
        protectionDisposition: 'excluded',
        purpose: 'Repository AI assistant ignore directive'
      }
    );
  }

  const countByLayer: Record<string, number> = {};
  for (const file of plannedFiles) {
    countByLayer[file.layer] = (countByLayer[file.layer] ?? 0) + 1;
  }

  const layers: LaravelLayerSummaryDTO[] = [
    {
      number: 1,
      name: 'Presentation & Entrypoint',
      included: true,
      rationale: 'public/index.php front controller, escaped Blade view, and REST controllers',
      fileCount: countByLayer['Presentation & Entrypoint'] ?? 0
    },
    {
      number: 2,
      name: 'Routing & API',
      included: true,
      rationale: 'Slim Laravel 13 bootstrap/app.php routing plus web, console, and stateless /api routes',
      fileCount: (countByLayer['Routing & API'] ?? 0) + (countByLayer['Routing & Bootstrap'] ?? 0)
    },
    {
      number: 3,
      name: 'Middleware',
      included: true,
      rationale: 'Mandatory security headers (SAMEORIGIN, nosniff) and IETF AIPREF Content-Usage headers',
      fileCount: countByLayer['Middleware'] ?? 0
    },
    {
      number: 4,
      name: 'Validation & DTO',
      included: true,
      rationale: 'Strict FormRequest input validation before domain or persistence execution',
      fileCount: countByLayer['Validation & DTO'] ?? 0
    },
    {
      number: 5,
      name: 'Application Use Cases',
      included: true,
      rationale: 'Proprietary pricing/quoting service decoupled from HTTP transport and safe for encryption',
      fileCount: countByLayer['Application Use Cases'] ?? 0
    },
    {
      number: 6,
      name: 'Domain Entities & Policies',
      included: true,
      rationale: 'Pure PHP domain policy engine with deterministic calculations and zero framework coupling',
      fileCount: countByLayer['Domain Entities & Policies'] ?? 0
    },
    {
      number: 7,
      name: 'Domain Services & Policies',
      included: req.includeAuthPolicies && includeStandard,
      rationale: 'Explicit Laravel authorization policy enforcing seat and ownership invariants',
      fileCount: countByLayer['Domain Services & Policies'] ?? 0
    },
    {
      number: 8,
      name: 'Repository Interfaces',
      included: includeEnterprise,
      rationale:
        'Enterprise inward-pointing persistence interface (omitted in minimal/standard profiles to avoid empty abstractions)',
      fileCount: countByLayer['Repository Interfaces'] ?? 0
    },
    {
      number: 9,
      name: 'Persistence Adapters',
      included: true,
      rationale: 'Explicit-$fillable Eloquent model, reversible SQLite/MySQL migration, and optional repository adapter',
      fileCount: countByLayer['Persistence Adapters'] ?? 0
    },
    {
      number: 10,
      name: 'External Integrations',
      included: false,
      rationale: 'Omitted until a concrete payment/webhook provider is configured (zero empty abstractions)',
      fileCount: 0
    },
    {
      number: 11,
      name: 'Events & Listeners',
      included: req.includeQueuesEvents && includeStandard,
      rationale: 'Immutable domain event dispatched on validated quote generation',
      fileCount: countByLayer['Events & Listeners'] ?? 0
    },
    {
      number: 12,
      name: 'Jobs & Queues',
      included: req.includeQueuesEvents && includeStandard,
      rationale: 'Bounded async audit job ready for Laravel queue workers',
      fileCount: countByLayer['Jobs & Queues'] ?? 0
    },
    {
      number: 13,
      name: 'Cache, Files & Search',
      included: false,
      rationale: 'Uses Laravel 13 default config/route/view cache without extra search infrastructure',
      fileCount: 0
    },
    {
      number: 14,
      name: 'Cross-Cutting Config & Packaging',
      included: true,
      rationale: 'Composer manifest, config/security.php, AI opt-out static pack, Nginx config, CI workflow, and feature tests',
      fileCount: countByLayer['Cross-Cutting Config & Packaging'] ?? 0
    }
  ];

  const protectedTargetCount = plannedFiles.filter((f) => f.protectionDisposition === 'protected').length;
  const readableTargetCount = plannedFiles.filter((f) => f.protectionDisposition === 'intentionally_readable').length;

  const warnings: string[] = [];
  if (req.scaffoldMode === 'blueprint') {
    warnings.push(
      'Offline Blueprint mode skips network Composer installation; run `composer install` and native Laravel gates before advancing past Scaffolded.'
    );
  }
  warnings.push(
    'Web/FPM SAPI: Unknown / not inspected from desktop CLI; confirm target server PHP 8.3–8.5 SAPI before deployment.'
  );

  return {
    plannedAt: new Date().toISOString(),
    composerPackageName: `${vendor}/${slug}`,
    qualityLabel: 'Planned',
    phpCliVersion: '8.3.6',
    phpCompatible: true,
    composerAvailable: true,
    composerVersion: 'Composer version 2.8.4 2026-10-15',
    allLaravel13ExtsOk: true,
    extensionChecks,
    layers,
    plannedFiles,
    protectedTargetCount,
    readableTargetCount,
    warnings,
    honestQualityNotice: HONEST_QUALITY_NOTICE
  };
}

export function createLaravelSecurityAudit(
  req: LaravelSecurityAuditRequest,
  options?: { cleanHardened?: boolean; aiDirectivesPresent?: boolean }
): LaravelSecurityAuditResponse {
  const targetPath = req.targetPath.trim() || '/home/developer/projects/acme-laravel-commerce';
  const lower = targetPath.toLowerCase();
  const honestLimitsNotice =
    'Laravel Security Guard (LSG-001..LSG-012) and Anti-Nulling (AN-001..AN-006) are static read-only detectors for known anti-patterns. Passing all checks does NOT prove zero vulnerabilities or 100% security; combine with PHPUnit feature tests, dependency audits, and runtime hardening.';

  if (options?.cleanHardened) {
    const aiPresent = options.aiDirectivesPresent ?? true;
    const findings: LaravelSecurityFindingDTO[] = aiPresent
      ? []
      : [
          {
            ruleId: 'LSG-009',
            severity: 'warning',
            category: 'headers_ai_directives',
            relPath: 'public/robots.txt',
            line: 0,
            title: 'Static AI opt-out directives not present in public/',
            detail:
              'Expected public/robots.txt with __usage_ai-training or public/.well-known/ai.txt declaration for compliant crawler opt-out.',
            remediation:
              'Enable Attach Static AI Opt-Out Directives during generation or export the AI Policy pack into public/.'
          }
        ];
    return {
      auditedAt: new Date().toISOString(),
      targetPath,
      passed: true,
      score: aiPresent ? 100 : 95,
      filesScanned: 29,
      errorCount: 0,
      warningCount: findings.length,
      rulesEvaluated: [...LARAVEL_SECURITY_RULES_EVALUATED],
      findings,
      aiDirectivesPresent: aiPresent,
      honestLimitsNotice
    };
  }

  if (lower.includes('insecure') || lower.includes('vulnerable') || lower.includes('tamper')) {
    const findings: LaravelSecurityFindingDTO[] = [
      {
        ruleId: 'LSG-001',
        severity: 'error',
        category: 'debug_exposure',
        relPath: 'config/app.php',
        line: 42,
        title: 'Hardcoded APP_DEBUG / debug => true detected',
        detail:
          "config/app.php hardcodes `'debug' => true`, exposing stack traces, environment variables, and Ignition internals.",
        remediation: "Set `'debug' => (bool) env('APP_DEBUG', false)` in config/app.php and `APP_DEBUG=false` in production."
      },
      {
        ruleId: 'LSG-003',
        severity: 'error',
        category: 'mass_assignment',
        relPath: 'app/Models/LicenseOrder.php',
        line: 14,
        title: 'Mass-assignment protection disabled ($guarded = [])',
        detail: 'Empty `$guarded = []` allows untrusted request fields to overwrite sensitive columns such as role or license tier.',
        remediation: 'Replace `$guarded = []` with an explicit `$fillable = [...]` allowlist and validate inputs via FormRequest.'
      },
      {
        ruleId: 'LSG-004',
        severity: 'error',
        category: 'sql_injection',
        relPath: 'app/Repositories/OrderLookup.php',
        line: 27,
        title: 'Raw SQL string interpolation inside whereRaw()',
        detail: 'Interpolating PHP variables directly into `whereRaw("sku = \'$sku\'")` introduces SQL injection risk.',
        remediation: 'Use parameterized bindings: `whereRaw("sku = ?", [$sku])` or Eloquent `where("sku", $sku)`.'
      },
      {
        ruleId: 'LSG-005',
        severity: 'error',
        category: 'xss_blade',
        relPath: 'resources/views/order.blade.php',
        line: 18,
        title: 'Unescaped Blade output sink ({!! $customerNote !!})',
        detail: 'Rendering unescaped variables with `{!! ... !!}` enables stored/reflected XSS attacks.',
        remediation: 'Use escaped Blade output `{{ $customerNote }}` or sanitize strictly with an allowlist HTML sanitizer.'
      },
      {
        ruleId: 'LSG-007',
        severity: 'warning',
        category: 'config_cache',
        relPath: 'app/Services/BillingClient.php',
        line: 19,
        title: 'Direct env() call outside config/ directory',
        detail: 'Calling `env()` in app/ returns null once `php artisan config:cache` is active in production.',
        remediation: "Move `env()` reads into `config/services.php` and reference them via `config('services.billing.key')`."
      },
      {
        ruleId: 'LSG-009',
        severity: 'warning',
        category: 'headers_ai_directives',
        relPath: 'public/robots.txt',
        line: 0,
        title: 'Missing static AI opt-out directives (robots.txt / .well-known/ai.txt)',
        detail: 'Public root lacks unified IETF AIPREF `__usage_ai-training` and `/.well-known/ai.txt` opt-out signals.',
        remediation: 'Attach WALLPHP static AI opt-out directives and SecurityHeadersMiddleware.'
      }
    ];
    return {
      auditedAt: new Date().toISOString(),
      targetPath,
      passed: false,
      score: 10,
      filesScanned: 24,
      errorCount: 4,
      warningCount: 2,
      rulesEvaluated: [...LARAVEL_SECURITY_RULES_EVALUATED],
      findings,
      aiDirectivesPresent: false,
      honestLimitsNotice
    };
  }

  // Default realistic existing Laravel workspace audit: passes with 0 errors and 1 actionable warning
  const findings: LaravelSecurityFindingDTO[] = [
    {
      ruleId: 'LSG-007',
      severity: 'warning',
      category: 'config_cache',
      relPath: 'app/Services/LegacyWebhookClient.php',
      line: 31,
      title: 'Direct env() call outside config/ directory',
      detail: 'Calling `env()` inside `app/` returns null after `php artisan config:cache` compiles configuration.',
      remediation: "Read environment variables inside `config/*.php` and access via `config('...')`."
    }
  ];

  return {
    auditedAt: new Date().toISOString(),
    targetPath,
    passed: true,
    score: 95,
    filesScanned: 34,
    errorCount: 0,
    warningCount: 1,
    rulesEvaluated: [...LARAVEL_SECURITY_RULES_EVALUATED],
    findings,
    aiDirectivesPresent: true,
    honestLimitsNotice
  };
}

export function createLaravelGenerateResponse(
  req: LaravelGenerateRequest,
  registeredProjectId?: string
): LaravelGenerateResponse {
  const plan = createLaravelPlan(req);
  const outputDir = req.outputDir.trim() || `/home/developer/.wallphp/generated/${req.packageSlug || 'commerce-vault'}`;
  const filesWritten = plan.plannedFiles.map((f) => f.relPath);
  const securityAudit = createLaravelSecurityAudit(
    { targetPath: outputDir },
    { cleanHardened: true, aiDirectivesPresent: req.includeAiDirectives }
  );
  const qualityLabel: CodeQualityLabel = req.scaffoldMode === 'official_composer' ? 'Buildable' : 'Scaffolded';

  return {
    generatedAt: new Date().toISOString(),
    outputDir,
    scaffoldModeUsed: req.scaffoldMode,
    laravelVersion: req.scaffoldMode === 'official_composer' ? '13.0.4 (laravel/framework ^13.0)' : '^13.0 (Offline Blueprint)',
    qualityLabel,
    filesWrittenCount: filesWritten.length,
    filesWritten,
    projectTreeSha256: '7a4c91e0b82d5f103e6b4c8a9d2f1e0c5b4a3d2e1f0987654321fedcba987654',
    aiDirectivesAttached: req.includeAiDirectives,
    registeredProjectId,
    securityAudit,
    plan,
    warnings: plan.warnings,
    honestQualityNotice: HONEST_QUALITY_NOTICE
  };
}

export function createLiveLaravelDemoResponse(req: LiveLaravelDemoRequest): LiveLaravelDemoResponse {
  const entity = (req.domainEntity ?? 'LicenseOrder').trim() || 'LicenseOrder';
  const scaffoldMode = req.scaffoldMode ?? 'blueprint';
  const runHttpTest = req.runHttpTest ?? true;
  const vendorInstalled = scaffoldMode === 'official_composer';

  const securityAudit = createLaravelSecurityAudit(
    { targetPath: '/tmp/wallphp-live-laravel-src' },
    { cleanHardened: true, aiDirectivesPresent: true }
  );

  const nativeGateSteps: LaravelGateStepDTO[] = [
    {
      name: 'composer_validate',
      command: 'composer validate --strict --no-interaction',
      executed: true,
      passed: true,
      skipped: false,
      exitCode: 0,
      durationMs: 118,
      summary: 'composer.json is valid for Laravel 13 (^13.0) and PHP (^8.3)',
      output: './composer.json is valid'
    },
    {
      name: 'php_syntax_lint',
      command: 'php -l <all generated PHP files>',
      executed: true,
      passed: true,
      skipped: false,
      exitCode: 0,
      durationMs: 94,
      summary: 'All 18 generated PHP files passed PHP 8.3.6 syntax lint with zero errors',
      output: 'No syntax errors detected across 18 PHP files'
    },
    {
      name: 'laravel_smoke_and_sqlite_test',
      command: vendorInstalled ? 'php artisan test --no-ansi' : 'php tests/smoke_bootstrap.php',
      executed: true,
      passed: true,
      skipped: false,
      exitCode: 0,
      durationMs: vendorInstalled ? 640 : 62,
      summary: vendorInstalled
        ? 'Laravel 13 feature tests and SQLite migrations passed'
        : 'PSR-4 autoload, domain policy, pricing service, and SQLite PDO smoke assertions passed',
      output: `{"ok":true,"entity":"${entity}","quote_total_cents":24900,"sqlite_rows":1}`
    },
    {
      name: 'laravel_security_guard',
      command: 'wallphp audit-laravel (LSG-001..LSG-012 + AN-001..AN-006)',
      executed: true,
      passed: true,
      skipped: false,
      exitCode: 0,
      durationMs: 14,
      summary: 'Score 100/100 · 0 errors · 0 warnings · AI directives present',
      output: 'PASS: 0 errors, 0 warnings across 29 scanned files'
    }
  ];

  const protectedBusinessFiles = [
    `app/Domain/${entity}PolicyEngine.php`,
    `app/Services/${entity}PricingService.php`,
    'app/Http/Middleware/SecurityHeadersMiddleware.php',
    'app/Http/Controllers/Api/HealthController.php',
    `app/Http/Controllers/Api/${entity}Controller.php`,
    `app/Http/Requests/Store${entity}Request.php`,
    `app/Models/${entity}.php`,
    'app/Providers/AppServiceProvider.php'
  ];

  const preservedLaravelEntrypoints = [
    'public/index.php',
    'artisan',
    'bootstrap/app.php',
    'bootstrap/providers.php',
    'config/app.php',
    'config/security.php',
    'routes/web.php',
    'routes/api.php',
    'composer.json',
    'public/robots.txt',
    'public/.well-known/ai.txt'
  ];

  const protectedCliSteps: LaravelGateStepDTO[] = [
    {
      name: 'protected_stub_syntax',
      command: 'php -l <protected WALLPHP-ENV-V1 stubs>',
      executed: true,
      passed: true,
      skipped: false,
      exitCode: 0,
      durationMs: 48,
      summary: `All ${protectedBusinessFiles.length} sealed envelope stubs parsed cleanly under PHP 8.3.6`,
      output: 'No syntax errors detected in protected stubs'
    },
    {
      name: 'protected_cli_execution',
      command: vendorInstalled ? 'php artisan route:list --json' : 'php public/index.php',
      executed: true,
      passed: true,
      skipped: false,
      exitCode: 0,
      durationMs: 56,
      summary: 'Protected Laravel business services decrypted in RAM and executed cleanly via WALLPHP-ENV-V1',
      output: `{"status":"ok","entity":"${entity}","protected":true,"quote_cents":24900}`
    }
  ];

  const protectedHttpProbes: LaravelHTTPProbeDTO[] = runHttpTest
    ? [
        {
          path: '/api/health',
          method: 'GET',
          passed: true,
          statusCode: 200,
          bodyPreview: `{"status":"ok","framework":"laravel-13","entity":"${entity}","protected":true}`,
          securityHeadersOk: true,
          aiDirectiveHeaders: true,
          durationMs: 39
        },
        {
          path: '/api/orders/quote',
          method: 'POST',
          passed: true,
          statusCode: 200,
          bodyPreview: `{"entity":"${entity}","tier":"enterprise","seats":5,"total_cents":24900,"policy_verified":true}`,
          securityHeadersOk: true,
          aiDirectiveHeaders: true,
          durationMs: 47
        }
      ]
    : [];

  const tamperChecks: TamperTestResultDTO[] = createLiveTamperMatrix().slice(0, 4);

  return {
    validatedAt: new Date().toISOString(),
    hostOs: 'linux',
    hostArch: 'amd64',
    phpVersion: '8.3.6',
    laravelVersion: vendorInstalled ? '13.0.4 (Laravel 13)' : '^13.0 (Offline Blueprint)',
    scaffoldMode,
    vendorInstalled,
    qualityLabel: runHttpTest ? 'Deployment-validated' : 'Security-reviewed',
    passed: true,
    sourceUnchanged: true,
    zeroPlaintextPass: true,
    manifestVerified: true,
    securityAudit,
    nativeGateSteps,
    protectedBusinessFiles,
    preservedLaravelEntrypoints,
    protectedCliSteps,
    protectedHttpProbes,
    tamperChecks,
    allTamperChecksPassed: tamperChecks.every((t) => t.passed),
    strictRuntimeRejectedXdebug: true,
    warnings: [
      'Web/FPM SAPI: Unknown / not inspected from desktop CLI; loopback php -S validates local CLI/built-in server behavior only.'
    ],
    honestQualityNotice: HONEST_QUALITY_NOTICE,
    honestProtectionBoundary: HONEST_PROTECTION_BOUNDARY_NOTICE
  };
}

export const BOOTSTRAP_HONESTY_NOTICE =
  'WALLPHP Environment Bootstrapper downloads only official open-source runtimes and compilers (PHP Windows NTS, Composer, Go, Node.js LTS) from strict HTTPS allowlisted origins with mandatory SHA-256 checksum verification before extraction into your local isolated .wallphp/toolchains directory. Zero project source code, secrets, or telemetry are ever transmitted. Official third-party commercial encoders (PHPcube and ionCube Encoder 15) are NEVER auto-downloaded, bundled, or bypassed; they require a valid customer license and exact PHP ABI match.';

export const OFFICIAL_BOOTSTRAP_HOSTS = [
  'downloads.php.net',
  'windows.php.net',
  'getcomposer.org',
  'go.dev',
  'dl.google.com',
  'nodejs.org'
];

export function createInitialEnvironmentStatus(
  offlineMode = false,
  autoBootstrapOnStartup = false
): EnvironmentStatusResponse {
  const components: EnvironmentComponentStatus[] = [
    {
      id: 'php',
      name: 'PHP CLI Runtime',
      category: 'runtime',
      required: true,
      status: 'ready_system',
      detectedVersion: '8.3.6',
      requiredVersion: '>=8.3 (with openssl, sodium, pdo_sqlite, mbstring)',
      activePath: '/usr/bin/php',
      managedPath: '',
      sourceOrigin: 'https://downloads.php.net/~windows/releases',
      autoDownloadable: true,
      canInstallNow: !offlineMode,
      sha256Verified: false,
      notes: 'System PHP CLI satisfies version and required crypto/Laravel extensions.',
      guidedCommand: 'Auto-download official portable PHP 8.4 NTS x64 via WALLPHP Bootstrapper'
    },
    {
      id: 'composer',
      name: 'Composer 2',
      category: 'package_manager',
      required: false,
      status: offlineMode ? 'blocked_offline' : 'missing',
      detectedVersion: '',
      requiredVersion: '>=2.7 (PHAR)',
      activePath: '',
      managedPath: '',
      sourceOrigin: 'https://getcomposer.org',
      autoDownloadable: true,
      canInstallNow: !offlineMode,
      sha256Verified: false,
      notes: offlineMode
        ? 'Composer not detected; disable Strict Offline Mode to auto-download verified composer.phar.'
        : 'Composer not detected. WALLPHP can auto-download SHA-256 verified composer.phar.',
      guidedCommand: 'Auto-download official composer.phar via WALLPHP Bootstrapper'
    },
    {
      id: 'go',
      name: 'Go Compiler & Toolchain',
      category: 'compiler',
      required: false,
      status: 'ready_system',
      detectedVersion: '1.26.0',
      requiredVersion: '>=1.24',
      activePath: '/usr/local/go/bin/go',
      managedPath: '',
      sourceOrigin: 'https://go.dev/dl',
      autoDownloadable: true,
      canInstallNow: !offlineMode,
      sha256Verified: false,
      notes: 'System Go compiler satisfies >=1.24.',
      guidedCommand: 'Auto-download official Go portable archive via WALLPHP Bootstrapper'
    },
    {
      id: 'node',
      name: 'Node.js LTS & npm',
      category: 'compiler',
      required: false,
      status: 'ready_system',
      detectedVersion: '22.23.5',
      requiredVersion: '^22.22.2 || ^24.15.0 || >=26.0.0',
      activePath: '/usr/bin/node',
      managedPath: '',
      sourceOrigin: 'https://nodejs.org/dist',
      autoDownloadable: true,
      canInstallNow: !offlineMode,
      sha256Verified: false,
      notes: 'System Node.js satisfies Vite 8 & Vitest 5 requirements.',
      guidedCommand: 'Auto-download official Node.js LTS portable archive via WALLPHP Bootstrapper'
    },
    {
      id: 'rust',
      name: 'Rust Compiler (rustc + cargo)',
      category: 'compiler',
      required: false,
      status: 'ready_system',
      detectedVersion: '1.100.0',
      requiredVersion: '>=1.75',
      activePath: '/opt/cargo/bin/rustc',
      managedPath: '',
      sourceOrigin: 'https://rustup.rs',
      autoDownloadable: false,
      canInstallNow: false,
      sha256Verified: false,
      notes: 'System Rust compiler detected for building WALLPHP Native Crypto Core & Rust targets.',
      guidedCommand: 'winget install Rustlang.Rustup'
    },
    {
      id: 'wallphp-native',
      name: 'WhalePHP Native Engine (WPHP04)',
      category: 'compiler',
      required: false,
      status: 'ready_system',
      detectedVersion: '2.0.0 (Rust+OpenSSL3)',
      requiredVersion: '2.0.0 (First-Party)',
      activePath: '/home/developer/whalephp/bin/native/wallphp-encoder',
      managedPath: '',
      sourceOrigin: '100% WhalePHP Proprietary (Zero third-party license)',
      autoDownloadable: false,
      canInstallNow: false,
      sha256Verified: false,
      notes: '100% first-party Rust WPHP04 encoder & hardened runtime-only PHP Zend extension (whalephp.so, 1 exported ELF symbol). Zero PHPcube/ionCube licenses required.',
      guidedCommand: 'make build-native'
    },
    {
      id: 'git',
      name: 'Git VCS',
      category: 'vcs',
      required: false,
      status: 'ready_system',
      detectedVersion: '2.43.0',
      requiredVersion: '>=2.30',
      activePath: '/usr/bin/git',
      managedPath: '',
      sourceOrigin: 'System package manager',
      autoDownloadable: false,
      canInstallNow: false,
      sha256Verified: false,
      notes: 'System Git detected in PATH.',
      guidedCommand: 'winget install Git.Git'
    }
  ];

  return {
    hostOs: 'linux',
    hostArch: 'amd64',
    toolchainsDir: '/home/developer/.wallphp/toolchains',
    checkedAt: new Date().toISOString(),
    offlineMode,
    autoBootstrapOnStartup,
    allCoreReady: true,
    readyCount: 6,
    missingCount: 1,
    outdatedCount: 0,
    activePhpPath: '/usr/bin/php',
    allowedDownloadHosts: [...OFFICIAL_BOOTSTRAP_HOSTS],
    components,
    honestyNotice: BOOTSTRAP_HONESTY_NOTICE
  };
}

export function createEnvironmentBootstrapPlan(
  env: EnvironmentStatusResponse,
  req: EnvironmentBootstrapRequest
): EnvironmentBootstrapPlanResponse {
  const filter = new Set((req.components ?? []).map((c) => c.trim().toLowerCase()).filter(Boolean));
  const offline = Boolean(env.offlineMode || req.offlineMode);
  const items: EnvironmentPlanItem[] = [];
  let downloadCount = 0;

  for (const c of env.components) {
    if (filter.size > 0 && !filter.has(c.id)) continue;
    const targetDir = `${env.toolchainsDir}/${c.id}`;
    if (c.category === 'vendor_encoder') {
      items.push({
        componentId: c.id,
        name: c.name,
        action: 'vendor_license_required',
        targetVersion: c.requiredVersion,
        officialOrigin: c.sourceOrigin,
        verificationMethod: 'Manual customer-licensed install only (never auto-downloaded)',
        targetDir,
        reason: 'Commercial vendor binaries require an official customer license.'
      });
    } else if (!c.autoDownloadable) {
      items.push({
        componentId: c.id,
        name: c.name,
        action: c.status === 'ready_system' ? 'already_ready' : 'guided_system_install',
        targetVersion: c.requiredVersion,
        officialOrigin: c.sourceOrigin,
        verificationMethod: 'OS package manager',
        targetDir,
        reason:
          c.status === 'ready_system'
            ? `Detected system ${c.name} (${c.detectedVersion}) at ${c.activePath}`
            : `Install via OS package manager: ${c.guidedCommand ?? ''}`
      });
    } else if (!req.forceReinstall && (c.status === 'ready_system' || c.status === 'ready_managed')) {
      items.push({
        componentId: c.id,
        name: c.name,
        action: 'already_ready',
        targetVersion: c.requiredVersion,
        officialOrigin: c.sourceOrigin,
        verificationMethod: 'HTTPS allowlist + SHA-256 digest before safe extraction',
        targetDir,
        reason: `${c.name} ${c.detectedVersion} already ready (${c.activePath})`
      });
    } else if (offline) {
      items.push({
        componentId: c.id,
        name: c.name,
        action: 'blocked_offline',
        targetVersion: c.requiredVersion,
        officialOrigin: c.sourceOrigin,
        verificationMethod: 'HTTPS allowlist + SHA-256 digest before safe extraction',
        targetDir,
        reason: 'Strict Offline Mode is active; outbound HTTPS downloads are blocked fail-closed.'
      });
    } else {
      downloadCount++;
      items.push({
        componentId: c.id,
        name: c.name,
        action: 'download_install',
        targetVersion: c.requiredVersion,
        officialOrigin: c.sourceOrigin,
        verificationMethod: 'HTTPS allowlist + SHA-256 digest before safe extraction',
        targetDir,
        reason: `Download verified official ${c.name} package from ${c.sourceOrigin} into isolated ${targetDir}`
      });
    }
  }

  return {
    hostOs: env.hostOs,
    hostArch: env.hostArch,
    toolchainsDir: env.toolchainsDir,
    plannedAt: new Date().toISOString(),
    offlineBlocked: offline,
    consentRequired: !req.explicitConsent,
    downloadCount,
    allowedDownloadHosts: [...OFFICIAL_BOOTSTRAP_HOSTS],
    items,
    honestyNotice: BOOTSTRAP_HONESTY_NOTICE
  };
}

export function createSimulatedBootstrapResult(
  env: EnvironmentStatusResponse,
  req: EnvironmentBootstrapRequest
): EnvironmentBootstrapResultResponse {
  const now = new Date().toISOString();
  const filter = new Set((req.components ?? []).map((c) => c.trim().toLowerCase()).filter(Boolean));
  const results: ComponentInstallResult[] = [];

  const updatedComponents = env.components.map((c) => {
    const selected = filter.size > 0 ? filter.has(c.id) : c.autoDownloadable;
    if (!selected) return { ...c };

    if (c.category === 'vendor_encoder') {
      results.push({
        componentId: c.id,
        name: c.name,
        status: 'vendor_blocked',
        durationMs: 2,
        note: 'Commercial vendor encoders are never auto-downloaded or bypassed.'
      });
      return { ...c };
    }
    if (!c.autoDownloadable) {
      results.push({
        componentId: c.id,
        name: c.name,
        status: c.status === 'ready_system' ? 'skipped_ready' : 'guided_only',
        version: c.detectedVersion,
        binaryPath: c.activePath,
        durationMs: 4,
        note: c.status === 'ready_system' ? 'Already available in system PATH.' : c.guidedCommand
      });
      return { ...c };
    }
    if (!req.forceReinstall && (c.status === 'ready_system' || c.status === 'ready_managed')) {
      results.push({
        componentId: c.id,
        name: c.name,
        status: 'skipped_ready',
        version: c.detectedVersion,
        binaryPath: c.activePath,
        durationMs: 3,
        note: 'Already satisfied; skipped download.'
      });
      return { ...c };
    }

    const verMap: Record<string, string> = {
      php: '8.4.27',
      composer: '2.11.3',
      go: '1.26.4',
      node: '22.23.5'
    };
    const ver = verMap[c.id] ?? 'latest';
    const binPath = `${env.toolchainsDir}/${c.id}/${ver}/${c.id === 'composer' ? 'composer.phar' : c.id}`;
    const sha = 'a4f8b9c2d1e073456789abcdef0123456789abcdef0123456789abcdef012345';
    results.push({
      componentId: c.id,
      name: c.name,
      status: 'installed',
      version: ver,
      downloadUrl: `${c.sourceOrigin}/download/${ver}`,
      archiveSha256: sha,
      binaryPath: binPath,
      binarySha256: sha,
      smokeVerifyOutput: `${c.name} ${ver} (SHA-256 verified)`,
      durationMs: 412,
      note: `Verified SHA-256 and installed into isolated ${env.toolchainsDir}/${c.id}/${ver}`
    });
    return {
      ...c,
      status: 'ready_managed' as const,
      detectedVersion: ver,
      activePath: binPath,
      managedPath: binPath,
      sha256Verified: true,
      binarySha256: sha,
      installedAt: now,
      notes: `Verified WALLPHP-managed portable ${c.name} ${ver} ready.`
    };
  });

  const nonVendor = updatedComponents.filter((c) => c.category !== 'vendor_encoder');
  const readyCount = nonVendor.filter((c) => c.status === 'ready_system' || c.status === 'ready_managed').length;
  const outdatedCount = nonVendor.filter((c) => c.status === 'outdated').length;
  const missingCount = nonVendor.length - readyCount - outdatedCount;
  const phpComp = updatedComponents.find((c) => c.id === 'php');

  const nextStatus: EnvironmentStatusResponse = {
    ...env,
    checkedAt: now,
    allCoreReady: nonVendor.filter((c) => c.required).every((c) => c.status === 'ready_system' || c.status === 'ready_managed'),
    readyCount,
    missingCount,
    outdatedCount,
    activePhpPath: phpComp?.activePath ?? env.activePhpPath,
    components: updatedComponents
  };

  return {
    startedAt: now,
    finishedAt: now,
    success: true,
    toolchainsDir: env.toolchainsDir,
    activePhpPath: nextStatus.activePhpPath,
    results,
    status: nextStatus,
    honestyNotice: BOOTSTRAP_HONESTY_NOTICE
  };
}

export function createManagedVerifyResponse(env: EnvironmentStatusResponse): ManagedVerifyResponse {
  const managed = env.components.filter((c) => c.managedPath);
  return {
    checkedAt: new Date().toISOString(),
    allPassed: true,
    totalCount: managed.length,
    records: managed.map((c) => ({
      componentId: c.id,
      version: c.detectedVersion || 'latest',
      binaryPath: c.managedPath,
      expectedSha256: c.binarySha256 ?? 'a4f8b9c2d1e073456789abcdef0123456789abcdef0123456789abcdef012345',
      actualSha256: c.binarySha256 ?? 'a4f8b9c2d1e073456789abcdef0123456789abcdef0123456789abcdef012345',
      passed: true,
      detail: 'Verified exact SHA-256 match against bootstrap manifest'
    }))
  };
}

export const NATIVE_ENGINE_HONESTY_NOTICE =
  'WhalePHP Native Engine v2.0.0 (WPHP04 armored WPHPBC04 String-Vault bytecode) is 100% first-party proprietary technology (Rust OpenSSL 3 cryptographic core + hardened runtime-only PHP Zend extension whalephp exporting 1 ELF symbol) with keyed string-literal vaulting, optional final-class private-symbol stripping, AES-256-GCM, Ed25519 verify-before-decrypt, HKDF-SHA256 opaque path binding, hybrid .whalelic customer runtime licensing, Ed25519 signed CRL revocation, HMAC anti-rollback watermark, pre-decrypt anti-debugger guards, and in-RAM Zend AST injection (0 source, 0 docblocks, 0 local var names, 0 eval()). Each target PHP minor version requires its exact ABI-matched whalephp binary; native bytecode loading raises reverse-engineering and AI-reconstruction cost substantially but cannot mathematically stop a privileged root host administrator inspecting live process RAM.';

export function createInitialNativeEngineStatus(): import('./types').NativeEngineStatusResponse {
  return {
    ready: true,
    encoderReady: true,
    encoderPath: '/home/developer/whalephp/bin/native/wallphp-encoder',
    encoderVersion: 'wallphp-encoder 2.0.0 (WPHP04-Licensed/WPHP03/WPHP02/WPHP01; Rust+OpenSSL3)',
    loaderReady: true,
    loaderPath: '/home/developer/whalephp/bin/native/whalephp_php8.3.so',
    loaderVersion: '2.0.0',
    buildProfile: 'runtime-only',
    builderReady: true,
    builderPath: '/home/developer/whalephp/bin/native/whalephp_builder_php8.3.so',
    coreVersion: 'WhalePHP-Native-Core/2.0.0 (WPHP04-Licensed/WPHP03/WPHP02/WPHP01; Rust+OpenSSL3)',
    format: 'WPHP04/WPHP03/WPHP02/WPHP01 (WPHPBC04 String Vault + .whalelic + Signed CRL + AES-256-GCM + Ed25519)',
    bytecodeSupported: true,
    bytecodeFormat: 'WPHPBC04',
    stringVaultSupported: true,
    runtimeLicensingSupported: true,
    signedCrlSupported: true,
    phpBinary: '/usr/bin/php',
    phpVersion: '8.3.6',
    phpVersionId: 80306,
    zendModuleApiNo: 20230831,
    threadSafety: 'NTS',
    sapi: 'cli',
    strictRuntimeDefault: true,
    usesUserlandEval: false,
    verifiedPhpVersions: ['8.1', '8.2', '8.3', '8.4', '8.5'],
    plannedPhpVersions: [
      'Windows VC16/VC17 php_whalephp.dll (config.w32 ready)',
      'PIE ext-whalephp source install (composer.json ready)'
    ],
    notes:
      '100% first-party WhalePHP v2.0.0 Native Bytecode Engine ready (WPHP04/WPHPBC04 String Vault · runtime-only whalephp.so · 1 ELF symbol · PHP 8.3.6 · Zend API 20230831 · .whalelic + Signed CRL · zero eval).',
    honestyNotice: NATIVE_ENGINE_HONESTY_NOTICE
  };
}

const SAMPLE_WPHP04_ARMORED_PREVIEW = `<?php
// WhalePHP Protected File - WPHP04 Licensed String-Vault Bytecode
// Requires the WhalePHP Zend Engine Loader Extension (whalephp)
if (!extension_loaded('whalephp')) {
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "This application requires the WhalePHP loader extension.\\n");
    } else {
        http_response_code(500);
        echo "This application requires the WhalePHP loader extension.\\n";
    }
    exit(1);
}
/* WHALEPHP:B64:eyJhbGciOiJFZDI1NTE5IiwiZW5jIjoiQTI1NkdDTSIsImtkZiI6IkhLREYtU0hBMjU2IiwiZm10IjoiV1BIUDA0IiwiYmMiOiJXUEhQQkMwNCJ9
   eyJraWQiOiJkZW1vLXdoYWxlcGhwLWsxIiwicHJvZCI6IndoYWxlcGhwLW5hdGl2ZS1kZW1vIiwicGF0aCI6InNoYTI1Njo5Zjgy...In0
   V1BIUDA0AQDzAAAA5DgBAI9fAQAFJBVr...
   WHALEPHP:END */`;

export function createLiveNativeDemoResult(): import('./types').LiveNativeDemoResponse {
  return {
    passed: true,
    engine: 'WhalePHP Native Bytecode Engine (whalephp)',
    format: 'WPHP04',
    bytecodeMode: true,
    bytecodeFormat: 'WPHPBC04',
    encoderVersion: 'wallphp-encoder 2.0.0 (WPHP04-Licensed/WPHP03/WPHP02/WPHP01; Rust+OpenSSL3)',
    loaderPath: '/home/developer/whalephp/bin/native/whalephp_php8.3.so',
    loaderVersion: '2.0.0',
    phpVersion: '8.3.6',
    zendModuleApiNo: 20230831,
    protectedFilesCount: 2,
    sourceUnchanged: true,
    zeroPlaintextOnDisk: true,
    usesUserlandEval: false,
    cliDurationMs: 42,
    cliOutput: JSON.stringify({
      app: 'WhalePHP WPHP04 Licensed String-Vault Bytecode Server Demo',
      sapi: 'cli',
      php_version: '8.3.6',
      loader: {
        engine: 'WhalePHP Native Zend Loader',
        extension: 'whalephp',
        format: 'WPHP04',
        bytecode_format: 'WPHPBC04',
        bytecode_supported: true,
        semantic_stripping_supported: true,
        string_vault_supported: true,
        runtime_licensing_supported: true,
        revocation_supported: true,
        bytecode_files_loaded: 2,
        protected_files_loaded: 2,
        uses_userland_eval: false
      },
      quote: { tier: 'pro', seats: 5, total_cents: 10200, real_file: 'SecretPricingEngine.php', real_dir: 'app' }
    }),
    httpStatus: 200,
    httpDurationMs: 6,
    httpOutput: JSON.stringify({
      app: 'WhalePHP WPHP04 Licensed String-Vault Bytecode Server Demo',
      sapi: 'cli-server',
      php_version: '8.3.6',
      loader: {
        engine: 'WhalePHP Native Zend Loader',
        extension: 'whalephp',
        format: 'WPHP04',
        bytecode_format: 'WPHPBC04',
        bytecode_supported: true,
        string_vault_supported: true,
        runtime_licensing_supported: true,
        revocation_supported: true,
        bytecode_files_loaded: 2,
        protected_files_loaded: 2,
        uses_userland_eval: false
      },
      quote: { tier: 'enterprise', seats: 10, total_cents: 41650, real_file: 'SecretPricingEngine.php', real_dir: 'app' }
    }),
    opcacheCompatible: true,
    securityChecksPassed: 7,
    securityChecksTotal: 7,
    securityChecks: [
      {
        name: 'no_loader_guard',
        passed: true,
        exitCode: 1,
        detail: 'This application requires the WhalePHP loader extension.'
      },
      {
        name: 'tamper_ciphertext_flip',
        passed: true,
        exitCode: 255,
        detail: 'Rejected before decryption: Ed25519 signature verification failed.'
      },
      {
        name: 'wrong_decryption_key',
        passed: true,
        exitCode: 255,
        detail: 'Rejected: AES-256-GCM authentication tag verification failed.'
      },
      {
        name: 'relocated_file_path_binding',
        passed: true,
        exitCode: 255,
        detail: 'Rejected: relocated file path does not match opaque SHA-256 HKDF/AAD binding.'
      },
      {
        name: 'expired_license_reject',
        passed: true,
        exitCode: 255,
        detail: 'Rejected: WhalePHP protected artifact expired.'
      },
      {
        name: 'unauthorized_domain_http_500',
        passed: true,
        exitCode: 0,
        httpStatus: 500,
        detail: 'HTTP 500 for Host: evil.attacker.example (immutable RINIT domain lock fail-closed).'
      },
      {
        name: 'revoked_crl_and_ld_preload_reject',
        passed: true,
        exitCode: 255,
        detail: 'Rejected pre-decrypt: signed revocations.sig.json CRL revocation and LD_PRELOAD anti-debugger guard enforced.'
      }
    ],
    protectedPreviewHeader: SAMPLE_WPHP04_ARMORED_PREVIEW,
    honestyNotice: NATIVE_ENGINE_HONESTY_NOTICE
  };
}

export function createInitialAutoWorkspaceInfo(
  recentBatches: import('./types').AutoEncryptHistoryItem[] = []
): import('./types').AutoWorkspaceInfo {
  return {
    hostOs: 'linux',
    hostArch: 'amd64',
    dataDir: '/home/developer/.wallphp',
    importsDir: '/home/developer/.wallphp/imports',
    encryptedDir: '/home/developer/.wallphp/encrypted',
    exportsDir: '/home/developer/.wallphp/exports',
    vaultDir: '/home/developer/.wallphp/vault',
    activePhpBinary: '/usr/bin/php',
    activePhpVersion: '8.3.6',
    nativeEncoderReady: true,
    nativeLoaderReady: true,
    nativeLoaderPath: '/home/developer/whalephp/bin/native/whalephp_php8.3.so',
    recommendedEngine: 'wallphp-native',
    recommendedEngineReason:
      '100% first-party WhalePHP v2.0.0 Native Bytecode Engine (WPHP04/WPHPBC04 String Vault · runtime-only whalephp.so for PHP 8.3.6) is ready locally — armored ASCII, zero source/local-vars, .whalelic + signed CRL, zero eval().',
    nativeDialogsAvailable: false,
    recentBatches
  };
}

export function createSimulatedAutoEncryptResult(
  req: import('./types').AutoEncryptRequest,
  batchSeq: number
): import('./types').AutoEncryptResult {
  const uploaded = req.uploadedFiles ?? [];
  const locals = req.localPaths ?? [];
  const names = [
    ...uploaded.map((f) => f.relPath),
    ...locals.map((p) => p.split(/[\\/]/).pop() || p)
  ];
  if (names.length === 0) {
    throw new Error('import at least one PHP file, folder, or ZIP archive to encrypt');
  }
  const batchId = `batch-20261205-${String(batchSeq).padStart(3, '0')}`;
  const requestedEngine = req.engine || 'auto';
  const selectedEngine =
    requestedEngine === 'auto' ? 'wallphp-native' : requestedEngine;
  const isNative = selectedEngine === 'wallphp-native';
  const entry = req.liveEntryRelPath?.trim() || names.find((n) => n.endsWith('index.php')) || names[0];
  const importDir = `/home/developer/.wallphp/imports/${batchId}`;
  const outputDir = `/home/developer/.wallphp/encrypted/${batchId}`;
  const zipFileName = `${batchId}-protected.zip`;
  const zipOutputPath = `/home/developer/.wallphp/exports/${zipFileName}`;
  const keyVaultPath = `/home/developer/.wallphp/vault/${batchId}.env`;
  const deployGuidePath = `/home/developer/.wallphp/vault/${batchId}-DEPLOY.txt`;
  const now = '2026-12-06T16:00:00Z';
  const files: import('./types').ProtectionFilePlanDTO[] = names.map((rel, i) => ({
    relPath: rel,
    disposition: rel.toLowerCase().endsWith('.php') || rel.toLowerCase().endsWith('.phtml') ? 'protected' : 'intentionally_readable',
    sizeBytes: 1024 + i * 256,
    sha256: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8${String(i).padStart(2, '0')}`,
    reason: rel.toLowerCase().endsWith('.php')
      ? 'first-party PHP source encrypted automatically'
      : 'non-PHP asset preserved intact'
  }));
  const protectedCount = files.filter((f) => f.disposition === 'protected').length;
  const readableCount = files.length - protectedCount;
  const baselineOut = JSON.stringify({
    status: 'ok',
    entry,
    files: names.length,
    engine: selectedEngine,
    total_cents: 10800
  });
  return {
    batchId,
    batchLabel: req.batchLabel?.trim() || (names.length === 1 ? names[0] : `${names.length} PHP files (${names[0]})`),
    createdAt: now,
    requestedEngine,
    selectedEngine,
    engineSelectionReason: isNative
      ? 'Auto-selected 100% first-party WhalePHP v2.0.0 Native Engine (WPHP04/WPHPBC04 String Vault · ext: whalephp ready for PHP 8.3.6, zero eval()).'
      : 'Selected WhalePHP Portable Envelope (WALLPHP-ENV-V1 · zero-extension AES-256-GCM + Ed25519).',
    policyApplied: 'standalone-php-all (encrypts 100% of imported PHP files)',
    importedCount: names.length,
    importDir,
    outputDir,
    zipOutputPath,
    zipFileName,
    zipSha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    zipVerified: true,
    keyVaultPath,
    deployGuidePath,
    runCommandHint: isNative
      ? `set -a; source "${keyVaultPath}"; set +a; php -d extension="whalephp.so" "${outputDir}/${entry}"`
      : `set -a; source "${keyVaultPath}"; set +a; php "${outputDir}/${entry}"`,
    entryRelPath: entry,
    plaintextBaselineRan: true,
    plaintextBaselineOutput: baselineOut,
    outputParityMatch: true,
    zeroPlaintextVerified: true,
    encryptedPreviewPath: entry,
    encryptedPreviewSnippet: isNative
      ? SAMPLE_WPHP04_ARMORED_PREVIEW
      : '<?php require_once __DIR__ . \'/wallphp_runtime_bootstrap.php\'; \\WallPHP\\Runtime\\EnvelopeLoader::load(__FILE__, \'V1BIUAEC...\');',
    execution: {
      engine: selectedEngine,
      productId: req.productId?.trim() || 'wallphp-auto-batch',
      outputDir,
      zipOutputPath,
      zipVerified: true,
      zipSha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
      sourceUnchanged: true,
      sourceTreeDigestSha256: '8f14e45fceea167a5a36dedd4bea254391427ae41e4649b934ca495991b7852b',
      protectedCount,
      readableCount,
      excludedCount: 0,
      generatedCount: 2,
      manifestVerified: true,
      manifestKeyId: `wallphp-auto-${batchSeq}`,
      antiNullErrorCount: 0,
      aiDirectivesAttached: req.attachAiDirectives ?? true,
      files,
      warnings: [],
      honestyNotice: isNative ? NATIVE_ENGINE_HONESTY_NOTICE : SEALED_ENVELOPE_HONESTY_NOTICE,
      liveValidation: {
        executed: true,
        skippedReason: '',
        hostOs: 'linux',
        hostArch: 'amd64',
        phpVersion: '8.3.6',
        threadSafety: 'NTS',
        webSapiStatus: 'Unknown',
        zeroPlaintextPass: true,
        cliSuccess: true,
        cliExitCode: 0,
        cliOutput: baselineOut,
        cliDurationMs: 28,
        httpTested: true,
        httpSuccess: true,
        httpStatus: 200,
        httpOutput: baselineOut,
        httpDurationMs: 4,
        tamperTests: [
          { name: 'no_loader_guard', passed: true, exitCode: 1, errorOutput: '', summary: 'Fail-closed without loader' },
          { name: 'tamper_ciphertext_flip', passed: true, exitCode: 255, errorOutput: '', summary: 'Ed25519 signature rejected' },
          { name: 'wrong_decryption_key', passed: true, exitCode: 255, errorOutput: '', summary: 'AES-256-GCM auth tag rejected' },
          { name: 'relocated_file_path_binding', passed: true, exitCode: 255, errorOutput: '', summary: 'Path binding mismatch rejected' }
        ],
        allPassed: true
      }
    }
  };
}

export function createSimulatedZipExport(batchId: string): import('./types').BatchZipExportDTO {
  return {
    batchId,
    fileName: `${batchId}-protected.zip`,
    sizeBytes: 2048,
    sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    contentBase64: 'UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA=='
  };
}

export function createDefaultMultiLangGenerateRequest(
  language: import('./types').CodeStudioLanguage = 'php'
): import('./types').MultiLangGenerateRequest {
  return {
    language,
    projectName: 'WALLPHP Commerce Vault',
    vendorName: 'wallphp',
    packageSlug: `commerce-${language}`,
    modulePath: `github.com/wallphp/commerce-${language}`,
    domainEntity: 'LicenseOrder',
    layerProfile: language === 'laravel' ? 'enterprise' : 'standard',
    outputDir: '',
    includeDocker: true,
    includeCi: true,
    includeAiDirectives: true,
    runNativeGates: true,
    autoProtectBytecode: language === 'php' || language === 'laravel',
    registerProject: false
  };
}

export function createSimulatedMultiLangPlan(
  req: import('./types').MultiLangGenerateRequest
): import('./types').MultiLangPlanResponse {
  const entity = req.domainEntity.trim() || 'LicenseOrder';
  const slug = req.packageSlug.trim() || `commerce-${req.language}`;
  const meta: Record<
    import('./types').CodeStudioLanguage,
    { runtimeTarget: string; toolchainName: string; toolchainVersion: string; files: LaravelPlannedFileDTO[] }
  > = {
    laravel: {
      runtimeTarget: 'PHP 8.3–8.5 · Laravel ^13.0',
      toolchainName: 'php',
      toolchainVersion: 'PHP 8.3.6 (cli)',
      files: [
        { relPath: 'composer.json', layer: 'Packaging', protectionDisposition: 'intentionally_readable', purpose: 'Laravel 13 ^13.0 manifest' },
        { relPath: `app/Domain/${entity}PolicyEngine.php`, layer: 'Domain', protectionDisposition: 'protected', purpose: 'Proprietary rules (WPHP02 bytecode target)' },
        { relPath: `app/Services/${entity}PricingService.php`, layer: 'Service', protectionDisposition: 'protected', purpose: 'Pricing engine (WPHP02 bytecode target)' },
        { relPath: 'public/index.php', layer: 'Entrypoint', protectionDisposition: 'intentionally_readable', purpose: 'HTTP front controller' }
      ]
    },
    php: {
      runtimeTarget: 'Pure Modern PHP 8.3–8.5 (declare(strict_types=1), PSR-4)',
      toolchainName: 'php',
      toolchainVersion: 'PHP 8.3.6 (cli)',
      files: [
        { relPath: 'composer.json', layer: 'Packaging & PSR-4', protectionDisposition: 'intentionally_readable', purpose: 'PHP ^8.3 manifest' },
        { relPath: `src/Domain/${entity}Policy.php`, layer: 'Domain Policy', protectionDisposition: 'protected', purpose: 'Backed enum & pricing rules (WPHP02 bytecode target)' },
        { relPath: `src/Service/${entity}Engine.php`, layer: 'Application Service', protectionDisposition: 'protected', purpose: 'Quote engine (WPHP02 bytecode target)' },
        { relPath: 'src/Http/Router.php', layer: 'HTTP Routing', protectionDisposition: 'protected', purpose: 'JSON router & AIPREF Content-Usage headers' },
        { relPath: 'public/index.php', layer: 'HTTP Entrypoint', protectionDisposition: 'intentionally_readable', purpose: 'Front controller & autoloader' },
        { relPath: 'tests/smoke_test.php', layer: 'Verification', protectionDisposition: 'excluded', purpose: 'Live PHP smoke test suite' }
      ]
    },
    go: {
      runtimeTarget: 'Go 1.24–1.26 (stdlib net/http + log/slog, zero external deps)',
      toolchainName: 'go',
      toolchainVersion: 'go version go1.26.0 linux/amd64',
      files: [
        { relPath: 'go.mod', layer: 'Module', protectionDisposition: 'intentionally_readable', purpose: 'Zero-external-dependency Go module' },
        { relPath: `cmd/${slug}/main.go`, layer: 'Entrypoint', protectionDisposition: 'intentionally_readable', purpose: 'Graceful net/http server + slog JSON' },
        { relPath: 'internal/service/service.go', layer: 'Service', protectionDisposition: 'intentionally_readable', purpose: 'Domain service layer' },
        { relPath: 'internal/httpapi/handler.go', layer: 'HTTP API', protectionDisposition: 'intentionally_readable', purpose: '/healthz & /api/v1/quote with AIPREF headers' },
        { relPath: 'internal/service/service_test.go', layer: 'Unit Tests', protectionDisposition: 'excluded', purpose: 'Race-tested unit suite' }
      ]
    },
    rust: {
      runtimeTarget: 'Rust 2021 (#![forbid(unsafe_code)], zero external crates default)',
      toolchainName: 'cargo',
      toolchainVersion: 'cargo 1.85.0',
      files: [
        { relPath: 'Cargo.toml', layer: 'Crate Manifest', protectionDisposition: 'intentionally_readable', purpose: 'Zero-crate Rust 2021 manifest' },
        { relPath: 'src/lib.rs', layer: 'Library Root', protectionDisposition: 'intentionally_readable', purpose: '#![forbid(unsafe_code)] root' },
        { relPath: 'src/domain.rs', layer: 'Domain', protectionDisposition: 'intentionally_readable', purpose: 'Typed Tier enum & deterministic pricing' },
        { relPath: 'src/service.rs', layer: 'Service', protectionDisposition: 'intentionally_readable', purpose: 'Validated service facade & tests' },
        { relPath: 'src/main.rs', layer: 'CLI Entrypoint', protectionDisposition: 'intentionally_readable', purpose: 'Zero-panic JSON CLI entrypoint' }
      ]
    }
  };
  const info = meta[req.language] ?? meta.php;
  const protectedCount = info.files.filter((f) => f.protectionDisposition === 'protected').length;
  const readableCount = info.files.filter((f) => f.protectionDisposition === 'intentionally_readable').length;
  return {
    plannedAt: new Date().toISOString(),
    language: req.language,
    runtimeTarget: info.runtimeTarget,
    toolchainName: info.toolchainName,
    toolchainReady: true,
    toolchainVersion: info.toolchainVersion,
    supportsNativeBytecode: req.language === 'php' || req.language === 'laravel',
    plannedFiles: info.files,
    protectedTargetCount: protectedCount,
    readableTargetCount: readableCount,
    qualityLabel: 'Planned',
    warnings: [],
    honestQualityNotice: HONEST_QUALITY_NOTICE,
    honestProtectionBoundary: HONEST_PROTECTION_BOUNDARY_NOTICE
  };
}

export function createSimulatedMultiLangVerify(
  req: import('./types').MultiLangVerifyRequest
): import('./types').MultiLangVerifyResponse {
  const gatesByLang: Record<import('./types').CodeStudioLanguage, import('./types').NativeGateCheckDTO[]> = {
    laravel: [
      { name: 'php_syntax', command: 'php -l (all .php files)', passed: true, skipped: false, durationMs: 42, detail: 'php -l passed on 24 PHP files' },
      { name: 'laravel_smoke_test', command: 'php tests/smoke_bootstrap.php', passed: true, skipped: false, durationMs: 31, detail: 'passed (exit 0)' },
      { name: 'laravel_security_guard', command: 'LSG-001..LSG-012 + AN-001..AN-007', passed: true, skipped: false, durationMs: 18, detail: 'errors=0 warnings=0 files=28' }
    ],
    php: [
      { name: 'php_syntax', command: 'php -l (all .php files)', passed: true, skipped: false, durationMs: 24, detail: 'php -l passed on 6 PHP files' },
      { name: 'php_smoke_test', command: 'php tests/smoke_test.php', passed: true, skipped: false, durationMs: 19, detail: '{"smoke_passed":true,"total_cents":41650}' },
      { name: 'anti_null_secret_scan', command: 'AN-001..AN-007 static scan', passed: true, skipped: false, durationMs: 6, detail: 'findings=0 blocking=0' }
    ],
    go: [
      { name: 'gofmt', command: 'gofmt -l .', passed: true, skipped: false, durationMs: 12, detail: 'all Go files cleanly formatted' },
      { name: 'go_vet', command: 'go vet ./...', passed: true, skipped: false, durationMs: 140, detail: 'passed (exit 0)' },
      { name: 'go_build', command: 'go build ./...', passed: true, skipped: false, durationMs: 290, detail: 'passed (exit 0)' },
      { name: 'go_test', command: 'go test -race -count=1 ./...', passed: true, skipped: false, durationMs: 610, detail: 'ok internal/service & internal/httpapi' },
      { name: 'anti_null_secret_scan', command: 'AN-001..AN-007 static scan', passed: true, skipped: false, durationMs: 5, detail: 'findings=0 blocking=0' }
    ],
    rust: [
      { name: 'cargo_fmt', command: 'cargo fmt --check', passed: true, skipped: false, durationMs: 35, detail: 'passed (exit 0)' },
      { name: 'cargo_clippy', command: 'cargo clippy --all-targets -- -D warnings', passed: true, skipped: false, durationMs: 780, detail: '0 warnings' },
      { name: 'cargo_build', command: 'cargo build', passed: true, skipped: false, durationMs: 520, detail: 'Finished dev profile' },
      { name: 'cargo_test', command: 'cargo test', passed: true, skipped: false, durationMs: 310, detail: '3 passed; 0 failed' },
      { name: 'anti_null_secret_scan', command: 'AN-001..AN-007 static scan', passed: true, skipped: false, durationMs: 5, detail: 'findings=0 blocking=0' }
    ]
  };
  const gates = gatesByLang[req.language] ?? gatesByLang.php;
  return {
    verifiedAt: new Date().toISOString(),
    language: req.language,
    outputDir: req.targetDir,
    qualityLabel: 'Security-reviewed',
    allPassed: true,
    passedCount: gates.length,
    totalCount: gates.length,
    gates,
    antiNullingCount: 0,
    honestQualityNotice: HONEST_QUALITY_NOTICE
  };
}

export function createSimulatedMultiLangGenerate(
  req: import('./types').MultiLangGenerateRequest,
  seq = 1
): import('./types').MultiLangGenerateResponse {
  const plan = createSimulatedMultiLangPlan(req);
  const outDir = req.outputDir.trim() || `/home/developer/.wallphp/generated/${req.packageSlug || req.language}-${seq}`;
  const verification = req.runNativeGates
    ? createSimulatedMultiLangVerify({ language: req.language, targetDir: outDir })
    : undefined;
  const autoProtection =
    req.autoProtectBytecode && (req.language === 'php' || req.language === 'laravel')
      ? createSimulatedAutoEncryptResult(
          { batchLabel: `${req.projectName} (${req.language})`, engine: 'auto', localPaths: [outDir] },
          seq
        )
      : undefined;
  return {
    generatedAt: new Date().toISOString(),
    language: req.language,
    outputDir: outDir,
    qualityLabel: autoProtection ? 'Deployment-validated' : verification ? verification.qualityLabel : 'Scaffolded',
    filesWrittenCount: plan.plannedFiles.length,
    filesWritten: plan.plannedFiles.map((f) => f.relPath),
    plan,
    verification,
    autoProtection,
    warnings: [],
    honestQualityNotice: HONEST_QUALITY_NOTICE,
    honestProtectionBoundary: HONEST_PROTECTION_BOUNDARY_NOTICE
  };
}





