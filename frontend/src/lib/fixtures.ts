import type {
  AIDirectiveBundle,
  AIDirectiveProfile,
  AntiNullingAuditRequest,
  AntiNullingAuditResult,
  BillingStatusResponse,
  ConsentPreferences,
  InspectionReport,
  JobRecord,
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
      id: 'warn-vendor-not-detected',
      severity: 'info',
      title: 'Licensed vendor encoders not configured locally',
      detail:
        'PHPcube V2 and ionCube Encoder 15 are currently in read-only preflight mode (Vendor-stated / Not Detected). Dry-run inspections and AI policy packs work without vendor binaries.',
      actionLabel: 'Review Vendor Preflight',
      targetView: 'runtime'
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
    planTier: 'WALLPHP Pro Workstation',
    keyId: 'ed25519-2026-01',
    signatureVerified: true,
    seatsUsed: 1,
    seatsMax: 3,
    issuedAt: '2026-11-01T00:00:00Z',
    expiresAt: '2027-11-01T00:00:00Z',
    offlineGraceDaysRemaining: 14,
    deviceHashPrefix: 'sha256:9c41e8b0a372...',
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
    'Web/FPM SAPI: Unknown / not inspected from desktop CLI; confirm target hosting PHP API and loader before deployment.'
  ];
  if (req.engine === 'phpcube') {
    warnings.push(
      'PHPcube V2 requires an official customer-licensed CLI binary/script and exact ABI-matching phpcube.so on the target host (Vendor-stated).'
    );
  } else if (req.engine === 'ioncube') {
    warnings.push(
      'ionCube Encoder 15 requires an official commercial encoder CLI and matching ionCube Loader v15.x on the target host (Vendor-stated).'
    );
  }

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
    honestyNotice: SEALED_ENVELOPE_HONESTY_NOTICE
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

