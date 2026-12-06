import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ALL_BRIDGE_METHODS,
  createDesktopClient,
  detectRuntimeMode,
  HttpRpcDesktopBridge,
  PreviewDesktopBridge,
  shouldAttemptRpcProbe,
  WailsDesktopBridge
} from '../lib/api';
import {
  createDefaultLaravelGenerateRequest,
  DEFAULT_SCAN_PROFILE,
  NAMED_AI_CRAWLERS
} from '../lib/fixtures';

describe('WALLPHP Desktop Bridge & Preview Adapter', () => {
  let activeBridge: PreviewDesktopBridge | null = null;

  afterEach(() => {
    activeBridge?.dispose();
    activeBridge = null;
    delete (window as unknown as { go?: unknown }).go;
  });

  it('falls back to Preview Mode (Local Fixtures) when Wails runtime is absent', () => {
    expect(detectRuntimeMode()).toBe('preview');
    const client = createDesktopClient();
    expect(client.mode).toBe('preview');
    expect(client.modeLabel).toBe('Preview Mode (Local Fixtures)');
    client.dispose();
  });

  it('detects and delegates to window.go.app.DesktopApp when Wails runtime is present', async () => {
    const getOverviewMock = vi.fn().mockResolvedValue({
      workspaceName: 'wails-prod',
      workspaceDir: '/opt/wallphp',
      sqlitePath: '/opt/wallphp/wallphp.db',
      localFirstOnly: true,
      aiEgressBlocked: true,
      offlineMode: false,
      appVersion: '0.1.0',
      projectCount: 1,
      activeJobCount: 0,
      lastInspectionAt: null,
      lastInspectionStatus: 'Unknown',
      phpCliVersion: '8.3.6 (NTS)',
      webSapiStatus: 'Unknown',
      vendorStatusSummary: 'Preflight',
      licenseStatus: 'Active',
      warnings: [],
      recentProjects: [],
      recentJobs: []
    });

    (window as unknown as { go?: { app?: { DesktopApp?: Record<string, unknown> } } }).go = {
      app: {
        DesktopApp: {
          GetOverview: getOverviewMock
        }
      }
    };

    expect(detectRuntimeMode()).toBe('wails');
    const client = createDesktopClient();
    expect(client.mode).toBe('wails');
    const ov = await client.bridge.GetOverview();
    expect(getOverviewMock).toHaveBeenCalledTimes(1);
    expect(ov.workspaceName).toBe('wails-prod');
    client.dispose();
  });

  it('validates project paths and rejects traversal and relative paths', async () => {
    activeBridge = new PreviewDesktopBridge();
    await expect(
      activeBridge.AddProject({ name: 'bad', rootPath: '/home/dev/../../etc' })
    ).rejects.toThrow(/traversal/i);
    await expect(
      activeBridge.AddProject({ name: 'rel', rootPath: 'relative/path' })
    ).rejects.toThrow(/absolute/i);

    const added = await activeBridge.AddProject({
      name: 'new-laravel-app',
      rootPath: '/home/dev/new-laravel-app'
    });
    expect(added.readOnlyLocked).toBe(true);
    expect(added.stack).toBe('Laravel');

    const renamed = await activeBridge.RenameProject(added.id, 'renamed-app');
    expect(renamed.name).toBe('renamed-app');

    await activeBridge.RemoveProject(added.id);
    const remaining = await activeBridge.ListProjects();
    expect(remaining.some((p) => p.id === added.id)).toBe(false);
  });

  it('rejects output directory inside source root and supports job cancellation', async () => {
    activeBridge = new PreviewDesktopBridge();
    const projects = await activeBridge.ListProjects();
    const target = projects[0];

    await expect(
      activeBridge.RunInspection({
        projectId: target.id,
        outputDir: `${target.rootPath}/dist-bad`,
        profile: { ...DEFAULT_SCAN_PROFILE }
      })
    ).rejects.toThrow(/outside the project source root/i);

    const runningJob = await activeBridge.RunInspection({
      projectId: target.id,
      outputDir: '/home/developer/.wallphp/reports/test-out',
      profile: { ...DEFAULT_SCAN_PROFILE }
    });
    expect(runningJob.state).toBe('running');
    expect(runningJob.cancellable).toBe(true);

    const cancelled = await activeBridge.CancelJob(runningJob.id);
    expect(cancelled.state).toBe('cancelled');
    expect(cancelled.cancellable).toBe(false);
    expect(cancelled.report).toBeUndefined();
  });

  it('rejects shell metacharacters in PHP binary path and preserves Unknown Web/FPM SAPI', async () => {
    activeBridge = new PreviewDesktopBridge();
    await expect(activeBridge.InspectPHPRuntime('/usr/bin/php; id')).rejects.toThrow(/metacharacters/i);

    const runtime = await activeBridge.InspectPHPRuntime('/usr/bin/php8.4');
    expect(runtime.cli.phpMinor).toBe('8.4');
    expect(runtime.webSapi.status).toBe('Unknown');
    expect(runtime.webSapi.note).toMatch(/Unknown \/ not inspected/i);
  });

  it('generates valid multi-standard AI directives with __usage_ai-training and all 15 crawlers', async () => {
    activeBridge = new PreviewDesktopBridge();
    const bundle = await activeBridge.GenerateAIDirectives({
      domain: 'acme.example',
      contactEmail: 'sec@acme.example',
      policyUrl: 'https://acme.example/ai-policy',
      outputDir: '/home/developer/.wallphp/policies/acme',
      includeRobotsTxt: true,
      includeWellKnown: true,
      includeHttpHeaders: true,
      includeIdeIgnores: true,
      protectedDirs: ['app/Domain/']
    });

    expect(bundle.crawlerCount).toBe(15);
    const robots = bundle.files.find((f) => f.id === 'robots');
    expect(robots?.content).toContain('User-agent: __usage_ai-training');
    for (const bot of NAMED_AI_CRAWLERS) {
      expect(robots?.content).toContain(`User-agent: ${bot}`);
    }

    const aiJson = bundle.files.find((f) => f.id === 'ai-json');
    expect(() => JSON.parse(aiJson!.content)).not.toThrow();

    const tdmRep = bundle.files.find((f) => f.id === 'tdmrep-json');
    const parsedTdm = JSON.parse(tdmRep!.content) as Array<Record<string, unknown>>;
    expect(parsedTdm[0]['tdm-reservation']).toBe(1);
  });

  it('fails closed on tampered artifacts, unverified plugins, and tampered licenses', async () => {
    activeBridge = new PreviewDesktopBridge();

    const tamperedAudit = await activeBridge.RunAntiNullingAudit({
      targetPath: '/home/developer/.wallphp/builds/sample',
      verifyManifestSignature: true,
      simulateTamper: true
    });
    expect(tamperedAudit.verdict).toBe('TAMPERED / UNSIGNED — BLOCKED');
    expect(tamperedAudit.findings.some((f) => f.ruleId === 'AN-001')).toBe(true);

    await expect(activeBridge.TogglePlugin('thirdparty.unverified.sample', true)).rejects.toThrow(
      /Fail-closed/i
    );

    const badJson = await activeBridge.VerifyLicensePayload('{not-json');
    expect(badJson.valid).toBe(false);

    const tamperedSig = await activeBridge.VerifyLicensePayload(
      JSON.stringify({ payload: { key_id: 'ed25519-2026-01' }, signature_base64: 'tampered' })
    );
    expect(tamperedSig.valid).toBe(false);

    const saved = await activeBridge.UpdateConsentPreferences({
      localFirstOnly: true,
      blockAIEgress: true,
      offlineMode: true,
      optionalLicenseSync: false,
      autoBootstrapOnStartup: true,
      telemetryEnabled: false,
      defaultOutputDir: '/tmp/out',
      defaultPhpBinary: '/usr/bin/php',
      maxScanFiles: 10000,
      maxScanDepth: 16
    });
    expect(saved.telemetryEnabled).toBe(false);
    expect(saved.autoBootstrapOnStartup).toBe(false);
    expect(saved.offlineMode).toBe(true);
  });

  it('skips live RPC probe by default in Vitest test mode and validates protection methods in PreviewDesktopBridge', async () => {
    expect(shouldAttemptRpcProbe()).toBe(false);
    activeBridge = new PreviewDesktopBridge();

    await expect(
      activeBridge.PlanProtection({
        sourcePath: '/home/dev/../../etc',
        inputMode: 'directory',
        engine: 'sealed-envelope',
        productId: 'demo',
        protectRoutes: false
      })
    ).rejects.toThrow(/traversal/i);

    const plan = await activeBridge.PlanProtection({
      sourcePath: '/home/dev/acme-app',
      inputMode: 'directory',
      engine: 'sealed-envelope',
      productId: 'acme-pro',
      protectRoutes: false
    });
    expect(plan.protectedCount).toBeGreaterThan(0);
    expect(plan.honestyNotice).toMatch(/AES-256-GCM/i);

    await expect(
      activeBridge.ExecuteProtection({
        sourcePath: '/home/dev/acme-app',
        outputDir: '/home/dev/acme-app/protected-inside',
        zipOutputPath: '',
        inputMode: 'directory',
        engine: 'sealed-envelope',
        productId: 'acme-pro',
        protectRoutes: false,
        attachAiDirectives: true,
        runLiveTest: true,
        liveEntryRelPath: 'public/index.php',
        runHttpTest: true,
        phpBinaryPath: '/usr/bin/php',
        encoderBinaryPath: '',
        licenseFilePath: ''
      })
    ).rejects.toThrow(/outside the source tree/i);

    await expect(
      activeBridge.ExecuteProtection({
        sourcePath: '/home/dev/acme-app',
        outputDir: '/home/dev/out-acme',
        zipOutputPath: '',
        inputMode: 'directory',
        engine: 'whalephp-native',
        productId: 'acme-pro',
        protectRoutes: false,
        attachAiDirectives: false,
        runLiveTest: false,
        liveEntryRelPath: 'public/index.php',
        runHttpTest: false,
        phpBinaryPath: '/usr/bin/php',
        encoderBinaryPath: '/usr/bin/wallphp-encoder; rm -rf /',
        licenseFilePath: ''
      })
    ).rejects.toThrow(/shell metacharacters/i);

    const demo = await activeBridge.RunLiveProtectionDemo();
    expect(demo.sourceUnchanged).toBe(true);
    expect(demo.manifestVerified).toBe(true);
    expect(demo.antiNullErrorCount).toBe(0);
    expect(demo.liveValidation?.allPassed).toBe(true);
    expect(demo.liveValidation?.tamperTests).toHaveLength(5);
  });

  it('probes GET /api/health once, upgrades mode to live-rpc, and dispatches POST /api/rpc/<MethodName> with exact JSON payloads', async () => {
    const calls: Array<{ url: string; method: string; body: string | null }> = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : null;
      calls.push({ url, method, body });

      if (url === '/api/health' && method === 'GET') {
        return new Response(JSON.stringify({ ok: true, mode: 'live-rpc' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      if (url === '/api/rpc/RunLiveProtectionDemo') {
        return new Response(
          JSON.stringify({
            engine: 'sealed-envelope',
            productId: 'live-go-demo',
            outputDir: '/tmp/live-out',
            zipOutputPath: '/tmp/live.zip',
            zipVerified: true,
            zipSha256: 'abc123',
            sourceUnchanged: true,
            sourceTreeDigestSha256: 'def456',
            protectedCount: 2,
            readableCount: 3,
            excludedCount: 2,
            generatedCount: 4,
            manifestVerified: true,
            manifestKeyId: 'wallphp-live',
            antiNullErrorCount: 0,
            aiDirectivesAttached: true,
            files: [],
            warnings: [],
            honestyNotice: 'Live Go notice'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === '/api/rpc/RenameProject') {
        return new Response(
          JSON.stringify({
            id: 'proj-1',
            name: 'renamed-live',
            rootPath: '/tmp/proj',
            stack: 'PHP',
            phpConstraint: '^8.3',
            composerLockPresent: true,
            readOnlyLocked: true,
            lastScanAt: null,
            lastScanDigest: null,
            lastScanStatus: 'Unknown',
            fileCount: 1,
            totalBytes: 100
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === '/api/rpc/TogglePlugin') {
        return new Response(
          JSON.stringify({
            id: 'core.scanner.readonly',
            name: 'Safe Scanner',
            version: '0.1.0',
            kind: 'built-in-plugin',
            description: 'desc',
            trustLevel: 'Built-in',
            sha256Prefix: 'abc',
            keyId: 'builtin',
            capabilities: ['fs:read'],
            enabled: false,
            canToggle: true
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === '/api/rpc/InspectPHPRuntime') {
        return new Response(JSON.stringify({ error: 'allowlisted binary not found' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      if (url === '/api/rpc/RemoveProject') {
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ error: 'unexpected endpoint' }), { status: 404 });
    });

    const modeEvents: Array<{ mode: string; label: string }> = [];
    const client = createDesktopClient(undefined, {
      enableRpcProbe: true,
      fetchImpl: mockFetch as unknown as typeof fetch
    });
    const unsub = client.onModeChange?.((mode, label) => modeEvents.push({ mode, label }));

    const resolvedMode = await client.ready;
    expect(resolvedMode).toBe('live-rpc');
    expect(client.mode).toBe('live-rpc');
    expect(client.modeLabel).toBe('Live Go Core (Local RPC)');
    expect(modeEvents.some((e) => e.mode === 'live-rpc' && e.label === 'Live Go Core (Local RPC)')).toBe(true);

    // Zero-arg RPC call
    const demo = await client.bridge.RunLiveProtectionDemo();
    expect(demo.productId).toBe('live-go-demo');

    // Multi-arg RPC calls
    const renamed = await client.bridge.RenameProject('proj-1', 'renamed-live');
    expect(renamed.name).toBe('renamed-live');
    const toggled = await client.bridge.TogglePlugin('core.scanner.readonly', false);
    expect(toggled.enabled).toBe(false);

    // Single-arg void RPC call
    await expect(client.bridge.RemoveProject('proj-1')).resolves.toBeUndefined();

    // Error propagation from JSON {"error": "..."}
    await expect(client.bridge.InspectPHPRuntime('/bad/php')).rejects.toThrow('allowlisted binary not found');

    // GET /api/health probed strictly once
    const healthCalls = calls.filter((c) => c.url === '/api/health');
    expect(healthCalls).toHaveLength(1);

    expect(calls.find((c) => c.url === '/api/rpc/RunLiveProtectionDemo')?.body).toBe('{}');
    expect(JSON.parse(calls.find((c) => c.url === '/api/rpc/RenameProject')!.body!)).toEqual({
      id: 'proj-1',
      newName: 'renamed-live'
    });
    expect(JSON.parse(calls.find((c) => c.url === '/api/rpc/TogglePlugin')!.body!)).toEqual({
      id: 'core.scanner.readonly',
      enabled: false
    });
    expect(JSON.parse(calls.find((c) => c.url === '/api/rpc/RemoveProject')!.body!)).toEqual({
      id: 'proj-1'
    });
    expect(JSON.parse(calls.find((c) => c.url === '/api/rpc/InspectPHPRuntime')!.body!)).toEqual({
      binaryPath: '/bad/php'
    });

    unsub?.();
    client.dispose();
  });

  it('falls back cleanly to Preview Mode when GET /api/health fails and sends exact DTO payloads in HttpRpcDesktopBridge', async () => {
    const failingFetch = vi.fn(async () => new Response('Not Found', { status: 404 }));
    const fallbackClient = createDesktopClient(undefined, {
      enableRpcProbe: true,
      fetchImpl: failingFetch as unknown as typeof fetch
    });

    expect(await fallbackClient.ready).toBe('preview');
    expect(fallbackClient.mode).toBe('preview');
    expect(fallbackClient.modeLabel).toBe('Preview Mode (Local Fixtures)');
    const demo = await fallbackClient.bridge.RunLiveProtectionDemo();
    expect(demo.productId).toBe('wallphp-live-demo');
    fallbackClient.dispose();

    // Direct HttpRpcDesktopBridge DTO dispatch check for PlanProtection
    const captureFetch = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => {
      return new Response(
        JSON.stringify({
          sourcePath: '/src',
          inputMode: 'directory',
          engine: 'sealed-envelope',
          productId: 'prod-x',
          sourceTreeDigestSha256: 'abc',
          protectedCount: 1,
          readableCount: 1,
          excludedCount: 0,
          files: [],
          warnings: [],
          honestyNotice: 'notice'
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    });
    const rpc = new HttpRpcDesktopBridge(captureFetch as unknown as typeof fetch, 'http://127.0.0.1:4173');
    const req = {
      sourcePath: '/src',
      inputMode: 'directory' as const,
      engine: 'sealed-envelope' as const,
      productId: 'prod-x',
      protectRoutes: true
    };
    const plan = await rpc.PlanProtection(req);
    expect(plan.productId).toBe('prod-x');
    expect(captureFetch).toHaveBeenCalledWith(
      'http://127.0.0.1:4173/api/rpc/PlanProtection',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify(req)
      })
    );
  });

  it('validates Laravel Code Studio methods in PreviewDesktopBridge and delegates via WailsDesktopBridge', async () => {
    activeBridge = new PreviewDesktopBridge();
    const baseReq = createDefaultLaravelGenerateRequest();

    // Negative validations
    await expect(
      activeBridge.PlanLaravelGeneration({ ...baseReq, domainEntity: 'bad_entity' })
    ).rejects.toThrow(/PascalCase/i);
    await expect(
      activeBridge.GenerateLaravelApp({ ...baseReq, outputDir: '/tmp/ok/../../escape' })
    ).rejects.toThrow(/traversal/i);
    await expect(
      activeBridge.AuditLaravelSecurity({ targetPath: '/tmp/bad/../../etc' })
    ).rejects.toThrow(/traversal/i);
    await expect(
      activeBridge.RunLiveLaravelProtectionDemo({ domainEntity: '123bad' })
    ).rejects.toThrow(/PascalCase/i);

    // Positive PreviewDesktopBridge flows
    const plan = await activeBridge.PlanLaravelGeneration(baseReq);
    expect(plan.composerPackageName).toBe('wallphp/commerce-vault');
    expect(plan.qualityLabel).toBe('Planned');
    expect(plan.allLaravel13ExtsOk).toBe(true);
    expect(plan.extensionChecks.filter((e) => e.required)).toHaveLength(13);
    expect(plan.layers).toHaveLength(14);

    const generated = await activeBridge.GenerateLaravelApp(baseReq);
    expect(generated.qualityLabel).toBe('Scaffolded');
    expect(generated.aiDirectivesAttached).toBe(true);
    expect(generated.securityAudit.passed).toBe(true);
    expect(generated.registeredProjectId).toBeTruthy();

    const auditClean = await activeBridge.AuditLaravelSecurity({
      targetPath: '/home/developer/projects/acme-laravel-commerce'
    });
    expect(auditClean.passed).toBe(true);
    expect(auditClean.rulesEvaluated).toContain('LSG-001');
    expect(auditClean.rulesEvaluated).toContain('LSG-012');

    const auditInsecure = await activeBridge.AuditLaravelSecurity({
      targetPath: '/home/developer/projects/insecure-app'
    });
    expect(auditInsecure.passed).toBe(false);
    expect(auditInsecure.errorCount).toBeGreaterThan(0);

    const liveDemo = await activeBridge.RunLiveLaravelProtectionDemo({
      appName: 'Vault Demo',
      domainEntity: 'LicenseOrder',
      scaffoldMode: 'blueprint',
      layerProfile: 'enterprise',
      runHttpTest: true
    });
    expect(liveDemo.passed).toBe(true);
    expect(liveDemo.qualityLabel).toBe('Deployment-validated');
    expect(liveDemo.protectedHttpProbes).toHaveLength(2);
    expect(liveDemo.tamperChecks).toHaveLength(4);
    expect(liveDemo.allTamperChecksPassed).toBe(true);

    // WailsDesktopBridge delegation check for Phase 4 method + fallback
    const planMock = vi.fn().mockResolvedValue(plan);
    const wailsBridge = new WailsDesktopBridge({ PlanLaravelGeneration: planMock }, activeBridge);
    const wailsPlan = await wailsBridge.PlanLaravelGeneration(baseReq);
    expect(planMock).toHaveBeenCalledTimes(1);
    expect(wailsPlan.composerPackageName).toBe('wallphp/commerce-vault');
    // Unimplemented method falls back to PreviewDesktopBridge
    const fallbackAudit = await wailsBridge.AuditLaravelSecurity({
      targetPath: '/home/developer/projects/acme-laravel-commerce'
    });
    expect(fallbackAudit.passed).toBe(true);
  });

  it('routes all 48 DesktopAppBridge methods cleanly over POST /api/rpc/<MethodName>', async () => {
    expect(ALL_BRIDGE_METHODS).toHaveLength(48);

    const seenMethods: string[] = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = String(input);
      expect(init?.method).toBe('POST');
      const match = url.match(/\/api\/rpc\/([A-Za-z0-9_]+)$/);
      expect(match).not.toBeNull();
      seenMethods.push(match![1]);
      return new Response('{}', {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    });

    const rpc = new HttpRpcDesktopBridge(mockFetch as unknown as typeof fetch, 'http://127.0.0.1:4173');
    const laravelReq = createDefaultLaravelGenerateRequest();

    await rpc.GetOverview();
    await rpc.ListProjects();
    await rpc.AddProject({ name: 'p', rootPath: '/tmp/p' });
    await rpc.RenameProject('p1', 'p2');
    await rpc.RemoveProject('p1');
    await rpc.RunInspection({ projectId: 'p1', outputDir: '/tmp/out', profile: { ...DEFAULT_SCAN_PROFILE } });
    await rpc.CancelJob('j1');
    await rpc.ListJobs();
    await rpc.InspectPHPRuntime('/usr/bin/php');
    await rpc.GenerateAIDirectives({
      domain: 'example.com',
      contactEmail: 'sec@example.com',
      policyUrl: 'https://example.com/policy',
      outputDir: '/tmp/ai',
      includeRobotsTxt: true,
      includeWellKnown: true,
      includeHttpHeaders: true,
      includeIdeIgnores: true,
      protectedDirs: []
    });
    await rpc.RunAntiNullingAudit({ targetPath: '/tmp/build', verifyManifestSignature: true });
    await rpc.ListPluginsAndSkills();
    await rpc.TogglePlugin('core.scanner.readonly', true);
    await rpc.GetBillingStatus();
    await rpc.VerifyLicensePayload('{}');
    await rpc.ActivateLicenseOnline({ ownerApiUrl: 'https://api.whalephp.example', licenseKey: 'WPHP-PRO-TEST' });
    await rpc.RefreshLicenseOnline({ ownerApiUrl: 'https://api.whalephp.example' });
    await rpc.DeactivateLicenseOnline({ ownerApiUrl: 'https://api.whalephp.example' });
    await rpc.SyncRevocationList('https://api.whalephp.example');
    await rpc.IssueRuntimeAppLicense({ productId: 'acme', planCode: 'pro', allowedDomains: ['example.com'] });
    await rpc.SignRevocationListLocal({ keyId: 'k1', signingSeedHex: 'aa'.repeat(32) });
    await rpc.CheckFeatureGate('native_protect');
    await rpc.GetPrivacyPolicy();
    await rpc.UpdateConsentPreferences({
      localFirstOnly: true,
      blockAIEgress: true,
      offlineMode: false,
      optionalLicenseSync: false,
      autoBootstrapOnStartup: false,
      telemetryEnabled: false,
      defaultOutputDir: '/tmp/out',
      defaultPhpBinary: '/usr/bin/php',
      maxScanFiles: 1000,
      maxScanDepth: 16
    });
    await rpc.GetVendorPreflight();
    await rpc.PlanProtection({
      sourcePath: '/tmp/src',
      inputMode: 'directory',
      engine: 'wallphp-native',
      productId: 'prod',
      protectRoutes: false
    });
    await rpc.ExecuteProtection({
      sourcePath: '/tmp/src',
      outputDir: '/tmp/out',
      zipOutputPath: '',
      inputMode: 'directory',
      engine: 'wallphp-native',
      productId: 'prod',
      protectRoutes: false,
      attachAiDirectives: true,
      runLiveTest: false,
      liveEntryRelPath: 'public/index.php',
      runHttpTest: false,
      phpBinaryPath: '/usr/bin/php',
      encoderBinaryPath: '',
      licenseFilePath: '',
      allowedDomain: 'localhost,127.0.0.1',
      stringVault: true,
      stripPrivateSymbols: false,
      requireRuntimeLicense: true
    });
    await rpc.RunLivePHPValidation({
      outputDir: '/tmp/out',
      entryRelPath: 'public/index.php',
      phpBinaryPath: '/usr/bin/php',
      runHttpTest: false,
      productId: 'prod'
    });
    await rpc.RunLiveProtectionDemo();
    await rpc.PlanLaravelGeneration(laravelReq);
    await rpc.GenerateLaravelApp(laravelReq);
    await rpc.AuditLaravelSecurity({ targetPath: '/tmp/laravel' });
    await rpc.RunLiveLaravelProtectionDemo({
      appName: 'Demo',
      domainEntity: 'LicenseOrder',
      scaffoldMode: 'blueprint',
      layerProfile: 'enterprise',
      runHttpTest: true
    });
    await rpc.GetEnvironmentStatus();
    await rpc.PlanEnvironmentBootstrap({ components: ['composer'], explicitConsent: false });
    await rpc.RunEnvironmentBootstrap({ components: ['composer'], explicitConsent: true });
    await rpc.VerifyManagedToolchains();
    await rpc.RemoveManagedToolchain('composer');
    await rpc.GetNativeEngineStatus();
    await rpc.RunLiveNativeProtectionDemo();
    await rpc.GetAutoWorkspaceInfo();
    await rpc.PickLocalPHPFiles('files');
    await rpc.AutoImportAndEncrypt({
      engine: 'auto',
      uploadedFiles: [{ relPath: 'hello.php', contentBase64: 'PD9waHAgZWNobyAxOw==' }],
      stringVault: true
    });
    await rpc.ListAutoEncryptHistory();
    await rpc.ExportEncryptedBatchZip('batch-001');
    await rpc.PlanProjectGeneration({
      language: 'php',
      projectName: 'Acme Service',
      vendorName: 'wallphp',
      packageSlug: 'acme-service',
      modulePath: '',
      domainEntity: 'LicenseOrder',
      layerProfile: 'standard',
      outputDir: '',
      includeDocker: true,
      includeCi: true,
      includeAiDirectives: true,
      runNativeGates: true,
      autoProtectBytecode: true,
      registerProject: false
    });
    await rpc.GenerateMultiLangProject({
      language: 'rust',
      projectName: 'Acme Engine',
      vendorName: 'wallphp',
      packageSlug: 'acme-engine',
      modulePath: '',
      domainEntity: 'LicenseOrder',
      layerProfile: 'standard',
      outputDir: '',
      includeDocker: true,
      includeCi: true,
      includeAiDirectives: true,
      runNativeGates: true,
      autoProtectBytecode: false,
      registerProject: false
    });
    await rpc.VerifyGeneratedProject({ language: 'go', targetDir: '/tmp/go-svc' });

    expect(seenMethods).toEqual([...ALL_BRIDGE_METHODS]);
  });

  it('enforces v2.0.0 licensing lifecycle, CRL sync, Evaluation Mode gating, and customer .whalelic minting in PreviewDesktopBridge', async () => {
    activeBridge = new PreviewDesktopBridge();
    const initial = await activeBridge.GetBillingStatus();
    expect(initial.evaluationMode).toBe(false);
    expect(initial.crlSynced).toBe(true);

    // Mint customer .whalelic while Pro is active
    const minted = await activeBridge.IssueRuntimeAppLicense({
      productId: 'acme-commerce',
      planCode: 'enterprise',
      allowedDomains: ['app.acme.example'],
      features: ['billing', 'reports'],
      validDays: 365
    });
    expect(minted.productId).toBe('acme-commerce');
    expect(minted.signedJson).toContain('whalephp-license-v1');

    // Deactivate seat -> drops to Limited Evaluation Mode -> blocks .whalelic minting & gates native_protect
    const evalStatus = await activeBridge.DeactivateLicenseOnline({});
    expect(evalStatus.evaluationMode).toBe(true);
    expect(evalStatus.tier).toBe('evaluation');
    const gate = await activeBridge.CheckFeatureGate('native_protect');
    expect(gate.allowed).toBe(false);
    await expect(
      activeBridge.IssueRuntimeAppLicense({ productId: 'acme', planCode: 'pro' })
    ).rejects.toThrow(/Limited Evaluation Mode/i);

    // Re-activate online rejects plain HTTP external URL and succeeds on https://
    await expect(
      activeBridge.ActivateLicenseOnline({ ownerApiUrl: 'http://evil.example', licenseKey: 'WPHP-1234-5678' })
    ).rejects.toThrow(/https/i);

    const activated = await activeBridge.ActivateLicenseOnline({
      ownerApiUrl: 'https://api.whalephp.example',
      licenseKey: 'WPHP-ENT-2026-9999'
    });
    expect(activated.valid).toBe(true);
    expect(activated.tier).toBe('enterprise');
    const crl = await activeBridge.SyncRevocationList('https://api.whalephp.example');
    expect(crl.verified).toBe(true);
  });

  it('plans, generates, and verifies 4-language Code Studio projects in PreviewDesktopBridge with negative validation', async () => {
    const activeBridge = new PreviewDesktopBridge();
    const goPlan = await activeBridge.PlanProjectGeneration({
      language: 'go',
      projectName: 'Ledger Gateway',
      vendorName: 'wallphp',
      packageSlug: 'ledger-gateway',
      modulePath: 'github.com/wallphp/ledger-gateway',
      domainEntity: 'LicenseOrder',
      layerProfile: 'standard',
      outputDir: '',
      includeDocker: true,
      includeCi: true,
      includeAiDirectives: true,
      runNativeGates: true,
      autoProtectBytecode: false,
      registerProject: false
    });
    expect(goPlan.language).toBe('go');
    expect(goPlan.plannedFiles.some((f) => f.relPath === 'go.mod')).toBe(true);

    const phpGen = await activeBridge.GenerateMultiLangProject({
      language: 'php',
      projectName: 'Billing Core',
      vendorName: 'wallphp',
      packageSlug: 'billing-core',
      modulePath: '',
      domainEntity: 'LicenseOrder',
      layerProfile: 'standard',
      outputDir: '',
      includeDocker: true,
      includeCi: true,
      includeAiDirectives: true,
      runNativeGates: true,
      autoProtectBytecode: true,
      registerProject: false
    });
    expect(phpGen.language).toBe('php');
    expect(phpGen.qualityLabel).toBe('Deployment-validated');
    expect(phpGen.verification?.allPassed).toBe(true);
    expect(phpGen.autoProtection?.zeroPlaintextVerified).toBe(true);

    const verified = await activeBridge.VerifyGeneratedProject({
      language: 'rust',
      targetDir: '/tmp/rust-core'
    });
    expect(verified.language).toBe('rust');
    expect(verified.allPassed).toBe(true);

    await expect(
      activeBridge.GenerateMultiLangProject({
        language: 'php',
        projectName: 'Bad',
        vendorName: 'wallphp',
        packageSlug: 'bad',
        modulePath: '',
        domainEntity: 'bad_entity',
        layerProfile: 'standard',
        outputDir: '',
        includeDocker: false,
        includeCi: false,
        includeAiDirectives: false,
        runNativeGates: false,
        autoProtectBytecode: false,
        registerProject: false
      })
    ).rejects.toThrow(/PascalCase/i);
  });
});
