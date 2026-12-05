import { afterEach, describe, expect, it, vi } from 'vitest';
import { createDesktopClient, detectRuntimeMode, PreviewDesktopBridge } from '../lib/api';
import { DEFAULT_SCAN_PROFILE, NAMED_AI_CRAWLERS } from '../lib/fixtures';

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
      telemetryEnabled: false,
      defaultOutputDir: '/tmp/out',
      defaultPhpBinary: '/usr/bin/php',
      maxScanFiles: 10000,
      maxScanDepth: 16
    });
    expect(saved.telemetryEnabled).toBe(false);
    expect(saved.offlineMode).toBe(true);
  });
});
