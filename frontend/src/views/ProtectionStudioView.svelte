<script lang="ts">
  import type {
    AutoEncryptHistoryItem,
    AutoEncryptResult,
    AutoEngineChoice,
    AutoWorkspaceInfo,
    CompatibilityStatus,
    DesktopAppBridge,
    LiveNativeDemoResponse,
    LivePHPValidationResult,
    ProtectionDisposition,
    ProtectionEngine,
    ProtectionExecuteResult,
    ProtectionFilePlanDTO,
    ProtectionInputMode,
    ProtectionPlanResult,
    UploadedFileDTO
  } from '../lib/types';
  import { NATIVE_ENGINE_HONESTY_NOTICE, SEALED_ENVELOPE_HONESTY_NOTICE } from '../lib/fixtures';
  import { formatBytes, formatUtcTimestamp } from '../lib/format';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';

  interface Props {
    bridge: DesktopAppBridge;
    onToast: (message: string) => void;
  }

  let { bridge, onToast }: Props = $props();

  interface EngineOption {
    id: ProtectionEngine;
    name: string;
    badge: CompatibilityStatus;
    spec: string;
    description: string;
  }

  interface StagedUploadItem {
    relPath: string;
    sizeBytes: number;
    contentBase64: string;
  }

  const ENGINE_OPTIONS: EngineOption[] = [
    {
      id: 'wallphp-native',
      name: 'WhalePHP Native Engine (whalephp · WPHP04 String-Vault Bytecode)',
      badge: 'Verified',
      spec: '100% First-Party Rust OpenSSL 3 + Hardened Runtime-Only C Zend Extension (whalephp) · WPHPBC04 String Vault · .whalelic + Signed CRL · 1 ELF Symbol · Zero eval()',
      description:
        'Our own 100% first-party PHP bytecode compiler & hardened runtime-only Zend loader (whalephp.so / php_whalephp.dll). Precompiles PHP into WPHPBC04 binary AST-bytecode with keyed string-literal vaulting and optional final-class private-symbol stripping (0 source, 0 docblocks, 0 local variable names, 0 plaintext strings), armors it in 7-bit ASCII Base64 with Ed25519 + AES-256-GCM + HKDF-SHA256, and enforces .whalelic runtime licenses, Ed25519 signed CRLs, and pre-decrypt anti-debugger guards.'
    },
    {
      id: 'sealed-envelope',
      name: 'WhalePHP Portable Envelope (Shared-Host Fallback)',
      badge: 'Verified',
      spec: '100% First-Party Zero-Extension · WALLPHP-ENV-V1 · AES-256-GCM + Ed25519',
      description:
        'First-party zero-extension fallback for restricted shared hosts (cPanel/Hostinger) and instant Windows/Linux local PHP execution. Requires only standard PHP openssl + sodium extensions.'
    }
  ];

  // Auto-Managed Workspace & 1-Click Automated Import/Encrypt state
  let workspaceInfo = $state<AutoWorkspaceInfo | null>(null);
  let autoHistory = $state<AutoEncryptHistoryItem[]>([]);
  let stagedUploads = $state<StagedUploadItem[]>([]);
  let autoEncryptOnImport = $state(true);
  let autoEngine = $state<AutoEngineChoice>('auto');
  let autoRunLiveTest = $state(true);
  let dragOver = $state(false);
  let autoEncrypting = $state(false);
  let downloadingBatchId = $state<string | null>(null);
  let autoResult = $state<AutoEncryptResult | null>(null);
  let evaluationModeActive = $state(false);

  let multiFileInputEl: HTMLInputElement | null = null;
  let folderInputEl: HTMLInputElement | null = null;
  let zipInputEl: HTMLInputElement | null = null;

  // Advanced / Manual configuration form state (auto-populated from real OS paths on load)
  let engine = $state<ProtectionEngine>('wallphp-native');
  let inputMode = $state<ProtectionInputMode>('directory');
  let sourcePath = $state('/home/developer/projects/acme-laravel-commerce');
  let outputDir = $state('/home/developer/.wallphp/builds/acme-protected');
  let zipOutputPath = $state('/home/developer/.wallphp/builds/acme-protected.zip');
  let productId = $state('wallphp-app');
  let allowedDomain = $state('localhost,127.0.0.1');
  let expiresAtUnix = $state('');
  let strictRuntime = $state(true);
  let stringVault = $state(true);
  let stripPrivateSymbols = $state(false);
  let requireRuntimeLicense = $state(false);
  let evaluationDemo = $state(false);
  let protectRoutes = $state(false);
  let attachAiDirectives = $state(true);
  let runLiveTest = $state(true);
  let liveEntryRelPath = $state('public/index.php');
  let runHttpTest = $state(true);
  let phpBinaryPath = $state('/usr/bin/php');
  let pathsInitialized = $state(false);

  // Action & result state
  let runningNativeDemo = $state(false);
  let runningDemo = $state(false);
  let planning = $state(false);
  let executing = $state(false);
  let validatingLive = $state(false);
  let error = $state<string | null>(null);
  let statusNotice = $state<string | null>(null);

  let nativeDemoResult = $state<LiveNativeDemoResponse | null>(null);
  let planResult = $state<ProtectionPlanResult | null>(null);
  let executeResult = $state<ProtectionExecuteResult | null>(null);
  let liveValidationOverride = $state<LivePHPValidationResult | null>(null);

  // File disposition table filters
  let dispositionFilter = $state<'all' | ProtectionDisposition>('all');
  let fileSearchQuery = $state('');

  const busy = $derived(
    autoEncrypting || runningNativeDemo || runningDemo || planning || executing || validatingLive
  );

  const activeHonestyNotice = $derived(
    nativeDemoResult?.honestyNotice ||
      autoResult?.execution.honestyNotice ||
      executeResult?.honestyNotice ||
      planResult?.honestyNotice ||
      (engine === 'wallphp-native' ? NATIVE_ENGINE_HONESTY_NOTICE : SEALED_ENVELOPE_HONESTY_NOTICE)
  );

  const activeFiles = $derived<ProtectionFilePlanDTO[]>(
    executeResult?.files ?? planResult?.files ?? []
  );

  const activeWarnings = $derived<string[]>(
    executeResult?.warnings ?? planResult?.warnings ?? []
  );

  const activeSourceDigest = $derived(
    executeResult?.sourceTreeDigestSha256 || planResult?.sourceTreeDigestSha256 || ''
  );

  const counts = $derived.by(() => {
    if (executeResult) {
      return {
        protectedCount: executeResult.protectedCount,
        readableCount: executeResult.readableCount,
        excludedCount: executeResult.excludedCount,
        generatedCount: executeResult.generatedCount
      };
    }
    if (planResult) {
      return {
        protectedCount: planResult.protectedCount,
        readableCount: planResult.readableCount,
        excludedCount: planResult.excludedCount,
        generatedCount: 0
      };
    }
    return {
      protectedCount: 0,
      readableCount: 0,
      excludedCount: 0,
      generatedCount: 0
    };
  });

  const filteredFiles = $derived.by(() => {
    const query = fileSearchQuery.trim().toLowerCase();
    return activeFiles.filter((file) => {
      if (dispositionFilter !== 'all' && file.disposition !== dispositionFilter) {
        return false;
      }
      if (!query) return true;
      return (
        file.relPath.toLowerCase().includes(query) ||
        file.reason.toLowerCase().includes(query) ||
        file.disposition.toLowerCase().includes(query)
      );
    });
  });

  const activeLiveValidation = $derived<LivePHPValidationResult | null>(
    liveValidationOverride ?? executeResult?.liveValidation ?? null
  );

  const stagedTotalBytes = $derived(
    stagedUploads.reduce((acc, item) => acc + item.sizeBytes, 0)
  );

  async function loadAutoWorkspace() {
    try {
      const [info, billingInfo] = await Promise.all([
        bridge.GetAutoWorkspaceInfo(),
        bridge.GetBillingStatus().catch(() => null)
      ]);
      workspaceInfo = info;
      autoHistory = info.recentBatches ?? [];
      if (billingInfo) {
        evaluationModeActive = Boolean(billingInfo.evaluationMode);
        if (billingInfo.evaluationMode) {
          evaluationDemo = true;
        }
      }
      if (!pathsInitialized && info.dataDir) {
        pathsInitialized = true;
        const sep = info.hostOs === 'windows' ? '\\' : '/';
        if (info.activePhpBinary) {
          phpBinaryPath = info.activePhpBinary;
        }
        if (info.importsDir) {
          sourcePath = info.importsDir;
        }
        if (info.encryptedDir) {
          outputDir = `${info.encryptedDir}${sep}manual-build`;
        }
        if (info.exportsDir) {
          zipOutputPath = `${info.exportsDir}${sep}manual-build.zip`;
        }
      }
    } catch {
      // Keep graceful defaults if backend probe fails
    }
  }

  $effect(() => {
    void loadAutoWorkspace();
  });

  function arrayBufferToBase64(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
      binary += String.fromCharCode(...slice);
    }
    return btoa(binary);
  }

  function utf8ToBase64(text: string): string {
    const encoded = new TextEncoder().encode(text);
    let binary = '';
    for (let i = 0; i < encoded.length; i++) {
      binary += String.fromCharCode(encoded[i]);
    }
    return btoa(binary);
  }

  async function readBrowserFileToStaged(file: File): Promise<StagedUploadItem> {
    const webkitRel = (file as File & { webkitRelativePath?: string }).webkitRelativePath;
    const rawRel = webkitRel && webkitRel.trim().length > 0 ? webkitRel.trim() : file.name;
    const relPath = rawRel.replace(/\\/g, '/').replace(/^\/+/, '');
    const buffer =
      typeof file.arrayBuffer === 'function'
        ? await file.arrayBuffer()
        : await new Promise<ArrayBuffer>((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => resolve(reader.result as ArrayBuffer);
            reader.onerror = () => reject(reader.error ?? new Error('Unable to read selected file'));
            reader.readAsArrayBuffer(file);
          });
    return {
      relPath,
      sizeBytes: file.size || buffer.byteLength,
      contentBase64: arrayBufferToBase64(buffer)
    };
  }

  function mergeStagedItems(incoming: StagedUploadItem[]) {
    const byLower = new Map<string, StagedUploadItem>();
    for (const item of stagedUploads) {
      byLower.set(item.relPath.toLowerCase(), item);
    }
    for (const item of incoming) {
      byLower.set(item.relPath.toLowerCase(), item);
    }
    stagedUploads = Array.from(byLower.values());
  }

  async function ingestFileList(fileList: FileList | File[] | null, labelHint?: string) {
    if (!fileList || fileList.length === 0) return;
    error = null;
    try {
      const files = Array.from(fileList);
      const parsed: StagedUploadItem[] = [];
      for (const file of files) {
        parsed.push(await readBrowserFileToStaged(file));
      }
      mergeStagedItems(parsed);
      statusNotice = `Imported ${parsed.length} file(s) ready for automated encryption.`;
      if (autoEncryptOnImport) {
        await runAutoEncryptUploaded(stagedUploads, labelHint);
      } else {
        onToast(`Added ${parsed.length} file(s) to queue — click "Encrypt All Files (1-Click)"`);
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to read imported PHP files.';
      statusNotice = null;
    }
  }

  async function handleFileInputChange(event: Event, labelHint?: string) {
    const input = event.currentTarget as HTMLInputElement;
    const files = input.files;
    await ingestFileList(files, labelHint);
    input.value = '';
  }

  async function handleSelectFilesClick(mode: 'files' | 'directory' | 'zip') {
    error = null;
    if (workspaceInfo?.nativeDialogsAvailable) {
      try {
        const picked = await bridge.PickLocalPHPFiles(mode);
        if (picked && picked.length > 0) {
          await runAutoEncryptLocalPaths(picked);
        }
        return;
      } catch {
        // Fall through seamlessly to browser multi-file / folder input
      }
    }
    if (mode === 'directory') {
      folderInputEl?.click();
    } else if (mode === 'zip') {
      zipInputEl?.click();
    } else {
      multiFileInputEl?.click();
    }
  }

  function handleDragOver(event: DragEvent) {
    event.preventDefault();
    dragOver = true;
  }

  function handleDragLeave(event: DragEvent) {
    event.preventDefault();
    dragOver = false;
  }

  async function handleDrop(event: DragEvent) {
    event.preventDefault();
    dragOver = false;
    const files = event.dataTransfer?.files ?? null;
    await ingestFileList(files, 'Dropped PHP Batch');
  }

  function removeStagedFile(relPath: string) {
    stagedUploads = stagedUploads.filter((f) => f.relPath !== relPath);
  }

  function clearStagedFiles() {
    stagedUploads = [];
    onToast('Cleared staged import queue');
  }

  async function runAutoEncryptUploaded(items: StagedUploadItem[], batchLabel?: string) {
    if (items.length === 0) {
      error = 'Import at least one PHP file, folder, or ZIP archive first.';
      return;
    }
    autoEncrypting = true;
    error = null;
    statusNotice = `Automatically importing and encrypting ${items.length} file(s)...`;
    try {
      const parsedExpiry = expiresAtUnix.trim() ? Number.parseInt(expiresAtUnix.trim(), 10) : 0;
      const uploadedFiles: UploadedFileDTO[] = items.map((item) => ({
        relPath: item.relPath,
        contentBase64: item.contentBase64
      }));
      const result = await bridge.AutoImportAndEncrypt({
        batchLabel: batchLabel || undefined,
        uploadedFiles,
        engine: autoEngine,
        productId: productId.trim() || undefined,
        allowedDomain: allowedDomain.trim() || undefined,
        expiresAtUnix: Number.isFinite(parsedExpiry) && parsedExpiry > 0 ? parsedExpiry : 0,
        strictRuntime,
        stringVault,
        stripPrivateSymbols,
        requireRuntimeLicense,
        evaluationDemo,
        attachAiDirectives,
        runLiveTest: autoRunLiveTest,
        runHttpTest: autoRunLiveTest && runHttpTest
      });
      applyAutoEncryptSuccess(result);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Automated PHP encryption failed.';
      statusNotice = null;
    } finally {
      autoEncrypting = false;
    }
  }

  async function runAutoEncryptLocalPaths(paths: string[]) {
    if (paths.length === 0) return;
    autoEncrypting = true;
    error = null;
    statusNotice = `Automatically importing and encrypting ${paths.length} selected path(s)...`;
    try {
      const parsedExpiry = expiresAtUnix.trim() ? Number.parseInt(expiresAtUnix.trim(), 10) : 0;
      const result = await bridge.AutoImportAndEncrypt({
        localPaths: paths,
        engine: autoEngine,
        productId: productId.trim() || undefined,
        allowedDomain: allowedDomain.trim() || undefined,
        expiresAtUnix: Number.isFinite(parsedExpiry) && parsedExpiry > 0 ? parsedExpiry : 0,
        strictRuntime,
        stringVault,
        stripPrivateSymbols,
        requireRuntimeLicense,
        evaluationDemo,
        attachAiDirectives,
        runLiveTest: autoRunLiveTest,
        runHttpTest: autoRunLiveTest && runHttpTest
      });
      applyAutoEncryptSuccess(result);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Automated PHP encryption failed.';
      statusNotice = null;
    } finally {
      autoEncrypting = false;
    }
  }

  function applyAutoEncryptSuccess(result: AutoEncryptResult) {
    autoResult = result;
    executeResult = result.execution;
    planResult = null;
    liveValidationOverride = null;
    dispositionFilter = 'all';
    stagedUploads = [];
    const liveBadge = result.execution.liveValidation?.executed
      ? result.execution.liveValidation.allPassed
        ? result.outputParityMatch
          ? 'Live PHP + Output Parity PASS'
          : 'Live PHP Verified PASS'
        : 'Check Live Validation'
      : 'Encrypted & Packaged';
    statusNotice = `Encrypted ${result.execution.protectedCount} PHP file(s) automatically into ${result.outputDir} (${liveBadge}).`;
    onToast(`Encrypted ${result.execution.protectedCount} file(s) · Verified ZIP saved (${result.zipFileName})`);
    void loadAutoWorkspace();
  }

  async function handleQuickSampleAutoEncrypt() {
    const samplePricing = `<?php
declare(strict_types=1);

final class SampleLicensePricing
{
    private const PROPRIETARY_MARGIN_SECRET = 'WALLPHP_SAMPLE_MARGIN_2026_991';

    public static function calculate(string $plan, int $seats): array
    {
        $unitCents = $plan === 'enterprise' ? 4900 : 1900;
        $subtotal = $unitCents * max(1, $seats);
        $discount = $seats >= 5 ? (int) round($subtotal * 0.10) : 0;
        return [
            'plan' => $plan,
            'seats' => $seats,
            'total_cents' => $subtotal - $discount,
            'fingerprint' => substr(hash('sha256', self::PROPRIETARY_MARGIN_SECRET . ':' . $plan), 0, 10),
        ];
    }
}
`;
    const sampleIndex = `<?php
declare(strict_types=1);

require_once __DIR__ . '/lib/SampleLicensePricing.php';
if (PHP_SAPI !== 'cli') {
    header('Content-Type: application/json');
}
echo json_encode([
    'app' => 'WALLPHP Automated Multi-File PHP Test',
    'status' => 'ok',
    'php' => PHP_VERSION,
    'quote' => SampleLicensePricing::calculate('enterprise', 5),
]);
`;
    const items: StagedUploadItem[] = [
      {
        relPath: 'lib/SampleLicensePricing.php',
        sizeBytes: samplePricing.length,
        contentBase64: utf8ToBase64(samplePricing)
      },
      {
        relPath: 'index.php',
        sizeBytes: sampleIndex.length,
        contentBase64: utf8ToBase64(sampleIndex)
      }
    ];
    await runAutoEncryptUploaded(items, 'Sample 2-File PHP App');
  }

  async function handleDownloadBatchZip(batchId: string) {
    downloadingBatchId = batchId;
    error = null;
    try {
      const dto = await bridge.ExportEncryptedBatchZip(batchId);
      const binary = atob(dto.contentBase64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      const blob = new Blob([bytes], { type: 'application/zip' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = dto.fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      onToast(`Downloaded verified ${dto.fileName} (${formatBytes(dto.sizeBytes)})`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to export encrypted ZIP archive.';
    } finally {
      downloadingBatchId = null;
    }
  }

  async function handleCopyRunCommand(cmd: string) {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(cmd);
        onToast('Copied encrypted PHP run command to clipboard');
      } else {
        onToast('Run command displayed below — copy directly from the box');
      }
    } catch {
      onToast('Run command displayed below — copy directly from the box');
    }
  }

  function formatDispositionLabel(disposition: ProtectionDisposition): string {
    switch (disposition) {
      case 'protected':
        return 'Protected';
      case 'intentionally_readable':
        return 'Intentionally Readable';
      case 'excluded':
        return 'Excluded';
      case 'generated':
        return 'Generated';
      case 'runtime_dependency':
        return 'Runtime Dependency';
      default:
        return disposition;
    }
  }

  function handleEngineKeydown(event: KeyboardEvent, idx: number) {
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      event.preventDefault();
      engine = ENGINE_OPTIONS[(idx + 1) % ENGINE_OPTIONS.length].id;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      event.preventDefault();
      engine = ENGINE_OPTIONS[(idx - 1 + ENGINE_OPTIONS.length) % ENGINE_OPTIONS.length].id;
    }
  }

  async function handlePreviewDryRun() {
    planning = true;
    error = null;
    statusNotice = 'Building read-only dry-run protection plan...';
    try {
      const result = await bridge.PlanProtection({
        sourcePath: sourcePath.trim(),
        inputMode,
        engine,
        productId: productId.trim() || 'wallphp-app',
        protectRoutes
      });
      planResult = result;
      executeResult = null;
      liveValidationOverride = null;
      dispositionFilter = 'all';
      statusNotice = `Dry-run plan ready: ${result.protectedCount} protected, ${result.readableCount} readable, ${result.excludedCount} excluded (source untouched).`;
      onToast(`Dry-run plan computed (${result.protectedCount} protected candidates)`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to compute protection dry-run plan.';
      statusNotice = null;
    } finally {
      planning = false;
    }
  }

  async function handleExecuteProtection(event?: SubmitEvent) {
    event?.preventDefault();
    executing = true;
    error = null;
    statusNotice = 'Executing isolated first-party protection build and cryptographic verification...';
    try {
      const parsedExpiry = expiresAtUnix.trim() ? Number.parseInt(expiresAtUnix.trim(), 10) : 0;
      const result = await bridge.ExecuteProtection({
        sourcePath: sourcePath.trim(),
        outputDir: outputDir.trim(),
        zipOutputPath: zipOutputPath.trim(),
        inputMode,
        engine,
        productId: productId.trim() || 'wallphp-app',
        protectRoutes,
        attachAiDirectives,
        runLiveTest,
        liveEntryRelPath: liveEntryRelPath.trim() || 'public/index.php',
        runHttpTest: runLiveTest && runHttpTest,
        phpBinaryPath: phpBinaryPath.trim() || workspaceInfo?.activePhpBinary || 'php',
        encoderBinaryPath: '',
        licenseFilePath: '',
        allowedDomain: engine === 'wallphp-native' ? allowedDomain.trim() : '',
        expiresAtUnix:
          engine === 'wallphp-native' && Number.isFinite(parsedExpiry) && parsedExpiry > 0
            ? parsedExpiry
            : 0,
        strictRuntime: engine === 'wallphp-native' ? strictRuntime : undefined,
        stringVault: engine === 'wallphp-native' ? stringVault : undefined,
        stripPrivateSymbols: engine === 'wallphp-native' ? stripPrivateSymbols : false,
        requireRuntimeLicense: engine === 'wallphp-native' ? requireRuntimeLicense : false,
        evaluationDemo
      });
      executeResult = result;
      liveValidationOverride = null;
      dispositionFilter = 'all';
      statusNotice = `Protection build completed (${result.protectedCount} protected files, Ed25519 manifest ${result.manifestVerified ? 'verified' : 'unverified'}).`;
      onToast(`Protection build finished in ${result.outputDir}`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Protection execution blocked.';
      statusNotice = null;
    } finally {
      executing = false;
    }
  }

  async function handleRunLiveNativeDemo() {
    runningNativeDemo = true;
    error = null;
    statusNotice =
      'Encrypting PHP app with WhalePHP Native Engine (Rust WPHP04) and launching live PHP HTTP server with whalephp...';
    try {
      const result = await bridge.RunLiveNativeProtectionDemo();
      nativeDemoResult = result;
      statusNotice = result.passed
        ? `WALLPHP Native Server Demo passed: PHP ${result.phpVersion} HTTP ${result.httpStatus}, zero eval(), ${result.securityChecksPassed}/${result.securityChecksTotal} fail-closed checks passed.`
        : 'WALLPHP Native Server Demo completed with warnings — review evidence below.';
      onToast(
        `WALLPHP Native Server Demo: HTTP ${result.httpStatus} · ${result.securityChecksPassed}/${result.securityChecksTotal} checks PASS`
      );
    } catch (err) {
      error = err instanceof Error ? err.message : 'Live WALLPHP Native Server Demo failed.';
      statusNotice = null;
    } finally {
      runningNativeDemo = false;
    }
  }

  async function handleRunLiveDemo() {
    runningDemo = true;
    error = null;
    statusNotice = 'Running live portable zero-extension PHP encryption demo...';
    try {
      const result = await bridge.RunLiveProtectionDemo();
      executeResult = result;
      liveValidationOverride = null;
      dispositionFilter = 'all';
      statusNotice = result.liveValidation?.allPassed
        ? `Live Portable PHP ${result.liveValidation.phpVersion} demo passed all checks and ${result.liveValidation.tamperTests.length} anti-tamper vectors.`
        : 'Live Portable PHP encryption demo completed — inspect verification evidence below.';
      onToast('Completed Live Portable Envelope Demo');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Live PHP encryption demo failed.';
      statusNotice = null;
    } finally {
      runningDemo = false;
    }
  }

  async function handleRunLiveValidation() {
    const targetOut = executeResult?.outputDir || outputDir.trim();
    validatingLive = true;
    error = null;
    statusNotice = 'Running live PHP runtime and anti-tamper validation...';
    try {
      const result = await bridge.RunLivePHPValidation({
        outputDir: targetOut,
        entryRelPath: liveEntryRelPath.trim() || 'public/index.php',
        phpBinaryPath: phpBinaryPath.trim() || workspaceInfo?.activePhpBinary || 'php',
        runHttpTest,
        productId: executeResult?.productId || productId.trim() || 'wallphp-app'
      });
      liveValidationOverride = result;
      statusNotice = result.executed
        ? `Live PHP ${result.phpVersion} validation ${result.allPassed ? 'passed' : 'detected failures'}.`
        : `Live PHP validation skipped: ${result.skippedReason}`;
      onToast(result.executed ? 'Live PHP validation completed' : 'Live PHP validation skipped');
    } catch (err) {
      error = err instanceof Error ? err.message : 'Live PHP validation failed.';
      statusNotice = null;
    } finally {
      validatingLive = false;
    }
  }
</script>

<div class="workspace-container">
  <header class="view-header">
    <div class="view-header-text">
      <h1 class="view-title">Protection Studio</h1>
      <p class="view-subtitle">
        Drop or import one or multiple PHP files, folders, or ZIP archives for 1-click automated encryption, verified ZIP export, automatic key vault storage, and live PHP verification.
      </p>
    </div>
    <div class="view-actions">
      <button
        id="btn-preview-dryrun"
        type="button"
        class="btn btn-secondary"
        disabled={busy}
        aria-busy={planning}
        onclick={handlePreviewDryRun}
      >
        <Icon name="scan" size={14} />
        <span>{planning ? 'Planning...' : 'Preview Dry-Run Plan'}</span>
      </button>
      <button
        id="btn-execute-protection"
        type="button"
        class="btn btn-secondary"
        disabled={busy}
        aria-busy={executing}
        onclick={() => handleExecuteProtection()}
      >
        <Icon name="lock" size={14} />
        <span>{executing ? 'Building...' : 'Execute Protection Build'}</span>
      </button>
      <button
        id="btn-run-live-php-demo"
        type="button"
        class="btn btn-secondary"
        disabled={busy}
        aria-busy={runningDemo}
        onclick={handleRunLiveDemo}
      >
        <Icon name="play" size={14} />
        <span>{runningDemo ? 'Running Portable Demo...' : 'Portable Fallback Demo'}</span>
      </button>
      <button
        id="btn-run-live-native-demo"
        type="button"
        class="btn btn-primary"
        disabled={busy}
        aria-busy={runningNativeDemo}
        onclick={handleRunLiveNativeDemo}
      >
        <Icon name="shield" size={14} />
        <span>{runningNativeDemo ? 'Running Native Server Demo...' : 'Run Live Native Server Demo'}</span>
      </button>
    </div>
  </header>

  <!-- Mandatory Honest Security Boundary Banner -->
  <Banner
    variant="info"
    title="100% First-Party WhalePHP v2.0.0 Licensed Protection Architecture & Honest Security Boundary"
    message={activeHonestyNotice}
  />

  {#if evaluationModeActive}
    <Banner
      variant="warning"
      title="Limited Evaluation Mode — 7-Day Watermarked Demo Active"
      message="Read-only inspection, dry-run plans, and 7-day watermarked demo builds are free. Activate a Pro or Enterprise .walllic license in Billing & Licensing to unlock unrestricted production WPHP04 encryption and exports."
    />
  {/if}

  {#if error}
    <Banner variant="error" title="Protection pipeline blocked" message={error} />
  {/if}

  {#if statusNotice}
    <div class="sr-only" role="status" aria-live="polite">{statusNotice}</div>
  {/if}

  <!-- HERO: Fully Automated Multi-File PHP Import & 1-Click Auto-Encrypt -->
  <section class="panel" aria-labelledby="auto-encrypt-heading" style="display: flex; flex-direction: column; gap: 14px;">
    <div class="section-header" style="margin-bottom: 0;">
      <div>
        <h2 id="auto-encrypt-heading" class="section-title">
          Automated Multi-File PHP Import &amp; 1-Click Encryption
        </h2>
        <p class="text-caption text-secondary" style="margin: 2px 0 0;">
          Import 1 or multiple PHP files, an entire project folder, or a ZIP archive. WhalePHP handles import staging, isolated WPHP04 string-vault output, verified ZIP export, 0600 key vault storage, and live PHP testing automatically.
        </p>
      </div>
      <StatusBadge
        status="Verified"
        label={workspaceInfo?.activePhpVersion ? `PHP ${workspaceInfo.activePhpVersion} Auto-Detected` : 'Auto-Paths Active'}
      />
    </div>

    <!-- Hidden accessible file inputs (multi-file, folder, ZIP) -->
    <input
      bind:this={multiFileInputEl}
      id="input-php-files"
      type="file"
      multiple
      accept=".php,.phtml,.inc,.zip"
      aria-label="Import one or multiple PHP files"
      class="sr-only"
      onchange={(ev) => handleFileInputChange(ev, 'Multi-File PHP Upload')}
    />
    <input
      bind:this={folderInputEl}
      id="input-php-folder"
      type="file"
      multiple
      webkitdirectory
      aria-label="Import PHP project folder"
      class="sr-only"
      onchange={(ev) => handleFileInputChange(ev, 'PHP Folder Upload')}
    />
    <input
      bind:this={zipInputEl}
      id="input-php-zip"
      type="file"
      accept=".zip"
      aria-label="Import PHP ZIP archive"
      class="sr-only"
      onchange={(ev) => handleFileInputChange(ev, 'ZIP Archive Upload')}
    />

    <!-- Drag & Drop Zone -->
    <div
      id="auto-drop-zone"
      role="region"
      aria-label="Drop PHP files, project folder, or ZIP archive here"
      class="drop-zone {dragOver ? 'drop-zone-active' : ''}"
      ondragover={handleDragOver}
      ondragleave={handleDragLeave}
      ondrop={handleDrop}
    >
      <Icon name="folder" size={26} />
      <div style="font-weight: 600; color: var(--text-primary);">
        {autoEncrypting
          ? 'Encrypting imported PHP files and verifying live execution...'
          : 'Drag & drop one or multiple .php files (or a .zip archive) here'}
      </div>
      <p class="text-caption text-secondary" style="margin: 0; max-width: 560px;">
        Originals are never modified. Files are staged automatically, encrypted with WhalePHP's first-party WPHP04 string-vault engine, packaged into a SHA-256 verified ZIP, and verified live on PHP.
      </p>
      <div class="drop-zone-actions">
        <button
          id="btn-import-php-files"
          type="button"
          class="btn btn-primary"
          disabled={busy}
          onclick={() => handleSelectFilesClick('files')}
        >
          <Icon name="plus" size={14} />
          <span>Import PHP Files (Multi-Select)</span>
        </button>
        <button
          id="btn-import-php-folder"
          type="button"
          class="btn btn-secondary"
          disabled={busy}
          onclick={() => handleSelectFilesClick('directory')}
        >
          <Icon name="folder" size={14} />
          <span>Import Folder</span>
        </button>
        <button
          id="btn-import-php-zip"
          type="button"
          class="btn btn-secondary"
          disabled={busy}
          onclick={() => handleSelectFilesClick('zip')}
        >
          <Icon name="lock" size={14} />
          <span>Import ZIP Archive</span>
        </button>
        <button
          id="btn-import-sample-encrypt"
          type="button"
          class="btn btn-secondary"
          disabled={busy}
          aria-busy={autoEncrypting}
          onclick={handleQuickSampleAutoEncrypt}
        >
          <Icon name="play" size={14} />
          <span>{autoEncrypting ? 'Encrypting...' : '1-Click Test: Encrypt Sample PHP Files'}</span>
        </button>
      </div>
    </div>

    <!-- Automation Controls Strip -->
    <div class="form-grid">
      <div class="field">
        <label for="auto-engine-select" class="field-label">Automatic Protection Engine</label>
        <select id="auto-engine-select" class="select" bind:value={autoEngine}>
          <option value="auto">Auto — Best Available (Recommended)</option>
          <option value="wallphp-native">WhalePHP Native Engine (WPHP04 String-Vault Bytecode · Rust + whalephp · Zero eval)</option>
          <option value="sealed-envelope">WhalePHP Portable Envelope (WALLPHP-ENV-V1 · Zero-Extension Fallback)</option>
        </select>
        <span class="field-hint">
          {workspaceInfo?.recommendedEngineReason ||
            'Auto picks WhalePHP Native Engine (WPHP04) when whalephp is ready, or Portable Envelope for immediate Windows/Linux PHP execution.'}
        </span>
      </div>

      <div class="field" style="justify-content: center; gap: 8px;">
        <label class="checkbox-item">
          <input id="opt-auto-encrypt-on-import" type="checkbox" bind:checked={autoEncryptOnImport} />
          <span><strong>Auto-encrypt immediately</strong> when files are dropped or selected (zero extra clicks)</span>
        </label>
        <label class="checkbox-item">
          <input id="opt-auto-live-verify" type="checkbox" bind:checked={autoRunLiveTest} />
          <span><strong>Auto-verify live PHP execution</strong> &amp; plaintext output parity after encryption</span>
        </label>
        <label class="checkbox-item">
          <input id="opt-auto-eval-demo" type="checkbox" bind:checked={evaluationDemo} />
          <span><strong>7-Day Watermarked Evaluation Demo</strong> (free without Pro/Enterprise .walllic)</span>
        </label>
      </div>
    </div>

    <!-- Queued Staged Files (shown when autoEncryptOnImport is off or files are queued) -->
    {#if stagedUploads.length > 0}
      <div class="staged-queue" aria-label="Queued PHP files ready for 1-click encryption">
        <div class="staged-queue-head">
          <span style="font-weight: 600; color: var(--text-primary);">
            Queued Files ({stagedUploads.length}) · {formatBytes(stagedTotalBytes)}
          </span>
          <div class="toolbar-group">
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={busy}
              onclick={clearStagedFiles}
            >
              <span>Clear Queue</span>
            </button>
            <button
              id="btn-auto-encrypt-now"
              type="button"
              class="btn btn-primary btn-sm"
              disabled={busy}
              aria-busy={autoEncrypting}
              onclick={() => runAutoEncryptUploaded(stagedUploads)}
            >
              <Icon name="lock" size={13} />
              <span>{autoEncrypting ? 'Encrypting...' : `Encrypt All ${stagedUploads.length} File(s) (1-Click)`}</span>
            </button>
          </div>
        </div>
        <ul class="staged-file-list">
          {#each stagedUploads as file (file.relPath)}
            <li class="staged-file-item">
              <div style="display: flex; align-items: center; gap: 10px; min-width: 0;">
                <span class="mono" style="overflow: hidden; text-overflow: ellipsis;">{file.relPath}</span>
                <span class="text-caption text-muted tabular">{formatBytes(file.sizeBytes)}</span>
              </div>
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                disabled={busy}
                aria-label={`Remove ${file.relPath} from queue`}
                onclick={() => removeStagedFile(file.relPath)}
              >
                <span>Remove</span>
              </button>
            </li>
          {/each}
        </ul>
      </div>
    {/if}

    <!-- Automatically Managed OS Directories -->
    {#if workspaceInfo}
      <div class="path-pill-grid" aria-label="Automatically managed WALLPHP directories">
        <div class="path-pill">
          <span class="path-pill-label">Auto Import Staging (Read-Only Originals Preserved)</span>
          <span class="path-pill-value mono" title={workspaceInfo.importsDir}>{workspaceInfo.importsDir}</span>
        </div>
        <div class="path-pill">
          <span class="path-pill-label">Auto Encrypted Output Folder</span>
          <span class="path-pill-value mono" title={workspaceInfo.encryptedDir}>{workspaceInfo.encryptedDir}</span>
        </div>
        <div class="path-pill">
          <span class="path-pill-label">Auto Verified ZIP Exports</span>
          <span class="path-pill-value mono" title={workspaceInfo.exportsDir}>{workspaceInfo.exportsDir}</span>
        </div>
        <div class="path-pill">
          <span class="path-pill-label">Auto Runtime Key Vault (Owner-Only 0600, Outside Webroot)</span>
          <span class="path-pill-value mono" title={workspaceInfo.vaultDir}>{workspaceInfo.vaultDir}</span>
        </div>
      </div>
    {/if}
  </section>

  <!-- Automated Encryption Result & Live Execution Parity Proof -->
  {#if autoResult}
    <section class="panel" aria-labelledby="auto-result-heading" style="display: flex; flex-direction: column; gap: 14px;">
      <div class="section-header" style="margin-bottom: 0;">
        <div>
          <h2 id="auto-result-heading" class="section-title">
            Automated Encryption Completed — {autoResult.batchLabel}
          </h2>
          <div class="mono text-caption text-muted">
            Batch {autoResult.batchId} · Engine: {autoResult.selectedEngine} · Policy: {autoResult.policyApplied}
          </div>
        </div>
        <div class="toolbar-group">
          <button
            id="btn-download-auto-zip"
            type="button"
            class="btn btn-primary btn-sm"
            disabled={downloadingBatchId === autoResult.batchId}
            onclick={() => handleDownloadBatchZip(autoResult!.batchId)}
          >
            <Icon name="lock" size={13} />
            <span>
              {downloadingBatchId === autoResult.batchId ? 'Exporting...' : `Download Verified ZIP (${autoResult.zipFileName})`}
            </span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            onclick={() => handleCopyRunCommand(autoResult!.runCommandHint)}
          >
            <span>Copy Run Command</span>
          </button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Encrypted Files</div>
          <div class="kpi-value tabular">{autoResult.execution.protectedCount} / {autoResult.importedCount}</div>
          <div class="text-caption text-secondary">{autoResult.selectedEngine}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Zero Plaintext on Disk</div>
          <div class="kpi-value">{autoResult.zeroPlaintextVerified ? 'PASS' : 'CHECK'}</div>
          <div class="text-caption text-secondary">Ed25519 manifest verified · 0 AN errors</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Live PHP Execution</div>
          <div class="kpi-value">
            {#if autoResult.execution.liveValidation?.executed}
              {autoResult.outputParityMatch
                ? 'EXACT PARITY'
                : autoResult.execution.liveValidation.cliSuccess
                  ? 'CLI PASS'
                  : 'CHECK'}
            {:else}
              SKIPPED
            {/if}
          </div>
          <div class="text-caption text-secondary">
            {#if autoResult.execution.liveValidation?.executed}
              PHP {autoResult.execution.liveValidation.phpVersion} · HTTP {autoResult.execution.liveValidation.httpStatus || 'N/A'}
            {:else}
              Valid archive exported to disk
            {/if}
          </div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Verified Export ZIP</div>
          <div class="kpi-value">{autoResult.zipVerified ? 'SHA-256 OK' : 'PENDING'}</div>
          <div class="text-caption mono text-secondary">{autoResult.zipSha256.slice(0, 16)}...</div>
        </div>
      </div>

      <!-- Exact Auto-Saved Locations -->
      <table class="kv-table">
        <tbody>
          <tr>
            <th>Engine Selection</th>
            <td class="text-secondary">{autoResult.engineSelectionReason}</td>
          </tr>
          <tr>
            <th>Auto Import Staging</th>
            <td class="mono">{autoResult.importDir}</td>
          </tr>
          <tr>
            <th>Encrypted Output Folder</th>
            <td class="mono">{autoResult.outputDir}</td>
          </tr>
          <tr>
            <th>Verified Export ZIP</th>
            <td class="mono">{autoResult.zipOutputPath}</td>
          </tr>
          <tr>
            <th>Runtime Key Vault (0600)</th>
            <td class="mono">{autoResult.keyVaultPath}</td>
          </tr>
          <tr>
            <th>Quick Server / CLI Run Command</th>
            <td class="mono">{autoResult.runCommandHint}</td>
          </tr>
        </tbody>
      </table>

      <!-- Side-by-Side Proof: Encrypted Output Execution vs Encrypted Disk Ciphertext -->
      <div class="split-grid">
        <div class="output-block">
          <div class="output-block-head">
            <span class="mono">Live Encrypted PHP Output ({autoResult.entryRelPath || 'entry'})</span>
            <StatusBadge
              status={autoResult.outputParityMatch
                ? 'Verified'
                : autoResult.execution.liveValidation?.cliSuccess
                  ? 'PASS'
                  : 'Unknown'}
              label={autoResult.outputParityMatch
                ? 'Plaintext == Encrypted Parity PASS'
                : autoResult.execution.liveValidation?.cliSuccess
                  ? 'Encrypted Execution PASS'
                  : 'Not Executed'}
            />
          </div>
          <pre class="output-block-pre">{autoResult.execution.liveValidation?.cliOutput || autoResult.plaintextBaselineOutput || '(no stdout captured)'}</pre>
        </div>

        <div class="output-block">
          <div class="output-block-head">
            <span class="mono">Encrypted Disk File ({autoResult.encryptedPreviewPath || 'artifact'})</span>
            <StatusBadge
              status={autoResult.zeroPlaintextVerified ? 'Verified' : 'Blocked'}
              label={autoResult.zeroPlaintextVerified ? 'Zero Plaintext Verified' : 'Inspect'}
            />
          </div>
          <pre class="output-block-pre">{autoResult.encryptedPreviewSnippet || '(binary encrypted payload)'}</pre>
        </div>
      </div>
    </section>
  {/if}

  <!-- Recent Automated Encryption Batches (Persisted in SQLite) -->
  {#if autoHistory.length > 0}
    <section class="panel" aria-labelledby="auto-history-heading">
      <div class="section-header">
        <h2 id="auto-history-heading" class="section-title">Recent Automated Encrypted Batches</h2>
        <span class="text-caption text-muted tabular">{autoHistory.length} saved locally</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Batch</th>
              <th>Engine</th>
              <th>Files</th>
              <th>Live Proof</th>
              <th>Saved At</th>
              <th>Export</th>
            </tr>
          </thead>
          <tbody>
            {#each autoHistory as item (item.batchId)}
              <tr>
                <td>
                  <div style="font-weight: 500; color: var(--text-primary);">{item.batchLabel}</div>
                  <div class="mono text-caption text-muted">{item.zipOutputPath}</div>
                </td>
                <td class="mono">{item.engine}</td>
                <td class="mono tabular">{item.protectedCount} / {item.importedCount}</td>
                <td>
                  <StatusBadge
                    status={item.liveTested ? (item.livePassed ? 'Verified' : 'Blocked') : 'Unknown'}
                    label={item.liveTested
                      ? item.outputParityMatch
                        ? 'Parity PASS'
                        : item.livePassed
                          ? 'Live PASS'
                          : 'Failed'
                      : 'Encrypted Only'}
                  />
                </td>
                <td class="mono text-caption text-secondary">{formatUtcTimestamp(item.createdAt)}</td>
                <td>
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm"
                    disabled={downloadingBatchId === item.batchId}
                    onclick={() => handleDownloadBatchZip(item.batchId)}
                  >
                    <span>{downloadingBatchId === item.batchId ? 'Exporting...' : 'Download ZIP'}</span>
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  {#if nativeDemoResult}
    <section class="panel" aria-labelledby="native-demo-heading">
      <div class="section-header">
        <div>
          <h2 id="native-demo-heading" class="section-title">Live WhalePHP Native Server Demo (whalephp · {nativeDemoResult.format || 'WPHP04'})</h2>
          <div class="mono text-caption text-muted">
            {nativeDemoResult.encoderVersion} · PHP {nativeDemoResult.phpVersion} (Zend API {nativeDemoResult.zendModuleApiNo})
          </div>
        </div>
        <StatusBadge
          status={nativeDemoResult.passed ? 'Verified' : 'Blocked'}
          label={nativeDemoResult.passed
            ? `HTTP ${nativeDemoResult.httpStatus} · ${nativeDemoResult.securityChecksPassed}/${nativeDemoResult.securityChecksTotal} Security PASS`
            : 'Check Failures Detected'}
        />
      </div>

      <div class="kpi-grid" style="margin-bottom: 14px;">
        <div class="kpi-card">
          <div class="kpi-label">Live HTTP Server (php -S)</div>
          <div class="kpi-value tabular">HTTP {nativeDemoResult.httpStatus}</div>
          <div class="text-caption text-secondary">{nativeDemoResult.httpDurationMs}ms · whalephp active</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Userland eval() Used</div>
          <div class="kpi-value">{nativeDemoResult.usesUserlandEval ? 'Yes' : 'None (0)'}</div>
          <div class="text-caption text-secondary">In-RAM WPHPBC04 String-Vault zend_ast_process</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Source &amp; Plaintext Check</div>
          <div class="kpi-value">{nativeDemoResult.sourceUnchanged && nativeDemoResult.zeroPlaintextOnDisk ? 'PASS' : 'FAIL'}</div>
          <div class="text-caption text-secondary">0 source · 0 strings · 0 local vars · OPcache {nativeDemoResult.opcacheCompatible ? 'OK' : 'N/A'}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Fail-Closed Attack Matrix</div>
          <div class="kpi-value tabular">{nativeDemoResult.securityChecksPassed}/{nativeDemoResult.securityChecksTotal}</div>
          <div class="text-caption text-secondary">Tamper, key, path, expiry, domain, CRL, .whalelic, LD_PRELOAD</div>
        </div>
      </div>

      <div class="split-grid" style="margin-bottom: 12px;">
        <div>
          <div class="field-label" style="margin-bottom: 4px;">Live HTTP Server Response (Encrypted Multi-File PHP)</div>
          <pre class="code-block mono" style="max-height: 180px; overflow: auto;">{nativeDemoResult.httpOutput}</pre>
        </div>
        <div>
          <div class="field-label" style="margin-bottom: 4px;">Encrypted Disk Artifact Preview (/* WHALEPHP:B64:... */ · {nativeDemoResult.format || 'WPHP04'})</div>
          <pre class="code-block mono" style="max-height: 180px; overflow: auto;">{nativeDemoResult.protectedPreviewHeader}</pre>
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Security Vector</th>
              <th>Result</th>
              <th>Exit / HTTP</th>
              <th>Observed Enforcement Detail</th>
            </tr>
          </thead>
          <tbody>
            {#each nativeDemoResult.securityChecks as sc (sc.name)}
              <tr>
                <td class="mono">{sc.name}</td>
                <td><StatusBadge status={sc.passed ? 'Verified' : 'Blocked'} label={sc.passed ? 'Blocked Fail-Closed' : 'Failed'} /></td>
                <td class="mono tabular">{sc.httpStatus ? `HTTP ${sc.httpStatus}` : `exit ${sc.exitCode}`}</td>
                <td class="text-caption text-secondary">{sc.detail}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  <!-- Section 1: Protection Engine Selector -->
  <section aria-labelledby="engine-selector-heading">
    <div class="section-header">
      <h2 id="engine-selector-heading" class="section-title">1. First-Party WhalePHP Protection Engine</h2>
      <span class="text-caption text-muted">
        100% proprietary WhalePHP v2.0.0 technology · Zero third-party vendor licenses needed
      </span>
    </div>
    <div class="engine-grid" role="radiogroup" aria-labelledby="engine-selector-heading">
      {#each ENGINE_OPTIONS as item, idx (item.id)}
        <button
          type="button"
          role="radio"
          class="engine-card"
          aria-checked={engine === item.id}
          onclick={() => (engine = item.id)}
          onkeydown={(ev) => handleEngineKeydown(ev, idx)}
        >
          <div class="engine-card-head">
            <span class="engine-card-title">{item.name}</span>
            <StatusBadge status={item.badge} />
          </div>
          <p class="engine-card-desc">{item.description}</p>
          <span class="engine-card-meta">{item.spec}</span>
        </button>
      {/each}
    </div>
  </section>

  <!-- Section 2: Advanced / Custom Path & License Policy Configuration -->
  <section class="panel" aria-labelledby="protection-config-heading">
    <div class="section-header">
      <h2 id="protection-config-heading" class="section-title">2. License Policy &amp; Custom Folder Build Options</h2>
      <StatusBadge status="Verified" label="Original Source Read-Only" />
    </div>

    <form onsubmit={handleExecuteProtection} novalidate style="display: flex; flex-direction: column; gap: 14px;">
      <div class="form-grid">
        <div class="field">
          <label for="protection-input-mode" class="field-label">Input Mode</label>
          <select id="protection-input-mode" class="select" bind:value={inputMode}>
            <option value="directory">Directory (Laravel / PHP Project)</option>
            <option value="single_file">Single PHP File</option>
            <option value="zip">ZIP Archive (.zip)</option>
          </select>
          <span class="field-hint">Archives undergo hardened safe extraction (traversal, symlink, and ZIP-bomb guards).</span>
        </div>

        <div class="field">
          <label for="protection-product-id" class="field-label">Product ID (HKDF / AAD Binding)</label>
          <input
            id="protection-product-id"
            type="text"
            class="input mono"
            bind:value={productId}
            placeholder="wallphp-app"
          />
          <span class="field-hint">
            Cryptographically bound into per-file HKDF-SHA256 &amp; AES-256-GCM AAD.
          </span>
        </div>

        {#if engine === 'wallphp-native'}
          <div class="field">
            <label for="protection-allowed-domain" class="field-label">Allowed Server Domain Lock (Optional)</label>
            <input
              id="protection-allowed-domain"
              type="text"
              class="input mono"
              bind:value={allowedDomain}
              placeholder="localhost,127.0.0.1,*.example.com"
            />
            <span class="field-hint">
              Comma-separated exact hosts or <span class="mono">*.domain.com</span> wildcards enforced inside <span class="mono">whalephp</span>. Leave blank for any domain.
            </span>
          </div>

          <div class="field">
            <label for="protection-expires-unix" class="field-label">License Expiry (UTC Unix Timestamp, Optional)</label>
            <input
              id="protection-expires-unix"
              type="text"
              class="input mono"
              bind:value={expiresAtUnix}
              placeholder="0 (perpetual)"
            />
            <span class="field-hint">
              Signed inside the WPHP04 Ed25519 header; expired artifacts fail closed natively before compilation.
            </span>
          </div>
        {/if}

        <div class="field">
          <label for="protection-source-path" class="field-label">Source Path (Auto-Filled / Read-Only)</label>
          <input
            id="protection-source-path"
            type="text"
            class="input mono"
            bind:value={sourcePath}
            placeholder={workspaceInfo?.importsDir || 'Auto-managed imports directory'}
          />
          <span class="field-hint">Original source directory or archive is hashed pre/post build and never mutated.</span>
        </div>

        <div class="field">
          <label for="protection-output-dir" class="field-label">Isolated Output Directory (Auto-Filled)</label>
          <input
            id="protection-output-dir"
            type="text"
            class="input mono"
            bind:value={outputDir}
            placeholder={workspaceInfo?.encryptedDir || 'Auto-managed encrypted output directory'}
          />
          <span class="field-hint">Must reside strictly outside the source tree.</span>
        </div>

        <div class="field">
          <label for="protection-zip-output" class="field-label">Optional Verified ZIP Output Path</label>
          <input
            id="protection-zip-output"
            type="text"
            class="input mono"
            bind:value={zipOutputPath}
            placeholder={workspaceInfo?.exportsDir || 'Auto-managed exports ZIP path'}
          />
          <span class="field-hint">Leave blank to skip ZIP packaging; written atomically and reopened to verify SHA-256.</span>
        </div>

        <div class="field">
          <label for="protection-php-bin" class="field-label">PHP Binary Path (Auto-Detected)</label>
          <input
            id="protection-php-bin"
            type="text"
            class="input mono"
            bind:value={phpBinaryPath}
            placeholder={workspaceInfo?.activePhpBinary || 'php'}
          />
          <span class="field-hint">Allowlisted executable invoked via argument arrays only (zero shell interpolation).</span>
        </div>

        <div class="field">
          <label for="protection-live-entry" class="field-label">Live Verification Entrypoint (Relative Path)</label>
          <input
            id="protection-live-entry"
            type="text"
            class="input mono"
            bind:value={liveEntryRelPath}
            placeholder="public/index.php"
          />
          <span class="field-hint">
            Executed under CLI and optional local <span class="mono">php -S 127.0.0.1</span> HTTP check.
          </span>
        </div>
      </div>

      <fieldset class="checkbox-fieldset">
        <legend class="field-label" style="padding: 0 4px;">Pipeline &amp; WPHP04 Security Policy Options</legend>
        <div class="checkbox-grid">
          {#if engine === 'wallphp-native'}
            <label class="checkbox-item">
              <input id="opt-strict-runtime" type="checkbox" bind:checked={strictRuntime} />
              <span>Enforce Pre-Decrypt Anti-Debugger &amp; Anti-Introspection Guard (blocks <span class="mono">xdebug</span>, <span class="mono">vld</span>, <span class="mono">uopz</span>, <span class="mono">LD_PRELOAD</span>, <span class="mono">TracerPid</span>)</span>
            </label>
            <label class="checkbox-item">
              <input id="opt-string-vault" type="checkbox" bind:checked={stringVault} />
              <span>Enable <strong>WPHPBC04 String-Literal Vault</strong> (HKDF/SHA-256-CTR keyed masking of every string literal)</span>
            </label>
            <label class="checkbox-item">
              <input id="opt-strip-private-symbols" type="checkbox" bind:checked={stripPrivateSymbols} />
              <span>Opt-in <strong>Final-Class Private-Symbol Strip</strong> (alpha-renames <span class="mono">private</span> methods/properties/constants on <span class="mono">final class</span>)</span>
            </label>
            <label class="checkbox-item">
              <input id="opt-require-license" type="checkbox" bind:checked={requireRuntimeLicense} />
              <span>Require Verified Customer <span class="mono">.whalelic</span> Runtime License in <span class="mono">whalephp.so</span></span>
            </label>
          {/if}
          <label class="checkbox-item">
            <input id="opt-eval-demo" type="checkbox" bind:checked={evaluationDemo} />
            <span>Build as <strong>7-Day Watermarked Evaluation Demo</strong> (free in Limited Evaluation Mode)</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-attach-ai-directives" type="checkbox" bind:checked={attachAiDirectives} />
            <span>Attach Static AI Opt-Out Directives (<span class="mono">robots.txt</span>, <span class="mono">ai.txt</span>, <span class="mono">.aiignore</span>)</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-protect-routes" type="checkbox" bind:checked={protectRoutes} />
            <span>Protect <span class="mono">routes/**</span> files (off by default for Laravel-safe readability)</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-run-live-test" type="checkbox" bind:checked={runLiveTest} />
            <span>Run Live PHP Verification &amp; Anti-Tamper Matrix after build</span>
          </label>
          <label class="checkbox-item">
            <input id="opt-run-http-test" type="checkbox" bind:checked={runHttpTest} disabled={!runLiveTest} />
            <span>Run Live HTTP 200 Check (<span class="mono">php -S 127.0.0.1</span> loopback)</span>
          </label>
        </div>
      </fieldset>
    </form>
  </section>

  <!-- Section 3: Dry-Run & File Disposition Table -->
  <section aria-labelledby="disposition-table-heading" style="display: flex; flex-direction: column; gap: 12px;">
    <div class="section-header" style="margin-bottom: 0;">
      <h2 id="disposition-table-heading" class="section-title">3. Dry-Run &amp; File Disposition Plan</h2>
      {#if activeSourceDigest}
        <span class="mono text-caption text-muted" title={activeSourceDigest}>
          Source SHA-256: {activeSourceDigest.slice(0, 16)}...
        </span>
      {/if}
    </div>

    {#if activeWarnings.length > 0}
      <Banner
        variant="warning"
        title="Plan & Runtime Warnings"
        message={activeWarnings.join(' · ')}
      />
    {/if}

    {#if activeFiles.length === 0}
      <div class="empty-state">
        <Icon name="shield" size={22} />
        <div style="font-weight: 600; color: var(--text-primary);">Drop or import PHP files above to start automatically</div>
        <p class="text-secondary" style="margin: 0; max-width: 560px;">
          Use <strong>Import PHP Files (Multi-Select)</strong> or <strong>1-Click Test: Encrypt Sample PHP Files</strong> above for instant automated encryption, or run <strong>Preview Dry-Run Plan</strong> for manual folder inspection.
        </p>
      </div>
    {:else}
      <!-- 4-Segment Count Strip -->
      <div class="readiness-strip" aria-label="File disposition counts">
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'protected'}
          onclick={() => (dispositionFilter = dispositionFilter === 'protected' ? 'all' : 'protected')}
        >
          <span class="readiness-label">Protected</span>
          <span class="readiness-value">{counts.protectedCount}</span>
          <span class="readiness-note">Encrypted / encoded targets</span>
        </button>
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'intentionally_readable'}
          onclick={() =>
            (dispositionFilter = dispositionFilter === 'intentionally_readable' ? 'all' : 'intentionally_readable')}
        >
          <span class="readiness-label">Intentionally Readable</span>
          <span class="readiness-value">{counts.readableCount}</span>
          <span class="readiness-note">Entrypoints, config &amp; metadata</span>
        </button>
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'excluded'}
          onclick={() => (dispositionFilter = dispositionFilter === 'excluded' ? 'all' : 'excluded')}
        >
          <span class="readiness-label">Excluded</span>
          <span class="readiness-value">{counts.excludedCount}</span>
          <span class="readiness-note">vendor/, tests/, .git/ omitted</span>
        </button>
        <button
          type="button"
          class="readiness-cell"
          aria-pressed={dispositionFilter === 'generated'}
          onclick={() => (dispositionFilter = dispositionFilter === 'generated' ? 'all' : 'generated')}
        >
          <span class="readiness-label">Generated</span>
          <span class="readiness-value">{counts.generatedCount}</span>
          <span class="readiness-note">Bootstrap &amp; AI directives</span>
        </button>
      </div>

      <!-- Filter Toolbar -->
      <div class="toolbar">
        <div class="toolbar-group" style="flex: 1; min-width: 240px;">
          <label for="view-search-input" class="sr-only">Filter files by path or reason</label>
          <input
            id="view-search-input"
            type="search"
            class="input mono"
            style="max-width: 360px;"
            bind:value={fileSearchQuery}
            placeholder="Filter path or reason (press /)"
          />
          <label for="disposition-filter-select" class="sr-only">Filter by disposition</label>
          <select
            id="disposition-filter-select"
            class="select"
            style="width: auto; min-width: 200px;"
            bind:value={dispositionFilter}
          >
            <option value="all">All Dispositions ({activeFiles.length})</option>
            <option value="protected">Protected</option>
            <option value="intentionally_readable">Intentionally Readable</option>
            <option value="excluded">Excluded</option>
            <option value="generated">Generated</option>
            <option value="runtime_dependency">Runtime Dependency</option>
          </select>
        </div>
        <span class="text-caption text-muted tabular">
          Showing {filteredFiles.length} of {activeFiles.length} files
        </span>
      </div>

      <!-- Disposition Table -->
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Relative Path</th>
              <th>Disposition</th>
              <th>Size</th>
              <th>SHA-256 Prefix</th>
              <th>Policy Reason</th>
            </tr>
          </thead>
          <tbody>
            {#if filteredFiles.length === 0}
              <tr>
                <td colspan="5" class="text-secondary" style="text-align: center; padding: 20px;">
                  No files match the current filter.
                </td>
              </tr>
            {:else}
              {#each filteredFiles as row (row.relPath + ':' + row.disposition)}
                <tr>
                  <td class="mono">{row.relPath}</td>
                  <td>
                    <StatusBadge
                      status={row.disposition}
                      label={formatDispositionLabel(row.disposition)}
                    />
                  </td>
                  <td class="mono tabular text-secondary">{formatBytes(row.sizeBytes)}</td>
                  <td class="mono text-muted" title={row.sha256}>
                    {row.sha256 ? row.sha256.slice(0, 12) : '—'}
                  </td>
                  <td class="text-secondary">{row.reason}</td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  <!-- Section 4: Verification & Live PHP Execution Lab Panel -->
  {#if executeResult || activeLiveValidation}
    <section aria-labelledby="verification-lab-heading" style="display: flex; flex-direction: column; gap: 14px;">
      <div class="section-header" style="margin-bottom: 0;">
        <h2 id="verification-lab-heading" class="section-title">
          4. Verification &amp; Live PHP Execution Lab
        </h2>
        <div class="toolbar-group">
          {#if executeResult}
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={busy}
              aria-busy={validatingLive}
              onclick={handleRunLiveValidation}
            >
              <Icon name="refresh" size={13} />
              <span>{validatingLive ? 'Validating...' : 'Re-run Live PHP Validation'}</span>
            </button>
          {/if}
          <StatusBadge
            status={activeLiveValidation
              ? activeLiveValidation.executed
                ? activeLiveValidation.allPassed
                  ? 'Verified'
                  : 'Blocked'
                : 'Unknown'
              : executeResult?.manifestVerified
                ? 'Verified'
                : 'Unknown'}
            label={activeLiveValidation
              ? activeLiveValidation.executed
                ? activeLiveValidation.allPassed
                  ? 'Live Verification Passed'
                  : 'Live Verification Failed'
                : 'Live PHP Skipped'
              : 'Build Verified'}
          />
        </div>
      </div>

      <!-- Cryptographic & Source Integrity Checklist -->
      {#if executeResult}
        <div class="panel" aria-labelledby="integrity-checklist-heading">
          <div class="section-header">
            <h3 id="integrity-checklist-heading" class="section-title">
              Cryptographic &amp; Source Integrity Checklist
            </h3>
            <span class="mono text-caption text-muted">
              Output: {executeResult.outputDir}
            </span>
          </div>

          <div class="integrity-grid">
            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Source 100% Unchanged</span>
                <StatusBadge
                  status={executeResult.sourceUnchanged ? 'Verified' : 'Blocked'}
                  label={executeResult.sourceUnchanged ? 'Verified' : 'Mutated'}
                />
              </div>
              <span class="mono text-caption text-muted" title={executeResult.sourceTreeDigestSha256}>
                SHA-256: {executeResult.sourceTreeDigestSha256 ? executeResult.sourceTreeDigestSha256.slice(0, 16) : 'N/A'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Zero Plaintext Verified</span>
                <StatusBadge
                  status={activeLiveValidation
                    ? activeLiveValidation.zeroPlaintextPass
                      ? 'Verified'
                      : 'Blocked'
                    : 'Unknown'}
                  label={activeLiveValidation
                    ? activeLiveValidation.zeroPlaintextPass
                      ? 'Verified'
                      : 'Plaintext Found'
                    : 'Not Run'}
                />
              </div>
              <span class="text-caption text-muted">
                Protected PHP stubs contain zero source tokens at rest
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Ed25519 Manifest Verified</span>
                <StatusBadge
                  status={executeResult.manifestVerified ? 'Verified' : 'Blocked'}
                  label={executeResult.manifestVerified ? 'Verified' : 'Failed'}
                />
              </div>
              <span class="mono text-caption text-muted">
                Key ID: {executeResult.manifestKeyId || 'unassigned'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Verified ZIP SHA-256</span>
                <StatusBadge
                  status={executeResult.zipOutputPath
                    ? executeResult.zipVerified
                      ? 'Verified'
                      : 'Blocked'
                    : 'Unknown'}
                  label={executeResult.zipOutputPath
                    ? executeResult.zipVerified
                      ? 'Verified'
                      : 'Unverified'
                    : 'Not Requested'}
                />
              </div>
              <span class="mono text-caption text-muted" title={executeResult.zipSha256 || executeResult.zipOutputPath}>
                {executeResult.zipSha256 ? executeResult.zipSha256.slice(0, 16) + '...' : 'No ZIP generated'}
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">AN-001..AN-006 Error Count: {executeResult.antiNullErrorCount}</span>
                <StatusBadge
                  status={executeResult.antiNullErrorCount === 0 ? 'Verified' : 'Blocked'}
                  label={executeResult.antiNullErrorCount === 0 ? 'PASS' : 'Blocked'}
                />
              </div>
              <span class="text-caption text-muted">
                Fail-closed anti-nulling &amp; injection audit across output tree
              </span>
            </div>

            <div class="integrity-item">
              <div class="integrity-item-head">
                <span class="integrity-label">Static AI Opt-Out Directives</span>
                <StatusBadge
                  status={executeResult.aiDirectivesAttached ? 'Verified' : 'Unknown'}
                  label={executeResult.aiDirectivesAttached ? 'Attached' : 'Not Attached'}
                />
              </div>
              <span class="text-caption text-muted">
                AIPREF, ai.txt, tdmrep.json &amp; IDE ignore pack
              </span>
            </div>
          </div>
        </div>
      {/if}

      <!-- Live PHP Runtime Evidence & Outputs -->
      {#if activeLiveValidation}
        {@const lv = activeLiveValidation}
        {#if !lv.executed}
          <Banner
            variant="warning"
            title="Live PHP execution skipped"
            message={lv.skippedReason || 'PHP executable or required extensions (sodium + openssl) were not available.'}
          />
        {:else}
          <div class="split-grid">
            <article class="panel" aria-labelledby="live-runtime-meta-heading">
              <div class="section-header">
                <h3 id="live-runtime-meta-heading" class="section-title">Live PHP Runtime Evidence</h3>
                <StatusBadge status={lv.allPassed ? 'Verified' : 'Blocked'} label={lv.allPassed ? 'PASS' : 'FAIL'} />
              </div>
              <table class="kv-table">
                <tbody>
                  <tr>
                    <th>PHP Version</th>
                    <td class="mono tabular">{lv.phpVersion}</td>
                  </tr>
                  <tr>
                    <th>Thread Safety (NTS/ZTS)</th>
                    <td class="mono">{lv.threadSafety}</td>
                  </tr>
                  <tr>
                    <th>Host OS / Arch</th>
                    <td class="mono">{lv.hostOs} / {lv.hostArch}</td>
                  </tr>
                  <tr>
                    <th>Web/FPM SAPI</th>
                    <td>
                      <StatusBadge
                        status={lv.webSapiStatus || 'Unknown'}
                        label={`Web/FPM SAPI: ${lv.webSapiStatus || 'Unknown'}`}
                      />
                    </td>
                  </tr>
                  <tr>
                    <th>Zero Plaintext Audit</th>
                    <td>
                      <StatusBadge
                        status={lv.zeroPlaintextPass ? 'Verified' : 'Blocked'}
                        label={lv.zeroPlaintextPass ? 'PASS' : 'FAIL'}
                      />
                    </td>
                  </tr>
                  <tr>
                    <th>CLI Execution</th>
                    <td class="mono tabular">
                      exit {lv.cliExitCode} · {lv.cliDurationMs} ms
                    </td>
                  </tr>
                  <tr>
                    <th>HTTP Loopback Check</th>
                    <td class="mono tabular">
                      {#if lv.httpTested}
                        HTTP {lv.httpStatus} · {lv.httpDurationMs} ms
                      {:else}
                        Not requested
                      {/if}
                    </td>
                  </tr>
                </tbody>
              </table>
            </article>

            <article class="panel" aria-labelledby="live-execution-outputs-heading" style="display: flex; flex-direction: column; gap: 12px;">
              <div class="section-header" style="margin-bottom: 0;">
                <h3 id="live-execution-outputs-heading" class="section-title">Live CLI &amp; HTTP Execution Output</h3>
                <span class="text-caption text-muted">Executed with verified runtime keys (never in webroot)</span>
              </div>

              <div class="output-block">
                <div class="output-block-head">
                  <span class="mono">CLI stdout · exit {lv.cliExitCode} · {lv.cliDurationMs} ms</span>
                  <StatusBadge status={lv.cliSuccess ? 'PASS' : 'FAIL'} />
                </div>
                <pre class="output-block-pre">{lv.cliOutput || '(no stdout captured)'}</pre>
              </div>

              <div class="output-block">
                <div class="output-block-head">
                  <span class="mono">
                    {#if lv.httpTested}
                      HTTP {lv.httpStatus} stdout · {lv.httpDurationMs} ms
                    {:else}
                      HTTP loopback check skipped
                    {/if}
                  </span>
                  <StatusBadge
                    status={lv.httpTested ? (lv.httpSuccess ? 'PASS' : 'FAIL') : 'Unknown'}
                    label={lv.httpTested ? (lv.httpSuccess ? 'HTTP 200 PASS' : 'FAIL') : 'Skipped'}
                  />
                </div>
                <pre class="output-block-pre">{lv.httpTested ? (lv.httpOutput || '(empty HTTP body)') : 'Enable HTTP check to verify loopback php -S execution.'}</pre>
              </div>
            </article>
          </div>

          <!-- Live Anti-Tamper Matrix Table -->
          <section aria-labelledby="tamper-matrix-heading">
            <div class="section-header">
              <h3 id="tamper-matrix-heading" class="section-title">Live Anti-Tamper Matrix</h3>
              <span class="text-caption text-muted tabular">
                {lv.tamperTests.filter((t) => t.passed).length} / {lv.tamperTests.length} vectors failed closed
              </span>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Tamper Vector</th>
                    <th>Status</th>
                    <th>Exit Code</th>
                    <th>Verified Fail-Closed Error</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {#each lv.tamperTests as test (test.name)}
                    <tr>
                      <td class="mono" style="font-weight: 500;">{test.name}</td>
                      <td>
                        <StatusBadge status={test.passed ? 'PASS' : 'FAIL'} />
                      </td>
                      <td class="mono tabular text-secondary">{test.exitCode}</td>
                      <td class="mono text-secondary">{test.errorOutput}</td>
                      <td class="text-secondary">{test.summary}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </section>
        {/if}
      {/if}
    </section>
  {/if}
</div>
