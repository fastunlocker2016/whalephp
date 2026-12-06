import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import App from '../App.svelte';
import { createDesktopClient, PreviewDesktopBridge } from '../lib/api';

import type { ViewId } from '../lib/types';

function mountApp(initialView?: ViewId) {
  const bridge = new PreviewDesktopBridge();
  const client = createDesktopClient(bridge);
  const result = render(App, { props: { client, initialView } });
  return { ...result, bridge, client };
}

describe('WALLPHP Desktop UI — All 10 Views, Accessibility & Workflows', () => {
  it('navigates across all 10 views via nav buttons and Alt+1..Alt+9, Alt+0 with single <h1> and aria-current', async () => {
    const user = userEvent.setup();
    mountApp();

    const expectedViews: Array<{ shortcut: string; navLabel: string; heading: RegExp }> = [
      { shortcut: '1', navLabel: 'Overview', heading: /^Overview$/ },
      { shortcut: '2', navLabel: 'Projects', heading: /^Projects$/ },
      { shortcut: '3', navLabel: 'Inspection & Dry-Run', heading: /^Inspection & Dry-Run$/ },
      { shortcut: '4', navLabel: 'Code Studio', heading: /^Code Studio$/ },
      { shortcut: '5', navLabel: 'Protection Studio', heading: /^Protection Studio$/ },
      { shortcut: '6', navLabel: 'AI Policy & Anti-Nulling', heading: /^AI Policy & Anti-Nulling$/ },
      { shortcut: '7', navLabel: 'Skills & Plugins', heading: /^Skills & Plugins$/ },
      { shortcut: '8', navLabel: 'Runtime & Engines', heading: /^Runtime & Engines$/ },
      { shortcut: '9', navLabel: 'Billing & Licensing', heading: /^Billing & Licensing$/ },
      { shortcut: '0', navLabel: 'Privacy & Settings', heading: /^Privacy & Settings$/ }
    ];

    const nav = screen.getByRole('navigation', { name: 'Primary navigation' });
    expect(screen.getAllByText('Preview Mode (Local Fixtures)').length).toBeGreaterThan(0);

    for (const view of expectedViews) {
      const btn = within(nav).getByRole('button', { name: view.navLabel });
      await user.click(btn);
      const h1s = screen.getAllByRole('heading', { level: 1 });
      expect(h1s).toHaveLength(1);
      expect(h1s[0]).toHaveTextContent(view.heading);
      expect(btn).toHaveAttribute('aria-current', 'page');
    }

    // Verify all Alt+1..Alt+9 and Alt+0 keyboard shortcuts across all 10 views
    for (const view of expectedViews) {
      await fireEvent.keyDown(window, { key: view.shortcut, altKey: true });
      expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(view.heading);
    }

    await fireEvent.keyDown(window, { key: '1', altKey: true });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Overview$/);
  });

  it('toggles Dark Neutral and Crisp Daylight themes and persists preference in localStorage', async () => {
    const user = userEvent.setup();
    mountApp();

    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    const toggleBtn = screen.getByRole('button', { name: /Switch to Crisp Daylight light theme/i });
    await user.click(toggleBtn);

    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(localStorage.getItem('wallphp.theme')).toBe('light');

    const backToDark = screen.getByRole('button', { name: /Switch to Dark Neutral dark theme/i });
    await user.click(backToDark);

    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(localStorage.getItem('wallphp.theme')).toBe('dark');
  });

  it('adds a read-only project and removes reference only after explicit confirmation modal', async () => {
    const user = userEvent.setup();
    mountApp('projects');

    await screen.findByText('acme-laravel-commerce');

    await user.click(screen.getByRole('button', { name: /Add Project/i }));
    await user.type(screen.getByLabelText('Project Name'), 'payments-php-service');
    await user.type(
      screen.getByLabelText('Absolute Local Source Directory'),
      '/home/developer/projects/payments-php-service'
    );
    await user.click(screen.getByRole('button', { name: 'Register Read-Only Project' }));

    await screen.findByText('payments-php-service');

    // Inline rename project
    await user.click(screen.getByRole('button', { name: 'Rename payments-php-service' }));
    const renameInput = screen.getByLabelText('New name for payments-php-service');
    await user.clear(renameInput);
    await user.type(renameInput, 'payments-php-v2');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('payments-php-v2');

    // Trigger remove confirmation modal
    await user.click(screen.getByRole('button', { name: 'Remove reference payments-php-v2' }));
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).getByText(/NEVER be deleted or modified/i)).toBeInTheDocument();

    // Escape closes modal without removing
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(screen.getByText('payments-php-v2')).toBeInTheDocument();

    // Confirm removal
    await user.click(screen.getByRole('button', { name: 'Remove reference payments-php-v2' }));
    const confirmDialog = screen.getByRole('alertdialog');
    await user.click(within(confirmDialog).getByRole('button', { name: 'Remove Project Reference' }));

    await waitFor(() => {
      expect(screen.queryByText('payments-php-v2')).not.toBeInTheDocument();
    });
  });

  it('runs and cancels an active bounded inspection job and displays deterministic report details', async () => {
    const user = userEvent.setup();
    mountApp('inspect');

    // Pre-existing deterministic report & locked symlink refusal check
    await screen.findByText('Symlink Rejection: Locked ON');
    expect(screen.getByText('SHA-256 Verified')).toBeInTheDocument();

    // Switch report tab to report.md
    await user.click(screen.getByRole('tab', { name: 'report.md' }));
    expect(screen.getByText(/WALLPHP Dry-Run Inspection Report/i)).toBeInTheDocument();

    // Run new inspection and cancel immediately
    await user.click(screen.getByRole('button', { name: 'Run Inspection' }));
    const cancelBtn = await screen.findByRole('button', { name: 'Cancel Job' });
    await user.click(cancelBtn);

    await waitFor(() => {
      expect(screen.getAllByText('cancelled').length).toBeGreaterThan(0);
    });
  });

  it('generates multi-standard AI directives, renders honest-limits notice, and runs Anti-Nulling audit', async () => {
    const user = userEvent.setup();
    mountApp('ai-policy');

    // Mandatory honesty callout per AGENTS.md
    expect(screen.getByText(/Honest Security & Compliance Boundary/i)).toBeInTheDocument();
    expect(screen.getByText(/cannot physically stop a non-compliant actor/i)).toBeInTheDocument();

    // Default generated robots.txt contains unified Oct 30 2026 AIPREF token & crawlers
    await screen.findByText(/User-agent: __usage_ai-training/i);
    expect(screen.getByText(/User-agent: GPTBot/i)).toBeInTheDocument();
    expect(screen.getByText(/User-agent: ClaudeBot/i)).toBeInTheDocument();

    // Switch to well-known ai.txt and IDE ignore pack previews
    await user.click(screen.getByRole('tab', { name: '/.well-known/ai.txt' }));
    expect(screen.getByText(/Spec-Version: 1\.0/i)).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /\.aiignore/i }));
    const codeBlock = document.querySelector('pre.code-pre code');
    expect(codeBlock?.textContent).toContain('.cursorignore');
    expect(codeBlock?.textContent).toContain('.claudeignore');
    expect(codeBlock?.textContent).toContain('.geminiignore');

    // Switch to Anti-Nulling & Ed25519 Integrity Audit tab
    await user.click(screen.getByRole('tab', { name: /Anti-Nulling & Ed25519 Integrity Audit/i }));
    await user.click(screen.getByRole('button', { name: 'Test Tampered / Nulled Artifact' }));

    await screen.findByText(/Integrity Verdict: TAMPERED \/ UNSIGNED — BLOCKED/i);
    expect(screen.getByText('AN-001')).toBeInTheDocument();
    expect(screen.getByText('AN-003')).toBeInTheDocument();
  });

  it('displays built-in plugins, signed skill packs, capability scopes, and fail-closed switches', async () => {
    const user = userEvent.setup();
    mountApp('skills');

    await screen.findByText('Safe Scanner & Path Confinement');
    expect(screen.getAllByText('fs:read').length).toBeGreaterThan(0);
    expect(screen.getAllByText('php:inspect').length).toBeGreaterThan(0);
    expect(screen.getAllByText('policy:ai').length).toBeGreaterThan(0);

    // Toggle a verified built-in plugin
    const scannerSwitch = screen.getByRole('switch', { name: 'Toggle Safe Scanner & Path Confinement' });
    expect(scannerSwitch).toHaveAttribute('aria-checked', 'true');
    await user.click(scannerSwitch);
    await waitFor(() => {
      expect(scannerSwitch).toHaveAttribute('aria-checked', 'false');
    });

    // Unverified pack switch must be disabled (fail-closed)
    const unverifiedSwitch = screen.getByRole('switch', {
      name: /Toggle Community Unsigned Pack/i
    });
    expect(unverifiedSwitch).toBeDisabled();
    expect(unverifiedSwitch).toHaveAttribute('aria-checked', 'false');

    // Workspace Agent Skills tab
    await user.click(screen.getByRole('tab', { name: /Workspace Agent Skills/i }));
    expect(screen.getByText('wallphp-security-audit')).toBeInTheDocument();

    // Tier-2 Wasm Sandbox Planned tab
    await user.click(screen.getByRole('tab', { name: /Tier-2 Wasm Sandbox/i }));
    expect(screen.getByText('Planned')).toBeInTheDocument();
  });

  it('strictly separates PHP CLI Fingerprint from Unknown Web/FPM SAPI and displays WALLPHP First-Party Native Engine with zero third-party license prompts', async () => {
    mountApp('runtime');

    await screen.findByRole('heading', { name: 'PHP CLI Fingerprint' });
    expect(screen.getByRole('heading', { name: 'Web / FPM SAPI' })).toBeInTheDocument();
    expect(screen.getAllByText(/Unknown \/ not inspected/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText('20230831').length).toBeGreaterThanOrEqual(2);

    // First-party WhalePHP Native Engine + Rust compiler present; zero third-party PHPcube/ionCube license cards
    expect(screen.getByRole('heading', { name: /WhalePHP v2\.0\.0 First-Party Native Engine/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Multi-Version PHP Support Matrix/i })).toBeInTheDocument();
    expect(screen.getByText(/Rust Compiler \(rustc \+ cargo\)/i)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'PHPcube V2' })).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'ionCube Encoder 15' })).not.toBeInTheDocument();
  });

  it('renders provider-agnostic MoR billing, Lemon Squeezy sunset notice, Ed25519 verifier, CRL sync, and .whalelic generator', async () => {
    const user = userEvent.setup();
    mountApp('billing');

    await screen.findByText('Paddle Billing');
    expect(screen.getByText('Polar.sh')).toBeInTheDocument();
    expect(screen.getByText('Stripe')).toBeInTheDocument();
    expect(screen.getByText('Merchant of Record Deprecation Notice (March 31, 2027)')).toBeInTheDocument();
    expect(screen.getAllByText(/March 31, 2027/i).length).toBeGreaterThanOrEqual(2);

    // Offline .walllic Ed25519 verifier
    await user.click(screen.getByRole('button', { name: 'Verify Entitlement Payload' }));
    await screen.findByText(/ED25519 SIGNATURE VALID/i);

    await user.click(screen.getByRole('button', { name: 'Load Tampered Sample' }));
    await user.click(screen.getByRole('button', { name: 'Verify Entitlement Payload' }));
    await screen.findByText(/SIGNATURE FAILED — BLOCKED/i);

    // Customer .whalelic runtime license generator
    await user.click(screen.getByRole('button', { name: 'Mint Signed .whalelic' }));
    await screen.findByText(/whalephp-license-v1/i);

    // Sync Signed CRL
    await user.click(screen.getByRole('button', { name: 'Sync Signed CRL' }));
    await screen.findByText('Signed CRL Verified');

    // Deactivate seat -> drops to Limited Evaluation Mode and disables .whalelic minting
    await user.click(screen.getByRole('button', { name: 'Deactivate Seat' }));
    await screen.findByText('Limited Evaluation Mode Active');
    expect(screen.getByRole('button', { name: 'Mint Signed .whalelic' })).toBeDisabled();

    // Online re-activation unlocks Pro/Enterprise again
    await user.type(screen.getByLabelText('Workstation License Key'), 'WPHP-ENT-2026-TEST');
    await user.click(screen.getByRole('button', { name: 'Activate Workstation Online' }));
    await screen.findByText(/ONLINE ACTIVATION VERIFIED/i);
    expect(screen.getByRole('button', { name: 'Mint Signed .whalelic' })).not.toBeDisabled();
  });

  it('collapses and expands navigation rail with Ctrl+B', async () => {
    mountApp('overview');
    const railToggle = screen.getByRole('button', { name: 'Collapse navigation rail' });
    expect(railToggle).toHaveAttribute('aria-pressed', 'false');
    await fireEvent.keyDown(window, { key: 'b', ctrlKey: true });
    expect(screen.getByRole('button', { name: 'Expand navigation rail' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('renders formal GDPR & 2026 CCPA/CPRA Privacy Policy and saves local-first consent settings', async () => {
    const user = userEvent.setup();
    mountApp('settings');

    await screen.findByText(/Formal WALLPHP Privacy Policy/i);
    expect(screen.getByText(/GDPR Art\. 6\(1\) & Art\. 13/i)).toBeInTheDocument();
    expect(screen.getByText(/GDPR Art\. 15–22 & Art\. 32–34/i)).toBeInTheDocument();
    expect(screen.getByText(/2026 California CCPA \/ CPRA & CPPA ADMT Disclosures/i)).toBeInTheDocument();
    expect(screen.getByText(/Zero Sale & Zero Sharing/i)).toBeInTheDocument();

    // Toggle strict offline mode and verify topbar reflects Offline badge
    const offlineSwitch = screen.getByRole('switch', { name: 'Toggle Strict Air-Gapped Offline Mode' });
    await user.click(offlineSwitch);
    expect(screen.getByLabelText('Offline mode active')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save Settings' }));
    await screen.findByText(/Saved local privacy and workspace settings/i);
  });

  it('renders first-party WALLPHP Native Protection Studio, runs Live Native Server Demo (6/6 checks), previews dry-run plan, and runs Portable Fallback Demo', async () => {
    const user = userEvent.setup();
    mountApp('protection');

    // Single <h1> and mandatory honest security boundary notice
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Protection Studio$/);
    expect(screen.getByText(/100% First-Party WhalePHP v2\.0\.0 Licensed Protection Architecture/i)).toBeInTheDocument();
    expect(screen.getByText(/0 source, 0 docblocks, 0 local var names, 0 eval\(\)/i)).toBeInTheDocument();
    expect(document.getElementById('opt-string-vault')).toBeChecked();
    expect(document.getElementById('opt-strip-private-symbols')).not.toBeChecked();
    expect(document.getElementById('opt-require-license')).not.toBeChecked();

    // First-party engine radio cards (only 2 cards: WhalePHP Native Engine + WhalePHP Portable Envelope)
    expect(screen.getAllByRole('radio')).toHaveLength(2);
    const nativeCard = screen.getByRole('radio', { name: /WhalePHP Native Engine/i });
    const portableCard = screen.getByRole('radio', { name: /WhalePHP Portable Envelope/i });
    expect(nativeCard).toHaveAttribute('aria-checked', 'true');
    expect(within(nativeCard).getByText('Verified')).toBeInTheDocument();
    expect(within(portableCard).getByText('Verified')).toBeInTheDocument();
    expect(screen.queryByRole('radio', { name: /^PHPcube/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('radio', { name: /^ionCube/i })).not.toBeInTheDocument();

    // 0. Run Live Native Server Demo (whalephp + WPHP04 + HTTP 200 + 7/7 fail-closed vectors)
    const nativeDemoBtn = document.getElementById('btn-run-live-native-demo') as HTMLButtonElement;
    expect(nativeDemoBtn).toBeTruthy();
    await user.click(nativeDemoBtn);
    await screen.findByText(/Live WhalePHP Native Server Demo/i);
    expect(screen.getByText('unauthorized_domain_http_500')).toBeInTheDocument();
    expect(screen.getByText('expired_license_reject')).toBeInTheDocument();
    expect(screen.getByText('revoked_crl_and_ld_preload_reject')).toBeInTheDocument();
    expect(screen.getByText('None (0)')).toBeInTheDocument();

    // 1. Preview Dry-Run Plan flow
    const dryRunBtn = document.getElementById('btn-preview-dryrun') as HTMLButtonElement;
    expect(dryRunBtn).toBeTruthy();
    await user.click(dryRunBtn);

    await screen.findByText('app/Services/PricingEngine.php');
    expect(screen.getByText('public/index.php')).toBeInTheDocument();
    expect(screen.getByText('vendor/autoload.php')).toBeInTheDocument();

    // Filter rows by search query
    const filterInput = screen.getByPlaceholderText(/Filter path or reason/i);
    await user.type(filterInput, 'PricingEngine');
    expect(screen.getByText('app/Services/PricingEngine.php')).toBeInTheDocument();
    expect(screen.queryByText('vendor/autoload.php')).not.toBeInTheDocument();
    await user.clear(filterInput);

    // 2. Run Portable Fallback Demo flow
    const demoBtn = document.getElementById('btn-run-live-php-demo') as HTMLButtonElement;
    expect(demoBtn).toBeTruthy();
    await user.click(demoBtn);

    // Cryptographic & Source Integrity checklist
    await screen.findByText('Source 100% Unchanged');
    expect(screen.getByText('Zero Plaintext Verified')).toBeInTheDocument();
    expect(screen.getByText('Ed25519 Manifest Verified')).toBeInTheDocument();
    expect(screen.getByText('Verified ZIP SHA-256')).toBeInTheDocument();
    expect(screen.getByText('AN-001..AN-006 Error Count: 0')).toBeInTheDocument();

    // Live PHP CLI + HTTP 200 output & honest Web/FPM SAPI Unknown status
    expect(screen.getByText('Web/FPM SAPI: Unknown')).toBeInTheDocument();
    expect(screen.getByText('HTTP 200 PASS')).toBeInTheDocument();
    expect(screen.getAllByText(/"total_cents":19800/).length).toBeGreaterThanOrEqual(2);

    // All 5 live portable anti-tamper vectors rendered alongside 6 native server vectors
    expect(screen.getAllByText('tamper_ciphertext_flip').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('wrong_decryption_key').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('missing_runtime_key')).toBeInTheDocument();
    expect(screen.getByText('cross_file_aad_swap')).toBeInTheDocument();
    expect(screen.getByText('whole_file_copy_swap')).toBeInTheDocument();
    expect(screen.getByText('5 / 5 vectors failed closed')).toBeInTheDocument();

    // 3. Verify first-party Domain Lock & Expiry controls toggle cleanly with engine selection
    expect(screen.getByLabelText(/Allowed Server Domain Lock/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/License Expiry/i)).toBeInTheDocument();
    await user.click(portableCard);
    expect(portableCard).toHaveAttribute('aria-checked', 'true');
    expect(screen.queryByLabelText(/Allowed Server Domain Lock/i)).not.toBeInTheDocument();
  });

  it('reactively displays Live Go Core (Local RPC) badge when GET /api/health resolves live-rpc mode', async () => {
    const mockFetch = async (input: RequestInfo | URL): Promise<Response> => {
      const url = String(input);
      if (url === '/api/health') {
        return new Response(JSON.stringify({ ok: true, mode: 'live-rpc' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      return new Response(
        JSON.stringify({
          workspaceName: 'live-go',
          workspaceDir: '/tmp/wallphp-live',
          sqlitePath: '/tmp/wallphp-live/wallphp.db',
          localFirstOnly: true,
          aiEgressBlocked: true,
          offlineMode: false,
          appVersion: '0.1.0-dev',
          projectCount: 0,
          activeJobCount: 0,
          lastInspectionAt: null,
          lastInspectionStatus: 'Unknown',
          phpCliVersion: '8.3.6 (NTS)',
          webSapiStatus: 'Unknown',
          vendorStatusSummary: 'Preflight',
          licenseStatus: 'Unlicensed / Free Tier',
          warnings: [],
          recentProjects: [],
          recentJobs: []
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const client = createDesktopClient(undefined, {
      enableRpcProbe: true,
      fetchImpl: mockFetch as typeof fetch
    });
    render(App, { props: { client, initialView: 'overview' } });

    await waitFor(() => {
      expect(screen.getAllByText('Live Go Core (Local RPC)').length).toBeGreaterThanOrEqual(2);
    });
  });

  it('runs Code Studio Laravel 13 dry-run planning, generation, and rejects unsafe traversal paths while preserving form inputs', async () => {
    const user = userEvent.setup();
    mountApp('code-studio');

    // Single <h1>, honest quality ladder, and honest security boundary banner
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Code Studio$/);
    expect(screen.getByText(/Honest Progressive Quality Ladder & Security Boundary/i)).toBeInTheDocument();
    expect(screen.getByText(/WALLPHP-ENV-V1 provides portable AES-256-GCM/i)).toBeInTheDocument();
    expect(screen.getByText('Planned')).toBeInTheDocument();
    expect(screen.getByText('Scaffolded')).toBeInTheDocument();
    expect(screen.getByText('Buildable')).toBeInTheDocument();
    expect(screen.getByText('Tested')).toBeInTheDocument();
    expect(screen.getByText('Security-reviewed')).toBeInTheDocument();
    expect(screen.getByText('Deployment-validated')).toBeInTheDocument();

    // Preview Dry-Run Plan
    await user.click(screen.getByRole('button', { name: 'Preview Dry-Run Plan' }));
    await screen.findByText('All 13 Laravel 13 Extensions Ready');
    expect(screen.getByText('ctype')).toBeInTheDocument();
    expect(screen.getByText('mbstring')).toBeInTheDocument();
    expect(screen.getByText('openssl')).toBeInTheDocument();
    expect(screen.getByText('tokenizer')).toBeInTheDocument();
    expect(screen.getByText('14-Layer Architecture Rationale')).toBeInTheDocument();
    expect(screen.getAllByText('Repository Interfaces').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('app/Domain/LicenseOrderPolicyEngine.php')).toBeInTheDocument();
    expect(screen.getByText('public/index.php')).toBeInTheDocument();

    // Filter planned files table
    const searchInput = screen.getByPlaceholderText(/Filter path, layer, or purpose/i);
    await user.type(searchInput, 'PricingService');
    expect(screen.getByText('app/Services/LicenseOrderPricingService.php')).toBeInTheDocument();
    expect(screen.queryByText('public/index.php')).not.toBeInTheDocument();
    await user.clear(searchInput);

    // Generate Laravel 13 Project
    await user.click(screen.getByRole('button', { name: 'Generate Laravel 13 Project' }));
    await screen.findByText('Generated Project Output Summary');
    expect(screen.getByText('AI Directives Attached')).toBeInTheDocument();
    expect(screen.getByText('Security Guard 100/100')).toBeInTheDocument();

    // Negative path: traversal in output directory fails closed and preserves user input
    const outInput = screen.getByLabelText('Isolated Output Directory') as HTMLInputElement;
    await user.clear(outInput);
    await user.type(outInput, '/tmp/wallphp/../../etc/bad');
    await user.click(screen.getByRole('button', { name: 'Generate Laravel 13 Project' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/traversal/i);
    expect(outInput.value).toBe('/tmp/wallphp/../../etc/bad');
  });

  it('runs Code Studio Laravel Security Guard (LSG-001–LSG-012) audit and Live Protected Laravel Lab end-to-end', async () => {
    const user = userEvent.setup();
    mountApp('code-studio');

    // Keyboard tab navigation (ArrowRight) to Security Guard tab
    const genTab = screen.getByRole('tab', { name: /Laravel 13 Generator & Dry-Run Plan/i });
    genTab.focus();
    await fireEvent.keyDown(genTab, { key: 'ArrowRight' });
    const secTab = screen.getByRole('tab', { name: /Laravel Security Guard/i });
    expect(secTab).toHaveAttribute('aria-selected', 'true');

    // Run Security Audit on default workspace path
    await user.click(screen.getByRole('button', { name: 'Run Security Audit' }));
    await screen.findByText('95 / 100');
    expect(screen.getByText('AI Directives: Present')).toBeInTheDocument();
    expect(screen.getAllByText('LSG-007').length).toBeGreaterThanOrEqual(2);

    // Audit an insecure directory path to verify blocking LSG error findings
    const targetInput = screen.getByLabelText('Target Laravel Project Directory');
    await user.clear(targetInput);
    await user.type(targetInput, '/home/developer/projects/insecure-demo');
    await user.click(screen.getByRole('button', { name: 'Run Security Audit' }));
    await screen.findByText('10 / 100');
    expect(screen.getByText('BLOCKED')).toBeInTheDocument();
    expect(screen.getByText('AI Directives: Missing')).toBeInTheDocument();
    expect(screen.getByText(/Hardcoded APP_DEBUG/i)).toBeInTheDocument();
    expect(screen.getByText(/Mass-assignment protection disabled/i)).toBeInTheDocument();

    // Switch to Tab 3: Live Protected Laravel Lab
    await user.click(screen.getByRole('tab', { name: /Live Protected Laravel Lab/i }));
    await user.click(
      screen.getByRole('button', { name: 'Run Live Laravel Generate + Protect + PHP Test' })
    );

    // Verify progressive quality badge, invariants strip, gates, HTTP 200 probes, files, and 4/4 tamper checks
    await screen.findByText('Live Validation Evidence Summary');
    expect(screen.getAllByText('Deployment-validated').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('Source Unchanged')).toBeInTheDocument();
    expect(screen.getByText('Zero Plaintext')).toBeInTheDocument();
    expect(screen.getByText('Ed25519 Manifest')).toBeInTheDocument();
    expect(screen.getByText('4/4 Anti-Tamper')).toBeInTheDocument();
    expect(screen.getByText('Strict Xdebug Rejected')).toBeInTheDocument();

    // Native gates
    expect(screen.getByText('composer_validate')).toBeInTheDocument();
    expect(screen.getByText('php_syntax_lint')).toBeInTheDocument();
    expect(screen.getByText('laravel_security_guard')).toBeInTheDocument();

    // Protected HTTP 200 probes with security + Content-Usage headers
    expect(screen.getByText('GET /api/health')).toBeInTheDocument();
    expect(screen.getByText('POST /api/orders/quote')).toBeInTheDocument();
    expect(screen.getAllByText('HTTP 200 PASS').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Security Headers OK').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Content-Usage OK').length).toBeGreaterThanOrEqual(2);

    // Protected business files vs preserved Laravel entrypoints
    expect(screen.getByText('app/Domain/LicenseOrderPolicyEngine.php')).toBeInTheDocument();
    expect(screen.getByText('public/index.php')).toBeInTheDocument();
    expect(screen.getByText('bootstrap/app.php')).toBeInTheDocument();

    // 4-vector fail-closed tamper matrix
    expect(screen.getByText('tamper_ciphertext_flip')).toBeInTheDocument();
    expect(screen.getByText('wrong_decryption_key')).toBeInTheDocument();
    expect(screen.getByText('missing_runtime_key')).toBeInTheDocument();
    expect(screen.getByText('cross_file_aad_swap')).toBeInTheDocument();
    expect(screen.getByText('4 / 4 vectors failed closed')).toBeInTheDocument();
  });

  it('previews, enforces consent on, executes, verifies, and removes Environment Auto-Bootstrapper toolchains with ConfirmModal', async () => {
    const user = userEvent.setup();
    mountApp('runtime');

    // Environment & Compiler Auto-Bootstrapper renders with official HTTPS allowlist
    await screen.findByRole('heading', { name: 'Environment & Compiler Auto-Bootstrapper' });
    expect(screen.getByText('downloads.php.net')).toBeInTheDocument();
    expect(screen.getByText('getcomposer.org')).toBeInTheDocument();
    expect(screen.getByText('go.dev')).toBeInTheDocument();
    expect(screen.getByText('nodejs.org')).toBeInTheDocument();
    expect(screen.getByText('Composer 2')).toBeInTheDocument();

    // 1. Dry-Run Preview
    await user.click(screen.getByRole('button', { name: 'Preview Download Plan' }));
    await screen.findByText('Dry-Run Bootstrap Plan');

    // 2. Negative: Auto-download without explicit consent fails closed
    await user.click(screen.getByRole('button', { name: 'Auto-Download & Install Missing' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/explicit user consent/i);

    // 3. Positive: Grant explicit consent, auto-download & verify SHA-256
    const consentCheckbox = screen.getByRole('checkbox', {
      name: /Allow SHA-256 verified HTTPS downloads/i
    });
    await user.click(consentCheckbox);
    await user.click(screen.getByRole('button', { name: 'Auto-Download & Install Missing' }));
    await screen.findByText('Latest Bootstrap Execution');
    expect(screen.getByText('Ready (Managed SHA-256)')).toBeInTheDocument();

    // 4. Verify SHA-256 Checksums
    await user.click(screen.getByRole('button', { name: 'Verify SHA-256 Checksums' }));
    await screen.findByText('Managed Toolchain Integrity Verification');
    expect(screen.getByText('1/1 SHA-256 Match')).toBeInTheDocument();

    // 5. Destructive remove requires ConfirmModal confirmation
    await user.click(screen.getByRole('button', { name: 'Remove' }));
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Remove Managed Toolchain' }));
    await screen.findByText('Missing');

    // 6. Settings: Auto-bootstrap startup switch disables automatically in Strict Offline Mode
    await user.click(screen.getByRole('button', { name: /Privacy & Settings/i }));
    await screen.findByRole('heading', { name: 'Privacy & Settings' });
    const autoSwitch = screen.getByRole('switch', {
      name: 'Toggle Auto-Download Missing Portable Runtimes on Startup'
    });
    expect(autoSwitch).toHaveAttribute('aria-checked', 'false');
    await user.click(autoSwitch);
    expect(autoSwitch).toHaveAttribute('aria-checked', 'true');

    const offlineSwitch = screen.getByRole('switch', {
      name: 'Toggle Strict Air-Gapped Offline Mode'
    });
    await user.click(offlineSwitch);
    expect(autoSwitch).toBeDisabled();
    expect(autoSwitch).toHaveAttribute('aria-checked', 'false');
  });

  it('imports multiple PHP files at once, runs 1-click automated encryption with live parity proof, and records recent encrypted batches', async () => {
    const user = userEvent.setup();
    mountApp('protection');

    // Auto-managed workspace folders are populated dynamically
    await screen.findByText('/home/developer/.wallphp/imports');
    expect(screen.getByText('/home/developer/.wallphp/encrypted')).toBeInTheDocument();
    expect(screen.getByText('/home/developer/.wallphp/exports')).toBeInTheDocument();
    expect(screen.getByText('/home/developer/.wallphp/vault')).toBeInTheDocument();

    // 1. Auto-encrypt immediately when multiple PHP files are uploaded via multi-file input
    const multiInput = document.getElementById('input-php-files') as HTMLInputElement;
    expect(multiInput).toBeTruthy();
    expect(multiInput.multiple).toBe(true);

    const fileA = new File(['<?php final class A { public static function val() { return 42; } }'], 'A.php', {
      type: 'application/x-httpd-php'
    });
    const fileB = new File(['<?php require_once __DIR__ . "/A.php"; echo A::val();'], 'index.php', {
      type: 'application/x-httpd-php'
    });
    await user.upload(multiInput, [fileA, fileB]);

    // Automated result panel renders immediately with live parity proof, zero plaintext, and Download ZIP CTA
    await screen.findByText(/Automated Encryption Completed/i);
    expect(screen.getByText('Plaintext == Encrypted Parity PASS')).toBeInTheDocument();
    expect(screen.getAllByText('Zero Plaintext Verified').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/Download Verified ZIP/i)).toBeInTheDocument();
    expect(screen.getByText('Recent Automated Encrypted Batches')).toBeInTheDocument();

    // 2. Disable auto-encrypt-on-import, queue multiple files, remove one, then trigger 1-click Encrypt All
    const autoOnImportToggle = document.getElementById('opt-auto-encrypt-on-import') as HTMLInputElement;
    await user.click(autoOnImportToggle);
    expect(autoOnImportToggle.checked).toBe(false);

    const fileC = new File(['<?php echo "C";'], 'C.php', { type: 'application/x-httpd-php' });
    const fileD = new File(['<?php echo "D";'], 'D.php', { type: 'application/x-httpd-php' });
    await user.upload(multiInput, [fileC, fileD]);

    await screen.findByText(/Queued Files \(2\)/i);
    await user.click(screen.getByRole('button', { name: 'Remove C.php from queue' }));
    await screen.findByText(/Queued Files \(1\)/i);

    await user.click(screen.getByRole('button', { name: /Encrypt All 1 File\(s\) \(1-Click\)/i }));
    await screen.findByText(/Automated Encryption Completed — D\.php/i);
    expect(screen.getByText('2 saved locally')).toBeInTheDocument();
  });

  it('switches languages in Code Studio Tab 4 Multi-Language Studio, previews Go/Rust plans, and runs PHP generation with 1-click WPHP02 bytecode protection', async () => {
    const user = userEvent.setup();
    mountApp('code-studio');

    // Open Tab 4: Multi-Language Studio (PHP · Go · Rust · Laravel)
    const mlTab = screen.getByRole('tab', { name: /Multi-Language Studio/i });
    await user.click(mlTab);
    expect(mlTab).toHaveAttribute('aria-selected', 'true');

    // 4 language radio cards rendered
    const radios = screen.getAllByRole('radio');
    expect(radios).toHaveLength(4);
    const phpRadio = screen.getByRole('radio', { name: /Pure Modern PHP/i });
    const goRadio = screen.getByRole('radio', { name: /Go Service/i });
    const rustRadio = screen.getByRole('radio', { name: /Rust Service/i });
    expect(phpRadio).toHaveAttribute('aria-checked', 'true');

    // Switch to Go -> Go Module Path field appears, WPHP02 checkbox hides
    await user.click(goRadio);
    expect(goRadio).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByLabelText('Go Module Path')).toBeInTheDocument();
    expect(screen.queryByText(/Auto-Protect Output with WALLPHP Native Bytecode/i)).not.toBeInTheDocument();

    // Preview Go dry-run plan
    await user.click(screen.getByRole('button', { name: 'Preview Multi-Language Plan' }));
    await screen.findByRole('heading', { name: /GO Dry-Run Plan/i });
    expect(screen.getByText('go.mod')).toBeInTheDocument();

    // Switch to Rust and generate with native gates
    await user.click(rustRadio);
    await user.click(screen.getByRole('button', { name: /Generate & Verify RUST Project/i }));
    await screen.findByText(/Generated RUST Output & Native Gate Report/i);
    expect(screen.getByText('cargo_clippy')).toBeInTheDocument();
    expect(screen.getByText('Quality: Security-reviewed')).toBeInTheDocument();

    // Switch back to Pure Modern PHP and run Generate & Verify with 1-click WPHP04 bytecode auto-protect
    await user.click(phpRadio);
    expect(screen.getByText(/Auto-Protect Output with WhalePHP Native Bytecode \(WPHP04\)/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Generate & Verify PHP Project/i }));
    await screen.findByText(/Generated PHP Output & Native Gate Report/i);
    expect(screen.getByText(/1-Click Automated Bytecode Protection Complete/i)).toBeInTheDocument();
  });
});
