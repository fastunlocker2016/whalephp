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

describe('WALLPHP Desktop UI — All 9 Views, Accessibility & Workflows', () => {
  it('navigates across all 9 views via nav buttons and Alt+1..Alt+9 with single <h1> and aria-current', async () => {
    const user = userEvent.setup();
    mountApp();

    const expectedViews: Array<{ shortcut: string; navLabel: string; heading: RegExp }> = [
      { shortcut: '1', navLabel: 'Overview', heading: /^Overview$/ },
      { shortcut: '2', navLabel: 'Projects', heading: /^Projects$/ },
      { shortcut: '3', navLabel: 'Inspection & Dry-Run', heading: /^Inspection & Dry-Run$/ },
      { shortcut: '4', navLabel: 'Protection Studio', heading: /^Protection Studio$/ },
      { shortcut: '5', navLabel: 'AI Policy & Anti-Nulling', heading: /^AI Policy & Anti-Nulling$/ },
      { shortcut: '6', navLabel: 'Skills & Plugins', heading: /^Skills & Plugins$/ },
      { shortcut: '7', navLabel: 'Runtime & Engines', heading: /^Runtime & Engines$/ },
      { shortcut: '8', navLabel: 'Billing & Licensing', heading: /^Billing & Licensing$/ },
      { shortcut: '9', navLabel: 'Privacy & Settings', heading: /^Privacy & Settings$/ }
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

    // Verify Alt+1..Alt+9 keyboard shortcuts including Alt+4 -> Protection Studio
    await fireEvent.keyDown(window, { key: '4', altKey: true });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Protection Studio$/);

    await fireEvent.keyDown(window, { key: '7', altKey: true });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Runtime & Engines$/);

    await fireEvent.keyDown(window, { key: '5', altKey: true });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^AI Policy & Anti-Nulling$/);

    await fireEvent.keyDown(window, { key: '9', altKey: true });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Privacy & Settings$/);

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

  it('strictly separates PHP CLI Fingerprint from Unknown Web/FPM SAPI and never fabricates Verified vendor badges', async () => {
    mountApp('runtime');

    await screen.findByRole('heading', { name: 'PHP CLI Fingerprint' });
    expect(screen.getByRole('heading', { name: 'Web / FPM SAPI' })).toBeInTheDocument();
    expect(screen.getAllByText(/Unknown \/ not inspected/i).length).toBeGreaterThan(0);
    expect(screen.getByText('20230831')).toBeInTheDocument();

    // Verify PHPcube V2 and ionCube Encoder 15 cards never claim Verified
    const phpcubeCard = screen.getByRole('heading', { name: 'PHPcube V2' }).closest('article')!;
    const ioncubeCard = screen.getByRole('heading', { name: 'ionCube Encoder 15' }).closest('article')!;

    expect(within(phpcubeCard).getAllByText('Vendor-stated').length).toBeGreaterThan(0);
    expect(within(phpcubeCard).queryByText(/^Verified$/)).not.toBeInTheDocument();
    expect(within(ioncubeCard).getAllByText('Vendor-stated').length).toBeGreaterThan(0);
    expect(within(ioncubeCard).queryByText(/^Verified$/)).not.toBeInTheDocument();
  });

  it('renders provider-agnostic MoR billing, Lemon Squeezy sunset notice, and Ed25519 entitlement verifier', async () => {
    const user = userEvent.setup();
    mountApp('billing');

    await screen.findByText('Paddle Billing');
    expect(screen.getByText('Polar.sh')).toBeInTheDocument();
    expect(screen.getByText('Stripe')).toBeInTheDocument();
    expect(screen.getByText('Merchant of Record Deprecation Notice (March 31, 2027)')).toBeInTheDocument();
    expect(screen.getAllByText(/March 31, 2027/i).length).toBeGreaterThanOrEqual(2);

    await user.click(screen.getByRole('button', { name: 'Verify Entitlement Payload' }));
    await screen.findByText(/ED25519 SIGNATURE VALID/i);

    await user.click(screen.getByRole('button', { name: 'Load Tampered Sample' }));
    await user.click(screen.getByRole('button', { name: 'Verify Entitlement Payload' }));
    await screen.findByText(/SIGNATURE FAILED — BLOCKED/i);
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

  it('renders Protection Studio honest boundary, previews dry-run plan, and executes Live PHP 8.3 Encryption Demo with all 5 tamper checks', async () => {
    const user = userEvent.setup();
    mountApp('protection');

    // Single <h1> and mandatory honest security boundary notice
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Protection Studio$/);
    expect(screen.getByText(/Honest Security & Runtime Boundary/i)).toBeInTheDocument();
    expect(screen.getByText(/does NOT provide native in-RAM Zend bytecode compilation/i)).toBeInTheDocument();

    // Canonical badges on engine selector radio cards
    const sealedCard = screen.getByRole('radio', { name: /WALLPHP Sealed Envelope/i });
    const phpcubeCard = screen.getByRole('radio', { name: /PHPcube V2/i });
    const ioncubeCard = screen.getByRole('radio', { name: /ionCube Encoder 15/i });
    expect(within(sealedCard).getByText('Verified')).toBeInTheDocument();
    expect(within(phpcubeCard).getByText('Vendor-stated')).toBeInTheDocument();
    expect(within(ioncubeCard).getByText('Vendor-stated')).toBeInTheDocument();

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

    // 2. Run Live PHP 8.3 Encryption Demo flow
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

    // All 5 live anti-tamper vectors rendered
    expect(screen.getByText('tamper_ciphertext_flip')).toBeInTheDocument();
    expect(screen.getByText('wrong_decryption_key')).toBeInTheDocument();
    expect(screen.getByText('missing_runtime_key')).toBeInTheDocument();
    expect(screen.getByText('cross_file_aad_swap')).toBeInTheDocument();
    expect(screen.getByText('whole_file_copy_swap')).toBeInTheDocument();
    expect(screen.getByText('5 / 5 vectors failed closed')).toBeInTheDocument();

    // 3. Vendor engine without licensed binary fails closed with alert banner
    await user.click(phpcubeCard);
    const executeBtn = document.getElementById('btn-execute-protection') as HTMLButtonElement;
    await user.click(executeBtn);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Licensed PHPcube V2 CLI binary path is required/i);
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
});
