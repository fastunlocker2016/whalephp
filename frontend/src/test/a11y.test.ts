/// <reference types="node" />
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import App from '../App.svelte';
import { createDesktopClient, PreviewDesktopBridge } from '../lib/api';
import type { ViewId } from '../lib/types';

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TOKENS_CSS_PATH = path.join(SRC_DIR, 'styles', 'tokens.css');
const GLOBAL_CSS_PATH = path.join(SRC_DIR, 'styles', 'global.css');
const VIEWS_DIR = path.join(SRC_DIR, 'views');
const COMPONENTS_DIR = path.join(SRC_DIR, 'components');

function mountApp(initialView?: ViewId) {
  const bridge = new PreviewDesktopBridge();
  const client = createDesktopClient(bridge);
  const result = render(App, { props: { client, initialView } });
  return { ...result, bridge, client };
}

function parseThemeHexTokens(css: string, themeSelector: 'dark' | 'light'): Record<string, string> {
  const pattern = new RegExp(`\\[data-theme=['"]${themeSelector}['"]\\]\\s*\\{([\\s\\S]*?)\\n\\}`);
  const match = css.match(pattern);
  if (!match) {
    throw new Error(`Could not locate [data-theme='${themeSelector}'] block in tokens.css`);
  }
  const tokens: Record<string, string> = {};
  for (const line of match[1].split('\n')) {
    const tokenMatch = line.match(/^\s*(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\b/);
    if (tokenMatch) {
      tokens[tokenMatch[1]] = tokenMatch[2].toLowerCase();
    }
  }
  return tokens;
}

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace(/^#/, '');
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16)
  ];
}

function relativeLuminance(hex: string): number {
  const [r8, g8, b8] = hexToRgb(hex);
  const linearize = (channel8: number): number => {
    const srgb = channel8 / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * linearize(r8) + 0.7152 * linearize(g8) + 0.0722 * linearize(b8);
}

function contrastRatio(hexA: string, hexB: string): number {
  const lumA = relativeLuminance(hexA);
  const lumB = relativeLuminance(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

function rgbToHsl(hex: string): { h: number; s: number; l: number } {
  const [r8, g8, b8] = hexToRgb(hex);
  const r = r8 / 255;
  const g = g8 / 255;
  const b = b8 / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;
  const l = (max + min) / 2;
  const s = delta === 0 ? 0 : delta / (1 - Math.abs(2 * l - 1));
  let h = 0;
  if (delta !== 0) {
    if (max === r) {
      h = (((g - b) / delta) % 6 + 6) % 6;
    } else if (max === g) {
      h = (b - r) / delta + 2;
    } else {
      h = (r - g) / delta + 4;
    }
    h *= 60;
  }
  return { h, s: s * 100, l: l * 100 };
}

function stripComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/<!--[\s\S]*?-->/g, '');
}

async function assertWaiAriaTablistKeyboard(tablist: HTMLElement, expectedCount: number) {
  const tabs = within(tablist).getAllByRole('tab');
  expect(tabs).toHaveLength(expectedCount);
  expect(expectedCount).toBeGreaterThanOrEqual(2);

  const assertActiveIndex = (activeIdx: number) => {
    tabs.forEach((tab, i) => {
      const isSelected = i === activeIdx;
      expect(tab.id).toBeTruthy();
      expect(tab).toHaveAttribute('aria-selected', String(isSelected));
      expect(tab).toHaveAttribute('tabindex', isSelected ? '0' : '-1');
      const controlsId = tab.getAttribute('aria-controls');
      expect(controlsId).toBeTruthy();

      if (isSelected) {
        const panel = document.getElementById(controlsId!);
        expect(panel).not.toBeNull();
        expect(panel).toHaveAttribute('role', 'tabpanel');
        expect(panel).toHaveAttribute('aria-labelledby', tab.id);
      }
    });
  };

  // Start from index 0
  tabs[0].focus();
  assertActiveIndex(0);

  // ArrowRight traverses every tab and wraps cleanly back to 0
  for (let step = 1; step <= tabs.length; step++) {
    const currentIdx = (step - 1) % tabs.length;
    const expectedNext = step % tabs.length;
    await fireEvent.keyDown(tabs[currentIdx], { key: 'ArrowRight' });
    expect(document.activeElement).toBe(tabs[expectedNext]);
    assertActiveIndex(expectedNext);
  }

  // ArrowLeft from 0 wraps cleanly to the last tab
  await fireEvent.keyDown(tabs[0], { key: 'ArrowLeft' });
  expect(document.activeElement).toBe(tabs[tabs.length - 1]);
  assertActiveIndex(tabs.length - 1);

  // Home jumps to first tab
  await fireEvent.keyDown(tabs[tabs.length - 1], { key: 'Home' });
  expect(document.activeElement).toBe(tabs[0]);
  assertActiveIndex(0);

  // End jumps to last tab
  await fireEvent.keyDown(tabs[0], { key: 'End' });
  expect(document.activeElement).toBe(tabs[tabs.length - 1]);
  assertActiveIndex(tabs.length - 1);

  // Return cleanly to first tab via Home
  await fireEvent.keyDown(tabs[tabs.length - 1], { key: 'Home' });
  expect(document.activeElement).toBe(tabs[0]);
  assertActiveIndex(0);
}

describe('WALLPHP Desktop Accessibility, Design System & WCAG 2.1 AA QA', () => {
  it('verifies programmatic WCAG 2.1 AA contrast ratios (>= 4.5:1 text/status, >= 3.0:1 UI controls) across Dark Neutral and Crisp Daylight themes', () => {
    const tokensCss = readFileSync(TOKENS_CSS_PATH, 'utf8');
    const darkTokens = parseThemeHexTokens(tokensCss, 'dark');
    const lightTokens = parseThemeHexTokens(tokensCss, 'light');

    // Ensure every expected hex token was parsed identically in both themes
    const darkKeys = Object.keys(darkTokens).sort();
    const lightKeys = Object.keys(lightTokens).sort();
    expect(darkKeys.length).toBeGreaterThanOrEqual(30);
    expect(lightKeys).toEqual(darkKeys);

    const textAndStatusPairs: ReadonlyArray<[string, string]> = [
      // Primary text on all surfaces
      ['--text-primary', '--bg-canvas'],
      ['--text-primary', '--bg-surface-1'],
      ['--text-primary', '--bg-surface-2'],
      ['--text-primary', '--bg-surface-3'],
      ['--text-primary', '--bg-panel-hover'],
      // Secondary text on all surfaces
      ['--text-secondary', '--bg-canvas'],
      ['--text-secondary', '--bg-surface-1'],
      ['--text-secondary', '--bg-surface-2'],
      ['--text-secondary', '--bg-surface-3'],
      ['--text-secondary', '--bg-panel-hover'],
      // Muted text on canvas/panels/inputs/hover
      ['--text-muted', '--bg-canvas'],
      ['--text-muted', '--bg-surface-1'],
      ['--text-muted', '--bg-surface-2'],
      ['--text-muted', '--bg-panel-hover'],
      // Accent text & filled button inks
      ['--accent-text', '--bg-canvas'],
      ['--accent-text', '--bg-surface-1'],
      ['--accent-text', '--bg-surface-2'],
      ['--accent-on-fill', '--accent-fill'],
      ['--accent-on-fill', '--accent-fill-hover'],
      ['--danger-on-fill', '--danger-fill'],
      ['--danger-on-fill', '--danger-fill-hover'],
      // Semantic status foreground on semantic status background
      ['--status-success-fg', '--status-success-bg'],
      ['--status-warning-fg', '--status-warning-bg'],
      ['--status-error-fg', '--status-error-bg'],
      ['--status-info-fg', '--status-info-bg'],
      ['--status-neutral-fg', '--status-neutral-bg'],
      // Banner title & body text on semantic banner backgrounds
      ['--text-primary', '--status-info-bg'],
      ['--text-secondary', '--status-info-bg'],
      ['--text-primary', '--status-warning-bg'],
      ['--text-secondary', '--status-warning-bg'],
      ['--text-primary', '--status-error-bg'],
      ['--text-secondary', '--status-error-bg'],
      ['--text-primary', '--status-success-bg'],
      ['--text-secondary', '--status-success-bg']
    ];

    const nonTextUiPairs: ReadonlyArray<[string, string]> = [
      ['--border-control', '--bg-canvas'],
      ['--border-control', '--bg-surface-1'],
      ['--border-control', '--bg-surface-2'],
      ['--focus-ring', '--bg-canvas'],
      ['--focus-ring', '--bg-surface-1'],
      ['--focus-ring', '--bg-surface-2'],
      ['--accent-primary', '--bg-canvas'],
      ['--accent-primary', '--bg-surface-1'],
      ['--accent-primary', '--bg-surface-2']
    ];

    for (const [themeName, tokens] of [
      ['dark', darkTokens],
      ['light', lightTokens]
    ] as const) {
      for (const [fgToken, bgToken] of textAndStatusPairs) {
        const fg = tokens[fgToken];
        const bg = tokens[bgToken];
        expect(fg, `Missing ${fgToken} in ${themeName} theme`).toBeDefined();
        expect(bg, `Missing ${bgToken} in ${themeName} theme`).toBeDefined();
        const ratio = contrastRatio(fg, bg);
        expect(
          ratio,
          `[${themeName}] ${fgToken} (${fg}) on ${bgToken} (${bg}) contrast ${ratio.toFixed(2)}:1 must be >= 4.5:1`
        ).toBeGreaterThanOrEqual(4.5);
      }

      for (const [fgToken, bgToken] of nonTextUiPairs) {
        const fg = tokens[fgToken];
        const bg = tokens[bgToken];
        expect(fg, `Missing ${fgToken} in ${themeName} theme`).toBeDefined();
        expect(bg, `Missing ${bgToken} in ${themeName} theme`).toBeDefined();
        const ratio = contrastRatio(fg, bg);
        expect(
          ratio,
          `[${themeName}] ${fgToken} (${fg}) on ${bgToken} (${bg}) non-text contrast ${ratio.toFixed(2)}:1 must be >= 3.0:1`
        ).toBeGreaterThanOrEqual(3.0);
      }
    }

    // Reduced-motion contract in tokens.css
    expect(tokensCss).toMatch(/@media\s*\(prefers-reduced-motion:\s*reduce\)/);
    expect(tokensCss).toMatch(/\[data-reduced-motion='true'\]/);
    expect(tokensCss).toMatch(/--motion-fast:\s*0ms/);
    expect(tokensCss).toMatch(/--motion-panel:\s*0ms/);
  });

  it('guards against forbidden UI clichés (gradients, neon glow shadows, pulsing @keyframes, purple/violet/fuchsia hues) across CSS and all Svelte views', () => {
    const viewFiles = readdirSync(VIEWS_DIR)
      .filter((f) => f.endsWith('.svelte'))
      .sort()
      .map((f) => path.join(VIEWS_DIR, f));
    const componentFiles = readdirSync(COMPONENTS_DIR)
      .filter((f) => f.endsWith('.svelte'))
      .sort()
      .map((f) => path.join(COMPONENTS_DIR, f));

    expect(viewFiles).toHaveLength(10);
    expect(componentFiles.length).toBeGreaterThanOrEqual(6);

    const filesToAudit = [
      TOKENS_CSS_PATH,
      GLOBAL_CSS_PATH,
      path.join(SRC_DIR, 'App.svelte'),
      ...viewFiles,
      ...componentFiles
    ];

    for (const filePath of filesToAudit) {
      const relName = path.relative(SRC_DIR, filePath);
      const stripped = stripComments(readFileSync(filePath, 'utf8'));

      expect(stripped, `${relName} must not contain linear-gradient`).not.toMatch(/linear-gradient\s*\(/i);
      expect(stripped, `${relName} must not contain radial-gradient`).not.toMatch(/radial-gradient\s*\(/i);
      expect(stripped, `${relName} must not contain conic-gradient`).not.toMatch(/conic-gradient\s*\(/i);
      expect(stripped, `${relName} must not contain gradient background-clip text`).not.toMatch(
        /background-clip\s*:\s*text/i
      );
      expect(stripped, `${relName} must not contain @keyframes animations`).not.toMatch(/@keyframes\b/i);
      expect(stripped, `${relName} must not define purple/violet/fuchsia/indigo color tokens`).not.toMatch(
        /--[a-z0-9-]*(purple|violet|fuchsia|magenta|indigo)[a-z0-9-]*\s*:/i
      );

      // Inspect every box-shadow and --shadow-* declaration: only neutral overlay shadows allowed
      const shadowDecls = stripped.match(/(?:box-shadow|--shadow-[a-z0-9-]+)\s*:[^;{}]+/gi) ?? [];
      for (const decl of shadowDecls) {
        const value = decl.split(':').slice(1).join(':').trim();
        const isNeutralOverlay =
          value === 'none' ||
          value === 'var(--shadow-overlay)' ||
          /^0\s+\d+px\s+\d+px\s+rgba\(\s*(?:0,\s*0,\s*0|15,\s*23,\s*42)\s*,\s*0?\.\d+\s*\)$/i.test(value);
        expect(isNeutralOverlay, `${relName} has forbidden/glow shadow declaration: ${decl}`).toBe(true);
      }

      // Verify zero hex colors in CSS/styles fall in the forbidden purple/violet/fuchsia hue band (255..325 deg)
      const hexColors = stripped.match(/#[0-9a-fA-F]{6}\b/g) ?? [];
      for (const hex of hexColors) {
        const { h, s } = rgbToHsl(hex);
        const isForbiddenPurpleHue = h >= 255 && h <= 325 && s >= 15;
        expect(
          isForbiddenPurpleHue,
          `${relName} contains forbidden purple/violet/fuchsia color ${hex} (hue ${Math.round(h)}deg, sat ${Math.round(s)}%)`
        ).toBe(false);
      }
    }
  });

  it('traps Tab and Shift+Tab keyboard focus inside ConfirmModal, supports backdrop click dismissal, and restores focus on Escape', async () => {
    const user = userEvent.setup();
    mountApp('projects');

    await screen.findByText('acme-laravel-commerce');
    const removeTrigger = screen.getByRole('button', { name: 'Remove reference acme-laravel-commerce' });
    removeTrigger.focus();
    await user.click(removeTrigger);

    const dialog = screen.getByRole('alertdialog');
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(dialog).toHaveAttribute('aria-labelledby', 'confirm-modal-title');
    expect(dialog).toHaveAttribute('aria-describedby', 'confirm-modal-desc');

    const cancelBtn = within(dialog).getByRole('button', { name: 'Cancel' });
    const confirmBtn = within(dialog).getByRole('button', { name: 'Remove Project Reference' });

    // Initial focus moves cleanly onto Cancel
    await waitFor(() => {
      expect(document.activeElement).toBe(cancelBtn);
    });

    // Forward Tab cycles Cancel -> Confirm -> Cancel (never escapes behind modal)
    const tabToConfirm = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
    window.dispatchEvent(tabToConfirm);
    expect(tabToConfirm.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(confirmBtn);

    const tabWrapToCancel = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
    window.dispatchEvent(tabWrapToCancel);
    expect(tabWrapToCancel.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(cancelBtn);

    // Backward Shift+Tab cycles Cancel -> Confirm -> Cancel
    const shiftTabWrapToConfirm = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true
    });
    window.dispatchEvent(shiftTabWrapToConfirm);
    expect(shiftTabWrapToConfirm.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(confirmBtn);

    const shiftTabToCancel = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true
    });
    window.dispatchEvent(shiftTabToCancel);
    expect(shiftTabToCancel.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(cancelBtn);

    // Negative recovery: if focus drifts outside dialog buttons, Tab/Shift+Tab recapture it inside modal
    cancelBtn.blur();
    expect(document.activeElement).toBe(document.body);
    const recoverForward = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
    window.dispatchEvent(recoverForward);
    expect(recoverForward.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(cancelBtn);

    cancelBtn.blur();
    expect(document.activeElement).toBe(document.body);
    const recoverBackward = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true
    });
    window.dispatchEvent(recoverBackward);
    expect(recoverBackward.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(confirmBtn);

    // Clicking inside the dialog does NOT dismiss the modal
    await user.click(within(dialog).getByText(/Remove "acme-laravel-commerce" from registry\?/i));
    expect(screen.getByRole('alertdialog')).toBeInTheDocument();

    // Clicking directly on .modal-backdrop dismisses modal without removing project
    const backdrop = dialog.parentElement as HTMLElement;
    expect(backdrop).toHaveClass('modal-backdrop');
    await fireEvent.click(backdrop);
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(screen.getByText('acme-laravel-commerce')).toBeInTheDocument();

    // Negative check: once closed, Tab is no longer intercepted by the modal
    const closedTab = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
    window.dispatchEvent(closedTab);
    expect(closedTab.defaultPrevented).toBe(false);

    // Re-open modal and verify Escape closes cleanly AND restores focus to triggering button
    removeTrigger.focus();
    await user.click(removeTrigger);
    await waitFor(() => {
      expect(document.activeElement).toBe(
        within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Cancel' })
      );
    });

    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(document.activeElement).toBe(removeTrigger);
    expect(screen.getByText('acme-laravel-commerce')).toBeInTheDocument();
  });

  it('supports full WAI-ARIA tablist keyboard navigation (ArrowRight, ArrowLeft, Home, End, roving tabindex, tabpanel wiring) across all 4 tab-bearing views', async () => {
    // 1. CodeStudioView (1 tablist: 4 workspace tabs including Multi-Language Studio)
    const cs = mountApp('code-studio');
    const csTablist = screen.getByRole('tablist', { name: 'Code Studio workspaces' });
    await assertWaiAriaTablistKeyboard(csTablist, 4);
    cs.unmount();

    // 2. AIPolicyView (2 tablists: primary section tabs + generated directive file tabs)
    const ai = mountApp('ai-policy');
    await screen.findByRole('tablist', { name: 'Generated AI directive files' });
    const aiSectionTablist = screen.getByRole('tablist', { name: 'AI Policy and Anti-Nulling sections' });
    await assertWaiAriaTablistKeyboard(aiSectionTablist, 2);

    const aiFilesTablist = screen.getByRole('tablist', { name: 'Generated AI directive files' });
    const aiFileTabs = within(aiFilesTablist).getAllByRole('tab');
    await assertWaiAriaTablistKeyboard(aiFilesTablist, aiFileTabs.length);
    ai.unmount();

    // 3. SkillsPluginsView (1 tablist: 3 skill & plugin tiers)
    const skills = mountApp('skills');
    await screen.findByText('Safe Scanner & Path Confinement');
    const skillsTablist = screen.getByRole('tablist', { name: 'Skill and plugin tiers' });
    await assertWaiAriaTablistKeyboard(skillsTablist, 3);
    skills.unmount();

    // 4. InspectionView (1 tablist: report.json / report.md)
    const inspect = mountApp('inspect');
    const reportTablist = await screen.findByRole('tablist', { name: 'Report output format' });
    await assertWaiAriaTablistKeyboard(reportTablist, 2);
    inspect.unmount();
  });

  it('launches Code Studio and Protection Studio directly from Overview quick-action buttons', async () => {
    const user = userEvent.setup();
    mountApp('overview');

    await screen.findByText('Local-First Active');
    const main = document.getElementById('main-content') as HTMLElement;
    expect(main).toBeTruthy();

    // Verify all 4 balanced quick actions exist in Overview header
    expect(within(main).getByRole('button', { name: 'Run Inspection' })).toBeInTheDocument();
    expect(within(main).getByRole('button', { name: 'Add Project' })).toBeInTheDocument();

    // Quick-launch Code Studio
    await user.click(within(main).getByRole('button', { name: 'Code Studio' }));
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Code Studio$/);
    const nav = screen.getByRole('navigation', { name: 'Primary navigation' });
    expect(within(nav).getByRole('button', { name: 'Code Studio' })).toHaveAttribute('aria-current', 'page');

    // Return to Overview and quick-launch Protection Studio
    await fireEvent.keyDown(window, { key: '1', altKey: true });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Overview$/);

    await user.click(within(main).getByRole('button', { name: 'Protection Studio' }));
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^Protection Studio$/);
    expect(within(nav).getByRole('button', { name: 'Protection Studio' })).toHaveAttribute('aria-current', 'page');
  });

  it('audits landmarks, skip link, single <h1>, zero unnamed buttons, and labeled controls across all 10 views', async () => {
    const views: ReadonlyArray<{ id: ViewId; heading: RegExp }> = [
      { id: 'overview', heading: /^Overview$/ },
      { id: 'projects', heading: /^Projects$/ },
      { id: 'inspect', heading: /^Inspection & Dry-Run$/ },
      { id: 'code-studio', heading: /^Code Studio$/ },
      { id: 'protection', heading: /^Protection Studio$/ },
      { id: 'ai-policy', heading: /^AI Policy & Anti-Nulling$/ },
      { id: 'skills', heading: /^Skills & Plugins$/ },
      { id: 'runtime', heading: /^Runtime & Engines$/ },
      { id: 'billing', heading: /^Billing & Licensing$/ },
      { id: 'settings', heading: /^Privacy & Settings$/ }
    ];

    for (const view of views) {
      const rendered = mountApp(view.id);

      // Wait for initial async view loading panels to resolve so full view DOM is audited
      await waitFor(() => {
        expect(document.querySelector('.panel[aria-busy="true"]')).toBeNull();
      });

      // Exactly one <h1>
      const h1s = screen.getAllByRole('heading', { level: 1 });
      expect(h1s, `View "${view.id}" must render exactly one <h1>`).toHaveLength(1);
      expect(h1s[0]).toHaveTextContent(view.heading);

      // Required shell landmarks and skip link
      const mainLandmarks = document.querySelectorAll('main#main-content');
      expect(mainLandmarks, `View "${view.id}" must have <main id="main-content">`).toHaveLength(1);

      const skipLink = document.querySelector('a.skip-link[href="#main-content"]');
      expect(skipLink, `View "${view.id}" must include <a href="#main-content"> skip link`).not.toBeNull();
      expect(skipLink?.textContent?.trim()).toBeTruthy();

      expect(screen.getByRole('navigation', { name: 'Primary navigation' })).toBeInTheDocument();
      expect(screen.getByRole('contentinfo', { name: 'Workspace status bar' })).toBeInTheDocument();

      // Zero unnamed buttons across the entire rendered view
      const buttons = Array.from(document.querySelectorAll('button'));
      expect(buttons.length).toBeGreaterThan(0);
      for (const btn of buttons) {
        const visibleText = (btn.textContent ?? '').replace(/\s+/g, ' ').trim();
        const ariaLabel = (btn.getAttribute('aria-label') ?? '').trim();
        const labelledById = (btn.getAttribute('aria-labelledby') ?? '').trim();
        const labelledByText = labelledById
          ? (document.getElementById(labelledById)?.textContent ?? '').trim()
          : '';
        expect(
          Boolean(visibleText || ariaLabel || labelledByText),
          `View "${view.id}" contains an unnamed <button>: ${btn.outerHTML.slice(0, 140)}`
        ).toBe(true);
      }

      // Zero unlabeled form controls across the rendered view
      const controls = Array.from(document.querySelectorAll('input, select, textarea'));
      for (const control of controls) {
        const id = control.getAttribute('id');
        const hasForLabel = Boolean(id && document.querySelector(`label[for="${CSS.escape(id)}"]`));
        const hasWrappingLabel = Boolean(control.closest('label'));
        const hasAriaLabel = Boolean((control.getAttribute('aria-label') ?? '').trim());
        const hasAriaLabelledBy = Boolean((control.getAttribute('aria-labelledby') ?? '').trim());
        expect(
          hasForLabel || hasWrappingLabel || hasAriaLabel || hasAriaLabelledBy,
          `View "${view.id}" contains an unlabeled form control: ${control.outerHTML.slice(0, 140)}`
        ).toBe(true);
      }

      rendered.unmount();
    }
  });
});
