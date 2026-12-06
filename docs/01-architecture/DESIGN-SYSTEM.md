# WALLPHP — Desktop Design System

**Status:** Canonical visual token and component specification for Wails v2 + Svelte 5 + TypeScript.  
**Companion document:** [UI/UX Specification](UI-UX.md) for view workflows, information architecture, and keyboard flows.

---

## 1. Visual Direction & Craft Principles

WALLPHP's visual language is modeled after calm, high-craft precision desktop engineering tools—clean neutral surfaces, crisp tabular data density, hairline structure, and restrained functional color.

- **Neutral foundation:** Slate/charcoal dark neutral theme (default) paired with a crisp daylight light theme.
- **Single restrained accent:** Ocean-teal (`#0D9488` / `#14B8A6`, with WCAG text-safe companion `#0F766E` on light surfaces) reserved strictly for primary actions, active navigation, focus rings, and selected interactive states.
- **Semantic color discipline:** Green, amber, red, and blue appear *only* for meaningful system status (success/verified, warning/vendor-stated, error/blocked, informational).
- **Hairline structure over card bloat:** Use `1px` structural dividers and clear typographic hierarchy instead of nested shadow boxes.

### Forbidden Visual Clichés (Hard Rejection in Design Review)
| Forbidden Pattern | Reason | Approved Replacement |
|---|---|---|
| Purple/indigo gradients on dark backgrounds | Generic AI-SaaS aesthetic; hurts engineering trust | Neutral slate/charcoal surfaces (`#0F1115`, `#161920`) |
| Neon glowing borders or colored `box-shadow` halos | Visual noise; degrades focus ring legibility | `1px` crisp hairline border + solid `2px` `:focus-visible` ring |
| Pulsing status dots or animated badge pills | Distracting; violates calm tool craft & reduced-motion | Static semantic badge with shape/icon + clear text label |
| Gradient headline text (`background-clip: text`) | Low contrast; harms accessibility and scannability | Solid high-contrast primary text (`#F1F5F9` / `#0F172A`) |
| Decorative dot-grid, mesh, or noise backgrounds | Reduces text readability on tables and logs | Flat solid canvas surface |
| Over-nested cards inside cards | Wastes desktop viewport; fragments scan lines | Single flat panel or structured full-bleed data table |

---

## 2. Color System & Verified WCAG 2.1 AA Contrast

Every foreground/background and UI-control pairing below has been mathematically verified against WCAG 2.1 Level AA (`>= 4.5:1` for normal text, `>= 3.0:1` for large text and SC 1.4.11 non-text UI components).

### 2.1 Dark Neutral Theme (`[data-theme="dark"]` — Default)

| Token | Hex | Role | Verified Contrast |
|---|---|---|---|
| `--bg-canvas` | `#0F1115` | Application window canvas & top/bottom chrome | — |
| `--bg-surface-1` | `#161920` | Left navigation rail, primary panels, inspector drawer | — |
| `--bg-surface-2` | `#1E222B` | Table headers, input fields, code preview blocks | — |
| `--bg-surface-3` | `#262B36` | Row hover, active nav background, secondary button hover | — |
| `--border-subtle` | `#20252F` | Inner row dividers, subtle hairlines | Structural |
| `--border-default` | `#2A303C` | Panel/rail separators, table frame borders | Structural |
| `--border-control` | `#64748B` | Interactive input, checkbox, and select borders | `3.35:1` vs `#1E222B`, `3.70:1` vs `#161920` (AA 1.4.11) |
| `--text-primary` | `#F1F5F9` | Headings, table primary cells, active labels | `17.25:1` vs `#0F1115`, `16.05:1` vs `#161920` (AAA) |
| `--text-secondary` | `#94A3B8` | Descriptions, column headers, metadata | `7.37:1` vs `#0F1115`, `6.86:1` vs `#161920` (AA+) |
| `--text-muted` | `#8592A6` | Timestamps, helper hints, disabled captions | `5.58:1` vs `#161920`, `5.05:1` vs `#1E222B` (AA) |
| `--accent-primary` | `#14B8A6` | Accent text, active icons, active rail indicator | `7.59:1` vs `#0F1115`, `7.07:1` vs `#161920` (AAA) |
| `--accent-fill` | `#0D9488` | Primary button fill (paired with `--accent-on-fill`) | `5.07:1` with `#041311` (AA) |
| `--accent-fill-hover` | `#14B8A6` | Primary button hover fill | `7.63:1` with `#041311` (AAA) |
| `--accent-on-fill` | `#041311` | High-contrast ink on `#0D9488` / `#14B8A6` fills | `5.07:1`–`7.63:1` |
| `--focus-ring` | `#2DD4BF` | `2px` keyboard `:focus-visible` outline | `9.45:1` vs `#161920` (AAA) |

### 2.2 Crisp Daylight Theme (`[data-theme="light"]`)

| Token | Hex | Role | Verified Contrast |
|---|---|---|---|
| `--bg-canvas` | `#F8FAFC` | Application window canvas & chrome | — |
| `--bg-surface-1` | `#FFFFFF` | Primary working panels, rail, inspector drawer | — |
| `--bg-surface-2` | `#F1F5F9` | Table headers, code previews, subtle wells | — |
| `--bg-surface-3` | `#E2E8F0` | Row hover, selected nav background | — |
| `--border-subtle` | `#EDF2F7` | Inner row dividers | Structural |
| `--border-default` | `#E2E8F0` | Panel/rail separators, table borders | Structural |
| `--border-control` | `#768396` | Interactive input, checkbox, and select borders | `3.85:1` vs `#FFFFFF`, `3.68:1` vs `#F8FAFC` (AA 1.4.11) |
| `--text-primary` | `#0F172A` | Headings, primary table cells, active labels | `17.85:1` vs `#FFFFFF`, `17.06:1` vs `#F8FAFC` (AAA) |
| `--text-secondary` | `#475569` | Descriptions, subtitles, column headers | `7.58:1` vs `#FFFFFF`, `7.24:1` vs `#F8FAFC` (AAA) |
| `--text-muted` | `#5B687A` | Timestamps, helper captions | `5.67:1` vs `#FFFFFF`, `5.17:1` vs `#F1F5F9` (AA) |
| `--accent-primary` | `#0D9488` | Non-text accents: active border bar, icons, focus ring | `3.74:1` vs `#FFFFFF`, `3.58:1` vs `#F8FAFC` (AA 1.4.11) |
| `--accent-text` | `#0F766E` | Inline accent links & interactive text labels | `5.47:1` vs `#FFFFFF`, `5.00:1` vs `#F1F5F9` (AA) |
| `--accent-fill` | `#0F766E` | Primary button fill (paired with `#FFFFFF` text) | `5.47:1` with `#FFFFFF` (AA) |
| `--accent-fill-hover` | `#115E59` | Primary button hover fill | `> 7.0:1` with `#FFFFFF` (AAA) |
| `--accent-on-fill` | `#FFFFFF` | Button text on light-theme primary fill | `5.47:1` |
| `--focus-ring` | `#0D9488` | `2px` keyboard `:focus-visible` outline | `3.74:1` vs `#FFFFFF` (AA 1.4.11) |

> **WCAG Contrast Note:** Pure `#0D9488` against `#FFFFFF` yields `3.74:1` (passes WCAG 2.1 AA `3.0:1` for icons, borders, and focus rings, but not `4.5:1` for small body text). Therefore, light-theme small accent text and white-on-teal primary buttons automatically step one shade deeper to `#0F766E` (`5.47:1`), preserving the exact ocean-teal hue family while guaranteeing strict AA compliance everywhere.

### 2.3 Semantic Status Tokens (Strictly Status-Only)

| Status | Dark FG / BG / Border | Dark Contrast | Light FG / BG / Border | Light Contrast |
|---|---|---|---|---|
| **Success** (`Verified`, `Succeeded`) | `#34D399` / `#0D2922` / `#164E3F` | `8.05:1` | `#047857` / `#ECFDF5` / `#A7F3D0` | `5.21:1` |
| **Warning** (`Vendor-stated`, `Grace`) | `#FBBF24` / `#2B210B` / `#594112` | `9.49:1` | `#B45309` / `#FFFBEB` / `#FDE68A` | `4.84:1` |
| **Error** (`Blocked`, `Failed`, `Tampered`) | `#F87171` / `#2E1418` / `#5C232B` | `6.18:1` | `#B91C1C` / `#FEF2F2` / `#FECACA` | `5.91:1` |
| **Info** (`Running`, `Preflight`, `Local`) | `#60A5FA` / `#122238` / `#1E3A5F` | `6.30:1` | `#1D4ED8` / `#EFF6FF` / `#BFDBFE` | `6.16:1` |
| **Neutral** (`Planned`, `Unknown`, `Unsupported`) | `#CBD5E1` / `#1E222B` / `#3A4252` | `10.1:1` | `#334155` / `#F1F5F9` / `#CBD5E1` | `8.9:1` |
| **Danger Action Fill** (`Remove`, `Deactivate`) | `#FFFFFF` on `#DC2626` (hover `#B91C1C`) | `4.83:1` | `#FFFFFF` on `#B91C1C` (hover `#991B1B`) | `6.47:1` |

---

## 3. Typography System

### Font Families
- **UI Sans (`--font-sans`):** `'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif` (bundle `Inter` WOFF2 locally inside `frontend/src/assets/fonts/` — zero external CDN font requests, preserving local-first / air-gapped privacy).
- **Technical Monospace (`--font-mono`):** `'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` (bundled locally in WOFF2).

### Type Scale

| Token | Size / Line-Height | Weight | Tracking | Usage |
|---|---|---|---|---|
| `--text-page-title` | `20px` / `28px` | `600` | `-0.015em` | View title (`Overview`, `Projects`, etc.) |
| `--text-section` | `15px` / `22px` | `600` | `-0.01em` | Section headers, drawer titles, dialog headings |
| `--text-body` | `14px` / `20px` | `400` | `0` | Primary prose, banner messages, form descriptions |
| `--text-ui` | `13px` / `18px` | `500` | `0` | Nav items, buttons, table cells, form labels |
| `--text-caption` | `12px` / `16px` | `500` | `0.01em` | Status badges, table column headers, helper text |
| `--text-mono` | `12.5px` / `18px` | `400` | `0` | File paths, SHA-256 digests, `ZEND_MODULE_API_NO`, Ed25519 Key IDs, JSON/directive previews, redacted logs |

### Numeric & Technical Rules
- Apply `font-variant-numeric: tabular-nums` to all file counts, byte sizes, elapsed job timers, timestamps, seat counts, and version tables so numbers align vertically without horizontal jitter.
- Middle-truncate long filesystem paths cleanly while exposing full path in monospace tooltip/title and click-to-copy control.

---

## 4. Spacing, Layout Grid & Radius Scale

### 4px / 8px Spacing Scale

| Token | Value | Primary Application |
|---|---|---|
| `--space-1` | `4px` | Icon-to-label micro gaps, badge internal vertical padding |
| `--space-2` | `8px` | Compact control gaps, badge horizontal padding, inline button gaps |
| `--space-3` | `12px` | Table cell horizontal padding, form field vertical gap |
| `--space-4` | `16px` | Panel inner padding, section header spacing, drawer padding |
| `--space-5` | `20px` | Header bar vertical breathing room |
| `--space-6` | `24px` | Primary content area page margin, major section spacing |
| `--space-8` | `32px` | Empty-state vertical padding, dialog group separation |

### Shell Dimensions
- **Top Status Bar:** `44px` fixed height, `1px solid var(--border-default)` bottom divider.
- **Left Navigation Rail:** `228px` expanded / `56px` collapsed, `1px solid var(--border-default)` right divider.
- **Content Max Reading Width (forms/settings):** `920px` aligned left; data tables expand fluidly up to `1440px`.
- **Slide-Over Inspector Drawer:** `420px` fixed width (`max-width: 90vw`), `1px solid var(--border-default)` left border.
- **Table Row Heights:** `44px` standard, `36px` compact density mode.

### Border Radii & Elevation
- `--radius-sm`: `4px` (status badges, checkboxes, keyboard shortcut tags).
- `--radius-md`: `6px` (buttons, text inputs, select dropdowns, nav items).
- `--radius-lg`: `8px` (panels, code preview blocks, confirmation modals).
- **Elevation:** Flat by default (`box-shadow: none`). Only floating overlays (confirmation modals, dropdown menus, inspector drawer) use a restrained neutral shadow (`0 12px 28px rgba(0, 0, 0, 0.35)` dark / `0 10px 24px rgba(15, 23, 42, 0.12)` light) combined with a `1px` border. Never use colored glows.

---

## 5. Motion & Reduced-Motion Contract

| Token | Duration | Easing | Usage |
|---|---|---|---|
| `--motion-fast` | `120ms` | `ease-out` | Button hover, focus ring, row highlight |
| `--motion-panel` | `160ms` | `cubic-bezier(0.2, 0, 0, 1)` | Inspector drawer open/close, modal fade |

- **Mandatory Reduced-Motion Rule:** When `@media (prefers-reduced-motion: reduce)` matches OR the user enables `Always Reduce Motion` in Privacy & Settings (`[data-reduced-motion="true"]`), `--motion-fast` and `--motion-panel` collapse to `0ms` and all transitions/animations are disabled.
- **No decorative loops:** Zero infinite pulsing dots, glowing borders, or rotating spinners on idle status indicators. Active jobs show a static crisp stage badge plus a live tabular elapsed timer (`00:14`).

---

## 6. Component Specifications

### 6.1 Buttons
- **Height:** `32px` (compact toolbar) / `36px` (standard primary/form). Minimum horizontal padding `12px` / `14px`.
- **Variants:**
  - `Primary`: `--accent-fill` background, `--accent-on-fill` text, `font-weight: 600`. Limited to one primary button per view header/flow.
  - `Secondary`: `--bg-surface-2` background, `1px solid var(--border-control)`, `--text-primary` text.
  - `Ghost`: Transparent background, `--text-secondary` text, `--bg-surface-3` on hover.
  - `Danger`: Used *only* inside destructive confirmation dialogs or explicit danger zones (`--danger-fill` with `#FFFFFF` text).
- **States:** Default, Hover, Active, `:focus-visible` (`2px solid var(--focus-ring)` with `2px` offset), Disabled (`opacity: 0.48`, `cursor: not-allowed`, no hover shift), Loading (`aria-busy="true"`, preserves button width to prevent layout shift, prevents duplicate submission).

### 6.2 Capability & Status Badges
Every badge renders a **12px semantic glyph + concise text label** inside a `4px`-radius tinted container with a `1px` border:

| Badge Label | Semantic Token | Glyph Cue | Example View |
|---|---|---|---|
| `Verified` | Success | Checkmark circle | Runtime & Engines, Skills |
| `Vendor-stated` | Warning | Document/info outline | Runtime & Engines (PHPcube/ionCube) |
| `Planned` | Neutral | Calendar/dash outline | Skills (Tier-2 `wazero`), Roadmap |
| `Blocked` | Error | Stop octagon | Hosting preflight, Tampered manifest |
| `Unsupported` | Neutral + dashed border | Slash circle | Linux `.so` on Windows PHP |
| `Unknown` | Neutral | Question outline | Uninspected Web/FPM SAPI |

### 6.3 Data Tables
- Full-width hairline frame (`1px solid var(--border-default)`, `border-radius: var(--radius-lg)`).
- Sticky header (`--bg-surface-2`, `12px` uppercase or sentence-case medium `--text-secondary`), sortable columns announce `aria-sort="ascending|descending|none"`.
- Keyboard navigable rows (`tabindex="0"` or cell button), subtle `--bg-surface-3` hover highlight, tabular numeric alignment for sizes/counts/dates, inline empty/filter-zero row.

### 6.4 Form Controls & Bounded Inputs
- Explicit visible `<label>` above every control (never placeholder-only labels).
- `1px solid var(--border-control)` default border (passes WCAG 1.4.11 `>= 3:1`), switches to `2px solid var(--focus-ring)` on focus.
- Inline error message rendered directly below the input (`--status-error-fg`, linked via `aria-describedby` + `aria-invalid="true"`). Form values are always preserved on validation failure.
- Numeric resource-limit inputs (max files, max bytes, timeout) display valid min/max bounds inline and reject unsafe values before submitting to Go.

### 6.5 Job Lifecycle Progress Bar
- Maps 1:1 to Go job states: `queued` -> `preflight` -> `running` -> `succeeded` | `failed` | `cancelled`.
- Renders segmented stage pills (static, non-pulsing), elapsed time (`00:08`, `tabular-nums`), scanned-item counter when available, and a high-visibility `Cancel` button while active (`queued`, `preflight`, `running`).
- Announces state transitions via `aria-live="polite"`.

### 6.6 Inline Banners & Honesty Callouts
- Left `3px` semantic accent bar + `1px` hairline border + tinted semantic surface (`8px` radius, `12px 16px` padding).
- Variants: `Info` (local-first / AI policy honesty callout), `Warning` (partial scan / skipped symlinks), `Error / Blocked` (missing loader / failed Ed25519 signature — `role="alert"`).
- Every warning or error banner includes a concise remediation action or link.

### 6.7 Confirmation Dialogs (Destructive Actions Only)
- `role="alertdialog"`, `aria-modal="true"`, `aria-labelledby`, `aria-describedby`.
- Max width `460px`, backdrop `rgba(0, 0, 0, 0.56)` (dark) / `rgba(15, 23, 42, 0.42)` (light).
- Focus lands on `Cancel` button on open; `Tab` cycles strictly inside modal; `Esc` cancels and restores focus to triggering element.
- Action button uses explicit verb (`Remove Project Reference`, `Deactivate Device`, `Overwrite Policy Files`), never generic `OK` or `Yes`.

### 6.8 Code & Policy Preview Panel
- Header bar showing target filename (e.g., `/.well-known/ai.json`, `robots.txt`, `manifest.json`), read-only badge, SHA-256 prefix, and `Copy` button.
- Body in `--font-mono` on `--bg-surface-2`, horizontal scroll without wrapping structured JSON/directives, selectable text, zero syntax-highlight rainbow clutter (restrained neutral + ocean-teal key tint).

---

## 7. Canonical CSS Custom Properties (`frontend/src/styles/tokens.css`)

```css
:root,
[data-theme="dark"] {
  /* Surfaces */
  --bg-canvas: #0f1115;
  --bg-surface-1: #161920;
  --bg-surface-2: #1e222b;
  --bg-surface-3: #262b36;

  /* Borders */
  --border-subtle: #20252f;
  --border-default: #2a303c;
  --border-control: #64748b;

  /* Text */
  --text-primary: #f1f5f9;
  --text-secondary: #94a3b8;
  --text-muted: #8592a6;

  /* Ocean-Teal Primary Accent */
  --accent-primary: #14b8a6;
  --accent-text: #14b8a6;
  --accent-fill: #0d9488;
  --accent-fill-hover: #14b8a6;
  --accent-on-fill: #041311;
  --focus-ring: #2dd4bf;

  /* Semantic Statuses Only */
  --status-success-fg: #34d399;
  --status-success-bg: #0d2922;
  --status-success-border: #164e3f;

  --status-warning-fg: #fbbf24;
  --status-warning-bg: #2b210b;
  --status-warning-border: #594112;

  --status-error-fg: #f87171;
  --status-error-bg: #2e1418;
  --status-error-border: #5c232b;

  --status-info-fg: #60a5fa;
  --status-info-bg: #122238;
  --status-info-border: #1e3a5f;

  --status-neutral-fg: #cbd5e1;
  --status-neutral-bg: #1e222b;
  --status-neutral-border: #3a4252;

  --danger-fill: #dc2626;
  --danger-fill-hover: #b91c1c;
  --danger-on-fill: #ffffff;

  /* Typography */
  --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

  /* Spacing (4px / 8px scale) */
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-5: 20px;
  --space-6: 24px;
  --space-8: 32px;

  /* Radii & Motion */
  --radius-sm: 4px;
  --radius-md: 6px;
  --radius-lg: 8px;
  --motion-fast: 120ms;
  --motion-panel: 160ms;
  --shadow-overlay: 0 12px 28px rgba(0, 0, 0, 0.35);
}

[data-theme="light"] {
  --bg-canvas: #f8fafc;
  --bg-surface-1: #ffffff;
  --bg-surface-2: #f1f5f9;
  --bg-surface-3: #e2e8f0;

  --border-subtle: #edf2f7;
  --border-default: #e2e8f0;
  --border-control: #768396;

  --text-primary: #0f172a;
  --text-secondary: #475569;
  --text-muted: #5b687a;

  --accent-primary: #0d9488;
  --accent-text: #0f766e;
  --accent-fill: #0f766e;
  --accent-fill-hover: #115e59;
  --accent-on-fill: #ffffff;
  --focus-ring: #0d9488;

  --status-success-fg: #047857;
  --status-success-bg: #ecfdf5;
  --status-success-border: #a7f3d0;

  --status-warning-fg: #b45309;
  --status-warning-bg: #fffbeb;
  --status-warning-border: #fde68a;

  --status-error-fg: #b91c1c;
  --status-error-bg: #fef2f2;
  --status-error-border: #fecaca;

  --status-info-fg: #1d4ed8;
  --status-info-bg: #eff6ff;
  --status-info-border: #bfdbfe;

  --status-neutral-fg: #334155;
  --status-neutral-bg: #f1f5f9;
  --status-neutral-border: #cbd5e1;

  --danger-fill: #b91c1c;
  --danger-fill-hover: #991b1b;
  --danger-on-fill: #ffffff;

  --shadow-overlay: 0 10px 24px rgba(15, 23, 42, 0.12);
}

@media (prefers-reduced-motion: reduce) {
  :root,
  [data-theme="dark"],
  [data-theme="light"] {
    --motion-fast: 0ms;
    --motion-panel: 0ms;
  }
}

[data-reduced-motion="true"] {
  --motion-fast: 0ms;
  --motion-panel: 0ms;
}
```
