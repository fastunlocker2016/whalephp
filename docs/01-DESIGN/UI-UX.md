# WHALE PHP PROTECT — UI/UX Specification

## Product feel

WHALE should feel like a modern professional desktop product: calm, precise, fast, and uncluttered. Avoid dated gradients, crowded toolbars, excessive borders, oversized cards, and decoration that does not help the task.

## Design principles

- Clear hierarchy: page title, short explanation, primary action, supporting content.
- One primary action per screen.
- Consistent spacing, typography, icon size, and component behavior.
- Neutral surfaces with one restrained brand accent.
- Semantic colors only for success, warning, error, and active states.
- Readable tables with useful information density.
- Advanced settings appear progressively.
- Empty, loading, offline, and error states explain what happened and what to do next.

## Main application shell

~~~text
┌─────────────────────────────────────────────────────────────────────────────┐
│ WHALE PHP PROTECT                              Workspace     ● Connected    │
├───────────────┬─────────────────────────────────────────────────────────────┤
│ Overview      │ Page title                         Primary action           │
│ Projects      │ Short page description                                      │
│ Engines       ├─────────────────────────────────────────────────────────────┤
│ Build Queue   │                                                             │
│ Reports       │                    Main page content                       │
│ ───────────   │                                                             │
│ Settings      │                                                             │
│ Help          │                                                             │
│               │                                                             │
│ Version       │                                                             │
└───────────────┴─────────────────────────────────────────────────────────────┘
~~~

## Navigation

1. Overview
2. Projects
3. Engines
4. Build Queue
5. Reports
6. Settings

Keep labels short and stable. Icons are supporting cues, never the only label.

## Screen specifications

### Overview
- Welcome/title row with Add Project as the primary action.
- Recent projects with name, detected PHP range, and latest build state.
- Recent build activity with time, engine, target, and result.
- Engine readiness summary.
- Only show actionable compatibility warnings.
- Avoid vanity metrics and decorative charts in MVP.

### Projects
- Search and sort controls.
- Add Project action.
- List columns: project, PHP requirement, source location, last scan, latest build.
- Row click opens project detail.
- Empty state explains how to add a project.

### Project detail
- Summary: path, PHP requirement, Composer status, scan time.
- Files: included/excluded counts and scan warnings.
- Build profiles: engine, PHP target, output location.
- History: prior builds and reports.
- Do not show every scanned filename by default; provide filtering.

### Engines
For each vendor show installation state, detected version, license/prerequisite state (never secrets), known capability summary, evidence timestamp, and setup guidance. An executable being present does not prove compatibility.

### Build setup
Use a short guided flow: choose project; choose engine; choose PHP target/runtime; review compatibility and prerequisites; choose output folder and start. Show warnings before final confirmation. Keep advanced options collapsed by default.

### Build Queue
Show active stage and progress, queued/running/completed jobs, project, engine, target, time, and safe cancellation. Distinguish queued, preparing, encoding, validating, completed, failed, and cancelled.

### Reports
Show separate sections for source checks, encoder result, loader/runtime validation, and output integrity. Include exact PHP, OS, architecture, encoder, and loader versions. Never hide Unknown or Experimental states.

### Settings
Workspace/output paths, appearance, runtime environment locations, owner API connection, diagnostics, about/version/update status.

## Visual system

- Start with a dark neutral theme and provide light theme.
- Use a restrained accent for primary actions and selected navigation.
- Use consistent 4/8-point spacing increments.
- Use a readable sans-serif font and clear type scale.
- Prefer subtle separators over heavy borders and shadows.
- Use compact, consistent icons.
- Reserve bright colors for meaningful statuses.
- Respect reduced-motion preferences.

Finalize exact color tokens, typography, and component dimensions in a visual prototype before implementation.

## Interaction and feedback

- Long-running tasks show stage, elapsed time, and cancellation availability.
- Pending actions show progress and prevent accidental duplicate submission.
- Errors explain the cause when known and provide a next step.
- Confirm destructive actions.
- Avoid modal dialogs for routine information.
- Preserve form values after validation errors.
- Provide keyboard navigation, focus indicators, and accessible contrast.
- Use toasts only for brief outcomes; persistent build state belongs in the page.

## UX acceptance checklist

- A first-time user can add a project without documentation.
- Engine readiness and compatibility are clear before a build.
- Build progress and final outcome are easy to understand.
- Every warning and error has a useful explanation.
- Main workflow does not require visiting Settings.
- Common Windows laptop and desktop sizes are supported.
- Dark/light themes are consistent.
- Keyboard navigation and visible focus work throughout.