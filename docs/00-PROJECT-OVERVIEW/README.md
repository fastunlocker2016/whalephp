# 00 — Project Overview

## Product

WHALE PHP PROTECT is a Windows desktop application for managing PHP projects, orchestrating officially licensed PHP protection engines, validating target runtimes, and administering WHALE customer licenses.

## Goals

- Make PHP protection workflows understandable and repeatable.
- Deliver a polished, modern desktop experience.
- Integrate official PHPcube and ionCube tools through documented interfaces.
- Inspect PHP project requirements and target compatibility.
- Validate protected outputs on clean Linux environments.
- Provide clear build history, reports, and evidence.
- Keep WHALE owner licensing separate from vendor encoder licensing.

## Non-goals

- Reimplementing PHPcube or ionCube.
- Creating a custom PHP runtime or loader.
- Circumventing vendor licensing or redistribution restrictions.
- Claiming protected code is impossible to inspect.
- Claiming support for an untested PHP/encoder/loader combination.

## Technology baseline

| Area | Technology |
|---|---|
| Primary language | Go |
| Windows desktop shell | Wails |
| UI | Svelte + TypeScript |
| Owner API | Go |
| Local database | SQLite |
| Owner database | MySQL |
| Optional low-level component | Rust only when justified |
| Specific interoperability | C or C# only when required |

The frontend uses TypeScript as the Wails UI layer. Core application behavior, engine orchestration, persistence, and the owner API remain Go-first.

## Core user journey

1. Add or open a PHP project.
2. Review detected PHP and Composer requirements.
3. Choose a protection engine and target PHP runtime.
4. See compatibility, prerequisites, and warnings before starting.
5. Run a dry-run or authorized vendor build.
6. Review progress, diagnostics, and validation results.
7. Export the protected package and build report.

## UX principles

- One clear primary action per screen.
- Consistent navigation and visual hierarchy.
- Clean typography, generous spacing, restrained color, and purposeful status colors.
- Useful empty states and actionable error messages.
- Never hide important compatibility warnings.
- Keep advanced configuration available without overwhelming the default workflow.
- Preserve user control over source and output paths.

## Definition of done

A feature is complete only when implementation, tests, UX review, security review where relevant, documentation, and reproducible evidence are present.