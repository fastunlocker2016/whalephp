# Engine Compatibility Evidence Registry

This document is the source of truth for vendor capability claims. Update it when vendor documentation or encoder/loader releases change.

## Required fields for every compatibility record

- Engine and encoder version.
- PHP source syntax support.
- Target PHP runtime version.
- Loader version and platform.
- Linux distribution, architecture and SAPI tested.
- Vendor documentation URL and date checked.
- WHALE test ID, timestamp and result.
- State: Supported, Vendor-supported/not WHALE-tested, Experimental, Unsupported or Unknown.

## Current policy

Do not assume that PHPcube or ionCube supports every PHP 8.x release. PHP 8.6 and future versions remain Unknown for an engine until current vendor documentation and WHALE runtime tests prove support.

| Target | PHPcube | ionCube | Evidence required |
|---|---|---|---|
| PHP 8.0 | Unknown | Unknown | Encoder + matching loader test |
| PHP 8.1 | Unknown | Unknown | Encoder + matching loader test |
| PHP 8.2 | Unknown | Unknown | Encoder + matching loader test |
| PHP 8.3 | Unknown | Unknown | Encoder + matching loader test |
| PHP 8.4 | Unknown | Unknown | Encoder + matching loader test |
| PHP 8.5 | Unknown | Unknown | Encoder + matching loader test |
| PHP 8.6 | Unknown | Unknown | Vendor confirmation + encoder + loader test |
| PHP 8.7+ | Unknown | Unknown | Future vendor support + full test |

## Official sources

- PHP supported versions: https://www.php.net/supported-versions.php
- PHP release archive: https://www.php.net/archive/
- PHPcube: https://phpcube.dev/
- PHPcube installation: https://phpcube.dev/installation
- ionCube Encoder: https://www.ioncube.com/encoder.php
- ionCube Loaders: https://www.ioncube.com/loaders.php

Never change Unknown to Supported based only on a marketing statement or encoder version detection.
