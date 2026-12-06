use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use wallphp_crypto::format::{
    hex_decode, hex_encode, inspect_frame, open_php_payload, seal_php_source, OpenContext,
    SealOptions, FLAG_ARMORED_B64, FLAG_BYTECODE_PAYLOAD, FLAG_LICENSE_REQUIRED,
    FLAG_OPAQUE_PATH_HASH, FLAG_PRIVATE_SYMBOLS_STRIPPED, FLAG_SEMANTIC_STRIPPED,
    FLAG_STRING_VAULT,
};
use wallphp_crypto::license::{
    sign_crl, sign_runtime_license, verify_crl, verify_runtime_license, RevocationListPayload,
    RuntimeLicenseContext, RuntimeLicensePayload,
};
use wallphp_crypto::openssl_ffi::{
    cleanse, ed25519_keygen, ed25519_public_from_seed, random_bytes,
};

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn parse_32_byte_hex(label: &str, raw: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(raw).map_err(|e| format!("invalid {} hex: {}", label, e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "{} must be 32 bytes (64 hex chars), got {} bytes",
            label,
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn read_secret_from_env_or_file(
    env_vars: &[&str],
    file_path: Option<&str>,
    label: &str,
) -> Result<[u8; 32], String> {
    if let Some(p) = file_path {
        let mut raw = fs::read_to_string(p)
            .map_err(|e| format!("unable to read {} file {}: {}", label, p, e))?;
        let res = parse_32_byte_hex(label, &raw);
        unsafe { cleanse(raw.as_bytes_mut()) };
        return res;
    }
    for env_var in env_vars {
        if let Ok(mut raw) = env::var(env_var) {
            let res = parse_32_byte_hex(label, &raw);
            unsafe { cleanse(raw.as_bytes_mut()) };
            return res;
        }
    }
    Err(format!(
        "missing {}: set {} env variable or pass file path",
        label,
        env_vars.join(" / ")
    ))
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn format_label_from_flags(flags: u32) -> &'static str {
    if (flags & (FLAG_STRING_VAULT | FLAG_PRIVATE_SYMBOLS_STRIPPED | FLAG_LICENSE_REQUIRED)) != 0 {
        "WPHP04"
    } else if (flags & (FLAG_ARMORED_B64 | FLAG_OPAQUE_PATH_HASH | FLAG_SEMANTIC_STRIPPED)) != 0 {
        "WPHP03"
    } else if (flags & FLAG_BYTECODE_PAYLOAD) != 0 {
        "WPHP02"
    } else {
        "WPHP01"
    }
}

fn usage() {
    eprintln!(
        "WhalePHP First-Party Native PHP Encoder & License Authority (v2.0.0 — WPHP04 / WPHP03 / WPHP02 / WPHP01)\n\
         Usage:\n\
           wallphp-encoder version\n\
           wallphp-encoder keygen [--key-id <id>]\n\
           wallphp-encoder encrypt --in <src.php> --out <dst.php> --rel-path <rel> --product <id> [options]\n\
           wallphp-encoder inspect --in <protected.php> [--public-key-hex <hex>]\n\
           wallphp-encoder verify  --in <protected.php> --actual-path <path> [--host <host>] [--php-version-id <id>]\n\
           wallphp-encoder issue-license --out <app.whalelic> --license-id <id> --product <id> --plan <plan> [options]\n\
           wallphp-encoder verify-license --in <app.whalelic> [--crl <revocations.sig.json>] [--host <h>] [--ip <ip>]\n\
           wallphp-encoder sign-crl --out <revocations.sig.json> --key-id <id> [--revoked-keys <csv>] [--revoked-licenses <csv>]\n\
         \n\
         WPHP04 / WPHP03 Security Options:\n\
           --bytecode                 Seal precompiled WPHPBC02/WPHPBC03/WPHPBC04 binary AST bytecode\n\
           --armored                  Emit 7-bit ASCII armored /* WHALEPHP:B64:... WHALEPHP:END */ container\n\
           --opaque-path-hash         Bind sha256:<hex> instead of plaintext rel_path (zero disk filename leak)\n\
           --semantic-stripped        Mark WPHPBC03/WPHPBC04 AST local-variable semantic stripping active\n\
           --string-vault             Mark WPHPBC04 per-file keyed string-literal vault active\n\
           --strip-private-symbols    Mark WPHPBC04 final-class private-symbol alpha-renaming active\n\
           --require-license          Require verified Ed25519 .whalelic runtime license in whalephp.so\n\
         \n\
         Secrets (never passed via argv by default):\n\
           WHALEPHP_ENCODER_MASTER_KEY / WALLPHP_ENCODER_MASTER_KEY       64-char hex (32-byte AES-256 master key)\n\
           WHALEPHP_ENCODER_SIGNING_SEED / WALLPHP_ENCODER_SIGNING_SEED   64-char hex (32-byte Ed25519 private signing seed)\n\
           WHALEPHP_ENCODER_PUBLIC_KEY / WALLPHP_ENCODER_PUBLIC_KEY       64-char hex (32-byte Ed25519 public key)"
    );
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut key_id = "whalephp-native-v2".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--key-id" && i + 1 < args.len() {
            key_id = args[i + 1].clone();
            i += 2;
        } else {
            return Err(format!("unknown keygen flag: {}", args[i]));
        }
    }
    let mut master_key = [0u8; 32];
    random_bytes(&mut master_key)?;
    let (mut seed, pub_key) = ed25519_keygen()?;

    println!(
        "{{\"keyId\":\"{}\",\"masterKeyHex\":\"{}\",\"signingSeedHex\":\"{}\",\"publicKeyHex\":\"{}\"}}",
        json_escape(&key_id),
        hex_encode(&master_key),
        hex_encode(&seed),
        hex_encode(&pub_key)
    );

    cleanse(&mut master_key);
    cleanse(&mut seed);
    Ok(())
}

fn cmd_encrypt(args: &[String]) -> Result<(), String> {
    let mut in_path = String::new();
    let mut out_path = String::new();
    let mut rel_path = String::new();
    let mut product_id = "whalephp-app".to_string();
    let mut key_id = "whalephp-native-v2".to_string();
    let mut allowed_domain = String::new();
    let mut min_php: u32 = 80100;
    let mut max_php: u32 = 89999;
    let mut expires_at: i64 = 0;
    let mut strict_runtime = true;
    let mut include_guard = true;
    let mut strip_comments = false;
    let mut payload_is_bytecode = false;
    let mut opaque_path_hash = false;
    let mut semantic_stripped = false;
    let mut armored_b64 = false;
    let mut string_vault = false;
    let mut private_symbols_stripped = false;
    let mut license_required = false;
    let mut master_key_file: Option<String> = None;
    let mut seed_file: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = || -> Result<&String, String> {
            args.get(i + 1)
                .ok_or_else(|| format!("missing value for {}", flag))
        };
        match flag {
            "--in" => {
                in_path = next()?.clone();
                i += 2;
            }
            "--out" => {
                out_path = next()?.clone();
                i += 2;
            }
            "--rel-path" => {
                rel_path = next()?.clone();
                i += 2;
            }
            "--product" => {
                product_id = next()?.clone();
                i += 2;
            }
            "--key-id" => {
                key_id = next()?.clone();
                i += 2;
            }
            "--domain" => {
                allowed_domain = next()?.clone();
                i += 2;
            }
            "--min-php" => {
                min_php = next()?
                    .parse::<u32>()
                    .map_err(|_| "invalid --min-php integer".to_string())?;
                i += 2;
            }
            "--max-php" => {
                max_php = next()?
                    .parse::<u32>()
                    .map_err(|_| "invalid --max-php integer".to_string())?;
                i += 2;
            }
            "--expires-at" => {
                expires_at = next()?
                    .parse::<i64>()
                    .map_err(|_| "invalid --expires-at unix timestamp".to_string())?;
                i += 2;
            }
            "--no-strict-runtime" => {
                strict_runtime = false;
                i += 1;
            }
            "--no-guard-stub" => {
                include_guard = false;
                i += 1;
            }
            "--strip-comments" => {
                strip_comments = true;
                i += 1;
            }
            "--keep-comments" => {
                strip_comments = false;
                i += 1;
            }
            "--bytecode" => {
                payload_is_bytecode = true;
                strip_comments = false;
                i += 1;
            }
            "--armored" => {
                armored_b64 = true;
                i += 1;
            }
            "--no-armored" => {
                armored_b64 = false;
                i += 1;
            }
            "--opaque-path-hash" => {
                opaque_path_hash = true;
                i += 1;
            }
            "--semantic-stripped" => {
                semantic_stripped = true;
                i += 1;
            }
            "--string-vault" => {
                string_vault = true;
                i += 1;
            }
            "--strip-private-symbols" => {
                private_symbols_stripped = true;
                i += 1;
            }
            "--require-license" => {
                license_required = true;
                i += 1;
            }
            "--master-key-file" => {
                master_key_file = Some(next()?.clone());
                i += 2;
            }
            "--signing-seed-file" => {
                seed_file = Some(next()?.clone());
                i += 2;
            }
            other => return Err(format!("unknown encrypt flag: {}", other)),
        }
    }

    if in_path.is_empty() || out_path.is_empty() {
        return Err("--in and --out are required".to_string());
    }
    if rel_path.is_empty() {
        rel_path = Path::new(&in_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("index.php")
            .to_string();
    }

    let mut master_key = read_secret_from_env_or_file(
        &["WHALEPHP_ENCODER_MASTER_KEY", "WALLPHP_ENCODER_MASTER_KEY"],
        master_key_file.as_deref(),
        "master key",
    )?;
    let mut seed = read_secret_from_env_or_file(
        &[
            "WHALEPHP_ENCODER_SIGNING_SEED",
            "WALLPHP_ENCODER_SIGNING_SEED",
        ],
        seed_file.as_deref(),
        "signing seed",
    )?;
    let pub_key = ed25519_public_from_seed(&seed)?;

    let mut plaintext =
        fs::read(&in_path).map_err(|e| format!("unable to read input {}: {}", in_path, e))?;

    let opts = SealOptions {
        key_id: key_id.clone(),
        product_id: product_id.clone(),
        rel_path: rel_path.clone(),
        allowed_domain: allowed_domain.clone(),
        min_php_version_id: min_php,
        max_php_version_id: max_php,
        issued_at_unix: now_unix_secs(),
        expires_at_unix: expires_at,
        strict_runtime,
        include_php_guard_stub: include_guard,
        strip_comments,
        payload_is_bytecode,
        opaque_path_hash,
        semantic_stripped,
        armored_b64,
        string_vault,
        private_symbols_stripped,
        license_required,
    };

    let sealed_res = seal_php_source(&plaintext, &master_key, &seed, &opts);
    cleanse(&mut plaintext);
    cleanse(&mut master_key);
    cleanse(&mut seed);
    let sealed = sealed_res?;

    if let Some(parent) = Path::new(&out_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("unable to create output directory: {}", e))?;
        }
    }
    fs::write(&out_path, &sealed)
        .map_err(|e| format!("unable to write output {}: {}", out_path, e))?;

    let meta = inspect_frame(&sealed, None)?;
    let fmt_label = format_label_from_flags(meta.flags);
    println!(
        "{{\"status\":\"ok\",\"format\":\"{}\",\"bytecodePayload\":{},\"armoredB64\":{},\"opaquePathHash\":{},\"semanticStripped\":{},\"stringVault\":{},\"privateSymbolsStripped\":{},\"licenseRequired\":{},\"outputPath\":\"{}\",\"bytes\":{},\"productId\":\"{}\",\"relPath\":\"{}\",\"keyId\":\"{}\",\"publicKeyHex\":\"{}\",\"allowedDomain\":\"{}\",\"expiresAtUnix\":{},\"strictRuntime\":{},\"commentsStripped\":{}}}",
        fmt_label,
        (meta.flags & FLAG_BYTECODE_PAYLOAD) != 0,
        (meta.flags & FLAG_ARMORED_B64) != 0,
        (meta.flags & FLAG_OPAQUE_PATH_HASH) != 0,
        (meta.flags & FLAG_SEMANTIC_STRIPPED) != 0,
        (meta.flags & FLAG_STRING_VAULT) != 0,
        (meta.flags & FLAG_PRIVATE_SYMBOLS_STRIPPED) != 0,
        (meta.flags & FLAG_LICENSE_REQUIRED) != 0,
        json_escape(&out_path),
        sealed.len(),
        json_escape(&product_id),
        json_escape(&rel_path),
        json_escape(&key_id),
        hex_encode(&pub_key),
        json_escape(&allowed_domain),
        expires_at,
        strict_runtime,
        strip_comments && !payload_is_bytecode
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let mut in_path = String::new();
    let mut pub_hex: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" if i + 1 < args.len() => {
                in_path = args[i + 1].clone();
                i += 2;
            }
            "--public-key-hex" if i + 1 < args.len() => {
                pub_hex = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("unknown inspect flag: {}", other)),
        }
    }
    if in_path.is_empty() {
        return Err("--in is required".to_string());
    }
    let bytes = fs::read(&in_path).map_err(|e| format!("unable to read {}: {}", in_path, e))?;
    let pk = match pub_hex {
        Some(h) => Some(parse_32_byte_hex("public key", &h)?),
        None => env::var("WHALEPHP_ENCODER_PUBLIC_KEY")
            .or_else(|_| env::var("WALLPHP_ENCODER_PUBLIC_KEY"))
            .ok()
            .map(|h| parse_32_byte_hex("public key", &h))
            .transpose()?,
    };
    let meta = inspect_frame(&bytes, pk.as_ref())?;
    let fmt_label = format_label_from_flags(meta.flags);
    println!(
        "{{\"format\":\"{}\",\"bytecodePayload\":{},\"armoredB64\":{},\"opaquePathHash\":{},\"semanticStripped\":{},\"stringVault\":{},\"privateSymbolsStripped\":{},\"licenseRequired\":{},\"version\":{},\"flags\":{},\"minPhpVersionId\":{},\"maxPhpVersionId\":{},\"issuedAtUnix\":{},\"expiresAtUnix\":{},\"keyId\":\"{}\",\"productId\":\"{}\",\"relPath\":\"{}\",\"allowedDomain\":\"{}\",\"ciphertextLen\":{},\"hasPhpGuardStub\":{},\"signatureVerified\":{}}}",
        fmt_label,
        (meta.flags & FLAG_BYTECODE_PAYLOAD) != 0,
        (meta.flags & FLAG_ARMORED_B64) != 0,
        (meta.flags & FLAG_OPAQUE_PATH_HASH) != 0,
        (meta.flags & FLAG_SEMANTIC_STRIPPED) != 0,
        (meta.flags & FLAG_STRING_VAULT) != 0,
        (meta.flags & FLAG_PRIVATE_SYMBOLS_STRIPPED) != 0,
        (meta.flags & FLAG_LICENSE_REQUIRED) != 0,
        meta.format_version,
        meta.flags,
        meta.min_php_version_id,
        meta.max_php_version_id,
        meta.issued_at_unix,
        meta.expires_at_unix,
        json_escape(&meta.key_id),
        json_escape(&meta.product_id),
        json_escape(&meta.rel_path),
        json_escape(&meta.allowed_domain),
        meta.ciphertext_len,
        meta.has_php_guard_stub,
        pk.is_some()
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let mut in_path = String::new();
    let mut actual_path = String::new();
    let mut host = String::new();
    let mut php_ver: u32 = 80300;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" if i + 1 < args.len() => {
                in_path = args[i + 1].clone();
                i += 2;
            }
            "--actual-path" if i + 1 < args.len() => {
                actual_path = args[i + 1].clone();
                i += 2;
            }
            "--host" if i + 1 < args.len() => {
                host = args[i + 1].clone();
                i += 2;
            }
            "--php-version-id" if i + 1 < args.len() => {
                php_ver = args[i + 1]
                    .parse::<u32>()
                    .map_err(|_| "invalid --php-version-id".to_string())?;
                i += 2;
            }
            other => return Err(format!("unknown verify flag: {}", other)),
        }
    }
    if in_path.is_empty() {
        return Err("--in is required".to_string());
    }
    let bytes = fs::read(&in_path).map_err(|e| format!("unable to read {}: {}", in_path, e))?;
    let mut master_key = read_secret_from_env_or_file(
        &["WHALEPHP_ENCODER_MASTER_KEY", "WALLPHP_ENCODER_MASTER_KEY"],
        None,
        "master key",
    )?;
    let pub_key = read_secret_from_env_or_file(
        &["WHALEPHP_ENCODER_PUBLIC_KEY", "WALLPHP_ENCODER_PUBLIC_KEY"],
        None,
        "public key",
    )?;
    let ctx = OpenContext {
        php_version_id: php_ver,
        now_unix: now_unix_secs(),
        runtime_host: &host,
        actual_file_path: &actual_path,
    };
    let res = open_php_payload(&bytes, &master_key, &pub_key, &ctx);
    cleanse(&mut master_key);
    let opened = res?;
    let is_bc = (opened.metadata.flags & FLAG_BYTECODE_PAYLOAD) != 0;
    let fmt_label = format_label_from_flags(opened.metadata.flags);
    println!(
        "{{\"verified\":true,\"format\":\"{}\",\"bytecodePayload\":{},\"productId\":\"{}\",\"relPath\":\"{}\",\"plaintextBytes\":{}}}",
        fmt_label,
        is_bc,
        json_escape(&opened.metadata.product_id),
        json_escape(&opened.metadata.rel_path),
        opened.plaintext.as_slice().len()
    );
    Ok(())
}

fn cmd_issue_license(args: &[String]) -> Result<(), String> {
    let mut out_path = String::new();
    let mut license_id = String::new();
    let mut key_id = "whalephp-native-v2".to_string();
    let mut product_id = String::new();
    let mut plan_code = "enterprise".to_string();
    let mut customer_hash = String::new();
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    let mut features = Vec::new();
    let mut machine_fp = String::new();
    let mut min_php: u32 = 80100;
    let mut max_php: u32 = 89999;
    let mut expires_at: i64 = 0;
    let mut not_before: i64 = 0;
    let mut lease_refresh: i64 = 0;
    let mut seed_file: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = || -> Result<&String, String> {
            args.get(i + 1)
                .ok_or_else(|| format!("missing value for {}", flag))
        };
        match flag {
            "--out" => {
                out_path = next()?.clone();
                i += 2;
            }
            "--license-id" => {
                license_id = next()?.clone();
                i += 2;
            }
            "--key-id" => {
                key_id = next()?.clone();
                i += 2;
            }
            "--product" => {
                product_id = next()?.clone();
                i += 2;
            }
            "--plan" => {
                plan_code = next()?.clone();
                i += 2;
            }
            "--customer-hash" => {
                customer_hash = next()?.clone();
                i += 2;
            }
            "--domains" => {
                domains = split_csv(next()?);
                i += 2;
            }
            "--ips" => {
                ips = split_csv(next()?);
                i += 2;
            }
            "--features" => {
                features = split_csv(next()?);
                i += 2;
            }
            "--machine-fp" => {
                machine_fp = next()?.clone();
                i += 2;
            }
            "--min-php" => {
                min_php = next()?
                    .parse::<u32>()
                    .map_err(|_| "invalid --min-php".to_string())?;
                i += 2;
            }
            "--max-php" => {
                max_php = next()?
                    .parse::<u32>()
                    .map_err(|_| "invalid --max-php".to_string())?;
                i += 2;
            }
            "--expires-at" => {
                expires_at = next()?
                    .parse::<i64>()
                    .map_err(|_| "invalid --expires-at".to_string())?;
                i += 2;
            }
            "--not-before" => {
                not_before = next()?
                    .parse::<i64>()
                    .map_err(|_| "invalid --not-before".to_string())?;
                i += 2;
            }
            "--lease-refresh" => {
                lease_refresh = next()?
                    .parse::<i64>()
                    .map_err(|_| "invalid --lease-refresh".to_string())?;
                i += 2;
            }
            "--signing-seed-file" => {
                seed_file = Some(next()?.clone());
                i += 2;
            }
            other => return Err(format!("unknown issue-license flag: {}", other)),
        }
    }
    if out_path.is_empty() || license_id.is_empty() || product_id.is_empty() {
        return Err("--out, --license-id, and --product are required".to_string());
    }
    let mut seed = read_secret_from_env_or_file(
        &[
            "WHALEPHP_ENCODER_SIGNING_SEED",
            "WALLPHP_ENCODER_SIGNING_SEED",
        ],
        seed_file.as_deref(),
        "signing seed",
    )?;
    let now = now_unix_secs();
    let payload = RuntimeLicensePayload {
        allowed_domains: domains,
        allowed_server_ips: ips,
        customer_hash,
        expires_at_unix: expires_at,
        features,
        issued_at_unix: now,
        key_id,
        lease_refresh_after_unix: lease_refresh,
        license_id,
        machine_fingerprint_sha256: machine_fp,
        max_php_id: max_php,
        min_php_id: min_php,
        not_before_unix: if not_before > 0 { not_before } else { now },
        plan_code,
        product_id,
        wrapped_master_key_b64: String::new(),
    };
    let signed_res = sign_runtime_license(&payload, &seed);
    cleanse(&mut seed);
    let signed = signed_res?;
    let json = signed.to_json()?;
    fs::write(&out_path, json.as_bytes())
        .map_err(|e| format!("unable to write {}: {}", out_path, e))?;
    println!(
        "{{\"status\":\"ok\",\"licenseId\":\"{}\",\"outputPath\":\"{}\"}}",
        json_escape(&signed.payload.license_id),
        json_escape(&out_path)
    );
    Ok(())
}

fn cmd_verify_license(args: &[String]) -> Result<(), String> {
    let mut in_path = String::new();
    let mut crl_path = String::new();
    let mut host = String::new();
    let mut ip = String::new();
    let mut machine_fp = String::new();
    let mut product = String::new();
    let mut php_ver: u32 = 80300;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = || -> Result<&String, String> {
            args.get(i + 1)
                .ok_or_else(|| format!("missing value for {}", flag))
        };
        match flag {
            "--in" => {
                in_path = next()?.clone();
                i += 2;
            }
            "--crl" => {
                crl_path = next()?.clone();
                i += 2;
            }
            "--host" => {
                host = next()?.clone();
                i += 2;
            }
            "--ip" => {
                ip = next()?.clone();
                i += 2;
            }
            "--machine-fp" => {
                machine_fp = next()?.clone();
                i += 2;
            }
            "--product" => {
                product = next()?.clone();
                i += 2;
            }
            "--php-version-id" => {
                php_ver = next()?
                    .parse::<u32>()
                    .map_err(|_| "invalid --php-version-id".to_string())?;
                i += 2;
            }
            other => return Err(format!("unknown verify-license flag: {}", other)),
        }
    }
    if in_path.is_empty() {
        return Err("--in is required".to_string());
    }
    let pub_key = read_secret_from_env_or_file(
        &["WHALEPHP_ENCODER_PUBLIC_KEY", "WALLPHP_ENCODER_PUBLIC_KEY"],
        None,
        "public key",
    )?;
    let raw = fs::read(&in_path).map_err(|e| format!("unable to read {}: {}", in_path, e))?;
    let now = now_unix_secs();
    let crl = if !crl_path.is_empty() {
        let crl_raw =
            fs::read(&crl_path).map_err(|e| format!("unable to read {}: {}", crl_path, e))?;
        Some(verify_crl(&crl_raw, &pub_key, now)?)
    } else {
        None
    };
    let ctx = RuntimeLicenseContext {
        php_version_id: php_ver,
        now_unix: now,
        runtime_host: &host,
        server_ip: &ip,
        machine_fingerprint_sha256: &machine_fp,
        expected_product_id: &product,
    };
    let lic = verify_runtime_license(&raw, &pub_key, crl.as_ref(), &ctx)?;
    println!(
        "{{\"verified\":true,\"licenseId\":\"{}\",\"planCode\":\"{}\",\"productId\":\"{}\",\"expiresAtUnix\":{}}}",
        json_escape(&lic.license_id),
        json_escape(&lic.plan_code),
        json_escape(&lic.product_id),
        lic.expires_at_unix
    );
    Ok(())
}

fn cmd_sign_crl(args: &[String]) -> Result<(), String> {
    let mut out_path = String::new();
    let mut key_id = "whalephp-native-v2".to_string();
    let mut revoked_keys = Vec::new();
    let mut revoked_licenses = Vec::new();
    let mut valid_until: i64 = 0;
    let mut seed_file: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = || -> Result<&String, String> {
            args.get(i + 1)
                .ok_or_else(|| format!("missing value for {}", flag))
        };
        match flag {
            "--out" => {
                out_path = next()?.clone();
                i += 2;
            }
            "--key-id" => {
                key_id = next()?.clone();
                i += 2;
            }
            "--revoked-keys" => {
                revoked_keys = split_csv(next()?);
                i += 2;
            }
            "--revoked-licenses" => {
                revoked_licenses = split_csv(next()?);
                i += 2;
            }
            "--valid-until" => {
                valid_until = next()?
                    .parse::<i64>()
                    .map_err(|_| "invalid --valid-until".to_string())?;
                i += 2;
            }
            "--signing-seed-file" => {
                seed_file = Some(next()?.clone());
                i += 2;
            }
            other => return Err(format!("unknown sign-crl flag: {}", other)),
        }
    }
    if out_path.is_empty() {
        return Err("--out is required".to_string());
    }
    let mut seed = read_secret_from_env_or_file(
        &[
            "WHALEPHP_ENCODER_SIGNING_SEED",
            "WALLPHP_ENCODER_SIGNING_SEED",
        ],
        seed_file.as_deref(),
        "signing seed",
    )?;
    let now = now_unix_secs();
    let payload = RevocationListPayload {
        crl_version: 1,
        issued_at_unix: now,
        key_id,
        revoked_key_ids: revoked_keys,
        revoked_license_ids: revoked_licenses,
        valid_until_unix: if valid_until > 0 {
            valid_until
        } else {
            now + 14 * 86400
        },
    };
    let signed_res = sign_crl(&payload, &seed);
    cleanse(&mut seed);
    let signed = signed_res?;
    let json = signed.to_json()?;
    fs::write(&out_path, json.as_bytes())
        .map_err(|e| format!("unable to write {}: {}", out_path, e))?;
    println!(
        "{{\"status\":\"ok\",\"revokedKeys\":{},\"revokedLicenses\":{},\"outputPath\":\"{}\"}}",
        signed.payload.revoked_key_ids.len(),
        signed.payload.revoked_license_ids.len(),
        json_escape(&out_path)
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        process::exit(if args.is_empty() { 1 } else { 0 });
    }
    let res = match args[0].as_str() {
        "version" => {
            println!("wallphp-encoder 2.0.0 (WPHP04/WPHP03/WPHP02/WPHP01; Rust+OpenSSL3)");
            Ok(())
        }
        "keygen" => cmd_keygen(&args[1..]),
        "encrypt" => cmd_encrypt(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "issue-license" => cmd_issue_license(&args[1..]),
        "verify-license" => cmd_verify_license(&args[1..]),
        "sign-crl" => cmd_sign_crl(&args[1..]),
        other => Err(format!("unknown subcommand: {}", other)),
    };
    if let Err(e) = res {
        eprintln!("wallphp-encoder error: {}", e);
        process::exit(1);
    }
}
