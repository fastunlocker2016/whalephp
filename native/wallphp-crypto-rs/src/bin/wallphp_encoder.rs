use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use wallphp_crypto::format::{
    hex_decode, hex_encode, inspect_frame, open_php_payload, seal_php_source, OpenContext,
    SealOptions,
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

fn format_label_from_flags(flags: u32) -> &'static str {
    if (flags
        & (wallphp_crypto::format::FLAG_ARMORED_B64
            | wallphp_crypto::format::FLAG_OPAQUE_PATH_HASH
            | wallphp_crypto::format::FLAG_SEMANTIC_STRIPPED))
        != 0
    {
        "WPHP03"
    } else if (flags & wallphp_crypto::format::FLAG_BYTECODE_PAYLOAD) != 0 {
        "WPHP02"
    } else {
        "WPHP01"
    }
}

fn usage() {
    eprintln!(
        "WhalePHP First-Party Native PHP Encoder (v1.0.0 — WPHP03-Armored / WPHP02 / WPHP01)\n\
         Usage:\n\
           wallphp-encoder version\n\
           wallphp-encoder keygen [--key-id <id>]\n\
           wallphp-encoder encrypt --in <src.php> --out <dst.php> --rel-path <rel> --product <id> [options]\n\
           wallphp-encoder inspect --in <protected.php> [--public-key-hex <hex>]\n\
           wallphp-encoder verify  --in <protected.php> --actual-path <path> [--host <host>] [--php-version-id <id>]\n\
         \n\
         WPHP03 Security Options:\n\
           --bytecode             Seal precompiled WPHPBC02/WPHPBC03 binary AST bytecode\n\
           --armored              Emit 7-bit ASCII armored /* WHALEPHP:B64:... WHALEPHP:END */ container\n\
           --opaque-path-hash     Bind sha256:<hex> instead of plaintext rel_path (zero disk filename leak)\n\
           --semantic-stripped    Mark WPHPBC03 AST local-variable semantic stripping active\n\
         \n\
         Secrets (never passed via argv by default):\n\
           WHALEPHP_ENCODER_MASTER_KEY / WALLPHP_ENCODER_MASTER_KEY       64-char hex (32-byte AES-256 master key)\n\
           WHALEPHP_ENCODER_SIGNING_SEED / WALLPHP_ENCODER_SIGNING_SEED   64-char hex (32-byte Ed25519 private signing seed)\n\
           WHALEPHP_ENCODER_PUBLIC_KEY / WALLPHP_ENCODER_PUBLIC_KEY       64-char hex (32-byte Ed25519 public key)"
    );
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut key_id = "whalephp-native-v1".to_string();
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
    let mut key_id = "whalephp-native-v1".to_string();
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

    let fmt_label = if armored_b64 || opaque_path_hash || semantic_stripped {
        "WPHP03"
    } else if payload_is_bytecode {
        "WPHP02"
    } else {
        "WPHP01"
    };
    println!(
        "{{\"status\":\"ok\",\"format\":\"{}\",\"bytecodePayload\":{},\"armoredB64\":{},\"opaquePathHash\":{},\"semanticStripped\":{},\"outputPath\":\"{}\",\"bytes\":{},\"productId\":\"{}\",\"relPath\":\"{}\",\"keyId\":\"{}\",\"publicKeyHex\":\"{}\",\"allowedDomain\":\"{}\",\"expiresAtUnix\":{},\"strictRuntime\":{},\"commentsStripped\":{}}}",
        fmt_label,
        payload_is_bytecode,
        armored_b64,
        opaque_path_hash,
        semantic_stripped,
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
    let is_bc = (meta.flags & wallphp_crypto::format::FLAG_BYTECODE_PAYLOAD) != 0;
    let is_armored = (meta.flags & wallphp_crypto::format::FLAG_ARMORED_B64) != 0;
    let is_opaque = (meta.flags & wallphp_crypto::format::FLAG_OPAQUE_PATH_HASH) != 0;
    let is_semantic = (meta.flags & wallphp_crypto::format::FLAG_SEMANTIC_STRIPPED) != 0;
    let fmt_label = format_label_from_flags(meta.flags);
    println!(
        "{{\"format\":\"{}\",\"bytecodePayload\":{},\"armoredB64\":{},\"opaquePathHash\":{},\"semanticStripped\":{},\"version\":{},\"flags\":{},\"minPhpVersionId\":{},\"maxPhpVersionId\":{},\"issuedAtUnix\":{},\"expiresAtUnix\":{},\"keyId\":\"{}\",\"productId\":\"{}\",\"relPath\":\"{}\",\"allowedDomain\":\"{}\",\"ciphertextLen\":{},\"hasPhpGuardStub\":{},\"signatureVerified\":{}}}",
        fmt_label,
        is_bc,
        is_armored,
        is_opaque,
        is_semantic,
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
    let is_bc = (opened.metadata.flags & wallphp_crypto::format::FLAG_BYTECODE_PAYLOAD) != 0;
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

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        process::exit(if args.is_empty() { 1 } else { 0 });
    }
    let res = match args[0].as_str() {
        "version" => {
            println!("wallphp-encoder 1.0.0 (WPHP03-Armored/WPHP02/WPHP01; Rust+OpenSSL3)");
            Ok(())
        }
        "keygen" => cmd_keygen(&args[1..]),
        "encrypt" => cmd_encrypt(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        other => Err(format!("unknown subcommand: {}", other)),
    };
    if let Err(e) = res {
        eprintln!("wallphp-encoder error: {}", e);
        process::exit(1);
    }
}
