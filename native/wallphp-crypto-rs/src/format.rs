use crate::openssl_ffi::{
    aes_256_gcm_decrypt, aes_256_gcm_encrypt, cleanse, constant_time_eq, ed25519_sign,
    ed25519_verify, hkdf_sha256, random_bytes, sha256, SecretBytes,
};

pub const FRAME_MAGIC: [u8; 6] = *b"WPHP01";
pub const BYTECODE_MAGIC: [u8; 8] = *b"WPHPBC02";
pub const BYTECODE_MAGIC_V3: [u8; 8] = *b"WPHPBC03";
pub const BYTECODE_MAGIC_V4: [u8; 8] = *b"WPHPBC04";
pub const FRAME_VERSION: u16 = 1;
pub const MAX_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FILE_BYTES: usize = MAX_CIPHERTEXT_BYTES + 6 * 1024 * 1024; // accommodates base64 armor expansion

pub const FLAG_STRICT_RUNTIME: u32 = 1 << 0;
pub const FLAG_DOMAIN_BOUND: u32 = 1 << 1;
pub const FLAG_TIME_LIMITED: u32 = 1 << 2;
pub const FLAG_COMMENTS_STRIPPED: u32 = 1 << 3;
pub const FLAG_BYTECODE_PAYLOAD: u32 = 1 << 4;
pub const FLAG_OPAQUE_PATH_HASH: u32 = 1 << 5;
pub const FLAG_SEMANTIC_STRIPPED: u32 = 1 << 6;
pub const FLAG_ARMORED_B64: u32 = 1 << 7;
pub const FLAG_STRING_VAULT: u32 = 1 << 8;
pub const FLAG_PRIVATE_SYMBOLS_STRIPPED: u32 = 1 << 9;
pub const FLAG_LICENSE_REQUIRED: u32 = 1 << 10;

pub const ARMOR_BEGIN: &[u8] = b"/* WHALEPHP:B64:";
pub const ARMOR_END: &[u8] = b"WHALEPHP:END */";

/// Friendly PHP loader guard emitted before binary WPHP01/WPHP02 payloads (legacy compatibility).
pub const PHP_GUARD_STUB: &[u8] = b"<?php if(!extension_loaded('whalephp')&&!extension_loaded('wallphp_loader')){if(PHP_SAPI==='cli'){fwrite(STDERR,\"This application requires the WhalePHP loader extension.\\n\");}else{http_response_code(500);echo \"This application requires the WhalePHP loader extension.\\n\";}exit(1);}__halt_compiler();\n";

/// Clean commercial WhalePHP loader guard emitted before armored `/* WHALEPHP:B64:... WHALEPHP:END */` WPHP04/WPHP03 payloads.
pub const PHP_WHALEPHP_GUARD_STUB: &[u8] = b"<?php\n// WhalePHP Protected File - Native Binary Bytecode\n// Requires the WhalePHP Zend Engine Loader Extension (whalephp)\nif (!extension_loaded('whalephp')) {\n    if (PHP_SAPI === 'cli') {\n        fwrite(STDERR, \"This application requires the WhalePHP loader extension.\\n\");\n    } else {\n        http_response_code(500);\n        echo \"This application requires the WhalePHP loader extension.\\n\";\n    }\n    exit(1);\n}\n";

#[derive(Debug, Clone)]
pub struct SealOptions {
    pub key_id: String,
    pub product_id: String,
    pub rel_path: String,
    pub allowed_domain: String,
    pub min_php_version_id: u32,
    pub max_php_version_id: u32,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub strict_runtime: bool,
    pub include_php_guard_stub: bool,
    pub strip_comments: bool,
    pub payload_is_bytecode: bool,
    pub opaque_path_hash: bool,
    pub semantic_stripped: bool,
    pub armored_b64: bool,
    pub string_vault: bool,
    pub private_symbols_stripped: bool,
    pub license_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMetadata {
    pub format_version: u16,
    pub flags: u32,
    pub min_php_version_id: u32,
    pub max_php_version_id: u32,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub key_id: String,
    pub product_id: String,
    pub rel_path: String,
    pub allowed_domain: String,
    pub ciphertext_len: usize,
    pub has_php_guard_stub: bool,
}

#[derive(Debug, Clone)]
pub struct OpenContext<'a> {
    pub php_version_id: u32,
    pub now_unix: i64,
    pub runtime_host: &'a str,
    pub actual_file_path: &'a str,
}

pub struct OpenedPayload {
    pub metadata: FrameMetadata,
    pub plaintext: SecretBytes,
}

fn normalize_rel_path(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

/// Locate an ASCII-armored `/* WHALEPHP:B64:... WHALEPHP:END */` block within the file.
pub fn locate_armor_bounds(file_bytes: &[u8]) -> Option<(usize, usize, bool)> {
    let search_cap = file_bytes.len().min(1024);
    let begin_pos = file_bytes[..search_cap]
        .windows(ARMOR_BEGIN.len())
        .position(|w| w == ARMOR_BEGIN)?;
    let content_start = begin_pos + ARMOR_BEGIN.len();
    let tail = &file_bytes[content_start..];
    let rel_end = tail
        .windows(ARMOR_END.len())
        .rposition(|w| w == ARMOR_END)?;
    let content_end = content_start + rel_end;
    let after_end = &file_bytes[content_end + ARMOR_END.len()..];
    if !after_end.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some((content_start, content_end, begin_pos > 0))
}

/// Locate the legacy binary `WPHP01` frame offset inside raw file bytes.
pub fn locate_frame_offset(file_bytes: &[u8]) -> Option<(usize, bool)> {
    if file_bytes.len() >= FRAME_MAGIC.len() && file_bytes[..FRAME_MAGIC.len()] == FRAME_MAGIC {
        return Some((0, false));
    }
    if file_bytes.starts_with(PHP_GUARD_STUB) {
        let off = PHP_GUARD_STUB.len();
        if file_bytes.len() >= off + FRAME_MAGIC.len()
            && file_bytes[off..off + FRAME_MAGIC.len()] == FRAME_MAGIC
        {
            return Some((off, true));
        }
    }
    // Also tolerate minor whitespace/CRLF differences after __halt_compiler(); within first 512 bytes.
    let search_cap = file_bytes.len().min(512);
    let marker = b"__halt_compiler();";
    if let Some(pos) = file_bytes[..search_cap]
        .windows(marker.len())
        .position(|w| w == marker)
    {
        let mut off = pos + marker.len();
        while off < file_bytes.len()
            && (file_bytes[off] == b'\r' || file_bytes[off] == b'\n' || file_bytes[off] == b' ')
        {
            off += 1;
        }
        if file_bytes.len() >= off + FRAME_MAGIC.len()
            && file_bytes[off..off + FRAME_MAGIC.len()] == FRAME_MAGIC
        {
            return Some((off, true));
        }
    }
    None
}

pub fn has_native_magic(file_bytes: &[u8]) -> bool {
    let search_cap = file_bytes.len().min(1024);
    if file_bytes[..search_cap]
        .windows(ARMOR_BEGIN.len())
        .any(|w| w == ARMOR_BEGIN)
    {
        return true;
    }
    locate_frame_offset(file_bytes).is_some()
}

fn derive_file_key(
    master_key: &[u8; 32],
    nonce: &[u8; 12],
    product_id: &str,
    rel_path: &str,
) -> Result<[u8; 32], String> {
    let info = format!("WALLPHP-NATIVE-V1|{}|{}", product_id, rel_path);
    let okm = hkdf_sha256(master_key, nonce, info.as_bytes(), 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(okm.as_slice());
    Ok(key)
}

fn push_len_prefixed(
    out: &mut Vec<u8>,
    s: &str,
    max_len: usize,
    field: &str,
) -> Result<(), String> {
    let bytes = s.as_bytes();
    if bytes.len() > max_len {
        return Err(format!("{} exceeds maximum length {}", field, max_len));
    }
    let len_u16 = u16::try_from(bytes.len()).map_err(|_| format!("{} length overflow", field))?;
    out.extend_from_slice(&len_u16.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_u16(buf: &[u8], cursor: &mut usize) -> Result<u16, String> {
    let end = cursor.checked_add(2).ok_or("offset overflow")?;
    if end > buf.len() {
        return Err("truncated WPHP01 header (u16)".to_string());
    }
    let v = u16::from_le_bytes([buf[*cursor], buf[*cursor + 1]]);
    *cursor = end;
    Ok(v)
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, String> {
    let end = cursor.checked_add(4).ok_or("offset overflow")?;
    if end > buf.len() {
        return Err("truncated WPHP01 header (u32)".to_string());
    }
    let v = u32::from_le_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]);
    *cursor = end;
    Ok(v)
}

fn read_i64(buf: &[u8], cursor: &mut usize) -> Result<i64, String> {
    let end = cursor.checked_add(8).ok_or("offset overflow")?;
    if end > buf.len() {
        return Err("truncated WPHP01 header (i64)".to_string());
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[*cursor..end]);
    *cursor = end;
    Ok(i64::from_le_bytes(b))
}

fn read_utf8_field(buf: &[u8], cursor: &mut usize, max_len: usize) -> Result<String, String> {
    let len = read_u16(buf, cursor)? as usize;
    if len > max_len {
        return Err(format!("WPHP01 field length {} exceeds {}", len, max_len));
    }
    let end = cursor.checked_add(len).ok_or("offset overflow")?;
    if end > buf.len() {
        return Err("truncated WPHP01 string field".to_string());
    }
    let s = std::str::from_utf8(&buf[*cursor..end])
        .map_err(|_| "WPHP01 field is not valid UTF-8".to_string())?
        .to_string();
    *cursor = end;
    Ok(s)
}

fn is_php_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_php_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Safely strip PHP comments and docblocks (`//`, `#`, `/* ... */`, `/** ... */`) inside
/// `<?php` / `<?=` regions while preserving HTML outside PHP tags, strings (including complex
/// double-quoted `{$...}` / `${...}` interpolation), backticks, heredocs/nowdocs, PHP 8
/// `#[Attribute]` syntax, POSIX `#!/` shebangs, `__halt_compiler();` data, and exact line numbers.
pub fn strip_php_comments(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let n = src.len();
    let mut i = 0;
    let mut in_php = false;

    while i < n {
        if !in_php {
            if i + 3 <= n && &src[i..i + 3] == b"<?=" {
                out.extend_from_slice(b"<?=");
                i += 3;
                in_php = true;
                continue;
            }
            if i + 5 <= n
                && src[i..i + 5].eq_ignore_ascii_case(b"<?php")
                && (i + 5 == n || matches!(src[i + 5], b' ' | b'\t' | b'\r' | b'\n'))
            {
                out.extend_from_slice(&src[i..i + 5]);
                i += 5;
                in_php = true;
                continue;
            }
            out.push(src[i]);
            i += 1;
            continue;
        }

        if i + 2 <= n && src[i] == b'?' && src[i + 1] == b'>' {
            out.extend_from_slice(b"?>");
            i += 2;
            in_php = false;
            continue;
        }

        if src[i] == b'\'' {
            out.push(b'\'');
            i += 1;
            while i < n {
                let b = src[i];
                out.push(b);
                i += 1;
                if b == b'\\' && i < n {
                    out.push(src[i]);
                    i += 1;
                } else if b == b'\'' {
                    break;
                }
            }
            continue;
        }

        if src[i] == b'"' {
            out.push(b'"');
            i += 1;
            let mut brace_depth: usize = 0;
            while i < n {
                let b = src[i];
                if brace_depth == 0 {
                    if b == b'\\' && i + 1 < n {
                        out.push(b);
                        out.push(src[i + 1]);
                        i += 2;
                        continue;
                    }
                    if i + 1 < n
                        && ((b == b'{' && src[i + 1] == b'$') || (b == b'$' && src[i + 1] == b'{'))
                    {
                        out.push(b);
                        out.push(src[i + 1]);
                        i += 2;
                        brace_depth = 1;
                        continue;
                    }
                    out.push(b);
                    i += 1;
                    if b == b'"' {
                        break;
                    }
                } else {
                    if b == b'\'' || b == b'"' {
                        let q = b;
                        out.push(q);
                        i += 1;
                        while i < n {
                            let c = src[i];
                            out.push(c);
                            i += 1;
                            if c == b'\\' && i < n {
                                out.push(src[i]);
                                i += 1;
                            } else if c == q {
                                break;
                            }
                        }
                        continue;
                    }
                    if b == b'{' {
                        brace_depth += 1;
                    } else if b == b'}' {
                        brace_depth -= 1;
                    }
                    out.push(b);
                    i += 1;
                }
            }
            continue;
        }

        if src[i] == b'`' {
            out.push(b'`');
            i += 1;
            while i < n {
                let b = src[i];
                out.push(b);
                i += 1;
                if b == b'\\' && i < n {
                    out.push(src[i]);
                    i += 1;
                } else if b == b'`' {
                    break;
                }
            }
            continue;
        }

        if i + 3 < n && &src[i..i + 3] == b"<<<" {
            let mut j = i + 3;
            while j < n && (src[j] == b' ' || src[j] == b'\t') {
                j += 1;
            }
            let quote = if j < n && (src[j] == b'\'' || src[j] == b'"') {
                let q = src[j];
                j += 1;
                Some(q)
            } else {
                None
            };
            let label_start = j;
            if j < n && is_php_ident_start(src[j]) {
                j += 1;
                while j < n && is_php_ident_char(src[j]) {
                    j += 1;
                }
                let label = &src[label_start..j];
                let quote_ok = match quote {
                    Some(q) if j < n && src[j] == q => {
                        j += 1;
                        true
                    }
                    None => true,
                    _ => false,
                };
                if quote_ok {
                    if j < n && src[j] == b'\r' {
                        j += 1;
                    }
                    if j < n && src[j] == b'\n' {
                        j += 1;
                        out.extend_from_slice(&src[i..j]);
                        i = j;
                        while i < n {
                            let line_start = i;
                            let mut k = i;
                            while k < n && (src[k] == b' ' || src[k] == b'\t') {
                                k += 1;
                            }
                            if k + label.len() <= n
                                && &src[k..k + label.len()] == label
                                && (k + label.len() == n
                                    || !is_php_ident_char(src[k + label.len()]))
                            {
                                let end_label = k + label.len();
                                out.extend_from_slice(&src[line_start..end_label]);
                                i = end_label;
                                break;
                            }
                            while i < n && src[i] != b'\n' {
                                i += 1;
                            }
                            if i < n {
                                i += 1;
                            }
                            out.extend_from_slice(&src[line_start..i]);
                        }
                        continue;
                    }
                }
            }
        }

        if i + 2 <= n && src[i] == b'/' && src[i + 1] == b'/' {
            i += 2;
            while i < n {
                if src[i] == b'\r' || src[i] == b'\n' {
                    break;
                }
                if i + 1 < n && src[i] == b'?' && src[i + 1] == b'>' {
                    break;
                }
                i += 1;
            }
            continue;
        }

        if src[i] == b'#' {
            if i + 1 < n && (src[i + 1] == b'[' || src[i + 1] == b'!') {
                out.push(src[i]);
                out.push(src[i + 1]);
                i += 2;
                continue;
            }
            i += 1;
            while i < n {
                if src[i] == b'\r' || src[i] == b'\n' {
                    break;
                }
                if i + 1 < n && src[i] == b'?' && src[i + 1] == b'>' {
                    break;
                }
                i += 1;
            }
            continue;
        }

        if i + 2 <= n && src[i] == b'/' && src[i + 1] == b'*' {
            out.push(b' ');
            i += 2;
            while i < n {
                if i + 1 < n && src[i] == b'*' && src[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if src[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            continue;
        }

        if i + 15 <= n
            && src[i..i + 15].eq_ignore_ascii_case(b"__halt_compiler")
            && (i == 0 || !is_php_ident_char(src[i - 1]))
            && (i + 15 == n || !is_php_ident_char(src[i + 15]))
        {
            let mut j = i + 15;
            while j < n && matches!(src[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j + 1 < n && src[j] == b'(' {
                j += 1;
                while j < n && matches!(src[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                if j < n && src[j] == b')' {
                    j += 1;
                    while j < n && matches!(src[j], b' ' | b'\t' | b'\r' | b'\n') {
                        j += 1;
                    }
                    if j < n && src[j] == b';' {
                        out.extend_from_slice(&src[i..]);
                        break;
                    }
                }
            }
        }

        out.push(src[i]);
        i += 1;
    }

    out
}

pub(crate) fn json_escape_str(s: &str) -> String {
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

pub fn base64_encode(input: &[u8], url_safe_no_pad: bool) -> String {
    let table: &[u8; 64] = if url_safe_no_pad {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(table[(b0 >> 2) as usize] as char);
        out.push(table[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(table[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else if !url_safe_no_pad {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(table[(b2 & 0x3f) as usize] as char);
        } else if !url_safe_no_pad {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Err("empty base64 payload".to_string());
    }
    let trimmed = match clean.iter().rposition(|&b| b != b'=') {
        Some(idx) => &clean[..=idx],
        None => return Err("invalid base64 padding".to_string()),
    };
    let pad_count = clean.len() - trimmed.len();
    if pad_count > 2 || (pad_count > 0 && (clean.len() & 3) != 0) || (trimmed.len() & 3) == 1 {
        return Err("invalid base64 length or padding".to_string());
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i < trimmed.len() {
        let rem = trimmed.len() - i;
        let v0 = b64_val(trimmed[i]).ok_or("invalid base64 character")?;
        let v1 = b64_val(trimmed[i + 1]).ok_or("invalid base64 character")?;
        out.push((v0 << 2) | (v1 >> 4));
        if rem >= 3 {
            let v2 = b64_val(trimmed[i + 2]).ok_or("invalid base64 character")?;
            out.push((v1 << 4) | (v2 >> 2));
            if rem >= 4 {
                let v3 = b64_val(trimmed[i + 3]).ok_or("invalid base64 character")?;
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Ok(out)
}

fn format_armored_jose_and_claims(meta: &FrameMetadata) -> (String, String) {
    let is_v4 = (meta.flags
        & (FLAG_STRING_VAULT | FLAG_PRIVATE_SYMBOLS_STRIPPED | FLAG_LICENSE_REQUIRED))
        != 0;
    let fmt_tag = if is_v4 { "WPHP04" } else { "WPHP03" };
    let bc_tag = if is_v4 && (meta.flags & FLAG_BYTECODE_PAYLOAD) != 0 {
        "WPHPBC04"
    } else if (meta.flags & FLAG_SEMANTIC_STRIPPED) != 0 {
        "WPHPBC03"
    } else if (meta.flags & FLAG_BYTECODE_PAYLOAD) != 0 {
        "WPHPBC02"
    } else {
        "source"
    };
    let jose = format!(
        "{{\"alg\":\"Ed25519\",\"enc\":\"A256GCM\",\"kdf\":\"HKDF-SHA256\",\"fmt\":\"{}\",\"bc\":\"{}\"}}",
        fmt_tag, bc_tag
    );
    let claims = format!(
        "{{\"kid\":\"{}\",\"prod\":\"{}\",\"path\":\"{}\",\"domain\":\"{}\",\"exp\":{},\"flags\":{}}}",
        json_escape_str(&meta.key_id),
        json_escape_str(&meta.product_id),
        json_escape_str(&meta.rel_path),
        json_escape_str(&meta.allowed_domain),
        meta.expires_at_unix,
        meta.flags
    );
    (
        base64_encode(jose.as_bytes(), true),
        base64_encode(claims.as_bytes(), true),
    )
}

fn wrap_armored_php_file(frame: &[u8], meta: &FrameMetadata, include_guard: bool) -> Vec<u8> {
    let (jose_b64, claims_b64) = format_armored_jose_and_claims(meta);
    let frame_b64 = base64_encode(frame, false);
    let mut out = Vec::with_capacity(
        PHP_WHALEPHP_GUARD_STUB.len() + jose_b64.len() + claims_b64.len() + frame_b64.len() + 128,
    );
    if include_guard {
        out.extend_from_slice(PHP_WHALEPHP_GUARD_STUB);
    }
    out.extend_from_slice(ARMOR_BEGIN);
    out.extend_from_slice(jose_b64.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"   ");
    out.extend_from_slice(claims_b64.as_bytes());
    out.push(b'\n');
    for chunk in frame_b64.as_bytes().chunks(76) {
        out.extend_from_slice(b"   ");
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(b"   ");
    out.extend_from_slice(ARMOR_END);
    out.push(b'\n');
    out
}

/// Seal PHP source or binary `WPHPBC02`/`WPHPBC03`/`WPHPBC04` bytecode into a signed, authenticated
/// WhalePHP (`WPHP04` / `WPHP03` armored / `WPHP02` / `WPHP01`) file.
pub fn seal_php_source(
    plaintext: &[u8],
    master_key: &[u8; 32],
    ed25519_seed: &[u8; 32],
    opts: &SealOptions,
) -> Result<Vec<u8>, String> {
    if plaintext.is_empty() {
        return Err("plaintext PHP source is empty".to_string());
    }
    if plaintext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(format!(
            "plaintext exceeds {} byte limit",
            MAX_CIPHERTEXT_BYTES
        ));
    }
    let product_id = opts.product_id.trim();
    if product_id.is_empty() {
        return Err("product_id is required".to_string());
    }
    let rel_path_norm = normalize_rel_path(&opts.rel_path);
    if rel_path_norm.is_empty() || rel_path_norm.contains("..") {
        return Err("invalid rel_path for WPHP binding".to_string());
    }
    let bound_rel_path = if opts.opaque_path_hash {
        let digest = sha256(rel_path_norm.as_bytes())?;
        format!("sha256:{}", hex_encode(&digest))
    } else {
        rel_path_norm
    };
    let key_id = if opts.key_id.trim().is_empty() {
        "whalephp-v2"
    } else {
        opts.key_id.trim()
    };
    let allowed_domain = opts.allowed_domain.trim().to_ascii_lowercase();

    let mut flags: u32 = 0;
    if opts.strict_runtime {
        flags |= FLAG_STRICT_RUNTIME;
    }
    if !allowed_domain.is_empty() {
        flags |= FLAG_DOMAIN_BOUND;
    }
    if opts.expires_at_unix > 0 {
        flags |= FLAG_TIME_LIMITED;
    }
    if opts.payload_is_bytecode {
        let is_v2 = plaintext.len() >= 20 && plaintext[..BYTECODE_MAGIC.len()] == BYTECODE_MAGIC;
        let is_v3 =
            plaintext.len() >= 20 && plaintext[..BYTECODE_MAGIC_V3.len()] == BYTECODE_MAGIC_V3;
        let is_v4 =
            plaintext.len() >= 36 && plaintext[..BYTECODE_MAGIC_V4.len()] == BYTECODE_MAGIC_V4;
        if !is_v2 && !is_v3 && !is_v4 {
            return Err("invalid WPHPBC02/WPHPBC03/WPHPBC04 bytecode payload header".to_string());
        }
        flags |= FLAG_BYTECODE_PAYLOAD;
        if is_v3 || is_v4 || opts.semantic_stripped {
            flags |= FLAG_SEMANTIC_STRIPPED;
        }
        if is_v4 {
            let bc_flags =
                u32::from_le_bytes([plaintext[16], plaintext[17], plaintext[18], plaintext[19]]);
            if (bc_flags & 2) != 0 || opts.string_vault {
                flags |= FLAG_STRING_VAULT;
            }
            if (bc_flags & 4) != 0 || opts.private_symbols_stripped {
                flags |= FLAG_PRIVATE_SYMBOLS_STRIPPED;
            }
        } else {
            if opts.string_vault {
                flags |= FLAG_STRING_VAULT;
            }
            if opts.private_symbols_stripped {
                flags |= FLAG_PRIVATE_SYMBOLS_STRIPPED;
            }
        }
    } else if opts.strip_comments {
        flags |= FLAG_COMMENTS_STRIPPED;
    }
    if opts.opaque_path_hash {
        flags |= FLAG_OPAQUE_PATH_HASH;
    }
    if opts.armored_b64 {
        flags |= FLAG_ARMORED_B64;
    }
    if opts.license_required {
        flags |= FLAG_LICENSE_REQUIRED;
    }

    let mut stripped_buf: Option<Vec<u8>> = if !opts.payload_is_bytecode && opts.strip_comments {
        Some(strip_php_comments(plaintext))
    } else {
        None
    };
    let effective_plaintext: &[u8] = match stripped_buf.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => plaintext,
    };

    let mut frame = Vec::with_capacity(effective_plaintext.len() + 256);
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.extend_from_slice(&FRAME_VERSION.to_le_bytes());
    frame.extend_from_slice(&flags.to_le_bytes());
    frame.extend_from_slice(&opts.min_php_version_id.to_le_bytes());
    frame.extend_from_slice(&opts.max_php_version_id.to_le_bytes());
    frame.extend_from_slice(&opts.issued_at_unix.to_le_bytes());
    frame.extend_from_slice(&opts.expires_at_unix.to_le_bytes());
    push_len_prefixed(&mut frame, key_id, 128, "key_id")?;
    push_len_prefixed(&mut frame, product_id, 128, "product_id")?;
    push_len_prefixed(&mut frame, &bound_rel_path, 512, "rel_path")?;
    push_len_prefixed(&mut frame, &allowed_domain, 255, "allowed_domain")?;

    let aad_end = frame.len();
    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce)?;

    let mut file_key = derive_file_key(master_key, &nonce, product_id, &bound_rel_path)?;
    let enc_res = aes_256_gcm_encrypt(&file_key, &nonce, &frame[..aad_end], effective_plaintext);
    cleanse(&mut file_key);
    if let Some(ref mut buf) = stripped_buf {
        cleanse(buf);
    }
    let (ciphertext, tag) = enc_res?;

    let ct_len_u32 = u32::try_from(ciphertext.len()).map_err(|_| "ciphertext length overflow")?;
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&tag);
    frame.extend_from_slice(&ct_len_u32.to_le_bytes());
    frame.extend_from_slice(&ciphertext);

    let signature = ed25519_sign(ed25519_seed, &frame)?;
    frame.extend_from_slice(&signature);

    if opts.armored_b64 {
        let meta = FrameMetadata {
            format_version: FRAME_VERSION,
            flags,
            min_php_version_id: opts.min_php_version_id,
            max_php_version_id: opts.max_php_version_id,
            issued_at_unix: opts.issued_at_unix,
            expires_at_unix: opts.expires_at_unix,
            key_id: key_id.to_string(),
            product_id: product_id.to_string(),
            rel_path: bound_rel_path,
            allowed_domain,
            ciphertext_len: ciphertext.len(),
            has_php_guard_stub: opts.include_php_guard_stub,
        };
        Ok(wrap_armored_php_file(
            &frame,
            &meta,
            opts.include_php_guard_stub,
        ))
    } else if opts.include_php_guard_stub {
        let mut full = Vec::with_capacity(PHP_GUARD_STUB.len() + frame.len());
        full.extend_from_slice(PHP_GUARD_STUB);
        full.extend_from_slice(&frame);
        Ok(full)
    } else {
        Ok(frame)
    }
}

struct ParsedFrameOwned {
    meta: FrameMetadata,
    frame_buf: Vec<u8>,
    aad_end: usize,
    ct_start: usize,
    ct_end: usize,
    nonce: [u8; 12],
    tag: [u8; 16],
    signature: [u8; 64],
}

fn parse_binary_frame_bytes(frame: Vec<u8>, has_guard: bool) -> Result<ParsedFrameOwned, String> {
    if frame.len() < 6 + 2 + 4 + 4 + 4 + 8 + 8 + 8 + 12 + 16 + 4 + 64 {
        return Err("WPHP frame is truncated".to_string());
    }
    if frame[..FRAME_MAGIC.len()] != FRAME_MAGIC {
        return Err("invalid WPHP binary frame magic".to_string());
    }
    let mut cursor: usize = 6;
    let version = read_u16(&frame, &mut cursor)?;
    if version != FRAME_VERSION {
        return Err(format!("unsupported WPHP format version {}", version));
    }
    let flags = read_u32(&frame, &mut cursor)?;
    let min_php_version_id = read_u32(&frame, &mut cursor)?;
    let max_php_version_id = read_u32(&frame, &mut cursor)?;
    let issued_at_unix = read_i64(&frame, &mut cursor)?;
    let expires_at_unix = read_i64(&frame, &mut cursor)?;
    let key_id = read_utf8_field(&frame, &mut cursor, 128)?;
    let product_id = read_utf8_field(&frame, &mut cursor, 128)?;
    let rel_path = read_utf8_field(&frame, &mut cursor, 512)?;
    let allowed_domain = read_utf8_field(&frame, &mut cursor, 255)?;

    let aad_end = cursor;
    let nonce_end = cursor.checked_add(12).ok_or("offset overflow")?;
    let tag_end = nonce_end.checked_add(16).ok_or("offset overflow")?;
    if tag_end + 4 > frame.len() {
        return Err("truncated WPHP nonce/tag".to_string());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&frame[cursor..nonce_end]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&frame[nonce_end..tag_end]);
    cursor = tag_end;

    let ct_len = read_u32(&frame, &mut cursor)? as usize;
    if ct_len == 0 || ct_len > MAX_CIPHERTEXT_BYTES {
        return Err(format!("invalid WPHP ciphertext length {}", ct_len));
    }
    let ct_start = cursor;
    let ct_end = cursor.checked_add(ct_len).ok_or("offset overflow")?;
    let sig_end = ct_end.checked_add(64).ok_or("offset overflow")?;
    if sig_end != frame.len() {
        return Err(format!(
            "WPHP frame trailing/missing bytes (expected {}, got {})",
            sig_end,
            frame.len()
        ));
    }

    let mut signature = [0u8; 64];
    signature.copy_from_slice(&frame[ct_end..sig_end]);

    Ok(ParsedFrameOwned {
        meta: FrameMetadata {
            format_version: version,
            flags,
            min_php_version_id,
            max_php_version_id,
            issued_at_unix,
            expires_at_unix,
            key_id,
            product_id,
            rel_path,
            allowed_domain,
            ciphertext_len: ct_len,
            has_php_guard_stub: has_guard,
        },
        frame_buf: frame,
        aad_end,
        ct_start,
        ct_end,
        nonce,
        tag,
        signature,
    })
}

fn parse_frame(file_bytes: &[u8]) -> Result<ParsedFrameOwned, String> {
    if file_bytes.len() > MAX_FILE_BYTES {
        return Err(format!(
            "protected file exceeds {} byte cap",
            MAX_FILE_BYTES
        ));
    }
    if let Some((start, end, has_guard)) = locate_armor_bounds(file_bytes) {
        let body = std::str::from_utf8(&file_bytes[start..end])
            .map_err(|_| "armored WHALEPHP:B64 block is not valid UTF-8".to_string())?;
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err("truncated WHALEPHP:B64 armored block".to_string());
        }
        let seen_jose = tokens[0];
        let seen_claims = tokens[1];
        let frame_b64: String = tokens[2..].concat();
        let raw_frame = base64_decode(frame_b64.as_bytes())?;
        let parsed = parse_binary_frame_bytes(raw_frame, has_guard)?;
        if (parsed.meta.flags & FLAG_ARMORED_B64) == 0 {
            return Err("armored container missing FLAG_ARMORED_B64 in signed header".to_string());
        }
        let (expected_jose, expected_claims) = format_armored_jose_and_claims(&parsed.meta);
        if !constant_time_eq(seen_jose.as_bytes(), expected_jose.as_bytes())
            || !constant_time_eq(seen_claims.as_bytes(), expected_claims.as_bytes())
        {
            return Err(
                "armored WHALEPHP:B64 header/claims mismatch against signed frame".to_string(),
            );
        }
        return Ok(parsed);
    }

    let (offset, has_guard) =
        locate_frame_offset(file_bytes).ok_or("not a WhalePHP protected file")?;
    parse_binary_frame_bytes(file_bytes[offset..].to_vec(), has_guard)
}

/// Inspect metadata of a WhalePHP (`WPHP03`/`WPHP02`/`WPHP01`) file without decrypting ciphertext.
pub fn inspect_frame(
    file_bytes: &[u8],
    public_key: Option<&[u8; 32]>,
) -> Result<FrameMetadata, String> {
    let parsed = parse_frame(file_bytes)?;
    if let Some(pk) = public_key {
        ed25519_verify(pk, &parsed.frame_buf[..parsed.ct_end], &parsed.signature)?;
    }
    Ok(parsed.meta)
}

/// Extract the `key_id` string from a WhalePHP frame header without decrypting,
/// enabling multi-key keyring rotation and key revocation in `whalephp`.
pub fn peek_frame_key_id(file_bytes: &[u8]) -> Result<String, String> {
    let parsed = parse_frame(file_bytes)?;
    Ok(parsed.meta.key_id)
}

/// Extract unverified frame metadata (`key_id`, `product_id`, `flags`) before decryption
/// for CKL lookup, keyring selection, and `.whalelic` enforcement.
pub fn peek_frame_metadata(file_bytes: &[u8]) -> Result<FrameMetadata, String> {
    let parsed = parse_frame(file_bytes)?;
    Ok(parsed.meta)
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(stripped) = trimmed.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return stripped[..end].to_string();
        }
    }
    match trimmed.split_once(':') {
        Some((host, _port)) => host.trim_end_matches('.').to_string(),
        None => trimmed.trim_end_matches('.').to_string(),
    }
}

/// Match `runtime_host` against a comma-separated list of exact or `*.suffix` domain rules.
pub fn host_matches_policy(allowed_domain_csv: &str, runtime_host: &str) -> bool {
    let policy = allowed_domain_csv.trim();
    if policy.is_empty() {
        return true;
    }
    let host = normalize_host(runtime_host);
    if host.is_empty() {
        return false;
    }
    for raw_rule in policy.split(',') {
        let rule = raw_rule.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if let Some(suffix) = rule.strip_prefix("*.") {
            if !suffix.is_empty()
                && host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            {
                return true;
            }
        } else if host == rule {
            return true;
        }
    }
    false
}

/// Verify actual filesystem path matches the signed relative path suffix or opaque `sha256:<hex>` binding.
pub fn path_matches_bound_rel(bound_rel_path: &str, actual_file_path: &str) -> bool {
    let actual_raw = actual_file_path.trim().replace('\\', "/");
    if bound_rel_path.trim().is_empty() || actual_raw.is_empty() {
        return true;
    }
    if let Some(hex_digest) = bound_rel_path.trim().strip_prefix("sha256:") {
        let expected = match hex_decode(hex_digest) {
            Ok(d) if d.len() == 32 => d,
            _ => return false,
        };
        let norm_actual = actual_raw.trim_start_matches("./").trim_start_matches('/');
        if norm_actual.is_empty() {
            return false;
        }
        // Check full normalized path and every '/'-delimited suffix against expected SHA-256
        if let Ok(d) = sha256(norm_actual.as_bytes()) {
            if constant_time_eq(&d, &expected) {
                return true;
            }
        }
        let norm_bytes = norm_actual.as_bytes();
        for (idx, &b) in norm_bytes.iter().enumerate() {
            if b == b'/' && idx + 1 < norm_bytes.len() {
                if let Ok(d) = sha256(&norm_bytes[idx + 1..]) {
                    if constant_time_eq(&d, &expected) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    let bound = normalize_rel_path(bound_rel_path);
    if bound.is_empty() {
        return true;
    }
    if actual_raw == bound {
        return true;
    }
    let suffix = format!("/{}", bound);
    actual_raw.ends_with(&suffix)
}

/// Verify Ed25519 signature, policy constraints (PHP version, expiry, domain, path binding),
/// derive per-file HKDF-SHA256 key, and decrypt AES-256-GCM payload fail-closed.
pub fn open_php_payload(
    file_bytes: &[u8],
    master_key: &[u8; 32],
    public_key: &[u8; 32],
    ctx: &OpenContext<'_>,
) -> Result<OpenedPayload, String> {
    let parsed = parse_frame(file_bytes)?;

    // 1. Verify-before-decrypt: Ed25519 signature check over full header + metadata + ciphertext
    ed25519_verify(
        public_key,
        &parsed.frame_buf[..parsed.ct_end],
        &parsed.signature,
    )?;

    // 2. Check PHP version constraints (if specified)
    if ctx.php_version_id > 0 {
        if parsed.meta.min_php_version_id > 0 && ctx.php_version_id < parsed.meta.min_php_version_id
        {
            return Err(format!(
                "PHP runtime {} is older than minimum required {}",
                ctx.php_version_id, parsed.meta.min_php_version_id
            ));
        }
        if parsed.meta.max_php_version_id > 0 && ctx.php_version_id > parsed.meta.max_php_version_id
        {
            return Err(format!(
                "PHP runtime {} exceeds maximum allowed {}",
                ctx.php_version_id, parsed.meta.max_php_version_id
            ));
        }
    }

    // 3. Check license expiration timestamp (fail-closed)
    if parsed.meta.expires_at_unix > 0 && ctx.now_unix > parsed.meta.expires_at_unix {
        return Err(format!(
            "WhalePHP protected artifact expired at unix {} (current {})",
            parsed.meta.expires_at_unix, ctx.now_unix
        ));
    }

    // 4. Check domain lock policy (fail-closed)
    if !parsed.meta.allowed_domain.is_empty()
        && !host_matches_policy(&parsed.meta.allowed_domain, ctx.runtime_host)
    {
        return Err(format!(
            "domain lock mismatch: host {:?} is not permitted by policy {:?}",
            ctx.runtime_host, parsed.meta.allowed_domain
        ));
    }

    // 5. Check path relocation binding (supports both opaque sha256: and legacy rel_path)
    if !ctx.actual_file_path.is_empty()
        && !path_matches_bound_rel(&parsed.meta.rel_path, ctx.actual_file_path)
    {
        return Err(format!(
            "relocated file rejected: path {:?} does not match signed binding {:?}",
            ctx.actual_file_path, parsed.meta.rel_path
        ));
    }

    // 6. Derive per-file key via HKDF-SHA256 and authenticate/decrypt via AES-256-GCM
    let mut file_key = derive_file_key(
        master_key,
        &parsed.nonce,
        &parsed.meta.product_id,
        &parsed.meta.rel_path,
    )?;
    let dec_res = aes_256_gcm_decrypt(
        &file_key,
        &parsed.nonce,
        &parsed.frame_buf[..parsed.aad_end],
        &parsed.frame_buf[parsed.ct_start..parsed.ct_end],
        &parsed.tag,
    );
    cleanse(&mut file_key);
    let plaintext = dec_res?;

    Ok(OpenedPayload {
        metadata: parsed.meta,
        plaintext,
    })
}

/// For PHP 7.4–8.1 `zend_compile_string` (which starts in AFTER_OPEN_TAG mode), strip leading BOM,
/// optional POSIX shebang, and leading `<?php` so `declare(strict_types=1);` compiles cleanly.
/// If source does not start with `<?php`, prepend `?>` to start in HTML mode.
pub fn prepare_after_open_tag_source(raw: &[u8]) -> Vec<u8> {
    let mut s = raw;
    if s.starts_with(&[0xEF, 0xBB, 0xBF]) {
        s = &s[3..];
    }
    if s.starts_with(b"#!") {
        if let Some(nl) = s.iter().position(|&b| b == b'\n') {
            s = &s[nl + 1..];
        }
    }
    let trimmed_ws = s
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(s.len());
    let rest = &s[trimmed_ws..];
    if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"<?php") {
        let after = &rest[5..];
        if after.is_empty() || matches!(after[0], b' ' | b'\t' | b'\r' | b'\n') {
            return after.to_vec();
        }
    }
    let mut out = Vec::with_capacity(s.len() + 2);
    out.extend_from_slice(b"?>");
    out.extend_from_slice(s);
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    let s = input.trim();
    if (s.len() & 1) != 0 {
        return Err("hex string must have even length".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or("invalid hex character")?;
        let lo = hex_nibble(bytes[i + 1]).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
