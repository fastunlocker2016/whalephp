use std::alloc::{alloc, dealloc, Layout};
use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;
use std::ptr;
use std::slice;

use crate::format::{
    has_native_magic, hex_encode, open_php_payload, peek_frame_key_id, peek_frame_metadata,
    prepare_after_open_tag_source, OpenContext, FLAG_BYTECODE_PAYLOAD,
};
use crate::license::{
    string_vault_xor, verify_and_advance_watermark, verify_crl, verify_runtime_license,
    RuntimeLicenseContext,
};
use crate::openssl_ffi::{cleanse, sha256};

pub const WALLPHP_OK: c_int = 0;
pub const WALLPHP_ERR_INVALID_ARG: c_int = -1;
pub const WALLPHP_ERR_VERIFY_OR_DECRYPT: c_int = -2;
pub const WALLPHP_ERR_ALLOC: c_int = -3;
pub const WALLPHP_ERR_INTERNAL: c_int = -4;

static VERSION_CSTR: &[u8] =
    b"WhalePHP-Native-Core/2.0.0 (WPHP04/WPHP03/WPHP02/WPHP01; Rust+OpenSSL3)\0";

fn write_cstr(dst: *mut c_char, dst_len: usize, msg: &str) {
    if dst.is_null() || dst_len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let copy_len = bytes.len().min(dst_len - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), copy_len);
        *dst.add(copy_len) = 0;
    }
}

fn cstr_to_str<'a>(ptr: *const c_char) -> &'a str {
    if ptr.is_null() {
        return "";
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or("")
}

#[no_mangle]
pub extern "C" fn wallphp_native_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// Returns 1 if `buf[..len]` contains a WhalePHP Native frame (`WPHP04`/`WPHP03`/`WPHP02`/`WPHP01`), 0 otherwise.
///
/// # Safety
/// `buf` must be valid for `len` bytes if non-null.
#[no_mangle]
pub unsafe extern "C" fn wallphp_native_has_magic(buf: *const u8, len: usize) -> c_int {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let res = catch_unwind(|| {
        let data = slice::from_raw_parts(buf, len);
        if has_native_magic(data) {
            1
        } else {
            0
        }
    });
    res.unwrap_or(0)
}

/// Extract the `key_id` string from a WhalePHP frame header for multi-key keyring rotation.
///
/// # Safety
/// `file_bytes` must be valid for `file_len` bytes, and `out_buf` for `out_buf_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn wallphp_native_peek_key_id(
    file_bytes: *const u8,
    file_len: usize,
    out_buf: *mut c_char,
    out_buf_len: usize,
) -> c_int {
    if !out_buf.is_null() && out_buf_len > 0 {
        *out_buf = 0;
    }
    if file_bytes.is_null() || file_len == 0 || out_buf.is_null() || out_buf_len < 2 {
        return WALLPHP_ERR_INVALID_ARG;
    }
    let res = catch_unwind(|| {
        let data = slice::from_raw_parts(file_bytes, file_len);
        match peek_frame_key_id(data) {
            Ok(key_id) => {
                if key_id.len() >= out_buf_len {
                    return WALLPHP_ERR_INVALID_ARG;
                }
                write_cstr(out_buf, out_buf_len, &key_id);
                WALLPHP_OK
            }
            Err(_) => WALLPHP_ERR_VERIFY_OR_DECRYPT,
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Extract unverified frame `key_id`, `product_id`, and `flags` before key lookup / `.whalelic` check.
///
/// # Safety
/// Pointer buffers must be valid for their declared lengths if non-null.
#[no_mangle]
pub unsafe extern "C" fn wallphp_native_peek_header_info(
    file_bytes: *const u8,
    file_len: usize,
    out_key_id: *mut c_char,
    out_key_id_len: usize,
    out_product_id: *mut c_char,
    out_product_id_len: usize,
    out_flags: *mut u32,
) -> c_int {
    if !out_key_id.is_null() && out_key_id_len > 0 {
        *out_key_id = 0;
    }
    if !out_product_id.is_null() && out_product_id_len > 0 {
        *out_product_id = 0;
    }
    if !out_flags.is_null() {
        *out_flags = 0;
    }
    if file_bytes.is_null() || file_len == 0 {
        return WALLPHP_ERR_INVALID_ARG;
    }
    let res = catch_unwind(|| {
        let data = slice::from_raw_parts(file_bytes, file_len);
        match peek_frame_metadata(data) {
            Ok(meta) => {
                write_cstr(out_key_id, out_key_id_len, &meta.key_id);
                write_cstr(out_product_id, out_product_id_len, &meta.product_id);
                if !out_flags.is_null() {
                    *out_flags = meta.flags;
                }
                WALLPHP_OK
            }
            Err(_) => WALLPHP_ERR_VERIFY_OR_DECRYPT,
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Verify Ed25519 signature, policy metadata, and decrypt payload into a freshly allocated buffer.
/// Caller MUST release the buffer using `wallphp_native_free_buffer(out_buf, out_len)`.
///
/// # Safety
/// All pointer arguments must point to valid memory for their specified lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wallphp_native_open_payload(
    file_bytes: *const u8,
    file_len: usize,
    master_key: *const u8,
    master_key_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    php_version_id: u32,
    now_unix: i64,
    runtime_host: *const c_char,
    actual_file_path: *const c_char,
    strip_open_tag: c_int,
    out_flags: *mut u32,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> c_int {
    if !out_buf.is_null() {
        *out_buf = ptr::null_mut();
    }
    if !out_len.is_null() {
        *out_len = 0;
    }
    if file_bytes.is_null()
        || file_len == 0
        || master_key.is_null()
        || master_key_len != 32
        || public_key.is_null()
        || public_key_len != 32
        || out_buf.is_null()
        || out_len.is_null()
    {
        write_cstr(
            err_buf,
            err_buf_len,
            "invalid arguments or key lengths (expected 32-byte master & public keys)",
        );
        return WALLPHP_ERR_INVALID_ARG;
    }

    let res = catch_unwind(|| {
        let data = slice::from_raw_parts(file_bytes, file_len);
        let mut mk = [0u8; 32];
        mk.copy_from_slice(slice::from_raw_parts(master_key, 32));
        let mut pk = [0u8; 32];
        pk.copy_from_slice(slice::from_raw_parts(public_key, 32));

        let ctx = OpenContext {
            php_version_id,
            now_unix,
            runtime_host: cstr_to_str(runtime_host),
            actual_file_path: cstr_to_str(actual_file_path),
        };

        let open_res = open_php_payload(data, &mk, &pk, &ctx);
        cleanse(&mut mk);

        let opened = match open_res {
            Ok(v) => v,
            Err(e) => {
                write_cstr(err_buf, err_buf_len, &e);
                return WALLPHP_ERR_VERIFY_OR_DECRYPT;
            }
        };

        let is_bytecode = (opened.metadata.flags & FLAG_BYTECODE_PAYLOAD) != 0;
        let mut final_bytes = if strip_open_tag != 0 && !is_bytecode {
            prepare_after_open_tag_source(opened.plaintext.as_slice())
        } else {
            opened.plaintext.as_slice().to_vec()
        };

        if !out_flags.is_null() {
            *out_flags = opened.metadata.flags;
        }

        let alloc_len = final_bytes.len().checked_add(1).unwrap_or(0);
        let layout = match Layout::from_size_align(alloc_len, 1) {
            Ok(l) if alloc_len > 0 => l,
            _ => {
                cleanse(&mut final_bytes);
                write_cstr(err_buf, err_buf_len, "allocation layout overflow");
                return WALLPHP_ERR_ALLOC;
            }
        };

        let raw = alloc(layout);
        if raw.is_null() {
            cleanse(&mut final_bytes);
            write_cstr(err_buf, err_buf_len, "out of memory");
            return WALLPHP_ERR_ALLOC;
        }

        ptr::copy_nonoverlapping(final_bytes.as_ptr(), raw, final_bytes.len());
        *raw.add(final_bytes.len()) = 0;
        let len = final_bytes.len();
        cleanse(&mut final_bytes);

        *out_buf = raw;
        *out_len = len;
        WALLPHP_OK
    });

    match res {
        Ok(code) => code,
        Err(_) => {
            write_cstr(
                err_buf,
                err_buf_len,
                "internal panic caught at FFI boundary",
            );
            WALLPHP_ERR_INTERNAL
        }
    }
}

/// Verify an Ed25519-signed CRL (`revocations.sig.json`) and fail closed if
/// `check_key_id` or `check_license_id` appears in the revoked sets.
///
/// # Safety
/// All pointer arguments must point to valid memory for their specified lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wallphp_native_verify_signed_crl(
    crl_bytes: *const u8,
    crl_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    now_unix: i64,
    check_key_id: *const c_char,
    check_license_id: *const c_char,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> c_int {
    if crl_bytes.is_null() || crl_len == 0 || public_key.is_null() || public_key_len != 32 {
        write_cstr(err_buf, err_buf_len, "invalid CRL verification arguments");
        return WALLPHP_ERR_INVALID_ARG;
    }
    let res = catch_unwind(|| {
        let data = slice::from_raw_parts(crl_bytes, crl_len);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(slice::from_raw_parts(public_key, 32));
        let crl = match verify_crl(data, &pk, now_unix) {
            Ok(v) => v,
            Err(e) => {
                write_cstr(err_buf, err_buf_len, &e);
                return WALLPHP_ERR_VERIFY_OR_DECRYPT;
            }
        };
        let kid = cstr_to_str(check_key_id);
        if !kid.is_empty() && crl.is_key_revoked(kid) {
            write_cstr(
                err_buf,
                err_buf_len,
                &format!("key_id '{}' is revoked by signed CRL", kid),
            );
            return WALLPHP_ERR_VERIFY_OR_DECRYPT;
        }
        let lid = cstr_to_str(check_license_id);
        if !lid.is_empty() && crl.is_license_revoked(lid) {
            write_cstr(
                err_buf,
                err_buf_len,
                &format!("license_id '{}' is revoked by signed CRL", lid),
            );
            return WALLPHP_ERR_VERIFY_OR_DECRYPT;
        }
        WALLPHP_OK
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Verify an Ed25519-signed runtime `.whalelic` license (and optional signed CRL),
/// enforcing product, domain, server IP, machine fingerprint, PHP bounds, and expiry.
///
/// # Safety
/// All pointer arguments must point to valid memory for their declared lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wallphp_native_verify_runtime_license(
    lic_bytes: *const u8,
    lic_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    crl_bytes: *const u8,
    crl_len: usize,
    php_version_id: u32,
    now_unix: i64,
    runtime_host: *const c_char,
    server_ip: *const c_char,
    machine_fp: *const c_char,
    expected_product_id: *const c_char,
    out_license_id: *mut c_char,
    out_license_id_len: usize,
    out_plan_code: *mut c_char,
    out_plan_code_len: usize,
    out_features_csv: *mut c_char,
    out_features_csv_len: usize,
    out_expires_unix: *mut i64,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> c_int {
    write_cstr(out_license_id, out_license_id_len, "");
    write_cstr(out_plan_code, out_plan_code_len, "");
    write_cstr(out_features_csv, out_features_csv_len, "");
    if !out_expires_unix.is_null() {
        *out_expires_unix = 0;
    }
    if lic_bytes.is_null() || lic_len == 0 || public_key.is_null() || public_key_len != 32 {
        write_cstr(
            err_buf,
            err_buf_len,
            "invalid runtime license verification arguments",
        );
        return WALLPHP_ERR_INVALID_ARG;
    }
    let res = catch_unwind(|| {
        let lic_data = slice::from_raw_parts(lic_bytes, lic_len);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(slice::from_raw_parts(public_key, 32));

        let parsed_crl = if !crl_bytes.is_null() && crl_len > 0 {
            let crl_data = slice::from_raw_parts(crl_bytes, crl_len);
            match verify_crl(crl_data, &pk, now_unix) {
                Ok(c) => Some(c),
                Err(e) => {
                    write_cstr(err_buf, err_buf_len, &e);
                    return WALLPHP_ERR_VERIFY_OR_DECRYPT;
                }
            }
        } else {
            None
        };

        let ctx = RuntimeLicenseContext {
            php_version_id,
            now_unix,
            runtime_host: cstr_to_str(runtime_host),
            server_ip: cstr_to_str(server_ip),
            machine_fingerprint_sha256: cstr_to_str(machine_fp),
            expected_product_id: cstr_to_str(expected_product_id),
        };

        match verify_runtime_license(lic_data, &pk, parsed_crl.as_ref(), &ctx) {
            Ok(lic) => {
                write_cstr(out_license_id, out_license_id_len, &lic.license_id);
                write_cstr(out_plan_code, out_plan_code_len, &lic.plan_code);
                write_cstr(
                    out_features_csv,
                    out_features_csv_len,
                    &lic.features.join(","),
                );
                if !out_expires_unix.is_null() {
                    *out_expires_unix = lic.expires_at_unix;
                }
                WALLPHP_OK
            }
            Err(e) => {
                write_cstr(err_buf, err_buf_len, &e);
                WALLPHP_ERR_VERIFY_OR_DECRYPT
            }
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Verify and advance an HMAC-SHA256 monotonic anti-clock-rollback watermark.
/// If `out_updated_buf` is set to non-null, release with `wallphp_native_free_buffer`.
///
/// # Safety
/// All pointer arguments must point to valid memory for their declared lengths.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn wallphp_native_check_watermark(
    wm_bytes: *const u8,
    wm_len: usize,
    public_key: *const u8,
    public_key_len: usize,
    machine_fp: *const c_char,
    now_unix: i64,
    out_updated_buf: *mut *mut u8,
    out_updated_len: *mut usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> c_int {
    if !out_updated_buf.is_null() {
        *out_updated_buf = ptr::null_mut();
    }
    if !out_updated_len.is_null() {
        *out_updated_len = 0;
    }
    if public_key.is_null() || public_key_len != 32 {
        write_cstr(err_buf, err_buf_len, "invalid watermark public key");
        return WALLPHP_ERR_INVALID_ARG;
    }
    let res = catch_unwind(|| {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(slice::from_raw_parts(public_key, 32));
        let existing = if !wm_bytes.is_null() && wm_len > 0 {
            Some(slice::from_raw_parts(wm_bytes, wm_len))
        } else {
            None
        };
        match verify_and_advance_watermark(existing, &pk, cstr_to_str(machine_fp), now_unix) {
            Ok(Some(updated)) => {
                if !out_updated_buf.is_null() && !out_updated_len.is_null() {
                    let alloc_len = updated.len().checked_add(1).unwrap_or(0);
                    let layout = match Layout::from_size_align(alloc_len, 1) {
                        Ok(l) if alloc_len > 0 => l,
                        _ => return WALLPHP_ERR_ALLOC,
                    };
                    let raw = alloc(layout);
                    if raw.is_null() {
                        return WALLPHP_ERR_ALLOC;
                    }
                    ptr::copy_nonoverlapping(updated.as_ptr(), raw, updated.len());
                    *raw.add(updated.len()) = 0;
                    *out_updated_buf = raw;
                    *out_updated_len = updated.len();
                }
                WALLPHP_OK
            }
            Ok(None) => WALLPHP_OK,
            Err(e) => {
                write_cstr(err_buf, err_buf_len, &e);
                WALLPHP_ERR_VERIFY_OR_DECRYPT
            }
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Mask or unmask a `WPHPBC04` string-literal vault entry in place using OpenSSL HKDF-SHA256 + SHA-256 CTR.
///
/// # Safety
/// `nonce16` must point to 16 bytes and `data` must be valid for `data_len` mutable bytes.
#[no_mangle]
pub unsafe extern "C" fn wallphp_native_string_vault_xor(
    nonce16: *const u8,
    php_api: u32,
    entry_index: u32,
    data: *mut u8,
    data_len: usize,
) -> c_int {
    if nonce16.is_null() || (data_len > 0 && data.is_null()) {
        return WALLPHP_ERR_INVALID_ARG;
    }
    if data_len == 0 {
        return WALLPHP_OK;
    }
    let res = catch_unwind(|| {
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(slice::from_raw_parts(nonce16, 16));
        let buf = slice::from_raw_parts_mut(data, data_len);
        match string_vault_xor(&nonce, php_api, entry_index, buf) {
            Ok(()) => WALLPHP_OK,
            Err(_) => WALLPHP_ERR_INTERNAL,
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Compute lowercase 64-hex SHA-256 of `data[..data_len]` into `out_hex65` (length >= 65).
///
/// # Safety
/// `data` must be valid for `data_len` bytes, and `out_hex65` for `out_hex_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn wallphp_native_sha256_hex(
    data: *const u8,
    data_len: usize,
    out_hex65: *mut c_char,
    out_hex_len: usize,
) -> c_int {
    if out_hex65.is_null() || out_hex_len < 65 || (data_len > 0 && data.is_null()) {
        return WALLPHP_ERR_INVALID_ARG;
    }
    let res = catch_unwind(|| {
        let input = if data_len == 0 {
            &[][..]
        } else {
            slice::from_raw_parts(data, data_len)
        };
        match sha256(input) {
            Ok(d) => {
                write_cstr(out_hex65, out_hex_len, &hex_encode(&d));
                WALLPHP_OK
            }
            Err(_) => WALLPHP_ERR_INTERNAL,
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Zeroize via `OPENSSL_cleanse` and release a buffer returned by `wallphp_native_*`.
///
/// # Safety
/// `buf` must have been returned by `wallphp_native_open_payload` or `wallphp_native_check_watermark`.
#[no_mangle]
pub unsafe extern "C" fn wallphp_native_free_buffer(buf: *mut u8, len: usize) {
    if buf.is_null() {
        return;
    }
    let alloc_len = match len.checked_add(1) {
        Some(v) if v > 0 => v,
        _ => return,
    };
    let slice_mut = slice::from_raw_parts_mut(buf, alloc_len);
    cleanse(slice_mut);
    if let Ok(layout) = Layout::from_size_align(alloc_len, 1) {
        dealloc(buf, layout);
    }
}
