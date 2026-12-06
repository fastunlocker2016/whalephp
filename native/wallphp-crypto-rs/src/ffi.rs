use std::alloc::{alloc, dealloc, Layout};
use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;
use std::ptr;
use std::slice;

use crate::format::{
    has_native_magic, open_php_payload, peek_frame_key_id, prepare_after_open_tag_source,
    OpenContext, FLAG_BYTECODE_PAYLOAD,
};
use crate::openssl_ffi::cleanse;

pub const WALLPHP_OK: c_int = 0;
pub const WALLPHP_ERR_INVALID_ARG: c_int = -1;
pub const WALLPHP_ERR_VERIFY_OR_DECRYPT: c_int = -2;
pub const WALLPHP_ERR_ALLOC: c_int = -3;
pub const WALLPHP_ERR_INTERNAL: c_int = -4;

static VERSION_CSTR: &[u8] =
    b"WhalePHP-Native-Core/1.0.0 (WPHP03-Armored/WPHP02/WPHP01; Rust+OpenSSL3)\0";

fn write_err(err_buf: *mut c_char, err_buf_len: usize, msg: &str) {
    if err_buf.is_null() || err_buf_len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let copy_len = bytes.len().min(err_buf_len - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf.cast::<u8>(), copy_len);
        *err_buf.add(copy_len) = 0;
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

/// Returns 1 if `buf[..len]` contains a WALLPHP Native `WPHP01` frame, 0 otherwise.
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

/// Extract the `key_id` string from a `WPHP01` frame header for multi-key keyring rotation.
/// Writes a NUL-terminated UTF-8 string into `out_buf` and returns `WALLPHP_OK` on success.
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
                let bytes = key_id.as_bytes();
                if bytes.len() >= out_buf_len {
                    return WALLPHP_ERR_INVALID_ARG;
                }
                ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf.cast::<u8>(), bytes.len());
                *out_buf.add(bytes.len()) = 0;
                WALLPHP_OK
            }
            Err(_) => WALLPHP_ERR_VERIFY_OR_DECRYPT,
        }
    });
    res.unwrap_or(WALLPHP_ERR_INTERNAL)
}

/// Verify Ed25519 signature, policy metadata (PHP version, expiry, domain, path binding), and
/// decrypt a WPHP01 payload into a freshly allocated buffer owned by the caller.
/// The caller MUST release the buffer using `wallphp_native_free_buffer(out_buf, out_len)`.
///
/// If `strip_open_tag != 0`, the returned PHP source is normalized for pre-8.2 `zend_compile_string`
/// (AFTER_OPEN_TAG mode). On PHP 8.2+, pass `strip_open_tag = 0` with `ZEND_COMPILE_POSITION_AT_SHEBANG`.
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
        write_err(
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
                write_err(err_buf, err_buf_len, &e);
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
                write_err(err_buf, err_buf_len, "allocation layout overflow");
                return WALLPHP_ERR_ALLOC;
            }
        };

        let raw = alloc(layout);
        if raw.is_null() {
            cleanse(&mut final_bytes);
            write_err(err_buf, err_buf_len, "out of memory");
            return WALLPHP_ERR_ALLOC;
        }

        ptr::copy_nonoverlapping(final_bytes.as_ptr(), raw, final_bytes.len());
        *raw.add(final_bytes.len()) = 0; // NUL-terminate for C Zend string convenience
        let len = final_bytes.len();
        cleanse(&mut final_bytes);

        *out_buf = raw;
        *out_len = len;
        WALLPHP_OK
    });

    match res {
        Ok(code) => code,
        Err(_) => {
            write_err(
                err_buf,
                err_buf_len,
                "internal panic caught at FFI boundary",
            );
            WALLPHP_ERR_INTERNAL
        }
    }
}

/// Zeroize via `OPENSSL_cleanse` and release a buffer returned by `wallphp_native_open_payload`.
///
/// # Safety
/// `buf` must have been returned by `wallphp_native_open_payload` with the same `len`.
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
