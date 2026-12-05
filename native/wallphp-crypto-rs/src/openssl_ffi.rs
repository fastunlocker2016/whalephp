use std::ffi::{c_int, c_uchar, c_uint, c_void};
use std::ptr;

const EVP_PKEY_ED25519: c_int = 1087; // NID_ED25519 in OpenSSL 1.1.1 / 3.x
const EVP_CTRL_AEAD_SET_IVLEN: c_int = 0x9;
const EVP_CTRL_AEAD_GET_TAG: c_int = 0x10;
const EVP_CTRL_AEAD_SET_TAG: c_int = 0x11;

#[repr(C)]
struct EvpCipherCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpCipher {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpMdCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpMd {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpPkey {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpPkeyCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct Engine {
    _private: [u8; 0],
}

extern "C" {
    fn RAND_bytes(buf: *mut c_uchar, num: c_int) -> c_int;
    fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);
    fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int;

    fn EVP_sha256() -> *const EvpMd;
    fn EVP_MD_CTX_new() -> *mut EvpMdCtx;
    fn EVP_MD_CTX_free(ctx: *mut EvpMdCtx);
    fn EVP_DigestInit_ex(ctx: *mut EvpMdCtx, md: *const EvpMd, impl_eng: *mut Engine) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut EvpMdCtx, d: *const c_void, cnt: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut EvpMdCtx, md: *mut c_uchar, s: *mut c_uint) -> c_int;

    fn HMAC(
        evp_md: *const EvpMd,
        key: *const c_void,
        key_len: c_int,
        d: *const c_uchar,
        n: usize,
        md: *mut c_uchar,
        md_len: *mut c_uint,
    ) -> *mut c_uchar;

    fn EVP_aes_256_gcm() -> *const EvpCipher;
    fn EVP_CIPHER_CTX_new() -> *mut EvpCipherCtx;
    fn EVP_CIPHER_CTX_free(ctx: *mut EvpCipherCtx);
    fn EVP_EncryptInit_ex(
        ctx: *mut EvpCipherCtx,
        cipher: *const EvpCipher,
        impl_eng: *mut Engine,
        key: *const c_uchar,
        iv: *const c_uchar,
    ) -> c_int;
    fn EVP_EncryptUpdate(
        ctx: *mut EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
        input: *const c_uchar,
        inl: c_int,
    ) -> c_int;
    fn EVP_EncryptFinal_ex(ctx: *mut EvpCipherCtx, out: *mut c_uchar, outl: *mut c_int) -> c_int;
    fn EVP_DecryptInit_ex(
        ctx: *mut EvpCipherCtx,
        cipher: *const EvpCipher,
        impl_eng: *mut Engine,
        key: *const c_uchar,
        iv: *const c_uchar,
    ) -> c_int;
    fn EVP_DecryptUpdate(
        ctx: *mut EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
        input: *const c_uchar,
        inl: c_int,
    ) -> c_int;
    fn EVP_DecryptFinal_ex(ctx: *mut EvpCipherCtx, outm: *mut c_uchar, outl: *mut c_int) -> c_int;
    fn EVP_CIPHER_CTX_ctrl(
        ctx: *mut EvpCipherCtx,
        ctrl_type: c_int,
        arg: c_int,
        ptr: *mut c_void,
    ) -> c_int;

    fn EVP_PKEY_new_raw_private_key(
        key_type: c_int,
        e: *mut Engine,
        priv_key: *const c_uchar,
        len: usize,
    ) -> *mut EvpPkey;
    fn EVP_PKEY_new_raw_public_key(
        key_type: c_int,
        e: *mut Engine,
        pub_key: *const c_uchar,
        len: usize,
    ) -> *mut EvpPkey;
    fn EVP_PKEY_get_raw_public_key(
        pkey: *const EvpPkey,
        pub_key: *mut c_uchar,
        len: *mut usize,
    ) -> c_int;
    fn EVP_PKEY_get_raw_private_key(
        pkey: *const EvpPkey,
        priv_key: *mut c_uchar,
        len: *mut usize,
    ) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EvpPkey);

    fn EVP_PKEY_CTX_new_id(id: c_int, e: *mut Engine) -> *mut EvpPkeyCtx;
    fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx);
    fn EVP_PKEY_keygen_init(ctx: *mut EvpPkeyCtx) -> c_int;
    fn EVP_PKEY_keygen(ctx: *mut EvpPkeyCtx, ppkey: *mut *mut EvpPkey) -> c_int;

    fn EVP_DigestSignInit(
        ctx: *mut EvpMdCtx,
        pctx: *mut *mut EvpPkeyCtx,
        md_type: *const EvpMd,
        e: *mut Engine,
        pkey: *mut EvpPkey,
    ) -> c_int;
    fn EVP_DigestSign(
        ctx: *mut EvpMdCtx,
        sigret: *mut c_uchar,
        siglen: *mut usize,
        tbs: *const c_uchar,
        tbslen: usize,
    ) -> c_int;
    fn EVP_DigestVerifyInit(
        ctx: *mut EvpMdCtx,
        pctx: *mut *mut EvpPkeyCtx,
        md_type: *const EvpMd,
        e: *mut Engine,
        pkey: *mut EvpPkey,
    ) -> c_int;
    fn EVP_DigestVerify(
        ctx: *mut EvpMdCtx,
        sigret: *const c_uchar,
        siglen: usize,
        tbs: *const c_uchar,
        tbslen: usize,
    ) -> c_int;
}

/// Zeroized secret buffer wiped with `OPENSSL_cleanse` on Drop.
pub struct SecretBytes {
    buf: Vec<u8>,
}

impl SecretBytes {
    pub fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            cleanse(&mut self.buf);
        }
    }
}

struct CipherCtxGuard(*mut EvpCipherCtx);
impl Drop for CipherCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { EVP_CIPHER_CTX_free(self.0) };
        }
    }
}

struct MdCtxGuard(*mut EvpMdCtx);
impl Drop for MdCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { EVP_MD_CTX_free(self.0) };
        }
    }
}

struct PkeyGuard(*mut EvpPkey);
impl Drop for PkeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { EVP_PKEY_free(self.0) };
        }
    }
}

struct PkeyCtxGuard(*mut EvpPkeyCtx);
impl Drop for PkeyCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { EVP_PKEY_CTX_free(self.0) };
        }
    }
}

pub fn cleanse(buf: &mut [u8]) {
    if !buf.is_empty() {
        unsafe { OPENSSL_cleanse(buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    unsafe {
        CRYPTO_memcmp(
            a.as_ptr().cast::<c_void>(),
            b.as_ptr().cast::<c_void>(),
            a.len(),
        ) == 0
    }
}

pub fn random_bytes(out: &mut [u8]) -> Result<(), String> {
    if out.is_empty() {
        return Ok(());
    }
    let len = c_int::try_from(out.len()).map_err(|_| "random length overflow".to_string())?;
    let rc = unsafe { RAND_bytes(out.as_mut_ptr(), len) };
    if rc != 1 {
        return Err("OpenSSL RAND_bytes CSPRNG failed".to_string());
    }
    Ok(())
}

pub fn sha256(data: &[u8]) -> Result<[u8; 32], String> {
    let ctx = MdCtxGuard(unsafe { EVP_MD_CTX_new() });
    if ctx.0.is_null() {
        return Err("EVP_MD_CTX_new failed".to_string());
    }
    let mut out = [0u8; 32];
    let mut out_len: c_uint = 0;
    unsafe {
        if EVP_DigestInit_ex(ctx.0, EVP_sha256(), ptr::null_mut()) != 1 {
            return Err("EVP_DigestInit_ex(sha256) failed".to_string());
        }
        if !data.is_empty()
            && EVP_DigestUpdate(ctx.0, data.as_ptr().cast::<c_void>(), data.len()) != 1
        {
            return Err("EVP_DigestUpdate failed".to_string());
        }
        if EVP_DigestFinal_ex(ctx.0, out.as_mut_ptr(), &mut out_len) != 1 || out_len != 32 {
            return Err("EVP_DigestFinal_ex failed".to_string());
        }
    }
    Ok(out)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    let key_len = c_int::try_from(key.len()).map_err(|_| "HMAC key too large".to_string())?;
    let mut out = [0u8; 32];
    let mut out_len: c_uint = 0;
    let key_ptr = if key.is_empty() {
        [0u8; 1].as_ptr().cast::<c_void>()
    } else {
        key.as_ptr().cast::<c_void>()
    };
    let data_ptr = if data.is_empty() {
        [0u8; 1].as_ptr()
    } else {
        data.as_ptr()
    };
    let res = unsafe {
        HMAC(
            EVP_sha256(),
            key_ptr,
            key_len,
            data_ptr,
            data.len(),
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    if res.is_null() || out_len != 32 {
        return Err("OpenSSL HMAC-SHA256 failed".to_string());
    }
    Ok(out)
}

/// RFC 5869 HKDF-SHA256 producing `okm_len` bytes (up to 255 * 32).
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    okm_len: usize,
) -> Result<SecretBytes, String> {
    if okm_len == 0 || okm_len > 255 * 32 {
        return Err("HKDF output length out of RFC 5869 bounds".to_string());
    }
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let mut prk = hmac_sha256(actual_salt, ikm)?;

    let mut okm = Vec::with_capacity(okm_len);
    let mut prev: [u8; 32] = [0u8; 32];
    let mut has_prev = false;
    let blocks = okm_len.div_ceil(32);

    for counter in 1..=blocks {
        let mut msg = Vec::with_capacity(32 + info.len() + 1);
        if has_prev {
            msg.extend_from_slice(&prev);
        }
        msg.extend_from_slice(info);
        msg.push(counter as u8);
        prev = hmac_sha256(&prk, &msg)?;
        cleanse(&mut msg);
        has_prev = true;
        let take = (okm_len - okm.len()).min(32);
        okm.extend_from_slice(&prev[..take]);
    }

    cleanse(&mut prk);
    cleanse(&mut prev);
    Ok(SecretBytes::from_vec(okm))
}

/// NIST SP 800-38D AES-256-GCM encryption. Returns `(ciphertext, tag)`.
pub fn aes_256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), String> {
    let ctx = CipherCtxGuard(unsafe { EVP_CIPHER_CTX_new() });
    if ctx.0.is_null() {
        return Err("EVP_CIPHER_CTX_new failed".to_string());
    }
    let mut ciphertext = vec![0u8; plaintext.len()];
    let mut out_len: c_int = 0;
    let mut final_len: c_int = 0;
    let mut tag = [0u8; 16];

    unsafe {
        if EVP_EncryptInit_ex(
            ctx.0,
            EVP_aes_256_gcm(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        ) != 1
        {
            return Err("EVP_EncryptInit_ex(aes-256-gcm) failed".to_string());
        }
        if EVP_CIPHER_CTX_ctrl(ctx.0, EVP_CTRL_AEAD_SET_IVLEN, 12, ptr::null_mut()) != 1 {
            return Err("EVP_CTRL_AEAD_SET_IVLEN failed".to_string());
        }
        if EVP_EncryptInit_ex(
            ctx.0,
            ptr::null(),
            ptr::null_mut(),
            key.as_ptr(),
            nonce.as_ptr(),
        ) != 1
        {
            return Err("EVP_EncryptInit_ex(key/iv) failed".to_string());
        }
        if !aad.is_empty() {
            let aad_len = c_int::try_from(aad.len()).map_err(|_| "AAD too large".to_string())?;
            let mut aad_out: c_int = 0;
            if EVP_EncryptUpdate(ctx.0, ptr::null_mut(), &mut aad_out, aad.as_ptr(), aad_len) != 1 {
                return Err("EVP_EncryptUpdate(AAD) failed".to_string());
            }
        }
        if !plaintext.is_empty() {
            let pt_len =
                c_int::try_from(plaintext.len()).map_err(|_| "plaintext too large".to_string())?;
            if EVP_EncryptUpdate(
                ctx.0,
                ciphertext.as_mut_ptr(),
                &mut out_len,
                plaintext.as_ptr(),
                pt_len,
            ) != 1
            {
                return Err("EVP_EncryptUpdate(plaintext) failed".to_string());
            }
        }
        let tail_ptr = if ciphertext.is_empty() {
            ptr::null_mut()
        } else {
            ciphertext.as_mut_ptr().add(out_len as usize)
        };
        if EVP_EncryptFinal_ex(ctx.0, tail_ptr, &mut final_len) != 1 {
            return Err("EVP_EncryptFinal_ex failed".to_string());
        }
        if EVP_CIPHER_CTX_ctrl(
            ctx.0,
            EVP_CTRL_AEAD_GET_TAG,
            16,
            tag.as_mut_ptr().cast::<c_void>(),
        ) != 1
        {
            return Err("EVP_CTRL_AEAD_GET_TAG failed".to_string());
        }
    }

    ciphertext.truncate((out_len + final_len) as usize);
    Ok((ciphertext, tag))
}

/// NIST SP 800-38D AES-256-GCM authenticated decryption. Returns zeroized `SecretBytes`.
pub fn aes_256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<SecretBytes, String> {
    let ctx = CipherCtxGuard(unsafe { EVP_CIPHER_CTX_new() });
    if ctx.0.is_null() {
        return Err("EVP_CIPHER_CTX_new failed".to_string());
    }
    let mut plaintext = vec![0u8; ciphertext.len()];
    let mut out_len: c_int = 0;
    let mut final_len: c_int = 0;
    let mut tag_copy = *tag;

    let rc = unsafe {
        if EVP_DecryptInit_ex(
            ctx.0,
            EVP_aes_256_gcm(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        ) != 1
        {
            return Err("EVP_DecryptInit_ex(aes-256-gcm) failed".to_string());
        }
        if EVP_CIPHER_CTX_ctrl(ctx.0, EVP_CTRL_AEAD_SET_IVLEN, 12, ptr::null_mut()) != 1 {
            return Err("EVP_CTRL_AEAD_SET_IVLEN failed".to_string());
        }
        if EVP_DecryptInit_ex(
            ctx.0,
            ptr::null(),
            ptr::null_mut(),
            key.as_ptr(),
            nonce.as_ptr(),
        ) != 1
        {
            return Err("EVP_DecryptInit_ex(key/iv) failed".to_string());
        }
        if !aad.is_empty() {
            let aad_len = c_int::try_from(aad.len()).map_err(|_| "AAD too large".to_string())?;
            let mut aad_out: c_int = 0;
            if EVP_DecryptUpdate(ctx.0, ptr::null_mut(), &mut aad_out, aad.as_ptr(), aad_len) != 1 {
                return Err("EVP_DecryptUpdate(AAD) failed".to_string());
            }
        }
        if !ciphertext.is_empty() {
            let ct_len = c_int::try_from(ciphertext.len())
                .map_err(|_| "ciphertext too large".to_string())?;
            if EVP_DecryptUpdate(
                ctx.0,
                plaintext.as_mut_ptr(),
                &mut out_len,
                ciphertext.as_ptr(),
                ct_len,
            ) != 1
            {
                cleanse(&mut plaintext);
                return Err("EVP_DecryptUpdate failed".to_string());
            }
        }
        if EVP_CIPHER_CTX_ctrl(
            ctx.0,
            EVP_CTRL_AEAD_SET_TAG,
            16,
            tag_copy.as_mut_ptr().cast::<c_void>(),
        ) != 1
        {
            cleanse(&mut plaintext);
            return Err("EVP_CTRL_AEAD_SET_TAG failed".to_string());
        }
        let tail_ptr = if plaintext.is_empty() {
            ptr::null_mut()
        } else {
            plaintext.as_mut_ptr().add(out_len as usize)
        };
        EVP_DecryptFinal_ex(ctx.0, tail_ptr, &mut final_len)
    };

    if rc <= 0 {
        cleanse(&mut plaintext);
        return Err("AES-256-GCM authentication tag verification failed".to_string());
    }

    plaintext.truncate((out_len + final_len) as usize);
    Ok(SecretBytes::from_vec(plaintext))
}

/// Generate a fresh RFC 8032 Ed25519 keypair: returns `(seed_32_bytes, public_key_32_bytes)`.
pub fn ed25519_keygen() -> Result<([u8; 32], [u8; 32]), String> {
    let pctx = PkeyCtxGuard(unsafe { EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, ptr::null_mut()) });
    if pctx.0.is_null() {
        return Err("EVP_PKEY_CTX_new_id(ED25519) failed".to_string());
    }
    let mut raw_pkey: *mut EvpPkey = ptr::null_mut();
    unsafe {
        if EVP_PKEY_keygen_init(pctx.0) != 1 || EVP_PKEY_keygen(pctx.0, &mut raw_pkey) != 1 {
            return Err("Ed25519 keygen failed".to_string());
        }
    }
    let pkey = PkeyGuard(raw_pkey);
    let mut priv_seed = [0u8; 32];
    let mut pub_key = [0u8; 32];
    let mut priv_len = priv_seed.len();
    let mut pub_len = pub_key.len();
    unsafe {
        if EVP_PKEY_get_raw_private_key(pkey.0, priv_seed.as_mut_ptr(), &mut priv_len) != 1
            || priv_len != 32
        {
            cleanse(&mut priv_seed);
            return Err("EVP_PKEY_get_raw_private_key failed".to_string());
        }
        if EVP_PKEY_get_raw_public_key(pkey.0, pub_key.as_mut_ptr(), &mut pub_len) != 1
            || pub_len != 32
        {
            cleanse(&mut priv_seed);
            return Err("EVP_PKEY_get_raw_public_key failed".to_string());
        }
    }
    Ok((priv_seed, pub_key))
}

/// Derive the 32-byte Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> Result<[u8; 32], String> {
    let pkey = PkeyGuard(unsafe {
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, ptr::null_mut(), seed.as_ptr(), 32)
    });
    if pkey.0.is_null() {
        return Err("EVP_PKEY_new_raw_private_key(ED25519) failed".to_string());
    }
    let mut pub_key = [0u8; 32];
    let mut pub_len = pub_key.len();
    unsafe {
        if EVP_PKEY_get_raw_public_key(pkey.0, pub_key.as_mut_ptr(), &mut pub_len) != 1
            || pub_len != 32
        {
            return Err("EVP_PKEY_get_raw_public_key failed".to_string());
        }
    }
    Ok(pub_key)
}

/// Sign `message` using RFC 8032 Ed25519 (`seed` is the 32-byte private seed).
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], String> {
    let pkey = PkeyGuard(unsafe {
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, ptr::null_mut(), seed.as_ptr(), 32)
    });
    if pkey.0.is_null() {
        return Err("invalid Ed25519 private seed".to_string());
    }
    let md_ctx = MdCtxGuard(unsafe { EVP_MD_CTX_new() });
    if md_ctx.0.is_null() {
        return Err("EVP_MD_CTX_new failed".to_string());
    }
    let mut sig = [0u8; 64];
    let mut sig_len = sig.len();
    let msg_ptr = if message.is_empty() {
        [0u8; 1].as_ptr()
    } else {
        message.as_ptr()
    };
    unsafe {
        if EVP_DigestSignInit(
            md_ctx.0,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            pkey.0,
        ) != 1
        {
            return Err("EVP_DigestSignInit(ED25519) failed".to_string());
        }
        if EVP_DigestSign(
            md_ctx.0,
            sig.as_mut_ptr(),
            &mut sig_len,
            msg_ptr,
            message.len(),
        ) != 1
            || sig_len != 64
        {
            return Err("EVP_DigestSign(ED25519) failed".to_string());
        }
    }
    Ok(sig)
}

/// Verify an RFC 8032 Ed25519 signature fail-closed.
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> Result<(), String> {
    let pkey = PkeyGuard(unsafe {
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, ptr::null_mut(), public_key.as_ptr(), 32)
    });
    if pkey.0.is_null() {
        return Err("invalid Ed25519 public key".to_string());
    }
    let md_ctx = MdCtxGuard(unsafe { EVP_MD_CTX_new() });
    if md_ctx.0.is_null() {
        return Err("EVP_MD_CTX_new failed".to_string());
    }
    let msg_ptr = if message.is_empty() {
        [0u8; 1].as_ptr()
    } else {
        message.as_ptr()
    };
    let ok = unsafe {
        if EVP_DigestVerifyInit(
            md_ctx.0,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            pkey.0,
        ) != 1
        {
            return Err("EVP_DigestVerifyInit(ED25519) failed".to_string());
        }
        EVP_DigestVerify(md_ctx.0, sig.as_ptr(), sig.len(), msg_ptr, message.len())
    };
    if ok != 1 {
        return Err("Ed25519 signature verification failed".to_string());
    }
    Ok(())
}
