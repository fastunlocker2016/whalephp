use crate::format::{
    base64_decode, base64_encode, hex_decode, hex_encode, host_matches_policy, json_escape_str,
};
use crate::openssl_ffi::{
    aes_256_gcm_decrypt, aes_256_gcm_encrypt, cleanse, constant_time_eq, ed25519_sign,
    ed25519_verify, hkdf_sha256, hmac_sha256, random_bytes, sha256,
};

pub const RUNTIME_LICENSE_DOMAIN: &[u8] = b"whalephp-runtime-license-v1\n";
pub const SIGNED_CRL_DOMAIN: &[u8] = b"whalephp-crl-v1\n";
pub const WATERMARK_DOMAIN: &[u8] = b"whalephp-watermark-v1|";
pub const CLOCK_SKEW_GRACE_SECS: i64 = 300;
pub const MAX_LICENSE_JSON_BYTES: usize = 256 * 1024;
pub const MAX_CRL_JSON_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLicensePayload {
    pub allowed_domains: Vec<String>,
    pub allowed_server_ips: Vec<String>,
    pub customer_hash: String,
    pub expires_at_unix: i64,
    pub features: Vec<String>,
    pub issued_at_unix: i64,
    pub key_id: String,
    pub lease_refresh_after_unix: i64,
    pub license_id: String,
    pub machine_fingerprint_sha256: String,
    pub max_php_id: u32,
    pub min_php_id: u32,
    pub not_before_unix: i64,
    pub plan_code: String,
    pub product_id: String,
    pub wrapped_master_key_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRuntimeLicense {
    pub payload: RuntimeLicensePayload,
    pub signature_b64: String,
}

#[derive(Debug, Clone)]
pub struct RuntimeLicenseContext<'a> {
    pub php_version_id: u32,
    pub now_unix: i64,
    pub runtime_host: &'a str,
    pub server_ip: &'a str,
    pub machine_fingerprint_sha256: &'a str,
    pub expected_product_id: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationListPayload {
    pub crl_version: u32,
    pub issued_at_unix: i64,
    pub key_id: String,
    pub revoked_key_ids: Vec<String>,
    pub revoked_license_ids: Vec<String>,
    pub valid_until_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRevocationList {
    pub payload: RevocationListPayload,
    pub signature_b64: String,
}

fn normalize_sorted_strings(items: &[String], lowercase: bool) -> Vec<String> {
    let mut out: Vec<String> = items
        .iter()
        .map(|s| {
            let t = s.trim();
            if lowercase {
                t.to_ascii_lowercase()
            } else {
                t.to_string()
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape_str(item));
        out.push('"');
    }
    out.push(']');
}

impl RuntimeLicensePayload {
    pub fn normalized(&self) -> Self {
        Self {
            allowed_domains: normalize_sorted_strings(&self.allowed_domains, true),
            allowed_server_ips: normalize_sorted_strings(&self.allowed_server_ips, true),
            customer_hash: self.customer_hash.trim().to_string(),
            expires_at_unix: self.expires_at_unix,
            features: normalize_sorted_strings(&self.features, false),
            issued_at_unix: self.issued_at_unix,
            key_id: self.key_id.trim().to_string(),
            lease_refresh_after_unix: self.lease_refresh_after_unix,
            license_id: self.license_id.trim().to_string(),
            machine_fingerprint_sha256: self.machine_fingerprint_sha256.trim().to_ascii_lowercase(),
            max_php_id: self.max_php_id,
            min_php_id: self.min_php_id,
            not_before_unix: self.not_before_unix,
            plan_code: self.plan_code.trim().to_string(),
            product_id: self.product_id.trim().to_string(),
            wrapped_master_key_b64: self.wrapped_master_key_b64.trim().to_string(),
        }
    }

    /// Canonical compact JSON with keys in strict alphabetical order so Go `encoding/json`
    /// and Rust produce byte-for-byte identical Ed25519 signing payloads.
    pub fn canonical_json(&self) -> Result<String, String> {
        let n = self.normalized();
        if n.license_id.is_empty()
            || n.key_id.is_empty()
            || n.product_id.is_empty()
            || n.plan_code.is_empty()
        {
            return Err(
                "runtime license requires license_id, key_id, product_id, and plan_code"
                    .to_string(),
            );
        }
        let mut s = String::with_capacity(512);
        s.push_str("{\"allowed_domains\":");
        push_json_str_array(&mut s, &n.allowed_domains);
        s.push_str(",\"allowed_server_ips\":");
        push_json_str_array(&mut s, &n.allowed_server_ips);
        s.push_str(",\"customer_hash\":\"");
        s.push_str(&json_escape_str(&n.customer_hash));
        s.push_str("\",\"expires_at_unix\":");
        s.push_str(&n.expires_at_unix.to_string());
        s.push_str(",\"features\":");
        push_json_str_array(&mut s, &n.features);
        s.push_str(",\"issued_at_unix\":");
        s.push_str(&n.issued_at_unix.to_string());
        s.push_str(",\"key_id\":\"");
        s.push_str(&json_escape_str(&n.key_id));
        s.push_str("\",\"lease_refresh_after_unix\":");
        s.push_str(&n.lease_refresh_after_unix.to_string());
        s.push_str(",\"license_id\":\"");
        s.push_str(&json_escape_str(&n.license_id));
        s.push_str("\",\"machine_fingerprint_sha256\":\"");
        s.push_str(&json_escape_str(&n.machine_fingerprint_sha256));
        s.push_str("\",\"max_php_id\":");
        s.push_str(&n.max_php_id.to_string());
        s.push_str(",\"min_php_id\":");
        s.push_str(&n.min_php_id.to_string());
        s.push_str(",\"not_before_unix\":");
        s.push_str(&n.not_before_unix.to_string());
        s.push_str(",\"plan_code\":\"");
        s.push_str(&json_escape_str(&n.plan_code));
        s.push_str("\",\"product_id\":\"");
        s.push_str(&json_escape_str(&n.product_id));
        s.push_str("\",\"wrapped_master_key_b64\":\"");
        s.push_str(&json_escape_str(&n.wrapped_master_key_b64));
        s.push_str("\"}");
        Ok(s)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let json = self.canonical_json()?;
        let mut out = Vec::with_capacity(RUNTIME_LICENSE_DOMAIN.len() + json.len());
        out.extend_from_slice(RUNTIME_LICENSE_DOMAIN);
        out.extend_from_slice(json.as_bytes());
        Ok(out)
    }
}

impl SignedRuntimeLicense {
    pub fn to_json(&self) -> Result<String, String> {
        let payload_json = self.payload.canonical_json()?;
        Ok(format!(
            "{{\"payload\":{},\"signature_b64\":\"{}\"}}\n",
            payload_json,
            json_escape_str(self.signature_b64.trim())
        ))
    }
}

impl RevocationListPayload {
    pub fn normalized(&self) -> Self {
        Self {
            crl_version: if self.crl_version == 0 {
                1
            } else {
                self.crl_version
            },
            issued_at_unix: self.issued_at_unix,
            key_id: self.key_id.trim().to_string(),
            revoked_key_ids: normalize_sorted_strings(&self.revoked_key_ids, false),
            revoked_license_ids: normalize_sorted_strings(&self.revoked_license_ids, false),
            valid_until_unix: self.valid_until_unix,
        }
    }

    pub fn canonical_json(&self) -> Result<String, String> {
        let n = self.normalized();
        if n.crl_version != 1 {
            return Err(format!("unsupported CRL version {}", n.crl_version));
        }
        if n.key_id.is_empty() {
            return Err("signed CRL requires key_id".to_string());
        }
        let mut s = String::with_capacity(256);
        s.push_str("{\"crl_version\":");
        s.push_str(&n.crl_version.to_string());
        s.push_str(",\"issued_at_unix\":");
        s.push_str(&n.issued_at_unix.to_string());
        s.push_str(",\"key_id\":\"");
        s.push_str(&json_escape_str(&n.key_id));
        s.push_str("\",\"revoked_key_ids\":");
        push_json_str_array(&mut s, &n.revoked_key_ids);
        s.push_str(",\"revoked_license_ids\":");
        push_json_str_array(&mut s, &n.revoked_license_ids);
        s.push_str(",\"valid_until_unix\":");
        s.push_str(&n.valid_until_unix.to_string());
        s.push('}');
        Ok(s)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let json = self.canonical_json()?;
        let mut out = Vec::with_capacity(SIGNED_CRL_DOMAIN.len() + json.len());
        out.extend_from_slice(SIGNED_CRL_DOMAIN);
        out.extend_from_slice(json.as_bytes());
        Ok(out)
    }

    pub fn is_key_revoked(&self, key_id: &str) -> bool {
        let target = key_id.trim();
        !target.is_empty() && self.revoked_key_ids.iter().any(|k| k == target)
    }

    pub fn is_license_revoked(&self, license_id: &str) -> bool {
        let target = license_id.trim();
        !target.is_empty() && self.revoked_license_ids.iter().any(|l| l == target)
    }
}

impl SignedRevocationList {
    pub fn to_json(&self) -> Result<String, String> {
        let payload_json = self.payload.canonical_json()?;
        Ok(format!(
            "{{\"payload\":{},\"signature_b64\":\"{}\"}}\n",
            payload_json,
            json_escape_str(self.signature_b64.trim())
        ))
    }
}

pub fn sign_runtime_license(
    payload: &RuntimeLicensePayload,
    ed25519_seed: &[u8; 32],
) -> Result<SignedRuntimeLicense, String> {
    let norm = payload.normalized();
    let msg = norm.signing_bytes()?;
    let sig = ed25519_sign(ed25519_seed, &msg)?;
    Ok(SignedRuntimeLicense {
        payload: norm,
        signature_b64: base64_encode(&sig, false),
    })
}

pub fn sign_crl(
    payload: &RevocationListPayload,
    ed25519_seed: &[u8; 32],
) -> Result<SignedRevocationList, String> {
    let norm = payload.normalized();
    let msg = norm.signing_bytes()?;
    let sig = ed25519_sign(ed25519_seed, &msg)?;
    Ok(SignedRevocationList {
        payload: norm,
        signature_b64: base64_encode(&sig, false),
    })
}

/// Optional AES-256-GCM wrapping of a 32-byte tenant master key bound to (license_id, product_id).
pub fn wrap_master_key(
    wrap_key: &[u8; 32],
    master_key: &[u8; 32],
    license_id: &str,
    product_id: &str,
) -> Result<String, String> {
    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce)?;
    let info = format!(
        "WHALEPHP-WRAP-V1|{}|{}",
        license_id.trim(),
        product_id.trim()
    );
    let mut kek = [0u8; 32];
    let okm = hkdf_sha256(wrap_key, &nonce, info.as_bytes(), 32)?;
    kek.copy_from_slice(okm.as_slice());
    let enc = aes_256_gcm_encrypt(&kek, &nonce, info.as_bytes(), master_key);
    cleanse(&mut kek);
    let (ct, tag) = enc?;
    let mut blob = Vec::with_capacity(12 + ct.len() + 16);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    blob.extend_from_slice(&tag);
    Ok(base64_encode(&blob, false))
}

pub fn unwrap_master_key(
    wrap_key: &[u8; 32],
    wrapped_b64: &str,
    license_id: &str,
    product_id: &str,
) -> Result<[u8; 32], String> {
    let blob = base64_decode(wrapped_b64.trim().as_bytes())?;
    if blob.len() != 12 + 32 + 16 {
        return Err("invalid wrapped_master_key_b64 length".to_string());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[..12]);
    let ct = &blob[12..44];
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&blob[44..60]);
    let info = format!(
        "WHALEPHP-WRAP-V1|{}|{}",
        license_id.trim(),
        product_id.trim()
    );
    let mut kek = [0u8; 32];
    let okm = hkdf_sha256(wrap_key, &nonce, info.as_bytes(), 32)?;
    kek.copy_from_slice(okm.as_slice());
    let dec = aes_256_gcm_decrypt(&kek, &nonce, info.as_bytes(), ct, &tag);
    cleanse(&mut kek);
    let plain = dec?;
    if plain.as_slice().len() != 32 {
        return Err("unwrapped master key has invalid length".to_string());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(plain.as_slice());
    Ok(out)
}

pub fn verify_crl(
    raw_json: &[u8],
    public_key: &[u8; 32],
    now_unix: i64,
) -> Result<RevocationListPayload, String> {
    if raw_json.is_empty() || raw_json.len() > MAX_CRL_JSON_BYTES {
        return Err("signed CRL file is empty or exceeds size limit".to_string());
    }
    let text =
        std::str::from_utf8(raw_json).map_err(|_| "signed CRL is not valid UTF-8".to_string())?;
    let parsed = parse_signed_crl_json(text)?;
    let sig_vec = base64_decode(parsed.signature_b64.trim().as_bytes())?;
    if sig_vec.len() != 64 {
        return Err("signed CRL has invalid Ed25519 signature length".to_string());
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    let msg = parsed.payload.signing_bytes()?;
    ed25519_verify(public_key, &msg, &sig)
        .map_err(|_| "signed CRL Ed25519 signature verification failed".to_string())?;
    if parsed.payload.valid_until_unix > 0 && now_unix > parsed.payload.valid_until_unix {
        return Err(format!(
            "signed CRL expired at unix {} (current {})",
            parsed.payload.valid_until_unix, now_unix
        ));
    }
    Ok(parsed.payload.normalized())
}

pub fn verify_runtime_license(
    raw_json: &[u8],
    public_key: &[u8; 32],
    crl: Option<&RevocationListPayload>,
    ctx: &RuntimeLicenseContext<'_>,
) -> Result<RuntimeLicensePayload, String> {
    if raw_json.is_empty() || raw_json.len() > MAX_LICENSE_JSON_BYTES {
        return Err("runtime license file is empty or exceeds size limit".to_string());
    }
    let text = std::str::from_utf8(raw_json)
        .map_err(|_| "runtime license is not valid UTF-8".to_string())?;
    let parsed = parse_signed_runtime_license_json(text)?;

    // 1. Verify Ed25519 signature BEFORE trusting any claim
    let sig_vec = base64_decode(parsed.signature_b64.trim().as_bytes())?;
    if sig_vec.len() != 64 {
        return Err("runtime license has invalid Ed25519 signature length".to_string());
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    let msg = parsed.payload.signing_bytes()?;
    ed25519_verify(public_key, &msg, &sig)
        .map_err(|_| "runtime license Ed25519 signature verification failed".to_string())?;

    let lic = parsed.payload.normalized();

    // 2. Check signed CRL revocation (both key_id and license_id)
    if let Some(rev) = crl {
        if rev.is_key_revoked(&lic.key_id) {
            return Err(format!(
                "runtime license key_id '{}' is revoked by signed CRL",
                lic.key_id
            ));
        }
        if rev.is_license_revoked(&lic.license_id) {
            return Err(format!(
                "runtime license '{}' is revoked by signed CRL",
                lic.license_id
            ));
        }
    }

    // 3. Enforce product binding
    if !ctx.expected_product_id.trim().is_empty()
        && lic.product_id != ctx.expected_product_id.trim()
    {
        return Err(format!(
            "runtime license product {:?} does not match protected artifact {:?}",
            lic.product_id, ctx.expected_product_id
        ));
    }

    // 4. Enforce validity window (not_before with small skew grace, strict expiry)
    if lic.not_before_unix > 0 && ctx.now_unix + CLOCK_SKEW_GRACE_SECS < lic.not_before_unix {
        return Err(format!(
            "runtime license not valid before unix {} (current {})",
            lic.not_before_unix, ctx.now_unix
        ));
    }
    if lic.expires_at_unix > 0 && ctx.now_unix > lic.expires_at_unix {
        return Err(format!(
            "runtime license '{}' expired at unix {} (current {})",
            lic.license_id, lic.expires_at_unix, ctx.now_unix
        ));
    }

    // 5. Enforce PHP version bounds
    if ctx.php_version_id > 0 {
        if lic.min_php_id > 0 && ctx.php_version_id < lic.min_php_id {
            return Err(format!(
                "runtime license requires PHP >= {} (running {})",
                lic.min_php_id, ctx.php_version_id
            ));
        }
        if lic.max_php_id > 0 && ctx.php_version_id > lic.max_php_id {
            return Err(format!(
                "runtime license allows PHP <= {} (running {})",
                lic.max_php_id, ctx.php_version_id
            ));
        }
    }

    // 6. Enforce domain lock
    if !lic.allowed_domains.is_empty() {
        let csv = lic.allowed_domains.join(",");
        if !host_matches_policy(&csv, ctx.runtime_host) {
            return Err(format!(
                "runtime license domain mismatch: host {:?} not in {:?}",
                ctx.runtime_host, csv
            ));
        }
    }

    // 7. Enforce server IP binding (when specified in license)
    if !lic.allowed_server_ips.is_empty() {
        let actual_ip = ctx.server_ip.trim().to_ascii_lowercase();
        if actual_ip.is_empty() || !lic.allowed_server_ips.iter().any(|ip| ip == &actual_ip) {
            return Err(format!(
                "runtime license server IP mismatch: {:?} not authorized",
                actual_ip
            ));
        }
    }

    // 8. Enforce hardware/machine fingerprint binding (constant-time when specified)
    if !lic.machine_fingerprint_sha256.is_empty() {
        let expected = hex_decode(&lic.machine_fingerprint_sha256)
            .map_err(|_| "runtime license has malformed machine_fingerprint_sha256".to_string())?;
        let actual = hex_decode(ctx.machine_fingerprint_sha256.trim())
            .map_err(|_| "runtime server machine fingerprint missing or malformed".to_string())?;
        if expected.len() != 32 || actual.len() != 32 || !constant_time_eq(&expected, &actual) {
            return Err("runtime license machine fingerprint mismatch".to_string());
        }
    }

    Ok(lic)
}

/// HMAC-authenticated monotonic high-water timestamp check to detect OS clock rollback.
/// Returns `Ok(Some(new_file_bytes))` when watermark advances, `Ok(None)` when unchanged,
/// or `Err(...)` fail-closed on tampering or clock rollback (> CLOCK_SKEW_GRACE_SECS backwards).
pub fn verify_and_advance_watermark(
    existing: Option<&[u8]>,
    public_key: &[u8; 32],
    machine_fp: &str,
    now_unix: i64,
) -> Result<Option<Vec<u8>>, String> {
    if now_unix <= 0 {
        return Err("invalid system clock timestamp".to_string());
    }
    let info = format!("WHALEPHP-WM-KEY-V1|{}", machine_fp.trim());
    let wm_key = hkdf_sha256(public_key, b"whalephp-wm-salt", info.as_bytes(), 32)?;

    let mut prev_unix: i64 = 0;
    if let Some(raw) = existing {
        if !raw.is_empty() {
            let text = std::str::from_utf8(raw)
                .map_err(|_| "watermark file is corrupted (non-UTF8)".to_string())?;
            let mut found_ts: Option<i64> = None;
            let mut found_mac: Option<String> = None;
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(v) = t.strip_prefix("watermark_unix=") {
                    found_ts = Some(
                        v.trim()
                            .parse::<i64>()
                            .map_err(|_| "malformed watermark_unix".to_string())?,
                    );
                } else if let Some(v) = t.strip_prefix("mac=") {
                    found_mac = Some(v.trim().to_ascii_lowercase());
                }
            }
            let ts = found_ts.ok_or("watermark file missing watermark_unix")?;
            let mac_hex = found_mac.ok_or("watermark file missing mac")?;
            let mac_bytes = hex_decode(&mac_hex).map_err(|_| "malformed watermark mac")?;
            if mac_bytes.len() != 32 {
                return Err("malformed watermark mac length".to_string());
            }
            let mut msg = Vec::with_capacity(WATERMARK_DOMAIN.len() + 32);
            msg.extend_from_slice(WATERMARK_DOMAIN);
            msg.extend_from_slice(ts.to_string().as_bytes());
            let expected_mac = hmac_sha256(wm_key.as_slice(), &msg)?;
            if !constant_time_eq(&expected_mac, &mac_bytes) {
                return Err("watermark file HMAC verification failed (tampered)".to_string());
            }
            if now_unix + CLOCK_SKEW_GRACE_SECS < ts {
                return Err(format!(
                    "system clock rollback detected: current unix {} is behind monotonic watermark {}",
                    now_unix, ts
                ));
            }
            prev_unix = ts;
        }
    }

    if now_unix > prev_unix {
        let mut msg = Vec::with_capacity(WATERMARK_DOMAIN.len() + 32);
        msg.extend_from_slice(WATERMARK_DOMAIN);
        msg.extend_from_slice(now_unix.to_string().as_bytes());
        let new_mac = hmac_sha256(wm_key.as_slice(), &msg)?;
        let content = format!(
            "watermark_unix={}\nmac={}\n",
            now_unix,
            hex_encode(&new_mac)
        );
        Ok(Some(content.into_bytes()))
    } else {
        Ok(None)
    }
}

/// Vetted OpenSSL 3 SHA-256 CTR keystream mask/unmask for `WPHPBC04` string-literal vault.
/// Uses HKDF-SHA256 + SHA-256 counter blocks (zero custom cipher primitives).
pub fn string_vault_xor(
    nonce16: &[u8; 16],
    php_api: u32,
    entry_index: u32,
    data: &mut [u8],
) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let mut info = [0u8; 24];
    info[..16].copy_from_slice(b"WHALEPHP-STRV04|");
    info[16..20].copy_from_slice(&php_api.to_le_bytes());
    info[20..24].copy_from_slice(&entry_index.to_le_bytes());

    let key = hkdf_sha256(nonce16, b"WPHPBC04-VAULT", &info, 32)?;
    let mut counter: u32 = 0;
    let mut offset: usize = 0;
    while offset < data.len() {
        let mut blk_in = [0u8; 36];
        blk_in[..32].copy_from_slice(key.as_slice());
        blk_in[32..36].copy_from_slice(&counter.to_le_bytes());
        let pad = sha256(&blk_in)?;
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            data[offset + i] ^= pad[i];
        }
        offset += take;
        counter = counter
            .checked_add(1)
            .ok_or("string vault counter overflow")?;
    }
    Ok(())
}

// ============================================================================
// Minimal Zero-Crate Strict Recursive-Descent JSON Parser
// ============================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Str(String),
    Int(i64),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
    Bool,
    Null,
}

impl JsonVal {
    fn as_obj(&self) -> Result<&[(String, JsonVal)], String> {
        match self {
            JsonVal::Obj(entries) => Ok(entries),
            _ => Err("expected JSON object".to_string()),
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        let entries = self.as_obj().ok()?;
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn get_str(&self, key: &str) -> Result<String, String> {
        match self.get(key) {
            Some(JsonVal::Str(s)) => Ok(s.clone()),
            Some(JsonVal::Null) | None => Ok(String::new()),
            _ => Err(format!("JSON field '{}' must be a string", key)),
        }
    }

    fn get_i64(&self, key: &str) -> Result<i64, String> {
        match self.get(key) {
            Some(JsonVal::Int(v)) => Ok(*v),
            Some(JsonVal::Null) | None => Ok(0),
            _ => Err(format!("JSON field '{}' must be an integer", key)),
        }
    }

    fn get_u32(&self, key: &str) -> Result<u32, String> {
        let v = self.get_i64(key)?;
        u32::try_from(v).map_err(|_| format!("JSON field '{}' out of u32 range", key))
    }

    fn get_str_vec(&self, key: &str) -> Result<Vec<String>, String> {
        match self.get(key) {
            Some(JsonVal::Arr(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    match item {
                        JsonVal::Str(s) => out.push(s.clone()),
                        _ => return Err(format!("JSON array '{}' must contain only strings", key)),
                    }
                }
                Ok(out)
            }
            Some(JsonVal::Null) | None => Ok(Vec::new()),
            _ => Err(format!("JSON field '{}' must be an array of strings", key)),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        if self.depth > 16 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON".to_string());
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonVal::Str),
            b'-' | b'0'..=b'9' => self.parse_int().map(JsonVal::Int),
            b't' => self.expect_lit(b"true", JsonVal::Bool),
            b'f' => self.expect_lit(b"false", JsonVal::Bool),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            _ => Err("unexpected JSON token".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.pos + lit.len() <= self.bytes.len()
            && &self.bytes[self.pos..self.pos + lit.len()] == lit
        {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                return Err("expected JSON object key string".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("expected ':' after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON object".to_string());
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(entries));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            if items.len() >= 10_000 {
                return Err("JSON array exceeds element limit".to_string());
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON array".to_string());
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated JSON string escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid \\u escape")?;
                        let cp =
                            u32::from_str_radix(hex, 16).map_err(|_| "invalid \\u hex digits")?;
                        let ch = char::from_u32(cp).ok_or("invalid unicode scalar")?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err("unsupported JSON escape sequence".to_string()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            } else {
                // Consume valid UTF-8 sequence starting at self.pos
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 inside JSON string")?;
                let ch = rest.chars().next().ok_or("unexpected EOF in string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_int(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err("invalid JSON integer".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 integer")?;
        s.parse::<i64>()
            .map_err(|_| "JSON integer overflow".to_string())
    }
}

fn parse_root_object(input: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing tokens after JSON document".to_string());
    }
    let _ = val.as_obj()?;
    Ok(val)
}

pub fn parse_signed_runtime_license_json(input: &str) -> Result<SignedRuntimeLicense, String> {
    let root = parse_root_object(input)?;
    let payload_obj = root
        .get("payload")
        .ok_or("runtime license missing 'payload' object")?;
    let _ = payload_obj.as_obj()?;
    let sig_b64 = match root
        .get("signature_b64")
        .or_else(|| root.get("signature_base64"))
    {
        Some(JsonVal::Str(s)) if !s.trim().is_empty() => s.trim().to_string(),
        _ => return Err("runtime license missing 'signature_b64'".to_string()),
    };

    let payload = RuntimeLicensePayload {
        allowed_domains: payload_obj.get_str_vec("allowed_domains")?,
        allowed_server_ips: payload_obj.get_str_vec("allowed_server_ips")?,
        customer_hash: payload_obj.get_str("customer_hash")?,
        expires_at_unix: payload_obj.get_i64("expires_at_unix")?,
        features: payload_obj.get_str_vec("features")?,
        issued_at_unix: payload_obj.get_i64("issued_at_unix")?,
        key_id: payload_obj.get_str("key_id")?,
        lease_refresh_after_unix: payload_obj.get_i64("lease_refresh_after_unix")?,
        license_id: payload_obj.get_str("license_id")?,
        machine_fingerprint_sha256: payload_obj.get_str("machine_fingerprint_sha256")?,
        max_php_id: payload_obj.get_u32("max_php_id")?,
        min_php_id: payload_obj.get_u32("min_php_id")?,
        not_before_unix: payload_obj.get_i64("not_before_unix")?,
        plan_code: payload_obj.get_str("plan_code")?,
        product_id: payload_obj.get_str("product_id")?,
        wrapped_master_key_b64: payload_obj.get_str("wrapped_master_key_b64")?,
    };

    Ok(SignedRuntimeLicense {
        payload,
        signature_b64: sig_b64,
    })
}

pub fn parse_signed_crl_json(input: &str) -> Result<SignedRevocationList, String> {
    let root = parse_root_object(input)?;
    let payload_obj = root
        .get("payload")
        .ok_or("signed CRL missing 'payload' object")?;
    let _ = payload_obj.as_obj()?;
    let sig_b64 = match root
        .get("signature_b64")
        .or_else(|| root.get("signature_base64"))
    {
        Some(JsonVal::Str(s)) if !s.trim().is_empty() => s.trim().to_string(),
        _ => return Err("signed CRL missing 'signature_b64'".to_string()),
    };

    let payload = RevocationListPayload {
        crl_version: payload_obj.get_u32("crl_version")?,
        issued_at_unix: payload_obj.get_i64("issued_at_unix")?,
        key_id: payload_obj.get_str("key_id")?,
        revoked_key_ids: payload_obj.get_str_vec("revoked_key_ids")?,
        revoked_license_ids: payload_obj.get_str_vec("revoked_license_ids")?,
        valid_until_unix: payload_obj.get_i64("valid_until_unix")?,
    };

    Ok(SignedRevocationList {
        payload,
        signature_b64: sig_b64,
    })
}
