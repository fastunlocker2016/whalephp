pub mod ffi;
pub mod format;
pub mod openssl_ffi;

#[cfg(test)]
mod tests {
    use super::ffi::{
        wallphp_native_free_buffer, wallphp_native_has_magic, wallphp_native_open_payload,
        wallphp_native_peek_key_id, WALLPHP_ERR_INVALID_ARG, WALLPHP_ERR_VERIFY_OR_DECRYPT,
        WALLPHP_OK,
    };
    use super::format::{
        hex_decode, hex_encode, host_matches_policy, inspect_frame, open_php_payload,
        path_matches_bound_rel, prepare_after_open_tag_source, seal_php_source, strip_php_comments,
        OpenContext, SealOptions, FLAG_ARMORED_B64, FLAG_BYTECODE_PAYLOAD, FLAG_COMMENTS_STRIPPED,
        FLAG_OPAQUE_PATH_HASH, FLAG_SEMANTIC_STRIPPED,
    };
    use super::openssl_ffi::{
        aes_256_gcm_decrypt, aes_256_gcm_encrypt, constant_time_eq, ed25519_keygen,
        ed25519_public_from_seed, ed25519_sign, ed25519_verify, hkdf_sha256, random_bytes, sha256,
    };
    use std::ffi::{CStr, CString};
    use std::ptr;

    #[test]
    fn test_rfc5869_hkdf_sha256_vector_1() {
        // RFC 5869 Appendix A.1 Test Case 1
        let ikm = hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex_decode("000102030405060708090a0b0c").unwrap();
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let expected_okm =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
        assert_eq!(hex_encode(okm.as_slice()), expected_okm);
    }

    #[test]
    fn test_sha256_and_constant_time_eq() {
        let digest = sha256(b"wallphp-native").unwrap();
        assert_eq!(digest.len(), 32);
        assert!(constant_time_eq(&digest, &digest));
        let mut altered = digest;
        altered[0] ^= 1;
        assert!(!constant_time_eq(&digest, &altered));
    }

    #[test]
    fn test_aes_256_gcm_roundtrip_and_tamper() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        random_bytes(&mut key).unwrap();
        random_bytes(&mut nonce).unwrap();
        let aad = b"WALLPHP-AAD-HEADER";
        let pt = b"<?php echo 'secret-value-42';";

        let (mut ct, tag) = aes_256_gcm_encrypt(&key, &nonce, aad, pt).unwrap();
        let dec = aes_256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
        assert_eq!(dec.as_slice(), pt);

        // Tamper ciphertext -> fail closed
        ct[0] ^= 0x80;
        assert!(aes_256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).is_err());

        // Tamper AAD -> fail closed
        ct[0] ^= 0x80;
        assert!(aes_256_gcm_decrypt(&key, &nonce, b"WRONG-AAD", &ct, &tag).is_err());
    }

    #[test]
    fn test_ed25519_keygen_sign_verify() {
        let (seed, pub_key) = ed25519_keygen().unwrap();
        assert_eq!(ed25519_public_from_seed(&seed).unwrap(), pub_key);

        let msg = b"WPHP01-authentic-frame";
        let mut sig = ed25519_sign(&seed, msg).unwrap();
        assert!(ed25519_verify(&pub_key, msg, &sig).is_ok());

        sig[63] ^= 0x01;
        assert!(ed25519_verify(&pub_key, msg, &sig).is_err());
    }

    fn sample_seal_opts() -> SealOptions {
        SealOptions {
            key_id: "wallphp-k1".to_string(),
            product_id: "acme-billing".to_string(),
            rel_path: "app/Services/PricingEngine.php".to_string(),
            allowed_domain: "localhost,127.0.0.1,*.acme.example".to_string(),
            min_php_version_id: 70400,
            max_php_version_id: 89999,
            issued_at_unix: 1_760_000_000,
            expires_at_unix: 1_900_000_000,
            strict_runtime: true,
            include_php_guard_stub: true,
            strip_comments: false,
            payload_is_bytecode: false,
            opaque_path_hash: false,
            semantic_stripped: false,
            armored_b64: false,
        }
    }

    #[test]
    fn test_wphp01_seal_open_policy_and_exhaustive_bitflip() {
        let (seed, pub_key) = ed25519_keygen().unwrap();
        let mut master_key = [0u8; 32];
        random_bytes(&mut master_key).unwrap();
        let src = b"<?php\ndeclare(strict_types=1);\nreturn ['status' => 'ok', 'secret' => 'WALLPHP-NATIVE-SECRET-9911'];\n";
        let opts = sample_seal_opts();

        let sealed = seal_php_source(src, &master_key, &seed, &opts).unwrap();
        // Zero plaintext leakage on disk
        assert!(
            !sealed
                .windows(b"WALLPHP-NATIVE-SECRET-9911".len())
                .any(|w| w == b"WALLPHP-NATIVE-SECRET-9911"),
            "plaintext secret leaked in sealed artifact!"
        );

        let meta = inspect_frame(&sealed, Some(&pub_key)).unwrap();
        assert_eq!(meta.product_id, "acme-billing");
        assert_eq!(meta.rel_path, "app/Services/PricingEngine.php");
        assert!(meta.has_php_guard_stub);

        let ok_ctx = OpenContext {
            php_version_id: 80306,
            now_unix: 1_770_000_000,
            runtime_host: "api.acme.example:8443",
            actual_file_path: "/var/www/html/app/Services/PricingEngine.php",
        };
        let opened = open_php_payload(&sealed, &master_key, &pub_key, &ok_ctx).unwrap();
        assert_eq!(opened.plaintext.as_slice(), src);

        // 1. Expired license -> rejected
        let expired_ctx = OpenContext {
            now_unix: 1_900_000_001,
            ..ok_ctx.clone()
        };
        assert!(open_php_payload(&sealed, &master_key, &pub_key, &expired_ctx).is_err());

        // 2. Unauthorized domain -> rejected
        let bad_host_ctx = OpenContext {
            runtime_host: "evil-acme.example",
            ..ok_ctx.clone()
        };
        assert!(open_php_payload(&sealed, &master_key, &pub_key, &bad_host_ctx).is_err());

        // 3. Relocated / swapped file path -> rejected
        let bad_path_ctx = OpenContext {
            actual_file_path: "/var/www/html/app/Services/Renamed.php",
            ..ok_ctx.clone()
        };
        assert!(open_php_payload(&sealed, &master_key, &pub_key, &bad_path_ctx).is_err());

        // 4. Unsupported PHP version -> rejected
        let old_php_ctx = OpenContext {
            php_version_id: 70300,
            ..ok_ctx.clone()
        };
        assert!(open_php_payload(&sealed, &master_key, &pub_key, &old_php_ctx).is_err());

        // 5. Wrong master key -> rejected (AES-GCM auth fail)
        let mut wrong_mk = master_key;
        wrong_mk[15] ^= 0xff;
        assert!(open_php_payload(&sealed, &wrong_mk, &pub_key, &ok_ctx).is_err());

        // 6. Exhaustive byte-by-byte bit-flip sweep across the entire WPHP01 binary frame -> 100% fail closed!
        let frame_start = sealed
            .windows(6)
            .position(|w| w == b"WPHP01")
            .expect("WPHP01 magic");
        for idx in frame_start..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[idx] ^= 0x01;
            assert!(
                open_php_payload(&tampered, &master_key, &pub_key, &ok_ctx).is_err(),
                "bit flip at frame byte {} was not rejected!",
                idx - frame_start
            );
        }
    }

    #[test]
    fn test_strip_php_comments_preserves_syntax_attributes_strings_heredoc_and_lines() {
        let src = concat!(
            "#!/usr/bin/env php\n",
            "<!-- HTML // keep #ff0000 /* keep */ -->\n",
            "<?php\n",
            "/**\n",
            " * INTERNAL_DEV_SECRET_DOCBLOCK_DO_NOT_LEAK\n",
            " * @author Internal Engineer\n",
            " */\n",
            "#[\\Attribute]\n",
            "final class Route {\n",
            "    // INTERNAL_LINE_COMMENT_DROP\n",
            "    # HASH_COMMENT_DROP\n",
            "    public function url(array $a): string {\n",
            "        $u1 = 'https://example.com/#frag /* keep */';\n",
            "        $u2 = \"https://api.example.com/{$a[\"k // keep\"]}/* keep */\";\n",
            "        $doc = <<<'TXT'\n",
            "            // heredoc comment kept\n",
            "            /* block kept */\n",
            "        TXT;\n",
            "        return/*inline*/$u1 . $u2 . $doc; // trailing ?><span>HTML // kept</span><?php echo 1;\n",
            "    }\n",
            "}\n",
        );

        let stripped_bytes = strip_php_comments(src.as_bytes());
        let stripped = std::str::from_utf8(&stripped_bytes).unwrap();

        // Developer comments and docblocks must be gone
        assert!(!stripped.contains("INTERNAL_DEV_SECRET_DOCBLOCK_DO_NOT_LEAK"));
        assert!(!stripped.contains("INTERNAL_LINE_COMMENT_DROP"));
        assert!(!stripped.contains("HASH_COMMENT_DROP"));
        assert!(!stripped.contains("/*inline*/"));

        // Safe syntax elements must be 100% preserved
        assert!(stripped.starts_with("#!/usr/bin/env php\n"));
        assert!(stripped.contains("<!-- HTML // keep #ff0000 /* keep */ -->"));
        assert!(stripped.contains("#[\\Attribute]"));
        assert!(stripped.contains("'https://example.com/#frag /* keep */'"));
        assert!(stripped.contains("\"https://api.example.com/{$a[\"k // keep\"]}/* keep */\""));
        assert!(stripped.contains("// heredoc comment kept"));
        assert!(stripped.contains("/* block kept */"));
        assert!(
            stripped.contains("return $u1 . $u2 . $doc; ?><span>HTML // kept</span><?php echo 1;")
        );

        // Exact line count preserved for stack traces & __LINE__
        assert_eq!(
            src.bytes().filter(|&b| b == b'\n').count(),
            stripped.bytes().filter(|&b| b == b'\n').count()
        );
    }

    #[test]
    fn test_seal_with_strip_comments_removes_docblocks_and_sets_flag() {
        let (seed, pub_key) = ed25519_keygen().unwrap();
        let mut master_key = [0u8; 32];
        random_bytes(&mut master_key).unwrap();
        let src = b"<?php\n/** TOP_SECRET_INTERNAL_NOTES */\n#[\\AllowDynamicProperties]\nclass Demo { // drop me\n public int $v = 7;\n}\n";
        let mut opts = sample_seal_opts();
        opts.strip_comments = true;

        let sealed = seal_php_source(src, &master_key, &seed, &opts).unwrap();
        let meta = inspect_frame(&sealed, Some(&pub_key)).unwrap();
        assert_ne!(meta.flags & FLAG_COMMENTS_STRIPPED, 0);

        let ctx = OpenContext {
            php_version_id: 80306,
            now_unix: 1_770_000_000,
            runtime_host: "localhost",
            actual_file_path: "/srv/app/app/Services/PricingEngine.php",
        };
        let opened = open_php_payload(&sealed, &master_key, &pub_key, &ctx).unwrap();
        let pt = std::str::from_utf8(opened.plaintext.as_slice()).unwrap();
        assert!(!pt.contains("TOP_SECRET_INTERNAL_NOTES"));
        assert!(!pt.contains("drop me"));
        assert!(pt.contains("#[\\AllowDynamicProperties]"));
        assert!(pt.contains("public int $v = 7;"));
    }

    #[test]
    fn test_host_and_path_matching_rules() {
        assert!(host_matches_policy("localhost,127.0.0.1", "127.0.0.1:8080"));
        assert!(host_matches_policy("*.example.com", "shop.example.com:443"));
        assert!(!host_matches_policy("*.example.com", "example.com"));
        assert!(!host_matches_policy("*.example.com", "notexample.com"));
        assert!(!host_matches_policy("example.com", ""));

        assert!(path_matches_bound_rel(
            "src/License.php",
            "/srv/app/src/License.php"
        ));
        assert!(path_matches_bound_rel(
            "src/License.php",
            r"C:\app\src\License.php"
        ));
        assert!(!path_matches_bound_rel(
            "src/License.php",
            "/srv/app/src/Other.php"
        ));
    }

    #[test]
    fn test_prepare_after_open_tag_source_for_legacy_php() {
        let strict = b"\xEF\xBB\xBF#!/usr/bin/env php\n<?php\ndeclare(strict_types=1);\necho 1;\n";
        let norm = prepare_after_open_tag_source(strict);
        assert!(norm.starts_with(b"\ndeclare(strict_types=1);"));

        let html = b"<h1><?php echo 'hi'; ?></h1>";
        let norm_html = prepare_after_open_tag_source(html);
        assert_eq!(norm_html, b"?><h1><?php echo 'hi'; ?></h1>");
    }

    #[test]
    fn test_c_ffi_roundtrip_peek_key_id_and_zeroized_free() {
        let (seed, pub_key) = ed25519_keygen().unwrap();
        let mut master_key = [0u8; 32];
        random_bytes(&mut master_key).unwrap();
        let src = b"<?php echo 'ffi-ok';";
        let mut opts = sample_seal_opts();
        opts.key_id = "prod-rot-2026-q4".to_string();
        let sealed = seal_php_source(src, &master_key, &seed, &opts).unwrap();

        let host_c = CString::new("localhost:8080").unwrap();
        let path_c = CString::new("/srv/app/app/Services/PricingEngine.php").unwrap();
        let mut out_flags: u32 = 0;
        let mut out_buf: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let mut err_buf = [0i8; 256];
        let mut kid_buf = [0i8; 128];

        unsafe {
            assert_eq!(wallphp_native_has_magic(sealed.as_ptr(), sealed.len()), 1);
            assert_eq!(
                wallphp_native_peek_key_id(
                    sealed.as_ptr(),
                    sealed.len(),
                    kid_buf.as_mut_ptr(),
                    kid_buf.len()
                ),
                WALLPHP_OK
            );
            let kid = CStr::from_ptr(kid_buf.as_ptr()).to_str().unwrap();
            assert_eq!(kid, "prod-rot-2026-q4");

            // Negative FFI tests for peek_key_id
            assert_eq!(
                wallphp_native_peek_key_id(ptr::null(), 0, kid_buf.as_mut_ptr(), kid_buf.len()),
                WALLPHP_ERR_INVALID_ARG
            );
            assert_eq!(
                wallphp_native_peek_key_id(
                    b"not-a-frame".as_ptr(),
                    11,
                    kid_buf.as_mut_ptr(),
                    kid_buf.len()
                ),
                WALLPHP_ERR_VERIFY_OR_DECRYPT
            );

            let rc = wallphp_native_open_payload(
                sealed.as_ptr(),
                sealed.len(),
                master_key.as_ptr(),
                master_key.len(),
                pub_key.as_ptr(),
                pub_key.len(),
                80306,
                1_770_000_000,
                host_c.as_ptr(),
                path_c.as_ptr(),
                0,
                &mut out_flags,
                &mut out_buf,
                &mut out_len,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            );
            assert_eq!(rc, WALLPHP_OK);
            assert!(!out_buf.is_null());
            let slice = std::slice::from_raw_parts(out_buf, out_len);
            assert_eq!(slice, src);
            wallphp_native_free_buffer(out_buf, out_len);
        }
    }

    #[test]
    fn test_wphp02_bytecode_seal_open_rejects_bad_magic_and_skips_php81_open_tag_strip() {
        let (seed, pub_key) = ed25519_keygen().unwrap();
        let mut master_key = [0u8; 32];
        random_bytes(&mut master_key).unwrap();

        let mut opts = sample_seal_opts();
        opts.payload_is_bytecode = true;
        opts.strip_comments = true; // must be ignored for binary bytecode

        // Reject invalid magic when payload_is_bytecode = true
        assert!(seal_php_source(b"<?php echo 1;", &master_key, &seed, &opts).is_err());

        // Construct valid minimal WPHPBC02 binary payload (header + synthetic AST bytes)
        let mut bc = Vec::new();
        bc.extend_from_slice(b"WPHPBC02");
        bc.extend_from_slice(&20230831u32.to_le_bytes());
        bc.extend_from_slice(&80306u32.to_le_bytes());
        bc.extend_from_slice(&0u32.to_le_bytes());
        bc.extend_from_slice(&[0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0xff]);

        let sealed = seal_php_source(&bc, &master_key, &seed, &opts).unwrap();
        let meta = inspect_frame(&sealed, Some(&pub_key)).unwrap();
        assert_ne!(meta.flags & FLAG_BYTECODE_PAYLOAD, 0);
        assert_eq!(meta.flags & FLAG_COMMENTS_STRIPPED, 0);

        // Even with strip_open_tag = 1 (PHP 8.1 mode), FFI MUST return exact unmodified binary bytecode!
        let host_c = CString::new("localhost").unwrap();
        let path_c = CString::new("/srv/app/app/Services/PricingEngine.php").unwrap();
        let mut out_flags: u32 = 0;
        let mut out_buf: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let mut err_buf = [0i8; 256];

        unsafe {
            let rc = wallphp_native_open_payload(
                sealed.as_ptr(),
                sealed.len(),
                master_key.as_ptr(),
                master_key.len(),
                pub_key.as_ptr(),
                pub_key.len(),
                80131,
                1_770_000_000,
                host_c.as_ptr(),
                path_c.as_ptr(),
                1, // strip_open_tag = 1 (PHP 8.1 path)
                &mut out_flags,
                &mut out_buf,
                &mut out_len,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            );
            assert_eq!(rc, WALLPHP_OK);
            assert_ne!(out_flags & FLAG_BYTECODE_PAYLOAD, 0);
            let slice = std::slice::from_raw_parts(out_buf, out_len);
            assert_eq!(slice, bc.as_slice());
            wallphp_native_free_buffer(out_buf, out_len);
        }
    }

    #[test]
    fn test_wphp03_armored_b64_opaque_path_and_jose_claims_tamper() {
        let (seed, pub_key) = ed25519_keygen().unwrap();
        let mut master_key = [0u8; 32];
        random_bytes(&mut master_key).unwrap();

        let mut opts = sample_seal_opts();
        opts.key_id = "tenant-acme-2026q4".to_string();
        opts.product_id = "acme-billing".to_string();
        opts.rel_path = "app/Services/SecretPricingEngine.php".to_string();
        opts.allowed_domain = "localhost,*.acme.example".to_string();
        opts.payload_is_bytecode = true;
        opts.opaque_path_hash = true;
        opts.semantic_stripped = true;
        opts.armored_b64 = true;

        // Valid WPHPBC03 binary payload
        let mut bc = Vec::new();
        bc.extend_from_slice(b"WPHPBC03");
        bc.extend_from_slice(&20230831u32.to_le_bytes());
        bc.extend_from_slice(&80306u32.to_le_bytes());
        bc.extend_from_slice(&1u32.to_le_bytes());
        bc.extend_from_slice(&[0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0xff]);

        let sealed = seal_php_source(&bc, &master_key, &seed, &opts).unwrap();
        let text = std::str::from_utf8(&sealed).expect("WPHP03 armored output must be pure UTF-8");

        // 1. Pure 7-bit printable ASCII + newlines (immune to FTP ASCII/CRLF/NUL corruption)
        assert!(
            sealed
                .iter()
                .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b)),
            "armored output contains non-ASCII or control bytes"
        );
        assert!(text.contains("if (!extension_loaded('whalephp'))"));
        assert!(text.contains("/* WHALEPHP:B64:"));
        assert!(text.contains("WHALEPHP:END */"));

        // 2. Zero disk filename leakage (opaque sha256:<hex> bound instead of plaintext path)
        assert!(!text.contains("SecretPricingEngine.php"));
        assert!(!text.contains("app/Services"));

        // 3. Inspect metadata & signature
        let meta = inspect_frame(&sealed, Some(&pub_key)).unwrap();
        assert_ne!(meta.flags & FLAG_BYTECODE_PAYLOAD, 0);
        assert_ne!(meta.flags & FLAG_OPAQUE_PATH_HASH, 0);
        assert_ne!(meta.flags & FLAG_SEMANTIC_STRIPPED, 0);
        assert_ne!(meta.flags & FLAG_ARMORED_B64, 0);
        assert!(meta.rel_path.starts_with("sha256:"));
        assert_eq!(meta.rel_path.len(), 7 + 64);

        // 4. Normal open with full Linux or Windows path matches opaque SHA-256 suffix
        let ok_ctx = OpenContext {
            php_version_id: 80306,
            now_unix: 1_770_000_000,
            runtime_host: "billing.acme.example:443",
            actual_file_path: "/var/www/html/app/Services/SecretPricingEngine.php",
        };
        let opened = open_php_payload(&sealed, &master_key, &pub_key, &ok_ctx).unwrap();
        assert_eq!(opened.plaintext.as_slice(), bc.as_slice());

        let win_ctx = OpenContext {
            actual_file_path: r"C:\inetpub\wwwroot\app\Services\SecretPricingEngine.php",
            ..ok_ctx.clone()
        };
        assert!(open_php_payload(&sealed, &master_key, &pub_key, &win_ctx).is_ok());

        // 5. Relocated filename must fail closed against opaque SHA-256 binding
        let bad_path_ctx = OpenContext {
            actual_file_path: "/var/www/html/app/Services/Renamed.php",
            ..ok_ctx.clone()
        };
        assert!(open_php_payload(&sealed, &master_key, &pub_key, &bad_path_ctx).is_err());

        // 6. Tamper 1 char in JOSE header line -> fail closed
        let armor_idx = text.find("/* WHALEPHP:B64:").unwrap() + "/* WHALEPHP:B64:".len();
        let mut tampered_jose = sealed.clone();
        tampered_jose[armor_idx + 2] = if tampered_jose[armor_idx + 2] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(open_php_payload(&tampered_jose, &master_key, &pub_key, &ok_ctx).is_err());

        // 7. Tamper 1 char in Claims line -> fail closed
        let after_jose = text[armor_idx..].find('\n').unwrap() + armor_idx + 1;
        let claims_start = after_jose
            + text[after_jose..]
                .bytes()
                .position(|b| !b.is_ascii_whitespace())
                .unwrap();
        let mut tampered_claims = sealed.clone();
        tampered_claims[claims_start + 3] = if tampered_claims[claims_start + 3] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(open_php_payload(&tampered_claims, &master_key, &pub_key, &ok_ctx).is_err());

        // 8. Tamper 1 char in Base64 payload -> fail closed
        let after_claims = text[claims_start..].find('\n').unwrap() + claims_start + 1;
        let b64_start = after_claims
            + text[after_claims..]
                .bytes()
                .position(|b| !b.is_ascii_whitespace())
                .unwrap();
        let mut tampered_b64 = sealed.clone();
        tampered_b64[b64_start + 10] = if tampered_b64[b64_start + 10] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(open_php_payload(&tampered_b64, &master_key, &pub_key, &ok_ctx).is_err());

        // 9. C FFI has_magic, peek_key_id, and open_payload with strip_open_tag=1
        let host_c = CString::new("billing.acme.example").unwrap();
        let path_c = CString::new("/var/www/html/app/Services/SecretPricingEngine.php").unwrap();
        let mut kid_buf = [0i8; 128];
        let mut out_flags: u32 = 0;
        let mut out_buf: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let mut err_buf = [0i8; 256];

        unsafe {
            assert_eq!(wallphp_native_has_magic(sealed.as_ptr(), sealed.len()), 1);
            // Fast-path peek in C Zend loader reads only the first 512..1024 bytes!
            let peek_len = sealed.len().min(512);
            assert_eq!(wallphp_native_has_magic(sealed.as_ptr(), peek_len), 1);
            assert_eq!(
                wallphp_native_peek_key_id(
                    sealed.as_ptr(),
                    sealed.len(),
                    kid_buf.as_mut_ptr(),
                    kid_buf.len()
                ),
                WALLPHP_OK
            );
            assert_eq!(
                CStr::from_ptr(kid_buf.as_ptr()).to_str().unwrap(),
                "tenant-acme-2026q4"
            );

            let rc = wallphp_native_open_payload(
                sealed.as_ptr(),
                sealed.len(),
                master_key.as_ptr(),
                master_key.len(),
                pub_key.as_ptr(),
                pub_key.len(),
                80306,
                1_770_000_000,
                host_c.as_ptr(),
                path_c.as_ptr(),
                1,
                &mut out_flags,
                &mut out_buf,
                &mut out_len,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            );
            assert_eq!(rc, WALLPHP_OK);
            assert_ne!(out_flags & FLAG_BYTECODE_PAYLOAD, 0);
            assert_ne!(out_flags & FLAG_ARMORED_B64, 0);
            assert_ne!(out_flags & FLAG_OPAQUE_PATH_HASH, 0);
            assert_ne!(out_flags & FLAG_SEMANTIC_STRIPPED, 0);
            assert_eq!(std::slice::from_raw_parts(out_buf, out_len), bc.as_slice());
            wallphp_native_free_buffer(out_buf, out_len);
        }
    }
}
