/*
 * WALLPHP First-Party Native PHP Zend Loader Extension (wallphp_loader)
 *
 * Hooks Zend's zend_compile_file() directly inside the PHP process (CLI, php -S,
 * PHP-FPM, Apache). Detects WPHP01 protected PHP files, verifies Ed25519 signatures,
 * policy expiry, domain locks, and path relocation bindings via the Rust crypto core
 * (libwallphp_crypto), compiles decrypted PHP directly in RAM via zend_compile_string(),
 * and immediately zeroizes decrypted memory before returning the zend_op_array*.
 *
 * Portable across PHP 7.4, 8.0, 8.1, 8.2, 8.3, 8.4, and 8.5+ via PHP_VERSION_ID guards.
 * See docs/11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "SAPI.h"
#include "ext/standard/info.h"
#include "Zend/zend_compile.h"
#include "Zend/zend_exceptions.h"
#include "Zend/zend_extensions.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif
#ifndef _WIN32
#include <sys/resource.h>
#endif

#include "wallphp_crypto.h"
#include "wallphp_bytecode.h"
#include "php_wallphp_loader.h"

#define WALLPHP_MAX_FILE_BYTES (16u * 1024u * 1024u + 64u * 1024u)
#define WALLPHP_PEEK_BYTES 512u

ZEND_DECLARE_MODULE_GLOBALS(wallphp_loader)

static zend_op_array *(*wallphp_orig_compile_file)(zend_file_handle *file_handle, int type) = NULL;
static zend_ast_process_t wallphp_orig_ast_process = NULL;

/*
 * Scoped zend_ast_process hook powering WPHP02/WPHPBC02 native binary bytecode:
 * 1) Capture mode (build-time via wallphp_loader_compile_bytecode): serializes CG(ast)
 *    into binary WPHPBC02 (stripping all comments/docblocks/source text) and swaps CG(ast)
 *    with an empty statement list so compiler symbol tables stay clean.
 * 2) Inject mode (runtime via wallphp_compile_file on FLAG_BYTECODE_PAYLOAD): deserializes
 *    verified WPHPBC02 directly into CG(ast_arena) so Zend compiles native opcodes with
 *    ZERO PHP source text in RAM.
 */
static void wallphp_ast_process_hook(zend_ast *ast) {
    if (WALLPHP_G(bc_capture_active)) {
        uint8_t *buf = NULL;
        size_t len = 0;

        WALLPHP_G(bc_capture_active) = 0;
        WALLPHP_G(bc_capture_err)[0] = '\0';
        if (WALLPHP_G(bc_captured_buf)) {
            efree(WALLPHP_G(bc_captured_buf));
            WALLPHP_G(bc_captured_buf) = NULL;
            WALLPHP_G(bc_captured_len) = 0;
        }

        if (wallphp_bc_serialize_ast(ast, &buf, &len, WALLPHP_G(bc_capture_err), sizeof(WALLPHP_G(bc_capture_err)))) {
            WALLPHP_G(bc_captured_buf) = buf;
            WALLPHP_G(bc_captured_len) = len;
        }

        /* Replace AST with an empty statement list so classes/functions are not registered during batch compile */
        if (ast) {
            zend_ast_destroy(ast);
        }
        CG(ast) = zend_ast_create_list_0(ZEND_AST_STMT_LIST);
        return;
    }

    if (WALLPHP_G(bc_inject_buf) != NULL) {
        const uint8_t *bc_buf = WALLPHP_G(bc_inject_buf);
        size_t bc_len = WALLPHP_G(bc_inject_len);
        zend_ast *bc_root = NULL;

        WALLPHP_G(bc_inject_buf) = NULL;
        WALLPHP_G(bc_inject_len) = 0;
        WALLPHP_G(bc_inject_ok) = 0;
        WALLPHP_G(bc_inject_err)[0] = '\0';

        bc_root = wallphp_bc_deserialize_ast(bc_buf, bc_len, WALLPHP_G(bc_inject_err), sizeof(WALLPHP_G(bc_inject_err)));
        if (bc_root != NULL) {
            if (ast) {
                zend_ast_destroy(ast);
            }
            CG(ast) = bc_root;
            WALLPHP_G(bc_inject_ok) = 1;
            if (wallphp_orig_ast_process) {
                wallphp_orig_ast_process(CG(ast));
            }
        } else {
            if (ast) {
                zend_ast_destroy(ast);
            }
            CG(ast) = zend_ast_create_list_0(ZEND_AST_STMT_LIST);
        }
        return;
    }

    if (wallphp_orig_ast_process) {
        wallphp_orig_ast_process(ast);
    }
}

static void wallphp_secure_zero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int wallphp_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int wallphp_decode_hex32(const char *hex, uint8_t out[32]) {
    size_t i;
    size_t len;
    if (!hex) return 0;
    while (*hex && isspace((unsigned char)*hex)) hex++;
    len = strlen(hex);
    while (len > 0 && isspace((unsigned char)hex[len - 1])) len--;
    if (len != 64) return 0;
    for (i = 0; i < 32; i++) {
        int hi = wallphp_hex_nibble(hex[i * 2]);
        int lo = wallphp_hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int wallphp_has_suffix(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (slen < suflen) return 0;
    return strcmp(str + slen - suflen, suffix) == 0;
}

/*
 * Load keys from a 0600 keyring file.
 * Supports zero-downtime multi-key rotation via `key.<key_id>.master` / `key.<key_id>.public`
 * as well as legacy single-key entries (`WALLPHP_NATIVE_KEY`, `WALLPHP_PUBLIC_KEY`, `master_key`, `public_key`).
 */
static void wallphp_load_keys_from_file(const char *path,
                                        const char *key_id,
                                        uint8_t master_key[32], int *has_master,
                                        uint8_t pub_key[32], int *has_pub) {
    FILE *fp;
    char line[512];
    char want_mk[192];
    char want_pk[192];
    uint8_t fb_mk[32];
    uint8_t fb_pk[32];
    int has_fb_mk = 0;
    int has_fb_pk = 0;
    int has_kid = (key_id != NULL && key_id[0] != '\0');

    if (!path || !*path) return;
    fp = fopen(path, "rb");
    if (!fp) return;

    want_mk[0] = '\0';
    want_pk[0] = '\0';
    if (has_kid) {
        snprintf(want_mk, sizeof(want_mk), "key.%s.master", key_id);
        snprintf(want_pk, sizeof(want_pk), "key.%s.public", key_id);
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq;
        char *k = line;
        char *v;
        char *kend;

        while (*k && isspace((unsigned char)*k)) k++;
        if (*k == '\0' || *k == '#' || *k == ';') continue;

        eq = strchr(k, '=');
        if (!eq) continue;
        *eq = '\0';
        v = eq + 1;

        kend = eq;
        while (kend > k && isspace((unsigned char)kend[-1])) {
            *--kend = '\0';
        }

        if (has_kid && strcmp(k, want_mk) == 0) {
            if (wallphp_decode_hex32(v, master_key)) {
                *has_master = 1;
            }
        } else if (has_kid && strcmp(k, want_pk) == 0) {
            if (wallphp_decode_hex32(v, pub_key)) {
                *has_pub = 1;
            }
        } else if (strcmp(k, "WALLPHP_NATIVE_KEY") == 0 || strcmp(k, "master_key") == 0) {
            if (!has_fb_mk && wallphp_decode_hex32(v, fb_mk)) {
                has_fb_mk = 1;
            }
        } else if (strcmp(k, "WALLPHP_PUBLIC_KEY") == 0 || strcmp(k, "public_key") == 0) {
            if (!has_fb_pk && wallphp_decode_hex32(v, fb_pk)) {
                has_fb_pk = 1;
            }
        } else if (!has_kid && strncmp(k, "key.", 4) == 0) {
            /* Info probe without a specific frame key_id: confirm at least one rotated key exists */
            if (!has_fb_mk && wallphp_has_suffix(k, ".master") && wallphp_decode_hex32(v, fb_mk)) {
                has_fb_mk = 1;
            } else if (!has_fb_pk && wallphp_has_suffix(k, ".public") && wallphp_decode_hex32(v, fb_pk)) {
                has_fb_pk = 1;
            }
        }
    }

    if (!*has_master && has_fb_mk) {
        memcpy(master_key, fb_mk, 32);
        *has_master = 1;
    }
    if (!*has_pub && has_fb_pk) {
        memcpy(pub_key, fb_pk, 32);
        *has_pub = 1;
    }

    wallphp_secure_zero(fb_mk, sizeof(fb_mk));
    wallphp_secure_zero(fb_pk, sizeof(fb_pk));
    wallphp_secure_zero(line, sizeof(line));
    fclose(fp);
}

static void wallphp_resolve_keys_for_id(const char *key_id,
                                        uint8_t master_key[32], int *has_master,
                                        uint8_t pub_key[32], int *has_pub) {
    const char *env_val;
    *has_master = 0;
    *has_pub = 0;

    /* Prefer key-ID-aware 0600 keyring file first so zero-downtime key rotation works seamlessly */
    if (WALLPHP_G(key_file) && WALLPHP_G(key_file)[0] != '\0') {
        wallphp_load_keys_from_file(WALLPHP_G(key_file), key_id, master_key, has_master, pub_key, has_pub);
    }
    if (!*has_master && WALLPHP_G(decrypt_key) && WALLPHP_G(decrypt_key)[0] != '\0') {
        if (wallphp_decode_hex32(WALLPHP_G(decrypt_key), master_key)) {
            *has_master = 1;
        }
    }
    if (!*has_pub && WALLPHP_G(public_key) && WALLPHP_G(public_key)[0] != '\0') {
        if (wallphp_decode_hex32(WALLPHP_G(public_key), pub_key)) {
            *has_pub = 1;
        }
    }
    if (!*has_master) {
        env_val = getenv("WALLPHP_NATIVE_KEY");
        if (env_val && wallphp_decode_hex32(env_val, master_key)) {
            *has_master = 1;
        }
    }
    if (!*has_pub) {
        env_val = getenv("WALLPHP_PUBLIC_KEY");
        if (env_val && wallphp_decode_hex32(env_val, pub_key)) {
            *has_pub = 1;
        }
    }
}

/* Check for active reverse-engineering/introspection extensions, phpdbg SAPI, or attached debugger */
static const char *wallphp_detect_hostile_runtime(void) {
    static const char *blocked_modules[] = {
        "xdebug",
        "vld",
        "uopz",
        "runkit7",
        "runkit",
        "spx",
        "xhprof",
        "tideways_xhprof",
        "pcov",
        "zend_test",
        NULL
    };
    int i;

    if (sapi_module.name && strcmp(sapi_module.name, "phpdbg") == 0) {
        return "phpdbg";
    }

    for (i = 0; blocked_modules[i] != NULL; i++) {
        size_t len = strlen(blocked_modules[i]);
        if (zend_hash_str_exists(&module_registry, blocked_modules[i], len)) {
            return blocked_modules[i];
        }
    }

#ifdef __linux__
    {
        FILE *fp = fopen("/proc/self/status", "r");
        if (fp) {
            char line[256];
            int tracer_pid = 0;
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strncmp(line, "TracerPid:", 10) == 0) {
                    tracer_pid = atoi(line + 10);
                    break;
                }
            }
            fclose(fp);
            if (tracer_pid > 0) {
                return "debugger(TracerPid)";
            }
        }
    }
#endif

    return NULL;
}

/* Resolve live runtime host from $_SERVER['HTTP_HOST'], $_SERVER['SERVER_NAME'], INI, or env */
static const char *wallphp_resolve_runtime_host(char *buf, size_t buf_len) {
    zval *server_zv = NULL;
    zval *host_zv = NULL;

    if (buf && buf_len > 0) {
        buf[0] = '\0';
    }

    zend_is_auto_global_str(ZEND_STRL("_SERVER"));
    server_zv = zend_hash_str_find(&EG(symbol_table), ZEND_STRL("_SERVER"));
    if (server_zv && Z_TYPE_P(server_zv) == IS_ARRAY) {
        host_zv = zend_hash_str_find(Z_ARRVAL_P(server_zv), ZEND_STRL("HTTP_HOST"));
        if (!host_zv || Z_TYPE_P(host_zv) != IS_STRING || Z_STRLEN_P(host_zv) == 0) {
            host_zv = zend_hash_str_find(Z_ARRVAL_P(server_zv), ZEND_STRL("SERVER_NAME"));
        }
        if (host_zv && Z_TYPE_P(host_zv) == IS_STRING && Z_STRLEN_P(host_zv) > 0) {
            size_t n = Z_STRLEN_P(host_zv);
            if (n >= buf_len) n = buf_len - 1;
            memcpy(buf, Z_STRVAL_P(host_zv), n);
            buf[n] = '\0';
            return buf;
        }
    }

    if (WALLPHP_G(allowed_host) && WALLPHP_G(allowed_host)[0] != '\0') {
        strncpy(buf, WALLPHP_G(allowed_host), buf_len - 1);
        buf[buf_len - 1] = '\0';
        return buf;
    }

    {
        const char *env_host = getenv("WALLPHP_SERVER_HOST");
        if (env_host && env_host[0] != '\0') {
            strncpy(buf, env_host, buf_len - 1);
            buf[buf_len - 1] = '\0';
            return buf;
        }
    }

    return "";
}

static int wallphp_is_local_file_candidate(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if (strcmp(path, "-") == 0 || strcmp(path, "Standard input code") == 0) return 0;
    if (strstr(path, "://") != NULL) return 0;
    return 1;
}

static uint8_t *wallphp_read_entire_file(const char *path, size_t *out_len) {
    FILE *fp;
    long sz;
    uint8_t *buf;
    size_t nread;

    *out_len = 0;
    fp = fopen(path, "rb");
    if (!fp) return NULL;

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if (sz <= 0 || (size_t)sz > WALLPHP_MAX_FILE_BYTES) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    buf = (uint8_t *)emalloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    nread = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    if (nread != (size_t)sz) {
        efree(buf);
        return NULL;
    }
    *out_len = nread;
    return buf;
}

static zend_op_array *wallphp_compile_file(zend_file_handle *file_handle, int type) {
    const char *raw_name = NULL;
    size_t raw_len = 0;
    zend_string *resolved = NULL;
    const char *fs_path = NULL;
    FILE *peek_fp = NULL;
    uint8_t peek_buf[WALLPHP_PEEK_BYTES];
    size_t peek_len = 0;

    if (!file_handle) {
        return wallphp_orig_compile_file(file_handle, type);
    }

    if (file_handle->opened_path) {
        raw_name = ZSTR_VAL(file_handle->opened_path);
        raw_len = ZSTR_LEN(file_handle->opened_path);
    } else {
#if PHP_VERSION_ID >= 80100
        if (file_handle->filename) {
            raw_name = ZSTR_VAL(file_handle->filename);
            raw_len = ZSTR_LEN(file_handle->filename);
        }
#else
        if (file_handle->filename) {
            raw_name = file_handle->filename;
            raw_len = strlen(raw_name);
        }
#endif
    }

    if (!wallphp_is_local_file_candidate(raw_name)) {
        return wallphp_orig_compile_file(file_handle, type);
    }

    if (file_handle->opened_path) {
        fs_path = ZSTR_VAL(file_handle->opened_path);
    } else {
        resolved = php_resolve_path(raw_name, raw_len, PG(include_path));
        if (resolved) {
            fs_path = ZSTR_VAL(resolved);
        } else {
            fs_path = raw_name;
        }
    }

    /* Fast path: peek first 512 bytes for WPHP01 magic */
    peek_fp = fopen(fs_path, "rb");
    if (!peek_fp) {
        if (resolved) zend_string_release(resolved);
        return wallphp_orig_compile_file(file_handle, type);
    }
    peek_len = fread(peek_buf, 1, sizeof(peek_buf), peek_fp);
    fclose(peek_fp);

    if (peek_len == 0 || !wallphp_native_has_magic(peek_buf, peek_len)) {
        if (resolved) zend_string_release(resolved);
        return wallphp_orig_compile_file(file_handle, type);
    }

    /* Protected WPHP01 file detected — verify & decrypt fail-closed in Rust */
    {
        uint8_t *file_bytes = NULL;
        size_t file_len = 0;
        uint8_t master_key[32];
        uint8_t pub_key[32];
        int has_master = 0;
        int has_pub = 0;
        char frame_key_id[136];
        char runtime_host[256];
        char err_buf[256];
        uint32_t out_flags = 0;
        uint8_t *plain_buf = NULL;
        size_t plain_len = 0;
        int rc;
        int strip_open_tag = 0;
        const char *display_name = WALLPHP_G(hide_error_paths) ? "[protected-script]" : raw_name;
        zend_op_array *op_array = NULL;
        zend_string *opened_zstr = NULL;

#if PHP_VERSION_ID < 80200
        strip_open_tag = 1;
#endif

        err_buf[0] = '\0';
        frame_key_id[0] = '\0';
        file_bytes = wallphp_read_entire_file(fs_path, &file_len);
        if (!file_bytes) {
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WALLPHP Native Loader: unable to read protected file '%s'", display_name);
            return NULL;
        }

        /* Peek frame key_id so multi-key wallphp.key_file supports zero-downtime key rotation */
        (void)wallphp_native_peek_key_id(file_bytes, file_len, frame_key_id, sizeof(frame_key_id));
        wallphp_resolve_keys_for_id(frame_key_id, master_key, &has_master, pub_key, &has_pub);
        if (!has_master || !has_pub) {
            wallphp_secure_zero(master_key, sizeof(master_key));
            wallphp_secure_zero(pub_key, sizeof(pub_key));
            efree(file_bytes);
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WALLPHP Native Loader: missing runtime keys for key_id '%s' (configure wallphp.key_file, wallphp.decrypt_key/wallphp.public_key, or WALLPHP_NATIVE_KEY/WALLPHP_PUBLIC_KEY)",
                frame_key_id[0] ? frame_key_id : "default");
            return NULL;
        }

        wallphp_resolve_runtime_host(runtime_host, sizeof(runtime_host));

        rc = wallphp_native_open_payload(
            file_bytes,
            file_len,
            master_key,
            sizeof(master_key),
            pub_key,
            sizeof(pub_key),
            (uint32_t)PHP_VERSION_ID,
            (int64_t)time(NULL),
            runtime_host,
            fs_path,
            strip_open_tag,
            &out_flags,
            &plain_buf,
            &plain_len,
            err_buf,
            sizeof(err_buf)
        );

        /* Scrub keys immediately after decryption */
        wallphp_secure_zero(master_key, sizeof(master_key));
        wallphp_secure_zero(pub_key, sizeof(pub_key));
        efree(file_bytes);

        if (rc != WALLPHP_OK || !plain_buf) {
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WALLPHP Native Loader rejected protected file '%s': %s",
                display_name,
                err_buf[0] ? err_buf : "cryptographic verification failed");
            return NULL;
        }

        /* Enforce strict anti-introspection / anti-debugger policy if INI or artifact demands it */
        if (WALLPHP_G(strict_runtime) || (out_flags & WALLPHP_FLAG_STRICT_RUNTIME)) {
            const char *blocked = wallphp_detect_hostile_runtime();
            if (blocked != NULL) {
                wallphp_native_free_buffer(plain_buf, plain_len);
                if (resolved) zend_string_release(resolved);
                zend_error_noreturn(E_COMPILE_ERROR,
                    "WALLPHP Native Loader blocked execution under strict runtime policy (detected %s)",
                    blocked);
                return NULL;
            }
        }

        /* Register resolved file path so require_once/include_once and __FILE__/__DIR__ work natively */
        opened_zstr = file_handle->opened_path
            ? zend_string_copy(file_handle->opened_path)
            : (resolved ? zend_string_copy(resolved) : zend_string_init(fs_path, strlen(fs_path), 0));

        if (!file_handle->opened_path) {
            file_handle->opened_path = zend_string_copy(opened_zstr);
        }
        zend_hash_add_empty_element(&EG(included_files), opened_zstr);

        /*
         * Compile decrypted payload directly into Zend opcodes in RAM — ZERO eval(), ZERO temp files.
         * - WPHP02 (WALLPHP_FLAG_BYTECODE_PAYLOAD): inject precompiled WPHPBC02 binary Zend AST directly
         *   into CG(ast_arena) via zend_ast_process — ZERO PHP source text even in RAM!
         * - WPHP01 (legacy/portable source mode): compile stripped source via zend_compile_string.
         */
        if (out_flags & WALLPHP_FLAG_BYTECODE_PAYLOAD) {
            WALLPHP_G(bc_inject_buf) = plain_buf;
            WALLPHP_G(bc_inject_len) = plain_len;
            WALLPHP_G(bc_inject_ok) = 0;
            WALLPHP_G(bc_inject_err)[0] = '\0';

#if PHP_VERSION_ID >= 80200
            {
                zend_string *dummy = zend_string_init("<?php ;", 7, 0);
                op_array = zend_compile_string(dummy, ZSTR_VAL(opened_zstr), ZEND_COMPILE_POSITION_AT_SHEBANG);
                zend_string_release_ex(dummy, 0);
            }
#elif PHP_VERSION_ID >= 80000
            {
                zend_string *dummy = zend_string_init(";", 1, 0);
                op_array = zend_compile_string(dummy, ZSTR_VAL(opened_zstr));
                zend_string_release_ex(dummy, 0);
            }
#else
            {
                zval dummy_zv;
                ZVAL_STRINGL(&dummy_zv, ";", 1);
                op_array = zend_compile_string(&dummy_zv, (char *)ZSTR_VAL(opened_zstr));
                zval_ptr_dtor(&dummy_zv);
            }
#endif

            WALLPHP_G(bc_inject_buf) = NULL;
            WALLPHP_G(bc_inject_len) = 0;
            wallphp_native_free_buffer(plain_buf, plain_len);

            if (!WALLPHP_G(bc_inject_ok) || !op_array) {
                if (op_array) {
                    destroy_op_array(op_array);
                    efree(op_array);
                }
                zend_string_release(opened_zstr);
                if (resolved) zend_string_release(resolved);
                zend_error_noreturn(E_COMPILE_ERROR,
                    "WALLPHP Native Bytecode Loader rejected protected file '%s': %s",
                    display_name,
                    WALLPHP_G(bc_inject_err)[0] ? WALLPHP_G(bc_inject_err) : "bytecode deserialization failed");
                return NULL;
            }
            WALLPHP_G(bytecode_files_loaded)++;
        } else {
#if PHP_VERSION_ID >= 80200
            zend_string *src_zstr = zend_string_init((const char *)plain_buf, plain_len, 0);
            wallphp_native_free_buffer(plain_buf, plain_len);
            op_array = zend_compile_string(src_zstr, ZSTR_VAL(opened_zstr), ZEND_COMPILE_POSITION_AT_SHEBANG);
            if (!ZSTR_IS_INTERNED(src_zstr)) {
                wallphp_secure_zero(ZSTR_VAL(src_zstr), ZSTR_LEN(src_zstr));
            }
            zend_string_release_ex(src_zstr, 0);
#elif PHP_VERSION_ID >= 80000
            zend_string *src_zstr = zend_string_init((const char *)plain_buf, plain_len, 0);
            wallphp_native_free_buffer(plain_buf, plain_len);
            op_array = zend_compile_string(src_zstr, ZSTR_VAL(opened_zstr));
            if (!ZSTR_IS_INTERNED(src_zstr)) {
                wallphp_secure_zero(ZSTR_VAL(src_zstr), ZSTR_LEN(src_zstr));
            }
            zend_string_release_ex(src_zstr, 0);
#else
            zval src_zv;
            ZVAL_STRINGL(&src_zv, (const char *)plain_buf, plain_len);
            wallphp_native_free_buffer(plain_buf, plain_len);
            op_array = zend_compile_string(&src_zv, (char *)ZSTR_VAL(opened_zstr));
            if (!ZSTR_IS_INTERNED(Z_STR(src_zv))) {
                wallphp_secure_zero(Z_STRVAL(src_zv), Z_STRLEN(src_zv));
            }
            zval_ptr_dtor(&src_zv);
#endif
        }

        if (op_array && op_array->filename) {
            /* Ensure __FILE__ / __DIR__ and stack traces point to the exact real script path */
            zend_string_release(op_array->filename);
            op_array->filename = zend_string_copy(opened_zstr);
        }

        WALLPHP_G(files_loaded)++;
        zend_string_release(opened_zstr);
        if (resolved) zend_string_release(resolved);
        return op_array;
    }
}

/* INI entries */
PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("wallphp.public_key",          "",  PHP_INI_SYSTEM, OnUpdateString, public_key,         zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.decrypt_key",         "",  PHP_INI_SYSTEM, OnUpdateString, decrypt_key,        zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.key_file",            "",  PHP_INI_SYSTEM, OnUpdateString, key_file,           zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.allowed_host",        "",  PHP_INI_SYSTEM, OnUpdateString, allowed_host,       zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.strict_runtime",    "1", PHP_INI_SYSTEM, OnUpdateBool,   strict_runtime,     zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.disable_core_dumps","1", PHP_INI_SYSTEM, OnUpdateBool,   disable_core_dumps, zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.hide_error_paths",  "0", PHP_INI_SYSTEM, OnUpdateBool,   hide_error_paths,   zend_wallphp_loader_globals, wallphp_loader_globals)
PHP_INI_END()

static void php_wallphp_loader_init_globals(zend_wallphp_loader_globals *globals) {
    globals->public_key = NULL;
    globals->decrypt_key = NULL;
    globals->key_file = NULL;
    globals->allowed_host = NULL;
    globals->strict_runtime = 1;
    globals->disable_core_dumps = 1;
    globals->hide_error_paths = 0;
    globals->files_loaded = 0;
    globals->bytecode_files_loaded = 0;
    globals->bc_capture_active = 0;
    globals->bc_captured_buf = NULL;
    globals->bc_captured_len = 0;
    globals->bc_capture_err[0] = '\0';
    globals->bc_inject_buf = NULL;
    globals->bc_inject_len = 0;
    globals->bc_inject_ok = 0;
    globals->bc_inject_err[0] = '\0';
}

PHP_MINIT_FUNCTION(wallphp_loader) {
    ZEND_INIT_MODULE_GLOBALS(wallphp_loader, php_wallphp_loader_init_globals, NULL);
    REGISTER_INI_ENTRIES();

    /* Prevent process core dumps and non-root ptrace attachment from leaking decrypted RAM */
    if (WALLPHP_G(disable_core_dumps)) {
#ifdef __linux__
        (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
#ifndef _WIN32
        {
            struct rlimit core_limit;
            core_limit.rlim_cur = 0;
            core_limit.rlim_max = 0;
            (void)setrlimit(RLIMIT_CORE, &core_limit);
        }
#endif
    }

    wallphp_orig_compile_file = zend_compile_file;
    zend_compile_file = wallphp_compile_file;

    wallphp_orig_ast_process = zend_ast_process;
    zend_ast_process = wallphp_ast_process_hook;
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(wallphp_loader) {
    if (wallphp_orig_compile_file) {
        zend_compile_file = wallphp_orig_compile_file;
        wallphp_orig_compile_file = NULL;
    }
    if (zend_ast_process == wallphp_ast_process_hook) {
        zend_ast_process = wallphp_orig_ast_process;
        wallphp_orig_ast_process = NULL;
    }
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_RINIT_FUNCTION(wallphp_loader) {
    WALLPHP_G(bc_capture_active) = 0;
    WALLPHP_G(bc_captured_buf) = NULL;
    WALLPHP_G(bc_captured_len) = 0;
    WALLPHP_G(bc_capture_err)[0] = '\0';
    WALLPHP_G(bc_inject_buf) = NULL;
    WALLPHP_G(bc_inject_len) = 0;
    WALLPHP_G(bc_inject_ok) = 0;
    WALLPHP_G(bc_inject_err)[0] = '\0';
    return SUCCESS;
}

PHP_MINFO_FUNCTION(wallphp_loader) {
    php_info_print_table_start();
    php_info_print_table_header(2, "WALLPHP Native Loader", "enabled");
    php_info_print_table_row(2, "Extension Version", PHP_WALLPHP_LOADER_VERSION);
    php_info_print_table_row(2, "Rust Crypto Core", wallphp_native_version());
    php_info_print_table_row(2, "Format", "WPHP02 (WPHPBC02 Binary Bytecode) + WPHP01 (AES-256-GCM + Ed25519 + HKDF-SHA256)");
    php_info_print_table_row(2, "Zend Compile Hook", "zend_compile_file + zend_ast_process (zero source in RAM, zero eval)");
    php_info_print_table_row(2, "Key Rotation", "Multi-key keyring via wallphp.key_file (key.<id>.master/public)");
    php_info_print_table_row(2, "Core Dump Protection", WALLPHP_G(disable_core_dumps) ? "enabled (PR_SET_DUMPABLE=0, RLIMIT_CORE=0)" : "disabled");
    php_info_print_table_end();
    DISPLAY_INI_ENTRIES();
}

/* PHP Function Argument Info (mandatory in PHP 8+) */
ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_void, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_compile_bytecode, 0, 0, 1)
    ZEND_ARG_INFO(0, input)
    ZEND_ARG_INFO(0, is_file)
ZEND_END_ARG_INFO()

PHP_FUNCTION(wallphp_loader_version) {
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_STRING(PHP_WALLPHP_LOADER_VERSION);
}

PHP_FUNCTION(wallphp_loader_abi) {
    ZEND_PARSE_PARAMETERS_NONE();
    array_init(return_value);
    add_assoc_string(return_value, "extension_version", PHP_WALLPHP_LOADER_VERSION);
    add_assoc_string(return_value, "core_version", (char *)wallphp_native_version());
    add_assoc_string(return_value, "php_version", PHP_VERSION);
    add_assoc_long(return_value, "php_version_id", PHP_VERSION_ID);
    add_assoc_long(return_value, "zend_module_api_no", ZEND_MODULE_API_NO);
    add_assoc_bool(return_value, "bytecode_supported", 1);
    add_assoc_string(return_value, "bytecode_format", WALLPHP_BC_MAGIC);
#ifdef ZTS
    add_assoc_string(return_value, "thread_safety", "ZTS");
#else
    add_assoc_string(return_value, "thread_safety", "NTS");
#endif
#if ZEND_DEBUG
    add_assoc_bool(return_value, "debug_build", 1);
#else
    add_assoc_bool(return_value, "debug_build", 0);
#endif
    add_assoc_string(return_value, "sapi", (char *)(sapi_module.name ? sapi_module.name : "unknown"));
}

PHP_FUNCTION(wallphp_loader_info) {
    uint8_t mk[32], pk[32];
    int has_mk = 0, has_pk = 0;

    ZEND_PARSE_PARAMETERS_NONE();
    wallphp_resolve_keys_for_id(NULL, mk, &has_mk, pk, &has_pk);
    wallphp_secure_zero(mk, sizeof(mk));
    wallphp_secure_zero(pk, sizeof(pk));

    array_init(return_value);
    add_assoc_string(return_value, "engine", "WALLPHP Native Loader");
    add_assoc_string(return_value, "format", "WPHP02");
    add_assoc_string(return_value, "version", PHP_WALLPHP_LOADER_VERSION);
    add_assoc_string(return_value, "core", (char *)wallphp_native_version());
    add_assoc_string(return_value, "php_version", PHP_VERSION);
    add_assoc_long(return_value, "php_version_id", PHP_VERSION_ID);
    add_assoc_long(return_value, "zend_module_api_no", ZEND_MODULE_API_NO);
    add_assoc_string(return_value, "sapi", (char *)(sapi_module.name ? sapi_module.name : "unknown"));
    add_assoc_bool(return_value, "strict_runtime", WALLPHP_G(strict_runtime) ? 1 : 0);
    add_assoc_bool(return_value, "disable_core_dumps", WALLPHP_G(disable_core_dumps) ? 1 : 0);
    add_assoc_bool(return_value, "hide_error_paths", WALLPHP_G(hide_error_paths) ? 1 : 0);
    add_assoc_bool(return_value, "key_rotation_supported", 1);
    add_assoc_bool(return_value, "bytecode_supported", 1);
    add_assoc_string(return_value, "bytecode_format", WALLPHP_BC_MAGIC);
    add_assoc_bool(return_value, "has_master_key", has_mk ? 1 : 0);
    add_assoc_bool(return_value, "has_public_key", has_pk ? 1 : 0);
    add_assoc_long(return_value, "protected_files_loaded", WALLPHP_G(files_loaded));
    add_assoc_long(return_value, "bytecode_files_loaded", WALLPHP_G(bytecode_files_loaded));
    add_assoc_bool(return_value, "uses_userland_eval", 0);
}

/*
 * Compile a PHP file (default) or PHP source string into binary WPHPBC02 Zend AST-bytecode
 * with all comments, docblocks, and raw source text stripped.
 */
PHP_FUNCTION(wallphp_loader_compile_bytecode) {
    char *input = NULL;
    size_t input_len = 0;
    zend_bool is_file = 1;
    zend_op_array *op_array = NULL;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_STRING(input, input_len)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(is_file)
    ZEND_PARSE_PARAMETERS_END();

    if (input_len == 0) {
        zend_throw_exception(zend_ce_exception, "WALLPHP bytecode compiler input is empty", 0);
        RETURN_THROWS();
    }

    WALLPHP_G(bc_capture_active) = 1;
    if (WALLPHP_G(bc_captured_buf)) {
        efree(WALLPHP_G(bc_captured_buf));
        WALLPHP_G(bc_captured_buf) = NULL;
        WALLPHP_G(bc_captured_len) = 0;
    }
    WALLPHP_G(bc_capture_err)[0] = '\0';

    if (is_file) {
        zend_file_handle fh;
        if (strlen(input) != input_len) {
            WALLPHP_G(bc_capture_active) = 0;
            zend_throw_exception(zend_ce_exception, "WALLPHP bytecode compiler rejected path with NUL byte", 0);
            RETURN_THROWS();
        }
        zend_stream_init_filename(&fh, input);
        /* Invoke core Zend compile_file directly to bypass OPcache and wallphp_compile_file */
        op_array = compile_file(&fh, ZEND_INCLUDE);
        zend_destroy_file_handle(&fh);
    } else {
#if PHP_VERSION_ID >= 80200
        zend_string *src_zstr = zend_string_init(input, input_len, 0);
        op_array = zend_compile_string(src_zstr, "wallphp-bytecode-input", ZEND_COMPILE_POSITION_AT_SHEBANG);
        zend_string_release_ex(src_zstr, 0);
#elif PHP_VERSION_ID >= 80000
        zend_string *src_zstr = zend_string_init(input, input_len, 0);
        op_array = zend_compile_string(src_zstr, "wallphp-bytecode-input");
        zend_string_release_ex(src_zstr, 0);
#else
        zval src_zv;
        ZVAL_STRINGL(&src_zv, input, input_len);
        op_array = zend_compile_string(&src_zv, "wallphp-bytecode-input");
        zval_ptr_dtor(&src_zv);
#endif
    }

    WALLPHP_G(bc_capture_active) = 0;

    if (op_array) {
        destroy_op_array(op_array);
        efree(op_array);
        op_array = NULL;
    }

    if (EG(exception)) {
        if (WALLPHP_G(bc_captured_buf)) {
            efree(WALLPHP_G(bc_captured_buf));
            WALLPHP_G(bc_captured_buf) = NULL;
            WALLPHP_G(bc_captured_len) = 0;
        }
        RETURN_THROWS();
    }

    if (!WALLPHP_G(bc_captured_buf) || WALLPHP_G(bc_captured_len) < WALLPHP_BC_HEADER_LEN) {
        const char *msg = WALLPHP_G(bc_capture_err)[0]
            ? WALLPHP_G(bc_capture_err)
            : "failed to capture Zend AST for WPHPBC02 bytecode";
        if (WALLPHP_G(bc_captured_buf)) {
            efree(WALLPHP_G(bc_captured_buf));
            WALLPHP_G(bc_captured_buf) = NULL;
            WALLPHP_G(bc_captured_len) = 0;
        }
        zend_throw_exception(zend_ce_exception, msg, 0);
        RETURN_THROWS();
    }

    RETVAL_STRINGL((const char *)WALLPHP_G(bc_captured_buf), WALLPHP_G(bc_captured_len));
    efree(WALLPHP_G(bc_captured_buf));
    WALLPHP_G(bc_captured_buf) = NULL;
    WALLPHP_G(bc_captured_len) = 0;
}

static const zend_function_entry wallphp_loader_functions[] = {
    PHP_FE(wallphp_loader_version,          arginfo_wallphp_void)
    PHP_FE(wallphp_loader_abi,              arginfo_wallphp_void)
    PHP_FE(wallphp_loader_info,             arginfo_wallphp_void)
    PHP_FE(wallphp_loader_compile_bytecode, arginfo_wallphp_compile_bytecode)
    PHP_FE_END
};

zend_module_entry wallphp_loader_module_entry = {
    STANDARD_MODULE_HEADER,
    PHP_WALLPHP_LOADER_EXTNAME,
    wallphp_loader_functions,
    PHP_MINIT(wallphp_loader),
    PHP_MSHUTDOWN(wallphp_loader),
    PHP_RINIT(wallphp_loader),
    NULL,
    PHP_MINFO(wallphp_loader),
    PHP_WALLPHP_LOADER_VERSION,
    STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_WALLPHP_LOADER
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(wallphp_loader)
#endif
