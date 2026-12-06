/*
 * WhalePHP First-Party Native PHP Zend Loader Extension (whalephp v1.0.0)
 *
 * Hooks Zend's zend_compile_file() and zend_ast_process() directly inside PHP
 * (CLI, php -S, PHP-FPM, Apache). Detects WPHP03 ASCII-armored files
 * (WHALEPHP:B64 ... WHALEPHP:END) as well as legacy WPHP02/WPHP01 frames,
 * enforces Certificate/Key Revocation (whalephp.revoked_keys & revoked.<id>=1),
 * verifies Ed25519 signatures, policy expiry, domain locks, and opaque SHA-256
 * path relocation bindings via the Rust OpenSSL 3 core (libwallphp_crypto),
 * deserializes WPHPBC03/WPHPBC02 binary Zend AST directly into CG(ast_arena)
 * with ZERO PHP source text and ZERO eval(), and scrubs RAM via OPENSSL_cleanse().
 *
 * Portable across PHP 8.1, 8.2, 8.3, 8.4, and 8.5 (including PHP 8.5 built-in
 * OPcache with zend_add_system_entropy() cache isolation).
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
#if PHP_VERSION_ID >= 70400
#include "Zend/zend_system_id.h"
#endif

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

#define WALLPHP_MAX_FILE_BYTES (22u * 1024u * 1024u)
#define WALLPHP_PEEK_BYTES     1024u

ZEND_DECLARE_MODULE_GLOBALS(wallphp_loader)

static zend_op_array *(*wallphp_orig_compile_file)(zend_file_handle *file_handle, int type) = NULL;
static zend_ast_process_t wallphp_orig_ast_process = NULL;

static const char *whalephp_pick_str(const char *primary, const char *fallback) {
    if (primary && primary[0] != '\0') return primary;
    if (fallback && fallback[0] != '\0') return fallback;
    return "";
}

static const char *whalephp_eff_key_file(void) {
    const char *p = whalephp_pick_str(WALLPHP_G(key_file), WALLPHP_G(legacy_key_file));
    if (p[0] != '\0') return p;
    p = getenv("WHALEPHP_KEY_FILE");
    if (p && p[0] != '\0') return p;
    p = getenv("WALLPHP_KEY_FILE");
    if (p && p[0] != '\0') return p;
    return "";
}

static zend_bool whalephp_eff_strict_runtime(void) {
    return (WALLPHP_G(strict_runtime) && WALLPHP_G(legacy_strict_runtime)) ? 1 : 0;
}

static zend_bool whalephp_eff_disable_core_dumps(void) {
    return (WALLPHP_G(disable_core_dumps) && WALLPHP_G(legacy_disable_core_dumps)) ? 1 : 0;
}

static zend_bool whalephp_eff_hide_error_paths(void) {
    return (WALLPHP_G(hide_error_paths) || WALLPHP_G(legacy_hide_error_paths)) ? 1 : 0;
}

/*
 * Scoped zend_ast_process hook powering WPHP03/WPHPBC03 & WPHP02/WPHPBC02 binary bytecode:
 * 1) Capture mode (build-time via whalephp_compile_bytecode): serializes CG(ast)
 *    into binary WPHPBC03 (semantic-stripped, 0 source/comments/docblocks/local var names)
 *    or WPHPBC02 and swaps CG(ast) with an empty statement list so compiler tables stay clean.
 * 2) Inject mode (runtime via wallphp_compile_file on WALLPHP_FLAG_BYTECODE_PAYLOAD):
 *    deserializes verified WPHPBC03/WPHPBC02 directly into CG(ast_arena) so Zend compiles
 *    native opcodes with ZERO PHP source text in RAM.
 */
static void wallphp_ast_process_hook(zend_ast *ast) {
    if (WALLPHP_G(bc_capture_active)) {
        uint8_t *buf = NULL;
        size_t len = 0;
        int strip_sem = WALLPHP_G(bc_capture_strip_semantics) ? 1 : 0;

        WALLPHP_G(bc_capture_active) = 0;
        WALLPHP_G(bc_capture_err)[0] = '\0';
        if (WALLPHP_G(bc_captured_buf)) {
            efree(WALLPHP_G(bc_captured_buf));
            WALLPHP_G(bc_captured_buf) = NULL;
            WALLPHP_G(bc_captured_len) = 0;
        }

        if (wallphp_bc_serialize_ast(ast, strip_sem, &buf, &len, WALLPHP_G(bc_capture_err), sizeof(WALLPHP_G(bc_capture_err)))) {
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

static int wallphp_csv_contains_token(const char *csv, const char *target) {
    const char *p;
    size_t tlen;
    if (!csv || !*csv || !target || !*target) return 0;
    tlen = strlen(target);
    p = csv;
    while (*p) {
        const char *start;
        const char *end;
        while (*p && (*p == ',' || isspace((unsigned char)*p))) p++;
        if (!*p) break;
        start = p;
        while (*p && *p != ',') p++;
        end = p;
        while (end > start && isspace((unsigned char)end[-1])) end--;
        if ((size_t)(end - start) == tlen && memcmp(start, target, tlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int wallphp_val_is_truthy(const char *v) {
    if (!v) return 0;
    while (*v && isspace((unsigned char)*v)) v++;
    if (v[0] == '1') return 1;
    if (strncasecmp(v, "true", 4) == 0 || strncasecmp(v, "yes", 3) == 0) return 1;
    return 0;
}

/*
 * Check fail-closed Certificate/Key Revocation List (CKL) BEFORE decryption:
 *   1. whalephp.revoked_keys INI CSV
 *   2. WHALEPHP_REVOKED_KEYS / WALLPHP_REVOKED_KEYS environment CSV
 *   3. `revoked.<key_id>=1` entries inside the 0600 keyring file
 */
static int wallphp_is_key_revoked(const char *key_id) {
    const char *env_rev;
    const char *kf;

    if (!key_id || key_id[0] == '\0') return 0;
    if (wallphp_csv_contains_token(WALLPHP_G(revoked_keys), key_id)) {
        return 1;
    }
    env_rev = getenv("WHALEPHP_REVOKED_KEYS");
    if (wallphp_csv_contains_token(env_rev, key_id)) {
        return 1;
    }
    env_rev = getenv("WALLPHP_REVOKED_KEYS");
    if (wallphp_csv_contains_token(env_rev, key_id)) {
        return 1;
    }

    kf = whalephp_eff_key_file();
    if (kf && kf[0] != '\0') {
        FILE *fp = fopen(kf, "rb");
        if (fp) {
            char line[512];
            char want_rev[192];
            int revoked = 0;
            snprintf(want_rev, sizeof(want_rev), "revoked.%s", key_id);
            while (fgets(line, sizeof(line), fp) != NULL) {
                char *k = line;
                char *eq;
                char *kend;
                while (*k && isspace((unsigned char)*k)) k++;
                if (*k == '\0' || *k == '#' || *k == ';') continue;
                eq = strchr(k, '=');
                if (!eq) continue;
                *eq = '\0';
                kend = eq;
                while (kend > k && isspace((unsigned char)kend[-1])) *--kend = '\0';
                if (strcmp(k, want_rev) == 0 && wallphp_val_is_truthy(eq + 1)) {
                    revoked = 1;
                    break;
                }
            }
            wallphp_secure_zero(line, sizeof(line));
            fclose(fp);
            if (revoked) return 1;
        }
    }
    return 0;
}

/*
 * Load keys from a 0600 keyring file.
 * Supports zero-downtime multi-key rotation via `key.<key_id>.master` / `key.<key_id>.public`
 * as well as single-key entries (`WHALEPHP_MASTER_KEY`, `WALLPHP_NATIVE_KEY`, `master_key`,
 * `WHALEPHP_PUBLIC_KEY`, `WALLPHP_PUBLIC_KEY`, `public_key`).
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
        } else if (strcmp(k, "WHALEPHP_MASTER_KEY") == 0 ||
                   strcmp(k, "WHALEPHP_NATIVE_KEY") == 0 ||
                   strcmp(k, "WALLPHP_NATIVE_KEY") == 0 ||
                   strcmp(k, "master_key") == 0) {
            if (!has_fb_mk && wallphp_decode_hex32(v, fb_mk)) {
                has_fb_mk = 1;
            }
        } else if (strcmp(k, "WHALEPHP_PUBLIC_KEY") == 0 ||
                   strcmp(k, "WALLPHP_PUBLIC_KEY") == 0 ||
                   strcmp(k, "public_key") == 0) {
            if (!has_fb_pk && wallphp_decode_hex32(v, fb_pk)) {
                has_fb_pk = 1;
            }
        } else if (!has_kid && strncmp(k, "key.", 4) == 0) {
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
    const char *kf = whalephp_eff_key_file();
    const char *ini_mk = whalephp_pick_str(
        WALLPHP_G(master_key),
        whalephp_pick_str(WALLPHP_G(decrypt_key), WALLPHP_G(legacy_decrypt_key))
    );
    const char *ini_pk = whalephp_pick_str(WALLPHP_G(public_key), WALLPHP_G(legacy_public_key));
    const char *env_val;

    *has_master = 0;
    *has_pub = 0;

    if (kf[0] != '\0') {
        wallphp_load_keys_from_file(kf, key_id, master_key, has_master, pub_key, has_pub);
    }
    if (!*has_master && ini_mk[0] != '\0') {
        if (wallphp_decode_hex32(ini_mk, master_key)) {
            *has_master = 1;
        }
    }
    if (!*has_pub && ini_pk[0] != '\0') {
        if (wallphp_decode_hex32(ini_pk, pub_key)) {
            *has_pub = 1;
        }
    }
    if (!*has_master) {
        env_val = getenv("WHALEPHP_MASTER_KEY");
        if (!env_val || !*env_val) env_val = getenv("WHALEPHP_NATIVE_KEY");
        if (!env_val || !*env_val) env_val = getenv("WALLPHP_NATIVE_KEY");
        if (env_val && wallphp_decode_hex32(env_val, master_key)) {
            *has_master = 1;
        }
    }
    if (!*has_pub) {
        env_val = getenv("WHALEPHP_PUBLIC_KEY");
        if (!env_val || !*env_val) env_val = getenv("WALLPHP_PUBLIC_KEY");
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
    const char *ini_host;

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

    ini_host = whalephp_pick_str(WALLPHP_G(allowed_host), WALLPHP_G(legacy_allowed_host));
    if (ini_host[0] != '\0') {
        strncpy(buf, ini_host, buf_len - 1);
        buf[buf_len - 1] = '\0';
        return buf;
    }

    {
        const char *env_host = getenv("WHALEPHP_SERVER_HOST");
        if (!env_host || !*env_host) env_host = getenv("WALLPHP_SERVER_HOST");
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

    /* Fast path: peek first 1024 bytes for WPHP03 armor or WPHP01/WPHP02 magic */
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

    /* Protected WhalePHP file detected — verify CKL, signature, policy, & decrypt fail-closed */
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
        const char *display_name = whalephp_eff_hide_error_paths() ? "[protected-script]" : raw_name;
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
                "WhalePHP Loader: unable to read protected file '%s'", display_name);
            return NULL;
        }

        /* Peek frame key_id for CKL revocation enforcement and zero-downtime key rotation */
        (void)wallphp_native_peek_key_id(file_bytes, file_len, frame_key_id, sizeof(frame_key_id));

        if (frame_key_id[0] != '\0' && wallphp_is_key_revoked(frame_key_id)) {
            efree(file_bytes);
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WhalePHP Loader rejected protected file '%s': key_id '%s' has been revoked",
                display_name,
                frame_key_id);
            return NULL;
        }

        wallphp_resolve_keys_for_id(frame_key_id, master_key, &has_master, pub_key, &has_pub);
        if (!has_master || !has_pub) {
            wallphp_secure_zero(master_key, sizeof(master_key));
            wallphp_secure_zero(pub_key, sizeof(pub_key));
            efree(file_bytes);
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WhalePHP Loader: missing runtime keys for key_id '%s' (configure whalephp.key_file, whalephp.master_key/whalephp.public_key, or WHALEPHP_MASTER_KEY/WHALEPHP_PUBLIC_KEY)",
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
                "WhalePHP Loader rejected protected file '%s': %s",
                display_name,
                err_buf[0] ? err_buf : "cryptographic verification failed");
            return NULL;
        }

        /* Enforce strict anti-introspection / anti-debugger policy if INI or artifact demands it */
        if (whalephp_eff_strict_runtime() || (out_flags & WALLPHP_FLAG_STRICT_RUNTIME)) {
            const char *blocked = wallphp_detect_hostile_runtime();
            if (blocked != NULL) {
                wallphp_native_free_buffer(plain_buf, plain_len);
                if (resolved) zend_string_release(resolved);
                zend_error_noreturn(E_COMPILE_ERROR,
                    "WhalePHP Loader blocked execution under strict runtime policy (detected %s)",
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
         * - WPHP03/WPHP02 (WALLPHP_FLAG_BYTECODE_PAYLOAD): inject precompiled WPHPBC03/WPHPBC02
         *   binary Zend AST directly into CG(ast_arena) via zend_ast_process — ZERO PHP source text!
         * - WPHP01 (legacy source mode): compile stripped source via zend_compile_string.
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
                    "WhalePHP Bytecode Loader rejected protected file '%s': %s",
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
            zend_string_release(op_array->filename);
            op_array->filename = zend_string_copy(opened_zstr);
        }

        WALLPHP_G(files_loaded)++;
        zend_string_release(opened_zstr);
        if (resolved) zend_string_release(resolved);
        return op_array;
    }
}

/* INI entries: canonical whalephp.* + backward-compatible wallphp.* aliases */
PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("whalephp.public_key",           "",  PHP_INI_SYSTEM, OnUpdateString, public_key,               zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.master_key",           "",  PHP_INI_SYSTEM, OnUpdateString, master_key,               zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.decrypt_key",          "",  PHP_INI_SYSTEM, OnUpdateString, decrypt_key,              zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.key_file",             "",  PHP_INI_SYSTEM, OnUpdateString, key_file,                 zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.allowed_host",         "",  PHP_INI_SYSTEM, OnUpdateString, allowed_host,             zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.revoked_keys",         "",  PHP_INI_SYSTEM, OnUpdateString, revoked_keys,             zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.strict_runtime",     "1", PHP_INI_SYSTEM, OnUpdateBool,   strict_runtime,           zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.disable_core_dumps", "1", PHP_INI_SYSTEM, OnUpdateBool,   disable_core_dumps,       zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.hide_error_paths",   "0", PHP_INI_SYSTEM, OnUpdateBool,   hide_error_paths,         zend_wallphp_loader_globals, wallphp_loader_globals)

    STD_PHP_INI_ENTRY("wallphp.public_key",            "",  PHP_INI_SYSTEM, OnUpdateString, legacy_public_key,        zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.decrypt_key",           "",  PHP_INI_SYSTEM, OnUpdateString, legacy_decrypt_key,       zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.key_file",              "",  PHP_INI_SYSTEM, OnUpdateString, legacy_key_file,          zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.allowed_host",          "",  PHP_INI_SYSTEM, OnUpdateString, legacy_allowed_host,      zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.strict_runtime",      "1", PHP_INI_SYSTEM, OnUpdateBool,   legacy_strict_runtime,    zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.disable_core_dumps",  "1", PHP_INI_SYSTEM, OnUpdateBool,   legacy_disable_core_dumps,zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.hide_error_paths",    "0", PHP_INI_SYSTEM, OnUpdateBool,   legacy_hide_error_paths,  zend_wallphp_loader_globals, wallphp_loader_globals)
PHP_INI_END()

static void php_wallphp_loader_init_globals(zend_wallphp_loader_globals *globals) {
    globals->public_key = NULL;
    globals->master_key = NULL;
    globals->decrypt_key = NULL;
    globals->key_file = NULL;
    globals->allowed_host = NULL;
    globals->revoked_keys = NULL;
    globals->strict_runtime = 1;
    globals->disable_core_dumps = 1;
    globals->hide_error_paths = 0;

    globals->legacy_public_key = NULL;
    globals->legacy_decrypt_key = NULL;
    globals->legacy_key_file = NULL;
    globals->legacy_allowed_host = NULL;
    globals->legacy_strict_runtime = 1;
    globals->legacy_disable_core_dumps = 1;
    globals->legacy_hide_error_paths = 0;

    globals->files_loaded = 0;
    globals->bytecode_files_loaded = 0;
    globals->bc_capture_active = 0;
    globals->bc_capture_strip_semantics = 1;
    globals->bc_captured_buf = NULL;
    globals->bc_captured_len = 0;
    globals->bc_capture_err[0] = '\0';
    globals->bc_inject_buf = NULL;
    globals->bc_inject_len = 0;
    globals->bc_inject_ok = 0;
    globals->bc_inject_err[0] = '\0';
}

PHP_MINIT_FUNCTION(whalephp) {
    ZEND_INIT_MODULE_GLOBALS(wallphp_loader, php_wallphp_loader_init_globals, NULL);
    REGISTER_INI_ENTRIES();

#if PHP_VERSION_ID >= 70400
    /* Contribute WhalePHP format version to zend_system_id so opcache.file_cache stays isolated across upgrades */
    (void)zend_add_system_entropy("whalephp", "format", "WPHP03-1.0.0", 12);
#endif

    /* Prevent process core dumps and non-root ptrace attachment from leaking decrypted RAM */
    if (whalephp_eff_disable_core_dumps()) {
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

PHP_MSHUTDOWN_FUNCTION(whalephp) {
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

PHP_RINIT_FUNCTION(whalephp) {
    WALLPHP_G(bc_capture_active) = 0;
    WALLPHP_G(bc_capture_strip_semantics) = 1;
    WALLPHP_G(bc_captured_buf) = NULL;
    WALLPHP_G(bc_captured_len) = 0;
    WALLPHP_G(bc_capture_err)[0] = '\0';
    WALLPHP_G(bc_inject_buf) = NULL;
    WALLPHP_G(bc_inject_len) = 0;
    WALLPHP_G(bc_inject_ok) = 0;
    WALLPHP_G(bc_inject_err)[0] = '\0';
    return SUCCESS;
}

PHP_MINFO_FUNCTION(whalephp) {
    php_info_print_table_start();
    php_info_print_table_header(2, "WhalePHP Native Zend Loader", "enabled");
    php_info_print_table_row(2, "Extension Name", PHP_WALLPHP_LOADER_EXTNAME);
    php_info_print_table_row(2, "Extension Version", PHP_WALLPHP_LOADER_VERSION);
    php_info_print_table_row(2, "Rust Crypto Core", wallphp_native_version());
    php_info_print_table_row(2, "Formats", "WPHP03 (Armored Base64 + WPHPBC03 Anti-AI Bytecode), WPHP02, WPHP01");
    php_info_print_table_row(2, "Zend Compile Hook", "zend_compile_file + zend_ast_process + zend_add_system_entropy");
    php_info_print_table_row(2, "Key Rotation & CKL", "whalephp.key_file (key.<id>.master/public, revoked.<id>=1) + whalephp.revoked_keys");
    php_info_print_table_row(2, "Core Dump Protection", whalephp_eff_disable_core_dumps() ? "enabled (PR_SET_DUMPABLE=0, RLIMIT_CORE=0)" : "disabled");
    php_info_print_table_end();
    DISPLAY_INI_ENTRIES();
}

/* PHP Function Argument Info (mandatory in PHP 8+) */
ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_void, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_compile_bytecode, 0, 0, 1)
    ZEND_ARG_INFO(0, input)
    ZEND_ARG_INFO(0, is_file)
    ZEND_ARG_INFO(0, strip_semantics)
ZEND_END_ARG_INFO()

PHP_FUNCTION(whalephp_version) {
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_STRING(PHP_WALLPHP_LOADER_VERSION);
}

PHP_FUNCTION(whalephp_abi) {
    ZEND_PARSE_PARAMETERS_NONE();
    array_init(return_value);
    add_assoc_string(return_value, "extension_name", PHP_WALLPHP_LOADER_EXTNAME);
    add_assoc_string(return_value, "extension_version", PHP_WALLPHP_LOADER_VERSION);
    add_assoc_string(return_value, "core_version", (char *)wallphp_native_version());
    add_assoc_string(return_value, "php_version", PHP_VERSION);
    add_assoc_long(return_value, "php_version_id", PHP_VERSION_ID);
    add_assoc_long(return_value, "zend_module_api_no", ZEND_MODULE_API_NO);
    add_assoc_bool(return_value, "bytecode_supported", 1);
    add_assoc_bool(return_value, "semantic_stripping_supported", 1);
    add_assoc_bool(return_value, "revocation_supported", 1);
    add_assoc_string(return_value, "bytecode_format", WALLPHP_BC_MAGIC_V3);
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

PHP_FUNCTION(whalephp_info) {
    uint8_t mk[32], pk[32];
    int has_mk = 0, has_pk = 0;

    ZEND_PARSE_PARAMETERS_NONE();
    wallphp_resolve_keys_for_id(NULL, mk, &has_mk, pk, &has_pk);
    wallphp_secure_zero(mk, sizeof(mk));
    wallphp_secure_zero(pk, sizeof(pk));

    array_init(return_value);
    add_assoc_string(return_value, "engine", "WhalePHP Native Zend Loader");
    add_assoc_string(return_value, "extension", PHP_WALLPHP_LOADER_EXTNAME);
    add_assoc_string(return_value, "format", "WPHP03");
    add_assoc_string(return_value, "version", PHP_WALLPHP_LOADER_VERSION);
    add_assoc_string(return_value, "core", (char *)wallphp_native_version());
    add_assoc_string(return_value, "php_version", PHP_VERSION);
    add_assoc_long(return_value, "php_version_id", PHP_VERSION_ID);
    add_assoc_long(return_value, "zend_module_api_no", ZEND_MODULE_API_NO);
    add_assoc_string(return_value, "sapi", (char *)(sapi_module.name ? sapi_module.name : "unknown"));
    add_assoc_bool(return_value, "strict_runtime", whalephp_eff_strict_runtime() ? 1 : 0);
    add_assoc_bool(return_value, "disable_core_dumps", whalephp_eff_disable_core_dumps() ? 1 : 0);
    add_assoc_bool(return_value, "hide_error_paths", whalephp_eff_hide_error_paths() ? 1 : 0);
    add_assoc_bool(return_value, "key_rotation_supported", 1);
    add_assoc_bool(return_value, "revocation_supported", 1);
    add_assoc_bool(return_value, "bytecode_supported", 1);
    add_assoc_bool(return_value, "semantic_stripping_supported", 1);
    add_assoc_string(return_value, "bytecode_format", WALLPHP_BC_MAGIC_V3);
    add_assoc_bool(return_value, "has_master_key", has_mk ? 1 : 0);
    add_assoc_bool(return_value, "has_public_key", has_pk ? 1 : 0);
    add_assoc_long(return_value, "protected_files_loaded", WALLPHP_G(files_loaded));
    add_assoc_long(return_value, "bytecode_files_loaded", WALLPHP_G(bytecode_files_loaded));
    add_assoc_bool(return_value, "uses_userland_eval", 0);
}

/*
 * Compile a PHP file (default) or PHP source string into binary WPHPBC03 (default,
 * semantic-stripped) or WPHPBC02 Zend AST-bytecode with zero source text or docblocks.
 */
PHP_FUNCTION(whalephp_compile_bytecode) {
    char *input = NULL;
    size_t input_len = 0;
    zend_bool is_file = 1;
    zend_bool strip_semantics = 1;
    zend_op_array *op_array = NULL;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        Z_PARAM_STRING(input, input_len)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(is_file)
        Z_PARAM_BOOL(strip_semantics)
    ZEND_PARSE_PARAMETERS_END();

    if (input_len == 0) {
        zend_throw_exception(zend_ce_exception, "WhalePHP bytecode compiler input is empty", 0);
        RETURN_THROWS();
    }

    WALLPHP_G(bc_capture_active) = 1;
    WALLPHP_G(bc_capture_strip_semantics) = strip_semantics ? 1 : 0;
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
            zend_throw_exception(zend_ce_exception, "WhalePHP bytecode compiler rejected path with NUL byte", 0);
            RETURN_THROWS();
        }
        zend_stream_init_filename(&fh, input);
        op_array = compile_file(&fh, ZEND_INCLUDE);
        zend_destroy_file_handle(&fh);
    } else {
#if PHP_VERSION_ID >= 80200
        zend_string *src_zstr = zend_string_init(input, input_len, 0);
        op_array = zend_compile_string(src_zstr, "whalephp-bytecode-input", ZEND_COMPILE_POSITION_AT_SHEBANG);
        zend_string_release_ex(src_zstr, 0);
#elif PHP_VERSION_ID >= 80000
        zend_string *src_zstr = zend_string_init(input, input_len, 0);
        op_array = zend_compile_string(src_zstr, "whalephp-bytecode-input");
        zend_string_release_ex(src_zstr, 0);
#else
        zval src_zv;
        ZVAL_STRINGL(&src_zv, input, input_len);
        op_array = zend_compile_string(&src_zv, "whalephp-bytecode-input");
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
            : "failed to capture Zend AST for WPHPBC bytecode";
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

static const zend_function_entry whalephp_functions[] = {
    PHP_FE(whalephp_version,                arginfo_wallphp_void)
    PHP_FE(whalephp_abi,                    arginfo_wallphp_void)
    PHP_FE(whalephp_info,                   arginfo_wallphp_void)
    PHP_FE(whalephp_compile_bytecode,       arginfo_wallphp_compile_bytecode)
    /* Backward-compatible function aliases */
    PHP_FALIAS(wallphp_loader_version,          whalephp_version,          arginfo_wallphp_void)
    PHP_FALIAS(wallphp_loader_abi,              whalephp_abi,              arginfo_wallphp_void)
    PHP_FALIAS(wallphp_loader_info,             whalephp_info,             arginfo_wallphp_void)
    PHP_FALIAS(wallphp_loader_compile_bytecode, whalephp_compile_bytecode, arginfo_wallphp_compile_bytecode)
    PHP_FE_END
};

zend_module_entry whalephp_module_entry = {
    STANDARD_MODULE_HEADER,
    PHP_WALLPHP_LOADER_EXTNAME,
    whalephp_functions,
    PHP_MINIT(whalephp),
    PHP_MSHUTDOWN(whalephp),
    PHP_RINIT(whalephp),
    NULL,
    PHP_MINFO(whalephp),
    PHP_WALLPHP_LOADER_VERSION,
    STANDARD_MODULE_PROPERTIES
};

#if defined(COMPILE_DL_WHALEPHP) || defined(COMPILE_DL_WALLPHP_LOADER)
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(whalephp)
#endif
