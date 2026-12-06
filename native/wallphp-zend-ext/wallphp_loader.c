/*
 * WhalePHP First-Party Native PHP Zend Loader Extension (whalephp v2.0.0)
 *
 * Security & Licensing Architecture:
 * - Hooks Zend's zend_compile_file() and zend_ast_process() directly inside PHP
 *   (CLI, php -S, PHP-FPM, Apache).
 * - Production runtime-only builds (-DWHALEPHP_RUNTIME_ONLY=1) completely omit the
 *   build-time AST serializer and expose ONLY `get_module` in the ELF dynamic table.
 * - Performs atomic single-open file inspection (O_RDONLY + fstat(S_ISREG)) to prevent
 *   TOCTOU double-open races.
 * - Executes hostile-runtime detection (phpdbg, Xdebug/VLD/uopz/runkit, unauthorized
 *   zend_extensions allowlist, LD_PRELOAD/LD_AUDIT, /proc/self/status TracerPid,
 *   /proc/self/maps Frida/Valgrind/ltrace) BEFORE key loading or decryption.
 * - Captures HTTP_HOST and SERVER_ADDR immutably during RINIT before userland PHP runs,
 *   blocking $_SERVER['HTTP_HOST'] spoofing attacks across CLI and Web SAPIs.
 * - Enforces Ed25519-signed CRLs (whalephp.revocation_file), HMAC monotonic anti-rollback
 *   watermarks (whalephp.watermark_file), and signed .whalelic customer runtime licenses
 *   (whalephp.license_file) BEFORE decrypting WPHP04/WPHP03/WPHP02/WPHP01 frames.
 * - Deserializes WPHPBC04 (HKDF/SHA-256-CTR string-literal vault + optional private-symbol
 *   stripping + optional debug-info line scrubbing) directly into CG(ast_arena) with ZERO
 *   PHP source text and ZERO eval(), and scrubs RAM via OPENSSL_cleanse().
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
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "wallphp_crypto.h"
#include "wallphp_bytecode.h"
#include "php_wallphp_loader.h"

#define WALLPHP_MAX_FILE_BYTES (22u * 1024u * 1024u)
#define WALLPHP_MAX_META_BYTES (2u * 1024u * 1024u)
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

static const char *whalephp_eff_license_file(void) {
    const char *p = WALLPHP_G(license_file);
    if (p && p[0] != '\0') return p;
    p = getenv("WHALEPHP_LICENSE_FILE");
    if (p && p[0] != '\0') return p;
    return "";
}

static const char *whalephp_eff_revocation_file(void) {
    const char *p = WALLPHP_G(revocation_file);
    if (p && p[0] != '\0') return p;
    p = getenv("WHALEPHP_REVOCATION_FILE");
    if (p && p[0] != '\0') return p;
    return "";
}

static const char *whalephp_eff_watermark_file(void) {
    const char *p = WALLPHP_G(watermark_file);
    if (p && p[0] != '\0') return p;
    p = getenv("WHALEPHP_WATERMARK_FILE");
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

static zend_bool whalephp_eff_scrub_debug_info(void) {
    return WALLPHP_G(scrub_debug_info) ? 1 : 0;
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

/* Compute privacy-preserving SHA-256 machine fingerprint from host machine-id */
static void wallphp_compute_machine_fp(char out_hex65[65]) {
    char raw[256];
    size_t raw_len = 0;

    out_hex65[0] = '\0';
    memset(raw, 0, sizeof(raw));

#ifndef _WIN32
    {
        static const char *id_paths[] = {
            "/etc/machine-id",
            "/var/lib/dbus/machine-id",
            NULL
        };
        int i;
        for (i = 0; id_paths[i] != NULL && raw_len == 0; i++) {
            FILE *fp = fopen(id_paths[i], "rb");
            if (fp) {
                size_t n = fread(raw, 1, sizeof(raw) - 1, fp);
                fclose(fp);
                while (n > 0 && isspace((unsigned char)raw[n - 1])) n--;
                raw[n] = '\0';
                raw_len = n;
            }
        }
        if (raw_len == 0) {
            if (gethostname(raw, sizeof(raw) - 1) == 0) {
                raw[sizeof(raw) - 1] = '\0';
                raw_len = strlen(raw);
            }
        }
    }
#endif

    if (raw_len > 0) {
        char salted[320];
        int slen = snprintf(salted, sizeof(salted), "whalephp-host-v1:%.*s", (int)raw_len, raw);
        if (slen > 0 && (size_t)slen < sizeof(salted)) {
            (void)wallphp_native_sha256_hex((const uint8_t *)salted, (size_t)slen, out_hex65, 65);
        }
        wallphp_secure_zero(salted, sizeof(salted));
    }
    wallphp_secure_zero(raw, sizeof(raw));
}

/*
 * Scoped zend_ast_process hook powering WPHP04/WPHP03/WPHP02 binary bytecode:
 * 1) Capture mode (builder-only via whalephp_compile_bytecode): serializes CG(ast)
 *    into binary WPHPBC04/WPHPBC03/WPHPBC02 and swaps CG(ast) with an empty list.
 * 2) Inject mode (runtime via wallphp_compile_file on WALLPHP_FLAG_BYTECODE_PAYLOAD):
 *    deserializes verified WPHPBC04/WPHPBC03/WPHPBC02 directly into CG(ast_arena)
 *    so Zend compiles native opcodes with ZERO PHP source text in RAM.
 */
static void wallphp_ast_process_hook(zend_ast *ast) {
#ifndef WHALEPHP_RUNTIME_ONLY
    if (WALLPHP_G(bc_capture_active)) {
        uint8_t *buf = NULL;
        size_t len = 0;
        int strip_sem = WALLPHP_G(bc_capture_strip_semantics) ? 1 : 0;
        int use_vault = WALLPHP_G(bc_capture_string_vault) ? 1 : 0;
        int strip_priv = WALLPHP_G(bc_capture_private_symbols) ? 1 : 0;

        WALLPHP_G(bc_capture_active) = 0;
        WALLPHP_G(bc_capture_err)[0] = '\0';
        if (WALLPHP_G(bc_captured_buf)) {
            efree(WALLPHP_G(bc_captured_buf));
            WALLPHP_G(bc_captured_buf) = NULL;
            WALLPHP_G(bc_captured_len) = 0;
        }

        if (wallphp_bc_serialize_ast_v4(
                ast,
                strip_sem,
                use_vault,
                strip_priv,
                &buf,
                &len,
                WALLPHP_G(bc_capture_err),
                sizeof(WALLPHP_G(bc_capture_err)))) {
            WALLPHP_G(bc_captured_buf) = buf;
            WALLPHP_G(bc_captured_len) = len;
        }

        if (ast) {
            zend_ast_destroy(ast);
        }
        CG(ast) = zend_ast_create_list_0(ZEND_AST_STMT_LIST);
        return;
    }
#endif

    if (WALLPHP_G(bc_inject_buf) != NULL) {
        const uint8_t *bc_buf = WALLPHP_G(bc_inject_buf);
        size_t bc_len = WALLPHP_G(bc_inject_len);
        zend_ast *bc_root = NULL;

        WALLPHP_G(bc_inject_buf) = NULL;
        WALLPHP_G(bc_inject_len) = 0;
        WALLPHP_G(bc_inject_ok) = 0;
        WALLPHP_G(bc_inject_err)[0] = '\0';

        bc_root = wallphp_bc_deserialize_ast_ex(
            bc_buf,
            bc_len,
            whalephp_eff_scrub_debug_info() ? 1 : 0,
            WALLPHP_G(bc_inject_err),
            sizeof(WALLPHP_G(bc_inject_err))
        );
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

/*
 * Hardened pre-decrypt hostile runtime check:
 * 1. Rejects phpdbg SAPI
 * 2. Rejects blocked PHP debugger/introspection modules
 * 3. Walks Zend's `zend_extensions` list, allowlisting ONLY Zend OPcache
 * 4. Rejects dynamic linker injection (LD_PRELOAD, LD_AUDIT, DYLD_INSERT_LIBRARIES)
 * 5. Checks Linux /proc/self/status TracerPid > 0
 * 6. Scans Linux /proc/self/maps for Frida, Valgrind, and ltrace instrumentation
 */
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
        "dbg",
        "ddtrace",
        NULL
    };
    int i;
    const char *env_val;

    if (sapi_module.name && strcmp(sapi_module.name, "phpdbg") == 0) {
        return "phpdbg";
    }

    for (i = 0; blocked_modules[i] != NULL; i++) {
        size_t len = strlen(blocked_modules[i]);
        if (zend_hash_str_exists(&module_registry, blocked_modules[i], len)) {
            return blocked_modules[i];
        }
    }

    /* Walk zend_extensions list: allowlist ONLY Zend OPcache (prevents renamed opcode-dumper zend_extensions) */
    {
        zend_llist_element *el;
        for (el = zend_extensions.head; el != NULL; el = el->next) {
            const zend_extension *ext = (const zend_extension *)el->data;
            if (!ext || !ext->name) {
                return "unknown-zend_extension";
            }
            if (strcmp(ext->name, "Zend OPcache") != 0 && strcmp(ext->name, "OPcache") != 0) {
                return ext->name;
            }
        }
    }

    env_val = getenv("LD_PRELOAD");
    if (env_val && env_val[0] != '\0') {
        return "LD_PRELOAD";
    }
    env_val = getenv("LD_AUDIT");
    if (env_val && env_val[0] != '\0') {
        return "LD_AUDIT";
    }
    env_val = getenv("DYLD_INSERT_LIBRARIES");
    if (env_val && env_val[0] != '\0') {
        return "DYLD_INSERT_LIBRARIES";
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
    {
        FILE *fp = fopen("/proc/self/maps", "r");
        if (fp) {
            char line[512];
            const char *found = NULL;
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strstr(line, "frida-agent") != NULL || strstr(line, "frida-gadget") != NULL) {
                    found = "frida(/proc/self/maps)";
                    break;
                }
                if (strstr(line, "vgpreload") != NULL) {
                    found = "valgrind(/proc/self/maps)";
                    break;
                }
                if (strstr(line, "libltrace") != NULL) {
                    found = "ltrace(/proc/self/maps)";
                    break;
                }
            }
            fclose(fp);
            if (found != NULL) {
                return found;
            }
        }
    }
#endif

    return NULL;
}

static void wallphp_copy_str(char *dst, size_t dst_len, const char *src, size_t src_len) {
    size_t n;
    if (!dst || dst_len == 0) return;
    if (!src || src_len == 0) {
        dst[0] = '\0';
        return;
    }
    n = src_len < (dst_len - 1) ? src_len : (dst_len - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/*
 * Capture immutable SAPI request host & server IP once during RINIT before ANY userland
 * PHP code runs. This prevents userland `$_SERVER['HTTP_HOST'] = 'licensed.example.com'`
 * from spoofing domain or server-IP locks on CLI, php -S, PHP-FPM, or Apache.
 */
static void wallphp_capture_rinit_sapi_identity(void) {
    const char *ini_host;
    const char *ini_ip;
    int is_cli_sapi = (sapi_module.name == NULL ||
                       strcmp(sapi_module.name, "cli") == 0 ||
                       strcmp(sapi_module.name, "phpdbg") == 0);

    WALLPHP_G(rinit_host)[0] = '\0';
    WALLPHP_G(rinit_server_ip)[0] = '\0';

    /* 1. Host resolution: PHP_INI_SYSTEM -> sapi_getenv -> non-CLI RINIT _SERVER -> process env */
    ini_host = whalephp_pick_str(WALLPHP_G(allowed_host), WALLPHP_G(legacy_allowed_host));
    if (ini_host[0] != '\0') {
        wallphp_copy_str(WALLPHP_G(rinit_host), sizeof(WALLPHP_G(rinit_host)), ini_host, strlen(ini_host));
    }
    if (WALLPHP_G(rinit_host)[0] == '\0') {
        char *sh = sapi_getenv("HTTP_HOST", 9);
        if (!sh || sh[0] == '\0') {
            if (sh) efree(sh);
            sh = sapi_getenv("SERVER_NAME", 11);
        }
        if (sh && sh[0] != '\0') {
            wallphp_copy_str(WALLPHP_G(rinit_host), sizeof(WALLPHP_G(rinit_host)), sh, strlen(sh));
        }
        if (sh) efree(sh);
    }
    if (WALLPHP_G(rinit_host)[0] == '\0' && !is_cli_sapi) {
        zval *server_zv = NULL;
        zend_is_auto_global_str(ZEND_STRL("_SERVER"));
        server_zv = zend_hash_str_find(&EG(symbol_table), ZEND_STRL("_SERVER"));
        if (server_zv && Z_TYPE_P(server_zv) == IS_ARRAY) {
            zval *hv = zend_hash_str_find(Z_ARRVAL_P(server_zv), ZEND_STRL("HTTP_HOST"));
            if (!hv || Z_TYPE_P(hv) != IS_STRING || Z_STRLEN_P(hv) == 0) {
                hv = zend_hash_str_find(Z_ARRVAL_P(server_zv), ZEND_STRL("SERVER_NAME"));
            }
            if (hv && Z_TYPE_P(hv) == IS_STRING && Z_STRLEN_P(hv) > 0) {
                wallphp_copy_str(WALLPHP_G(rinit_host), sizeof(WALLPHP_G(rinit_host)), Z_STRVAL_P(hv), Z_STRLEN_P(hv));
            }
        }
    }
    if (WALLPHP_G(rinit_host)[0] == '\0') {
        const char *env_host = getenv("WHALEPHP_SERVER_HOST");
        if (!env_host || !*env_host) env_host = getenv("WALLPHP_SERVER_HOST");
        if (env_host && env_host[0] != '\0') {
            wallphp_copy_str(WALLPHP_G(rinit_host), sizeof(WALLPHP_G(rinit_host)), env_host, strlen(env_host));
        }
    }

    /* 2. Server IP resolution: PHP_INI_SYSTEM -> sapi_getenv -> non-CLI RINIT _SERVER -> process env */
    ini_ip = WALLPHP_G(server_ip);
    if (ini_ip && ini_ip[0] != '\0') {
        wallphp_copy_str(WALLPHP_G(rinit_server_ip), sizeof(WALLPHP_G(rinit_server_ip)), ini_ip, strlen(ini_ip));
    }
    if (WALLPHP_G(rinit_server_ip)[0] == '\0') {
        char *sip = sapi_getenv("SERVER_ADDR", 11);
        if (sip && sip[0] != '\0') {
            wallphp_copy_str(WALLPHP_G(rinit_server_ip), sizeof(WALLPHP_G(rinit_server_ip)), sip, strlen(sip));
        }
        if (sip) efree(sip);
    }
    if (WALLPHP_G(rinit_server_ip)[0] == '\0' && !is_cli_sapi) {
        zval *server_zv = zend_hash_str_find(&EG(symbol_table), ZEND_STRL("_SERVER"));
        if (server_zv && Z_TYPE_P(server_zv) == IS_ARRAY) {
            zval *iv = zend_hash_str_find(Z_ARRVAL_P(server_zv), ZEND_STRL("SERVER_ADDR"));
            if (iv && Z_TYPE_P(iv) == IS_STRING && Z_STRLEN_P(iv) > 0) {
                wallphp_copy_str(WALLPHP_G(rinit_server_ip), sizeof(WALLPHP_G(rinit_server_ip)), Z_STRVAL_P(iv), Z_STRLEN_P(iv));
            }
        }
    }
    if (WALLPHP_G(rinit_server_ip)[0] == '\0') {
        const char *env_ip = getenv("WHALEPHP_SERVER_IP");
        if (env_ip && env_ip[0] != '\0') {
            wallphp_copy_str(WALLPHP_G(rinit_server_ip), sizeof(WALLPHP_G(rinit_server_ip)), env_ip, strlen(env_ip));
        }
    }
}

static int wallphp_is_local_file_candidate(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if (strcmp(path, "-") == 0 || strcmp(path, "Standard input code") == 0) return 0;
    if (strstr(path, "://") != NULL) return 0;
    return 1;
}

static uint8_t *wallphp_read_bounded_file(const char *path, size_t max_bytes, size_t *out_len) {
    FILE *fp;
    long sz;
    uint8_t *buf;
    size_t nread;

    *out_len = 0;
    if (!path || !*path) return NULL;
    fp = fopen(path, "rb");
    if (!fp) return NULL;

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if (sz <= 0 || (size_t)sz > max_bytes) {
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

/*
 * Atomic single-open read:
 * Opens `path` ONCE, verifies S_ISREG + bounded size via fstat(fd), reads the first
 * WALLPHP_PEEK_BYTES from that same fd, and only allocates + reads the rest of the file
 * if wallphp_native_has_magic() matches. Eliminates double-open TOCTOU windows.
 *
 * Returns:
 *   1  -> protected WhalePHP file read into *out_buf / *out_len
 *   0  -> normal (non-protected) file or cannot open; caller delegates to original compiler
 *  -1  -> protected file magic matched, but full read failed (fail closed!)
 */
static int wallphp_open_and_read_if_protected(const char *path, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;

#ifndef _WIN32
    {
        int fd;
        struct stat st;
        uint8_t peek_buf[WALLPHP_PEEK_BYTES];
        ssize_t n;
        size_t total_size;
        uint8_t *buf;
        size_t off;

        fd = open(path, O_RDONLY);
        if (fd < 0) {
            return 0;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > WALLPHP_MAX_FILE_BYTES) {
            close(fd);
            return 0;
        }
        total_size = (size_t)st.st_size;
        n = read(fd, peek_buf, sizeof(peek_buf));
        if (n <= 0 || !wallphp_native_has_magic(peek_buf, (size_t)n)) {
            close(fd);
            return 0;
        }

        buf = (uint8_t *)emalloc(total_size);
        if (!buf) {
            close(fd);
            return -1;
        }
        if ((size_t)n > total_size) {
            efree(buf);
            close(fd);
            return -1;
        }
        memcpy(buf, peek_buf, (size_t)n);
        off = (size_t)n;
        while (off < total_size) {
            ssize_t r = read(fd, buf + off, total_size - off);
            if (r < 0) {
                if (errno == EINTR) continue;
                efree(buf);
                close(fd);
                return -1;
            }
            if (r == 0) {
                break;
            }
            off += (size_t)r;
        }
        close(fd);
        if (off != total_size) {
            efree(buf);
            return -1;
        }
        *out_buf = buf;
        *out_len = total_size;
        return 1;
    }
#else
    {
        FILE *fp = fopen(path, "rb");
        uint8_t peek_buf[WALLPHP_PEEK_BYTES];
        size_t peek_len;
        long sz;
        uint8_t *buf;
        size_t nread;

        if (!fp) return 0;
        peek_len = fread(peek_buf, 1, sizeof(peek_buf), fp);
        if (peek_len == 0 || !wallphp_native_has_magic(peek_buf, peek_len)) {
            fclose(fp);
            return 0;
        }
        if (fseek(fp, 0, SEEK_END) != 0) {
            fclose(fp);
            return -1;
        }
        sz = ftell(fp);
        if (sz <= 0 || (size_t)sz > WALLPHP_MAX_FILE_BYTES) {
            fclose(fp);
            return -1;
        }
        rewind(fp);
        buf = (uint8_t *)emalloc((size_t)sz);
        if (!buf) {
            fclose(fp);
            return -1;
        }
        nread = fread(buf, 1, (size_t)sz, fp);
        fclose(fp);
        if (nread != (size_t)sz) {
            efree(buf);
            return -1;
        }
        *out_buf = buf;
        *out_len = nread;
        return 1;
    }
#endif
}

static void wallphp_persist_watermark_best_effort(const char *wm_path, const uint8_t *buf, size_t len) {
    FILE *fp;
    if (!wm_path || !*wm_path || !buf || len == 0) return;
#ifndef _WIN32
    {
        char tmp_path[512];
        int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", wm_path, (long)getpid());
        if (n > 0 && (size_t)n < sizeof(tmp_path)) {
            fp = fopen(tmp_path, "wb");
            if (fp) {
                if (fwrite(buf, 1, len, fp) == len && fflush(fp) == 0) {
                    fclose(fp);
                    if (rename(tmp_path, wm_path) == 0) {
                        return;
                    }
                    unlink(tmp_path);
                    return;
                }
                fclose(fp);
                unlink(tmp_path);
            }
        }
    }
#endif
    fp = fopen(wm_path, "wb");
    if (fp) {
        (void)fwrite(buf, 1, len, fp);
        fclose(fp);
    }
}

/*
 * Verify signed CRL, monotonic anti-rollback watermark, and signed .whalelic runtime
 * license BEFORE decrypting any payload. Updates WALLPHP_G(lic_*) request cache.
 *
 * Returns 1 on allow, 0 on fail-closed reject (with diagnostic in err_buf).
 */
static int wallphp_enforce_runtime_governance(
    const uint8_t pub_key[32],
    int64_t now_unix,
    const char *frame_key_id,
    const char *frame_product_id,
    int license_mandatory,
    char *err_buf,
    size_t err_buf_len
) {
    const char *crl_path = whalephp_eff_revocation_file();
    const char *wm_path = whalephp_eff_watermark_file();
    const char *lic_path = whalephp_eff_license_file();
    uint8_t *crl_bytes = NULL;
    size_t crl_len = 0;

    /* 1. Signed CRL check (mandatory if whalephp.require_signed_crl=1 or revocation_file is set) */
    if (WALLPHP_G(require_signed_crl) && crl_path[0] == '\0') {
        snprintf(err_buf, err_buf_len, "whalephp.require_signed_crl=1 requires a readable whalephp.revocation_file");
        return 0;
    }
    if (crl_path[0] != '\0') {
        int rc;
        crl_bytes = wallphp_read_bounded_file(crl_path, WALLPHP_MAX_META_BYTES, &crl_len);
        if (!crl_bytes || crl_len == 0) {
            snprintf(err_buf, err_buf_len, "unable to read signed revocation file '%s'", crl_path);
            return 0;
        }
        rc = wallphp_native_verify_signed_crl(
            crl_bytes,
            crl_len,
            pub_key,
            32,
            now_unix,
            (frame_key_id && frame_key_id[0]) ? frame_key_id : NULL,
            NULL,
            err_buf,
            err_buf_len
        );
        if (rc != WALLPHP_OK) {
            efree(crl_bytes);
            return 0;
        }
    }

    /* 2. Monotonic anti-rollback clock watermark */
    if (wm_path[0] != '\0') {
        uint8_t *wm_bytes = NULL;
        size_t wm_len = 0;
        uint8_t *updated_buf = NULL;
        size_t updated_len = 0;
        int rc;

        wm_bytes = wallphp_read_bounded_file(wm_path, 4096u, &wm_len);
        rc = wallphp_native_check_watermark(
            wm_bytes,
            wm_len,
            pub_key,
            32,
            WALLPHP_G(machine_fp),
            now_unix,
            &updated_buf,
            &updated_len,
            err_buf,
            err_buf_len
        );
        if (wm_bytes) efree(wm_bytes);
        if (rc != WALLPHP_OK) {
            if (updated_buf) wallphp_native_free_buffer(updated_buf, updated_len);
            if (crl_bytes) efree(crl_bytes);
            return 0;
        }
        if (updated_buf && updated_len > 0) {
            wallphp_persist_watermark_best_effort(wm_path, updated_buf, updated_len);
            wallphp_native_free_buffer(updated_buf, updated_len);
        }
    }

    /* 3. Signed customer .whalelic runtime license verification */
    if (license_mandatory || lic_path[0] != '\0') {
        uint8_t *lic_bytes = NULL;
        size_t lic_len = 0;
        int64_t expires_unix = 0;
        int rc;

        WALLPHP_G(lic_evaluated) = 1;
        WALLPHP_G(lic_verified) = 0;
        WALLPHP_G(lic_id)[0] = '\0';
        WALLPHP_G(lic_plan)[0] = '\0';
        WALLPHP_G(lic_product_id)[0] = '\0';
        WALLPHP_G(lic_features_csv)[0] = '\0';
        WALLPHP_G(lic_expires_unix) = 0;
        WALLPHP_G(lic_error)[0] = '\0';

        if (lic_path[0] == '\0') {
            snprintf(err_buf, err_buf_len, "protected artifact requires a verified .whalelic license (set whalephp.license_file)");
            wallphp_copy_str(WALLPHP_G(lic_error), sizeof(WALLPHP_G(lic_error)), err_buf, strlen(err_buf));
            if (crl_bytes) efree(crl_bytes);
            return 0;
        }

        lic_bytes = wallphp_read_bounded_file(lic_path, WALLPHP_MAX_META_BYTES, &lic_len);
        if (!lic_bytes || lic_len == 0) {
            snprintf(err_buf, err_buf_len, "unable to read .whalelic license file '%s'", lic_path);
            wallphp_copy_str(WALLPHP_G(lic_error), sizeof(WALLPHP_G(lic_error)), err_buf, strlen(err_buf));
            if (crl_bytes) efree(crl_bytes);
            return 0;
        }

        rc = wallphp_native_verify_runtime_license(
            lic_bytes,
            lic_len,
            pub_key,
            32,
            crl_bytes,
            crl_len,
            (uint32_t)PHP_VERSION_ID,
            now_unix,
            WALLPHP_G(rinit_host),
            WALLPHP_G(rinit_server_ip),
            WALLPHP_G(machine_fp),
            (frame_product_id && frame_product_id[0]) ? frame_product_id : NULL,
            WALLPHP_G(lic_id),
            sizeof(WALLPHP_G(lic_id)),
            WALLPHP_G(lic_plan),
            sizeof(WALLPHP_G(lic_plan)),
            WALLPHP_G(lic_features_csv),
            sizeof(WALLPHP_G(lic_features_csv)),
            &expires_unix,
            err_buf,
            err_buf_len
        );
        efree(lic_bytes);

        if (rc != WALLPHP_OK) {
            wallphp_copy_str(WALLPHP_G(lic_error), sizeof(WALLPHP_G(lic_error)), err_buf, strlen(err_buf));
            if (crl_bytes) efree(crl_bytes);
            return 0;
        }

        WALLPHP_G(lic_verified) = 1;
        WALLPHP_G(lic_expires_unix) = expires_unix;
        if (frame_product_id && frame_product_id[0]) {
            wallphp_copy_str(WALLPHP_G(lic_product_id), sizeof(WALLPHP_G(lic_product_id)), frame_product_id, strlen(frame_product_id));
        }
    }

    if (crl_bytes) efree(crl_bytes);
    return 1;
}

/* Lazy license evaluation helper for whalephp_license_*() called from unprotected bootstrap scripts */
static void wallphp_ensure_license_evaluated(void) {
    uint8_t mk[32], pk[32];
    int has_mk = 0, has_pk = 0;
    char err_buf[256];

    if (WALLPHP_G(lic_evaluated)) {
        return;
    }
    WALLPHP_G(lic_evaluated) = 1;
    WALLPHP_G(lic_verified) = 0;

    if (whalephp_eff_license_file()[0] == '\0') {
        snprintf(WALLPHP_G(lic_error), sizeof(WALLPHP_G(lic_error)), "no whalephp.license_file configured");
        return;
    }

    wallphp_resolve_keys_for_id(NULL, mk, &has_mk, pk, &has_pk);
    wallphp_secure_zero(mk, sizeof(mk));
    if (!has_pk) {
        wallphp_secure_zero(pk, sizeof(pk));
        snprintf(WALLPHP_G(lic_error), sizeof(WALLPHP_G(lic_error)), "missing whalephp.public_key for license verification");
        return;
    }

    err_buf[0] = '\0';
    (void)wallphp_enforce_runtime_governance(pk, (int64_t)time(NULL), NULL, NULL, 1, err_buf, sizeof(err_buf));
    wallphp_secure_zero(pk, sizeof(pk));
}

static zend_op_array *wallphp_compile_file(zend_file_handle *file_handle, int type) {
    const char *raw_name = NULL;
    size_t raw_len = 0;
    zend_string *resolved = NULL;
    const char *fs_path = NULL;
    uint8_t *file_bytes = NULL;
    size_t file_len = 0;
    int read_rc;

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

    /* Atomic single-open inspect + read (zero double-open TOCTOU) */
    read_rc = wallphp_open_and_read_if_protected(fs_path, &file_bytes, &file_len);
    if (read_rc == 0) {
        if (resolved) zend_string_release(resolved);
        return wallphp_orig_compile_file(file_handle, type);
    }

    /* Protected WhalePHP file detected — enforce hostile runtime guard, CKL, CRL, watermark, .whalelic, & decrypt fail-closed */
    {
        uint8_t master_key[32];
        uint8_t pub_key[32];
        int has_master = 0;
        int has_pub = 0;
        char frame_key_id[136];
        char frame_product_id[136];
        uint32_t peek_flags = 0;
        char err_buf[256];
        uint32_t out_flags = 0;
        uint8_t *plain_buf = NULL;
        size_t plain_len = 0;
        int rc;
        int strip_open_tag = 0;
        int64_t now_unix = (int64_t)time(NULL);
        const char *display_name = whalephp_eff_hide_error_paths() ? "[protected-script]" : raw_name;
        zend_op_array *op_array = NULL;
        zend_string *opened_zstr = NULL;

#if PHP_VERSION_ID < 80200
        strip_open_tag = 1;
#endif

        err_buf[0] = '\0';
        frame_key_id[0] = '\0';
        frame_product_id[0] = '\0';

        if (read_rc < 0 || !file_bytes) {
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WhalePHP Loader: unable to read protected file '%s'", display_name);
            return NULL;
        }

        /* Peek unverified header metadata for pre-decrypt checks (signature still verified by Rust core!) */
        (void)wallphp_native_peek_header_info(
            file_bytes,
            file_len,
            frame_key_id,
            sizeof(frame_key_id),
            frame_product_id,
            sizeof(frame_product_id),
            &peek_flags
        );

        /* PRE-DECRYPT anti-introspection / anti-debugger / LD_PRELOAD / zend_extensions guard */
        if (whalephp_eff_strict_runtime() || (peek_flags & WALLPHP_FLAG_STRICT_RUNTIME)) {
            const char *blocked = wallphp_detect_hostile_runtime();
            if (blocked != NULL) {
                efree(file_bytes);
                if (resolved) zend_string_release(resolved);
                zend_error_noreturn(E_COMPILE_ERROR,
                    "WhalePHP Loader blocked execution before decryption under strict runtime policy (detected %s)",
                    blocked);
                return NULL;
            }
        }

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

        /* PRE-DECRYPT signed CRL, monotonic clock watermark, and signed .whalelic enforcement */
        if (!wallphp_enforce_runtime_governance(
                pub_key,
                now_unix,
                frame_key_id,
                frame_product_id,
                (peek_flags & WALLPHP_FLAG_LICENSE_REQUIRED) ? 1 : 0,
                err_buf,
                sizeof(err_buf))) {
            wallphp_secure_zero(master_key, sizeof(master_key));
            wallphp_secure_zero(pub_key, sizeof(pub_key));
            efree(file_bytes);
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WhalePHP Loader rejected protected file '%s': %s",
                display_name,
                err_buf[0] ? err_buf : "runtime license/governance verification failed");
            return NULL;
        }

        rc = wallphp_native_open_payload(
            file_bytes,
            file_len,
            master_key,
            sizeof(master_key),
            pub_key,
            sizeof(pub_key),
            (uint32_t)PHP_VERSION_ID,
            now_unix,
            WALLPHP_G(rinit_host),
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

        /* Defense-in-depth post-verify check if verified flags elevated STRICT_RUNTIME or LICENSE_REQUIRED */
        if ((out_flags & WALLPHP_FLAG_STRICT_RUNTIME) && !(peek_flags & WALLPHP_FLAG_STRICT_RUNTIME) && !whalephp_eff_strict_runtime()) {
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
        if ((out_flags & WALLPHP_FLAG_LICENSE_REQUIRED) && !WALLPHP_G(lic_verified)) {
            wallphp_native_free_buffer(plain_buf, plain_len);
            if (resolved) zend_string_release(resolved);
            zend_error_noreturn(E_COMPILE_ERROR,
                "WhalePHP Loader rejected protected file '%s': verified .whalelic license required",
                display_name);
            return NULL;
        }

        /* Register resolved file path so require_once/include_once and __FILE__/__DIR__ work natively */
        opened_zstr = file_handle->opened_path
            ? zend_string_copy(file_handle->opened_path)
            : (resolved ? zend_string_copy(resolved) : zend_string_init(fs_path, strlen(fs_path), 0));

        if (!file_handle->opened_path) {
            file_handle->opened_path = zend_string_copy(opened_zstr);
        }
        zend_hash_add_empty_element(&EG(included_files), opened_zstr);

        /* Compile decrypted payload directly into Zend opcodes in RAM — ZERO eval(), ZERO temp files. */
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

/* INI entries: canonical whalephp.* + backward-compatible wallphp.* aliases (all PHP_INI_SYSTEM) */
PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("whalephp.public_key",           "",  PHP_INI_SYSTEM, OnUpdateString, public_key,               zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.master_key",           "",  PHP_INI_SYSTEM, OnUpdateString, master_key,               zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.decrypt_key",          "",  PHP_INI_SYSTEM, OnUpdateString, decrypt_key,              zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.key_file",             "",  PHP_INI_SYSTEM, OnUpdateString, key_file,                 zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.allowed_host",         "",  PHP_INI_SYSTEM, OnUpdateString, allowed_host,             zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.revoked_keys",         "",  PHP_INI_SYSTEM, OnUpdateString, revoked_keys,             zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.license_file",         "",  PHP_INI_SYSTEM, OnUpdateString, license_file,             zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.revocation_file",      "",  PHP_INI_SYSTEM, OnUpdateString, revocation_file,          zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.watermark_file",       "",  PHP_INI_SYSTEM, OnUpdateString, watermark_file,           zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("whalephp.server_ip",            "",  PHP_INI_SYSTEM, OnUpdateString, server_ip,                zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.require_signed_crl", "0", PHP_INI_SYSTEM, OnUpdateBool,   require_signed_crl,       zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.strict_runtime",     "1", PHP_INI_SYSTEM, OnUpdateBool,   strict_runtime,           zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.disable_core_dumps", "1", PHP_INI_SYSTEM, OnUpdateBool,   disable_core_dumps,       zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.hide_error_paths",   "0", PHP_INI_SYSTEM, OnUpdateBool,   hide_error_paths,         zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("whalephp.scrub_debug_info",   "0", PHP_INI_SYSTEM, OnUpdateBool,   scrub_debug_info,         zend_wallphp_loader_globals, wallphp_loader_globals)

    STD_PHP_INI_ENTRY("wallphp.public_key",            "",  PHP_INI_SYSTEM, OnUpdateString, legacy_public_key,        zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.decrypt_key",           "",  PHP_INI_SYSTEM, OnUpdateString, legacy_decrypt_key,       zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.key_file",              "",  PHP_INI_SYSTEM, OnUpdateString, legacy_key_file,          zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_ENTRY("wallphp.allowed_host",          "",  PHP_INI_SYSTEM, OnUpdateString, legacy_allowed_host,      zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.strict_runtime",      "1", PHP_INI_SYSTEM, OnUpdateBool,   legacy_strict_runtime,    zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.disable_core_dumps",  "1", PHP_INI_SYSTEM, OnUpdateBool,   legacy_disable_core_dumps,zend_wallphp_loader_globals, wallphp_loader_globals)
    STD_PHP_INI_BOOLEAN("wallphp.hide_error_paths",    "0", PHP_INI_SYSTEM, OnUpdateBool,   legacy_hide_error_paths,  zend_wallphp_loader_globals, wallphp_loader_globals)
PHP_INI_END()

static void php_wallphp_loader_init_globals(zend_wallphp_loader_globals *globals) {
    memset(globals, 0, sizeof(*globals));
    globals->strict_runtime = 1;
    globals->disable_core_dumps = 1;
    globals->legacy_strict_runtime = 1;
    globals->legacy_disable_core_dumps = 1;
#ifndef WHALEPHP_RUNTIME_ONLY
    globals->bc_capture_strip_semantics = 1;
#endif
}

PHP_MINIT_FUNCTION(whalephp) {
    ZEND_INIT_MODULE_GLOBALS(wallphp_loader, php_wallphp_loader_init_globals, NULL);
    REGISTER_INI_ENTRIES();
    wallphp_compute_machine_fp(WALLPHP_G(machine_fp));

#if PHP_VERSION_ID >= 70400
    (void)zend_add_system_entropy("whalephp", "format", "WPHP04-2.0.0", 12);
#endif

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
#ifndef WHALEPHP_RUNTIME_ONLY
    WALLPHP_G(bc_capture_active) = 0;
    WALLPHP_G(bc_capture_strip_semantics) = 1;
    WALLPHP_G(bc_capture_string_vault) = 0;
    WALLPHP_G(bc_capture_private_symbols) = 0;
    WALLPHP_G(bc_captured_buf) = NULL;
    WALLPHP_G(bc_captured_len) = 0;
    WALLPHP_G(bc_capture_err)[0] = '\0';
#endif
    WALLPHP_G(bc_inject_buf) = NULL;
    WALLPHP_G(bc_inject_len) = 0;
    WALLPHP_G(bc_inject_ok) = 0;
    WALLPHP_G(bc_inject_err)[0] = '\0';

    WALLPHP_G(lic_evaluated) = 0;
    WALLPHP_G(lic_verified) = 0;
    WALLPHP_G(lic_id)[0] = '\0';
    WALLPHP_G(lic_plan)[0] = '\0';
    WALLPHP_G(lic_product_id)[0] = '\0';
    WALLPHP_G(lic_features_csv)[0] = '\0';
    WALLPHP_G(lic_expires_unix) = 0;
    WALLPHP_G(lic_error)[0] = '\0';

    wallphp_capture_rinit_sapi_identity();
    return SUCCESS;
}

PHP_MINFO_FUNCTION(whalephp) {
    php_info_print_table_start();
    php_info_print_table_header(2, "WhalePHP Native Zend Loader", "enabled");
    php_info_print_table_row(2, "Extension Name", PHP_WALLPHP_LOADER_EXTNAME);
    php_info_print_table_row(2, "Extension Version", PHP_WALLPHP_LOADER_VERSION);
#ifdef WHALEPHP_RUNTIME_ONLY
    php_info_print_table_row(2, "Build Profile", "runtime-only (hardened, 1 exported ELF symbol)");
#else
    php_info_print_table_row(2, "Build Profile", "builder (workstation/CI AST bytecode compiler)");
#endif
    php_info_print_table_row(2, "Rust Crypto Core", wallphp_native_version());
    php_info_print_table_row(2, "Formats", "WPHP04 (String Vault + Runtime License + WPHPBC04), WPHP03, WPHP02, WPHP01");
    php_info_print_table_row(2, "Runtime Licensing", "Ed25519 .whalelic + Signed CRL + HMAC Anti-Rollback Watermark");
    php_info_print_table_row(2, "Hostile Runtime Guard", "Pre-decrypt zend_extensions allowlist + LD_PRELOAD + /proc/self/maps + TracerPid");
    php_info_print_table_row(2, "Core Dump Protection", whalephp_eff_disable_core_dumps() ? "enabled (PR_SET_DUMPABLE=0, RLIMIT_CORE=0)" : "disabled");
    php_info_print_table_end();
    DISPLAY_INI_ENTRIES();
}

/* PHP Function Argument Info (mandatory in PHP 8+) */
ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_void, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_feature, 0, 0, 1)
    ZEND_ARG_INFO(0, feature)
ZEND_END_ARG_INFO()

#ifndef WHALEPHP_RUNTIME_ONLY
ZEND_BEGIN_ARG_INFO_EX(arginfo_wallphp_compile_bytecode, 0, 0, 1)
    ZEND_ARG_INFO(0, input)
    ZEND_ARG_INFO(0, is_file)
    ZEND_ARG_INFO(0, strip_semantics)
    ZEND_ARG_INFO(0, use_string_vault)
    ZEND_ARG_INFO(0, strip_private_symbols)
ZEND_END_ARG_INFO()
#endif

PHP_FUNCTION(whalephp_version) {
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_STRING(PHP_WALLPHP_LOADER_VERSION);
}

PHP_FUNCTION(whalephp_abi) {
    ZEND_PARSE_PARAMETERS_NONE();
    array_init(return_value);
    add_assoc_string(return_value, "extension_name", PHP_WALLPHP_LOADER_EXTNAME);
    add_assoc_string(return_value, "extension_version", PHP_WALLPHP_LOADER_VERSION);
#ifdef WHALEPHP_RUNTIME_ONLY
    add_assoc_string(return_value, "build_profile", "runtime-only");
    add_assoc_bool(return_value, "compiler_enabled", 0);
#else
    add_assoc_string(return_value, "build_profile", "builder");
    add_assoc_bool(return_value, "compiler_enabled", 1);
#endif
    add_assoc_string(return_value, "core_version", (char *)wallphp_native_version());
    add_assoc_string(return_value, "php_version", PHP_VERSION);
    add_assoc_long(return_value, "php_version_id", PHP_VERSION_ID);
    add_assoc_long(return_value, "zend_module_api_no", ZEND_MODULE_API_NO);
    add_assoc_bool(return_value, "bytecode_supported", 1);
    add_assoc_bool(return_value, "semantic_stripping_supported", 1);
    add_assoc_bool(return_value, "string_vault_supported", 1);
    add_assoc_bool(return_value, "runtime_licensing_supported", 1);
    add_assoc_bool(return_value, "signed_crl_supported", 1);
    add_assoc_bool(return_value, "revocation_supported", 1);
    add_assoc_string(return_value, "bytecode_format", WALLPHP_BC_MAGIC_V4);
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
#ifdef WHALEPHP_RUNTIME_ONLY
    add_assoc_string(return_value, "build_profile", "runtime-only");
#else
    add_assoc_string(return_value, "build_profile", "builder");
#endif
    add_assoc_string(return_value, "format", "WPHP04");
    add_assoc_string(return_value, "version", PHP_WALLPHP_LOADER_VERSION);
    add_assoc_string(return_value, "core", (char *)wallphp_native_version());
    add_assoc_string(return_value, "php_version", PHP_VERSION);
    add_assoc_long(return_value, "php_version_id", PHP_VERSION_ID);
    add_assoc_long(return_value, "zend_module_api_no", ZEND_MODULE_API_NO);
    add_assoc_string(return_value, "sapi", (char *)(sapi_module.name ? sapi_module.name : "unknown"));
    add_assoc_bool(return_value, "strict_runtime", whalephp_eff_strict_runtime() ? 1 : 0);
    add_assoc_bool(return_value, "disable_core_dumps", whalephp_eff_disable_core_dumps() ? 1 : 0);
    add_assoc_bool(return_value, "hide_error_paths", whalephp_eff_hide_error_paths() ? 1 : 0);
    add_assoc_bool(return_value, "scrub_debug_info", whalephp_eff_scrub_debug_info() ? 1 : 0);
    add_assoc_bool(return_value, "require_signed_crl", WALLPHP_G(require_signed_crl) ? 1 : 0);
    add_assoc_bool(return_value, "key_rotation_supported", 1);
    add_assoc_bool(return_value, "revocation_supported", 1);
    add_assoc_bool(return_value, "signed_crl_supported", 1);
    add_assoc_bool(return_value, "runtime_licensing_supported", 1);
    add_assoc_bool(return_value, "bytecode_supported", 1);
    add_assoc_bool(return_value, "semantic_stripping_supported", 1);
    add_assoc_bool(return_value, "string_vault_supported", 1);
    add_assoc_string(return_value, "bytecode_format", WALLPHP_BC_MAGIC_V4);
    add_assoc_bool(return_value, "has_master_key", has_mk ? 1 : 0);
    add_assoc_bool(return_value, "has_public_key", has_pk ? 1 : 0);
    add_assoc_bool(return_value, "has_license_file", whalephp_eff_license_file()[0] != '\0' ? 1 : 0);
    add_assoc_bool(return_value, "license_verified", WALLPHP_G(lic_verified) ? 1 : 0);
    add_assoc_long(return_value, "protected_files_loaded", WALLPHP_G(files_loaded));
    add_assoc_long(return_value, "bytecode_files_loaded", WALLPHP_G(bytecode_files_loaded));
    add_assoc_bool(return_value, "uses_userland_eval", 0);
}

/* Native C PHP API: whalephp_license_status(): array */
PHP_FUNCTION(whalephp_license_status) {
    zval features_arr;
    const char *p;

    ZEND_PARSE_PARAMETERS_NONE();
    wallphp_ensure_license_evaluated();

    array_init(return_value);
    add_assoc_bool(return_value, "verified", WALLPHP_G(lic_verified) ? 1 : 0);
    add_assoc_string(return_value, "license_id", WALLPHP_G(lic_id));
    add_assoc_string(return_value, "plan_code", WALLPHP_G(lic_plan));
    add_assoc_string(return_value, "product_id", WALLPHP_G(lic_product_id));
    add_assoc_long(return_value, "expires_at", (zend_long)WALLPHP_G(lic_expires_unix));
    add_assoc_string(return_value, "error", WALLPHP_G(lic_error));

    array_init(&features_arr);
    p = WALLPHP_G(lic_features_csv);
    while (*p) {
        const char *start;
        const char *end;
        while (*p && (*p == ',' || isspace((unsigned char)*p))) p++;
        if (!*p) break;
        start = p;
        while (*p && *p != ',') p++;
        end = p;
        while (end > start && isspace((unsigned char)end[-1])) end--;
        if (end > start) {
            add_next_index_stringl(&features_arr, start, (size_t)(end - start));
        }
    }
    add_assoc_zval(return_value, "features", &features_arr);
}

/* Native C PHP API: whalephp_license_has_feature(string $feature): bool */
PHP_FUNCTION(whalephp_license_has_feature) {
    char *feature = NULL;
    size_t feature_len = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STRING(feature, feature_len)
    ZEND_PARSE_PARAMETERS_END();

    if (feature_len == 0) {
        RETURN_FALSE;
    }
    wallphp_ensure_license_evaluated();
    if (!WALLPHP_G(lic_verified)) {
        RETURN_FALSE;
    }
    if (wallphp_csv_contains_token(WALLPHP_G(lic_features_csv), "*") ||
        wallphp_csv_contains_token(WALLPHP_G(lic_features_csv), feature)) {
        RETURN_TRUE;
    }
    RETURN_FALSE;
}

/* Native C PHP API: whalephp_license_require(string $feature): bool */
PHP_FUNCTION(whalephp_license_require) {
    char *feature = NULL;
    size_t feature_len = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STRING(feature, feature_len)
    ZEND_PARSE_PARAMETERS_END();

    wallphp_ensure_license_evaluated();
    if (!WALLPHP_G(lic_verified)) {
        zend_throw_exception_ex(
            zend_ce_exception,
            403,
            "WhalePHP license check failed: %s",
            WALLPHP_G(lic_error)[0] ? WALLPHP_G(lic_error) : "no verified runtime license"
        );
        RETURN_THROWS();
    }
    if (feature_len > 0 &&
        !wallphp_csv_contains_token(WALLPHP_G(lic_features_csv), "*") &&
        !wallphp_csv_contains_token(WALLPHP_G(lic_features_csv), feature)) {
        zend_throw_exception_ex(
            zend_ce_exception,
            403,
            "WhalePHP license '%s' does not entitle feature '%.*s'",
            WALLPHP_G(lic_id),
            (int)feature_len,
            feature
        );
        RETURN_THROWS();
    }
    RETURN_TRUE;
}

#ifndef WHALEPHP_RUNTIME_ONLY
/*
 * Build-time only (excluded from production WHALEPHP_RUNTIME_ONLY .so):
 * Compile a PHP file (default) or PHP source string into binary WPHPBC04/WPHPBC03/WPHPBC02
 * Zend AST-bytecode with zero source text or docblocks.
 */
PHP_FUNCTION(whalephp_compile_bytecode) {
    char *input = NULL;
    size_t input_len = 0;
    zend_bool is_file = 1;
    zend_bool strip_semantics = 1;
    zend_bool use_string_vault = 0;
    zend_bool strip_private_symbols = 0;
    zend_op_array *op_array = NULL;

    ZEND_PARSE_PARAMETERS_START(1, 5)
        Z_PARAM_STRING(input, input_len)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(is_file)
        Z_PARAM_BOOL(strip_semantics)
        Z_PARAM_BOOL(use_string_vault)
        Z_PARAM_BOOL(strip_private_symbols)
    ZEND_PARSE_PARAMETERS_END();

    if (input_len == 0) {
        zend_throw_exception(zend_ce_exception, "WhalePHP bytecode compiler input is empty", 0);
        RETURN_THROWS();
    }

    WALLPHP_G(bc_capture_active) = 1;
    WALLPHP_G(bc_capture_strip_semantics) = strip_semantics ? 1 : 0;
    WALLPHP_G(bc_capture_string_vault) = use_string_vault ? 1 : 0;
    WALLPHP_G(bc_capture_private_symbols) = strip_private_symbols ? 1 : 0;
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
#endif /* !WHALEPHP_RUNTIME_ONLY */

static const zend_function_entry whalephp_functions[] = {
    PHP_FE(whalephp_version,                arginfo_wallphp_void)
    PHP_FE(whalephp_abi,                    arginfo_wallphp_void)
    PHP_FE(whalephp_info,                   arginfo_wallphp_void)
    PHP_FE(whalephp_license_status,         arginfo_wallphp_void)
    PHP_FE(whalephp_license_has_feature,    arginfo_wallphp_feature)
    PHP_FE(whalephp_license_require,        arginfo_wallphp_feature)
#ifndef WHALEPHP_RUNTIME_ONLY
    PHP_FE(whalephp_compile_bytecode,       arginfo_wallphp_compile_bytecode)
#endif
    /* Backward-compatible function aliases */
    PHP_FALIAS(wallphp_loader_version,          whalephp_version,          arginfo_wallphp_void)
    PHP_FALIAS(wallphp_loader_abi,              whalephp_abi,              arginfo_wallphp_void)
    PHP_FALIAS(wallphp_loader_info,             whalephp_info,             arginfo_wallphp_void)
#ifndef WHALEPHP_RUNTIME_ONLY
    PHP_FALIAS(wallphp_loader_compile_bytecode, whalephp_compile_bytecode, arginfo_wallphp_compile_bytecode)
#endif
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
