#ifndef PHP_WALLPHP_LOADER_H
#define PHP_WALLPHP_LOADER_H

extern zend_module_entry whalephp_module_entry;
#define phpext_whalephp_ptr &whalephp_module_entry
#define phpext_wallphp_loader_ptr &whalephp_module_entry

#define PHP_WALLPHP_LOADER_VERSION "2.0.0"
#define PHP_WALLPHP_LOADER_EXTNAME "whalephp"

#ifdef ZTS
#include "TSRM.h"
#endif

ZEND_BEGIN_MODULE_GLOBALS(wallphp_loader)
    /* Primary whalephp.* PHP_INI_SYSTEM entries */
    char *public_key;
    char *master_key;
    char *decrypt_key;
    char *key_file;
    char *allowed_host;
    char *revoked_keys;
    char *license_file;
    char *revocation_file;
    char *watermark_file;
    char *server_ip;
    zend_bool require_signed_crl;
    zend_bool strict_runtime;
    zend_bool disable_core_dumps;
    zend_bool hide_error_paths;
    zend_bool scrub_debug_info;

    /* Backward-compatible wallphp.* INI aliases (distinct fields to prevent REGISTER_INI_ENTRIES clobber) */
    char *legacy_public_key;
    char *legacy_decrypt_key;
    char *legacy_key_file;
    char *legacy_allowed_host;
    zend_bool legacy_strict_runtime;
    zend_bool legacy_disable_core_dumps;
    zend_bool legacy_hide_error_paths;

    /* Per-process telemetry counters (never contain secrets or plaintext) */
    zend_long files_loaded;
    zend_long bytecode_files_loaded;

    /* Immutable per-request SAPI snapshot captured in RINIT before userland PHP executes */
    char rinit_host[256];
    char rinit_server_ip[128];
    char machine_fp[65];

    /* Active per-request verified .whalelic runtime license state */
    zend_bool lic_evaluated;
    zend_bool lic_verified;
    char lic_id[128];
    char lic_plan[64];
    char lic_product_id[128];
    char lic_features_csv[512];
    int64_t lic_expires_unix;
    char lic_error[256];

#ifndef WHALEPHP_RUNTIME_ONLY
    /* Build-time WPHPBC04/WPHPBC03/WPHPBC02 AST capture state (compiled out of runtime-only .so) */
    zend_bool bc_capture_active;
    zend_bool bc_capture_strip_semantics;
    zend_bool bc_capture_string_vault;
    zend_bool bc_capture_private_symbols;
    uint8_t *bc_captured_buf;
    size_t bc_captured_len;
    char bc_capture_err[256];
#endif

    /* Scoped per-request WPHPBC04/WPHPBC03/WPHPBC02 AST injection state */
    const uint8_t *bc_inject_buf;
    size_t bc_inject_len;
    zend_bool bc_inject_ok;
    char bc_inject_err[256];
ZEND_END_MODULE_GLOBALS(wallphp_loader)

#ifdef ZTS
#define WALLPHP_G(v) ZEND_TSRMG(wallphp_loader_globals_id, zend_wallphp_loader_globals *, v)
#else
#define WALLPHP_G(v) (wallphp_loader_globals.v)
#endif

PHP_MINIT_FUNCTION(whalephp);
PHP_MSHUTDOWN_FUNCTION(whalephp);
PHP_RINIT_FUNCTION(whalephp);
PHP_MINFO_FUNCTION(whalephp);

PHP_FUNCTION(whalephp_version);
PHP_FUNCTION(whalephp_abi);
PHP_FUNCTION(whalephp_info);
PHP_FUNCTION(whalephp_license_status);
PHP_FUNCTION(whalephp_license_has_feature);
PHP_FUNCTION(whalephp_license_require);
#ifndef WHALEPHP_RUNTIME_ONLY
PHP_FUNCTION(whalephp_compile_bytecode);
#endif

#endif /* PHP_WALLPHP_LOADER_H */
