#ifndef PHP_WALLPHP_LOADER_H
#define PHP_WALLPHP_LOADER_H

extern zend_module_entry whalephp_module_entry;
#define phpext_whalephp_ptr &whalephp_module_entry
#define phpext_wallphp_loader_ptr &whalephp_module_entry

#define PHP_WALLPHP_LOADER_VERSION "1.0.0"
#define PHP_WALLPHP_LOADER_EXTNAME "whalephp"

#ifdef ZTS
#include "TSRM.h"
#endif

ZEND_BEGIN_MODULE_GLOBALS(wallphp_loader)
    /* Primary whalephp.* INI entries */
    char *public_key;
    char *master_key;
    char *decrypt_key;
    char *key_file;
    char *allowed_host;
    char *revoked_keys;
    zend_bool strict_runtime;
    zend_bool disable_core_dumps;
    zend_bool hide_error_paths;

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

    /* Scoped per-request WPHPBC03/WPHPBC02 AST capture & injection state */
    zend_bool bc_capture_active;
    zend_bool bc_capture_strip_semantics;
    uint8_t *bc_captured_buf;
    size_t bc_captured_len;
    char bc_capture_err[256];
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
PHP_FUNCTION(whalephp_compile_bytecode);

#endif /* PHP_WALLPHP_LOADER_H */
