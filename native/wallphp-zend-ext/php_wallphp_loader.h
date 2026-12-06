#ifndef PHP_WALLPHP_LOADER_H
#define PHP_WALLPHP_LOADER_H

extern zend_module_entry wallphp_loader_module_entry;
#define phpext_wallphp_loader_ptr &wallphp_loader_module_entry

#define PHP_WALLPHP_LOADER_VERSION "0.9.0"
#define PHP_WALLPHP_LOADER_EXTNAME "wallphp_loader"

#ifdef ZTS
#include "TSRM.h"
#endif

ZEND_BEGIN_MODULE_GLOBALS(wallphp_loader)
    char *public_key;
    char *decrypt_key;
    char *key_file;
    char *allowed_host;
    zend_bool strict_runtime;
    zend_bool disable_core_dumps;
    zend_bool hide_error_paths;
    zend_long files_loaded;
    zend_long bytecode_files_loaded;
    /* Scoped per-request WPHPBC02 AST capture/injection state */
    zend_bool bc_capture_active;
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

PHP_MINIT_FUNCTION(wallphp_loader);
PHP_MSHUTDOWN_FUNCTION(wallphp_loader);
PHP_RINIT_FUNCTION(wallphp_loader);
PHP_MINFO_FUNCTION(wallphp_loader);

PHP_FUNCTION(wallphp_loader_version);
PHP_FUNCTION(wallphp_loader_abi);
PHP_FUNCTION(wallphp_loader_info);
PHP_FUNCTION(wallphp_loader_compile_bytecode);

#endif /* PHP_WALLPHP_LOADER_H */
