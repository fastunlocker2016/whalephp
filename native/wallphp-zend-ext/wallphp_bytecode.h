#ifndef WALLPHP_BYTECODE_H
#define WALLPHP_BYTECODE_H

#include <stddef.h>
#include <stdint.h>
#include "Zend/zend_ast.h"

#define WALLPHP_BC_MAGIC                 "WPHPBC02"
#define WALLPHP_BC_MAGIC_V3              "WPHPBC03"
#define WALLPHP_BC_MAGIC_LEN             8u
#define WALLPHP_BC_HEADER_LEN            20u
#define WALLPHP_BC_FLAG_SEMANTIC_STRIPPED 1u
#define WALLPHP_BC_MAX_DEPTH             512u
#define WALLPHP_BC_MAX_NODES             200000u
#define WALLPHP_BC_MAX_LIST              65535u
#define WALLPHP_BC_MAX_STRING            (8u * 1024u * 1024u)
#define WALLPHP_BC_MAX_BYTES             (16u * 1024u * 1024u)

/*
 * Serialize a parsed Zend AST (CG(ast)) into a compact, little-endian WPHPBC03
 * (when strip_semantics != 0) or WPHPBC02 binary bytecode stream bound to
 * ZEND_MODULE_API_NO, permanently dropping doc_comment strings and PHP source text.
 *
 * When strip_semantics != 0, performs deterministic, scope-safe local-variable
 * alpha-renaming ($secretPrice -> $_w0) during serialization without mutating
 * Zend's AST, preserving parameters (named args / DI), superglobals, $this,
 * closure `use (...)` captures, static variables, and scopes using dynamic
 * variables ($$var), global, include/require/eval, arrow functions, or
 * compact/extract/get_defined_vars/parse_str.
 *
 * On success, allocates *out_buf via emalloc() with length *out_len and returns 1.
 * On failure, writes a human-readable diagnostic into err_buf and returns 0.
 */
int wallphp_bc_serialize_ast(
    const zend_ast *root,
    int strip_semantics,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
);

/*
 * Validate and deserialize a WPHPBC02 or WPHPBC03 binary bytecode stream directly
 * into the active CG(ast_arena), enforcing exact ZEND_MODULE_API_NO match,
 * recursion depth, node count, and strict byte bounds.
 *
 * On success, returns a newly constructed zend_ast* owned by CG(ast_arena).
 * On failure, cleans up partial strings, writes err_buf, and returns NULL.
 */
zend_ast *wallphp_bc_deserialize_ast(
    const uint8_t *buf,
    size_t len,
    char *err_buf,
    size_t err_buf_len
);

#endif /* WALLPHP_BYTECODE_H */
