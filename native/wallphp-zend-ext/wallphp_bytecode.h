#ifndef WALLPHP_BYTECODE_H
#define WALLPHP_BYTECODE_H

#include <stddef.h>
#include <stdint.h>
#include "Zend/zend_ast.h"

#define WALLPHP_BC_MAGIC                    "WPHPBC02"
#define WALLPHP_BC_MAGIC_V3                 "WPHPBC03"
#define WALLPHP_BC_MAGIC_V4                 "WPHPBC04"
#define WALLPHP_BC_MAGIC_LEN                8u
#define WALLPHP_BC_HEADER_LEN               20u
#define WALLPHP_BC_HEADER_LEN_V4            36u

#define WALLPHP_BC_FLAG_SEMANTIC_STRIPPED   (1u << 0)
#define WALLPHP_BC_FLAG_STRING_VAULT        (1u << 1)
#define WALLPHP_BC_FLAG_PRIVATE_SYMBOLS     (1u << 2)
#define WALLPHP_BC_FLAGS_V4_MASK            (WALLPHP_BC_FLAG_SEMANTIC_STRIPPED | WALLPHP_BC_FLAG_STRING_VAULT | WALLPHP_BC_FLAG_PRIVATE_SYMBOLS)

#define WALLPHP_BC_MAX_DEPTH                512u
#define WALLPHP_BC_MAX_NODES                200000u
#define WALLPHP_BC_MAX_LIST                 65535u
#define WALLPHP_BC_MAX_STRING               (8u * 1024u * 1024u)
#define WALLPHP_BC_MAX_BYTES                (16u * 1024u * 1024u)

#ifndef WHALEPHP_RUNTIME_ONLY
/*
 * Serialize a parsed Zend AST (CG(ast)) into a compact, little-endian WPHPBC04
 * (when string vault or private-symbol stripping is enabled), WPHPBC03
 * (semantic-stripped), or WPHPBC02 binary bytecode stream bound to
 * ZEND_MODULE_API_NO, permanently dropping doc_comment strings and PHP source text.
 *
 * Options:
 * - strip_semantics: deterministic, scope-safe local-variable alpha-renaming ($price -> $_w0).
 * - use_string_vault: per-file 16-byte random nonce + HKDF/SHA-256-CTR masking of every
 *   non-empty string in the binary bytecode stream so zero plaintext literals appear on disk
 *   or in decrypted WPHPBC04 buffers prior to Zend AST reconstruction.
 * - strip_private_symbols: opt-in conservative renaming of private constants/methods/properties
 *   on `final class` declarations with zero traits, zero magic reflection hooks, and zero
 *   dynamic dispatch ($this->$x / Reflection* / call_user_func / non-$this private access).
 *
 * On success, allocates *out_buf via emalloc() with length *out_len and returns 1.
 * On failure, writes a human-readable diagnostic into err_buf and returns 0.
 */
int wallphp_bc_serialize_ast_v4(
    const zend_ast *root,
    int strip_semantics,
    int use_string_vault,
    int strip_private_symbols,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
);

/* Legacy v1/v3 wrapper delegating to wallphp_bc_serialize_ast_v4 without v4 extensions. */
int wallphp_bc_serialize_ast(
    const zend_ast *root,
    int strip_semantics,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
);
#endif /* !WHALEPHP_RUNTIME_ONLY */

/*
 * Validate and deserialize a WPHPBC04, WPHPBC03, or WPHPBC02 binary bytecode stream
 * directly into the active CG(ast_arena), enforcing exact ZEND_MODULE_API_NO match,
 * recursion depth, node count, and strict byte bounds.
 *
 * When scrub_debug_info != 0, zeroes AST line numbers to reduce stack-trace leakage.
 *
 * On success, returns a newly constructed zend_ast* owned by CG(ast_arena).
 * On failure, cleans up partial strings, writes err_buf, and returns NULL.
 */
zend_ast *wallphp_bc_deserialize_ast_ex(
    const uint8_t *buf,
    size_t len,
    int scrub_debug_info,
    char *err_buf,
    size_t err_buf_len
);

zend_ast *wallphp_bc_deserialize_ast(
    const uint8_t *buf,
    size_t len,
    char *err_buf,
    size_t err_buf_len
);

#endif /* WALLPHP_BYTECODE_H */
