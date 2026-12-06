/*
 * WALLPHP First-Party Binary Zend AST-Bytecode Codec (WPHPBC02)
 *
 * Serializes PHP's parsed Zend AST (CG(ast)) into a strict, little-endian binary
 * representation bound to ZEND_MODULE_API_NO with zero PHP source text, zero comments,
 * and zero docblocks (all zend_ast_decl.doc_comment pointers are dropped to NULL).
 *
 * At runtime, wallphp_loader deserializes WPHPBC02 directly into CG(ast_arena) inside
 * zend_ast_process, letting PHP's native zend_compile_top_stmt() + pass_two() generate
 * a 100% native zend_op_array* compatible with PHP 8.1-8.5, OPcache, declare(strict_types=1),
 * attributes, enums, traits, closures, and Laravel 13.
 *
 * See docs/11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "Zend/zend_ast.h"
#include "Zend/zend_compile.h"

#include <stdio.h>
#include <string.h>

#include "wallphp_bytecode.h"

enum {
    WALLPHP_TAG_NULL     = 0,
    WALLPHP_TAG_ZVAL     = 1,
    WALLPHP_TAG_CONSTANT = 2,
    WALLPHP_TAG_LIST     = 3,
    WALLPHP_TAG_DECL     = 4,
    WALLPHP_TAG_NORMAL   = 5
};

enum {
    WALLPHP_ZV_UNDEF  = 0,
    WALLPHP_ZV_NULL   = 1,
    WALLPHP_ZV_FALSE  = 2,
    WALLPHP_ZV_TRUE   = 3,
    WALLPHP_ZV_LONG   = 4,
    WALLPHP_ZV_DOUBLE = 5,
    WALLPHP_ZV_STRING = 6
};

#if PHP_VERSION_ID >= 80400
#define WALLPHP_BC_MAX_ARITY 6u
#else
#define WALLPHP_BC_MAX_ARITY 5u
#endif

static int wallphp_ast_is_decl_node(const zend_ast *ast) {
    return zend_ast_is_special((zend_ast *)ast) && ast->kind >= ZEND_AST_FUNC_DECL;
}

static void wallphp_bc_set_err(char *err_buf, size_t err_buf_len, const char *msg) {
    if (!err_buf || err_buf_len == 0) {
        return;
    }
    snprintf(err_buf, err_buf_len, "%s", msg ? msg : "bytecode codec error");
}

/* ---------- Writer ---------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    uint32_t nodes;
    char *err_buf;
    size_t err_buf_len;
} wallphp_bc_writer;

static int writer_reserve(wallphp_bc_writer *w, size_t add) {
    size_t need;
    size_t new_cap;
    uint8_t *next;

    if (add > WALLPHP_BC_MAX_BYTES || w->len > WALLPHP_BC_MAX_BYTES - add) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC02 bytecode exceeds maximum size cap");
        return 0;
    }
    need = w->len + add;
    if (need <= w->cap) {
        return 1;
    }
    new_cap = w->cap ? w->cap : 4096u;
    while (new_cap < need) {
        if (new_cap > WALLPHP_BC_MAX_BYTES / 2u) {
            new_cap = WALLPHP_BC_MAX_BYTES;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap < need) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC02 allocation cap reached");
        return 0;
    }
    next = (uint8_t *)erealloc(w->data, new_cap);
    if (!next) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "out of memory serializing WPHPBC02");
        return 0;
    }
    w->data = next;
    w->cap = new_cap;
    return 1;
}

static int writer_put_bytes(wallphp_bc_writer *w, const void *src, size_t n) {
    if (n == 0) return 1;
    if (!writer_reserve(w, n)) return 0;
    memcpy(w->data + w->len, src, n);
    w->len += n;
    return 1;
}

static int writer_put_u8(wallphp_bc_writer *w, uint8_t v) {
    return writer_put_bytes(w, &v, 1);
}

static int writer_put_u16(wallphp_bc_writer *w, uint16_t v) {
    uint8_t b[2];
    b[0] = (uint8_t)(v & 0xffu);
    b[1] = (uint8_t)((v >> 8) & 0xffu);
    return writer_put_bytes(w, b, 2);
}

static int writer_put_u32(wallphp_bc_writer *w, uint32_t v) {
    uint8_t b[4];
    b[0] = (uint8_t)(v & 0xffu);
    b[1] = (uint8_t)((v >> 8) & 0xffu);
    b[2] = (uint8_t)((v >> 16) & 0xffu);
    b[3] = (uint8_t)((v >> 24) & 0xffu);
    return writer_put_bytes(w, b, 4);
}

static int writer_put_u64(wallphp_bc_writer *w, uint64_t v) {
    uint8_t b[8];
    int i;
    for (i = 0; i < 8; i++) {
        b[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
    return writer_put_bytes(w, b, 8);
}

static int writer_put_zstr(wallphp_bc_writer *w, const zend_string *s) {
    size_t slen = ZSTR_LEN(s);
    if (slen > WALLPHP_BC_MAX_STRING) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC02 string literal exceeds maximum cap");
        return 0;
    }
    if (!writer_put_u32(w, (uint32_t)slen)) return 0;
    return writer_put_bytes(w, ZSTR_VAL(s), slen);
}

static int serialize_node(wallphp_bc_writer *w, const zend_ast *ast, uint32_t depth) {
    if (depth > WALLPHP_BC_MAX_DEPTH) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC02 AST nesting depth limit exceeded");
        return 0;
    }
    if (!ast) {
        return writer_put_u8(w, WALLPHP_TAG_NULL);
    }
    if (++w->nodes > WALLPHP_BC_MAX_NODES) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC02 AST node count limit exceeded");
        return 0;
    }

    if (ast->kind == ZEND_AST_ZVAL) {
        const zend_ast_zval *zv_node = (const zend_ast_zval *)ast;
        const zval *zv = &zv_node->val;
        uint8_t zt = Z_TYPE_P(zv);
        uint32_t lineno = Z_LINENO_P(zv);

        if (!writer_put_u8(w, WALLPHP_TAG_ZVAL)) return 0;
        if (!writer_put_u16(w, (uint16_t)ast->attr)) return 0;
        if (!writer_put_u32(w, lineno)) return 0;

        switch (zt) {
            case IS_UNDEF:
                return writer_put_u8(w, WALLPHP_ZV_UNDEF);
            case IS_NULL:
                return writer_put_u8(w, WALLPHP_ZV_NULL);
            case IS_FALSE:
                return writer_put_u8(w, WALLPHP_ZV_FALSE);
            case IS_TRUE:
                return writer_put_u8(w, WALLPHP_ZV_TRUE);
            case IS_LONG: {
                int64_t lv = (int64_t)Z_LVAL_P(zv);
                if (!writer_put_u8(w, WALLPHP_ZV_LONG)) return 0;
                return writer_put_u64(w, (uint64_t)lv);
            }
            case IS_DOUBLE: {
                double dv = Z_DVAL_P(zv);
                uint64_t bits = 0;
                memcpy(&bits, &dv, sizeof(bits));
                if (!writer_put_u8(w, WALLPHP_ZV_DOUBLE)) return 0;
                return writer_put_u64(w, bits);
            }
            case IS_STRING:
                if (!writer_put_u8(w, WALLPHP_ZV_STRING)) return 0;
                return writer_put_zstr(w, Z_STR_P(zv));
            default: {
                char msg[96];
                snprintf(msg, sizeof(msg), "unsupported AST zval type %u for WPHPBC02", (unsigned)zt);
                wallphp_bc_set_err(w->err_buf, w->err_buf_len, msg);
                return 0;
            }
        }
    }

    if (ast->kind == ZEND_AST_CONSTANT) {
        const zend_ast_zval *c_node = (const zend_ast_zval *)ast;
        if (Z_TYPE(c_node->val) != IS_STRING) {
            wallphp_bc_set_err(w->err_buf, w->err_buf_len, "invalid ZEND_AST_CONSTANT value");
            return 0;
        }
        if (!writer_put_u8(w, WALLPHP_TAG_CONSTANT)) return 0;
        if (!writer_put_u16(w, (uint16_t)ast->attr)) return 0;
        if (!writer_put_u32(w, Z_LINENO(c_node->val))) return 0;
        return writer_put_zstr(w, Z_STR(c_node->val));
    }

    if (zend_ast_is_list((zend_ast *)ast)) {
        const zend_ast_list *list = (const zend_ast_list *)ast;
        uint32_t i;
        if (list->children > WALLPHP_BC_MAX_LIST) {
            wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC02 AST list length limit exceeded");
            return 0;
        }
        if (!writer_put_u8(w, WALLPHP_TAG_LIST)) return 0;
        if (!writer_put_u16(w, (uint16_t)list->kind)) return 0;
        if (!writer_put_u16(w, (uint16_t)list->attr)) return 0;
        if (!writer_put_u32(w, list->lineno)) return 0;
        if (!writer_put_u32(w, list->children)) return 0;
        for (i = 0; i < list->children; i++) {
            if (!serialize_node(w, list->child[i], depth + 1)) return 0;
        }
        return 1;
    }

    if (wallphp_ast_is_decl_node(ast)) {
        const zend_ast_decl *decl = (const zend_ast_decl *)ast;
        size_t i;
        if (!writer_put_u8(w, WALLPHP_TAG_DECL)) return 0;
        if (!writer_put_u16(w, (uint16_t)decl->kind)) return 0;
        if (!writer_put_u16(w, (uint16_t)decl->attr)) return 0;
        if (!writer_put_u32(w, decl->start_lineno)) return 0;
        if (!writer_put_u32(w, decl->end_lineno)) return 0;
        if (!writer_put_u32(w, decl->flags)) return 0;
        /* Always drop doc_comment to permanently strip developer docblocks from bytecode */
        if (decl->name) {
            if (!writer_put_u8(w, 1)) return 0;
            if (!writer_put_zstr(w, decl->name)) return 0;
        } else {
            if (!writer_put_u8(w, 0)) return 0;
        }
        for (i = 0; i < 5u; i++) {
            if (!serialize_node(w, decl->child[i], depth + 1)) return 0;
        }
        return 1;
    }

    if (zend_ast_is_special((zend_ast *)ast)) {
        char msg[96];
        snprintf(msg, sizeof(msg), "unsupported special AST kind %u for WPHPBC02", (unsigned)ast->kind);
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, msg);
        return 0;
    }

    /* Normal zend_ast with 0..WALLPHP_BC_MAX_ARITY children (5 on PHP 8.1-8.3, 6 on PHP 8.4+) */
    {
        uint32_t num_children = zend_ast_get_num_children((zend_ast *)ast);
        uint32_t i;
        if (num_children > WALLPHP_BC_MAX_ARITY) {
            char msg[96];
            snprintf(msg, sizeof(msg), "unsupported AST child arity %u for WPHPBC02", (unsigned)num_children);
            wallphp_bc_set_err(w->err_buf, w->err_buf_len, msg);
            return 0;
        }
        if (!writer_put_u8(w, WALLPHP_TAG_NORMAL)) return 0;
        if (!writer_put_u16(w, (uint16_t)ast->kind)) return 0;
        if (!writer_put_u16(w, (uint16_t)ast->attr)) return 0;
        if (!writer_put_u32(w, ast->lineno)) return 0;
        if (!writer_put_u8(w, (uint8_t)num_children)) return 0;
        for (i = 0; i < num_children; i++) {
            if (!serialize_node(w, ast->child[i], depth + 1)) return 0;
        }
        return 1;
    }
}

int wallphp_bc_serialize_ast(
    const zend_ast *root,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
) {
    wallphp_bc_writer w;
    memset(&w, 0, sizeof(w));
    w.err_buf = err_buf;
    w.err_buf_len = err_buf_len;

    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (!out_buf || !out_len) {
        wallphp_bc_set_err(err_buf, err_buf_len, "invalid output pointers for WPHPBC02 serializer");
        return 0;
    }

    /* 20-byte header: magic[8], zend_module_api_no[4], php_version_id[4], flags[4] */
    if (!writer_put_bytes(&w, WALLPHP_BC_MAGIC, WALLPHP_BC_MAGIC_LEN) ||
        !writer_put_u32(&w, (uint32_t)ZEND_MODULE_API_NO) ||
        !writer_put_u32(&w, (uint32_t)PHP_VERSION_ID) ||
        !writer_put_u32(&w, 0u)) {
        if (w.data) efree(w.data);
        return 0;
    }

    if (!serialize_node(&w, root, 0u)) {
        if (w.data) efree(w.data);
        return 0;
    }

    *out_buf = w.data;
    *out_len = w.len;
    return 1;
}

/* ---------- Reader ---------- */

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    uint32_t nodes;
    char *err_buf;
    size_t err_buf_len;
} wallphp_bc_reader;

static int reader_need(wallphp_bc_reader *r, size_t n) {
    if (n > r->len || r->pos > r->len - n) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "truncated WPHPBC02 bytecode stream");
        return 0;
    }
    return 1;
}

static int reader_get_u8(wallphp_bc_reader *r, uint8_t *out) {
    if (!reader_need(r, 1)) return 0;
    *out = r->data[r->pos++];
    return 1;
}

static int reader_get_u16(wallphp_bc_reader *r, uint16_t *out) {
    if (!reader_need(r, 2)) return 0;
    *out = (uint16_t)r->data[r->pos] | ((uint16_t)r->data[r->pos + 1] << 8);
    r->pos += 2;
    return 1;
}

static int reader_get_u32(wallphp_bc_reader *r, uint32_t *out) {
    if (!reader_need(r, 4)) return 0;
    *out = (uint32_t)r->data[r->pos]
        | ((uint32_t)r->data[r->pos + 1] << 8)
        | ((uint32_t)r->data[r->pos + 2] << 16)
        | ((uint32_t)r->data[r->pos + 3] << 24);
    r->pos += 4;
    return 1;
}

static int reader_get_u64(wallphp_bc_reader *r, uint64_t *out) {
    uint64_t v = 0;
    int i;
    if (!reader_need(r, 8)) return 0;
    for (i = 0; i < 8; i++) {
        v |= ((uint64_t)r->data[r->pos + i]) << (i * 8);
    }
    r->pos += 8;
    *out = v;
    return 1;
}

static zend_string *reader_get_zstr(wallphp_bc_reader *r) {
    uint32_t slen = 0;
    zend_string *s;
    if (!reader_get_u32(r, &slen)) return NULL;
    if (slen > WALLPHP_BC_MAX_STRING) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC02 string length exceeds safety cap");
        return NULL;
    }
    if (!reader_need(r, (size_t)slen)) return NULL;
    s = zend_string_init((const char *)(r->data + r->pos), (size_t)slen, 0);
    r->pos += (size_t)slen;
    return s;
}

static int deserialize_node(wallphp_bc_reader *r, zend_ast **out_ast, uint32_t depth) {
    uint8_t tag = 0;
    *out_ast = NULL;

    if (depth > WALLPHP_BC_MAX_DEPTH) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC02 AST nesting depth exceeded");
        return 0;
    }
    if (!reader_get_u8(r, &tag)) return 0;
    if (tag == WALLPHP_TAG_NULL) {
        *out_ast = NULL;
        return 1;
    }
    if (++r->nodes > WALLPHP_BC_MAX_NODES) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC02 AST node count limit exceeded");
        return 0;
    }

    switch (tag) {
        case WALLPHP_TAG_ZVAL: {
            uint16_t attr = 0;
            uint32_t lineno = 0;
            uint8_t zt = 0;
            zval zv;
            zend_ast *node;

            if (!reader_get_u16(r, &attr) || !reader_get_u32(r, &lineno) || !reader_get_u8(r, &zt)) {
                return 0;
            }
            ZVAL_UNDEF(&zv);
            switch (zt) {
                case WALLPHP_ZV_UNDEF:
                    ZVAL_UNDEF(&zv);
                    break;
                case WALLPHP_ZV_NULL:
                    ZVAL_NULL(&zv);
                    break;
                case WALLPHP_ZV_FALSE:
                    ZVAL_FALSE(&zv);
                    break;
                case WALLPHP_ZV_TRUE:
                    ZVAL_TRUE(&zv);
                    break;
                case WALLPHP_ZV_LONG: {
                    uint64_t raw = 0;
                    if (!reader_get_u64(r, &raw)) return 0;
                    ZVAL_LONG(&zv, (zend_long)(int64_t)raw);
                    break;
                }
                case WALLPHP_ZV_DOUBLE: {
                    uint64_t bits = 0;
                    double dv = 0.0;
                    if (!reader_get_u64(r, &bits)) return 0;
                    memcpy(&dv, &bits, sizeof(dv));
                    ZVAL_DOUBLE(&zv, dv);
                    break;
                }
                case WALLPHP_ZV_STRING: {
                    zend_string *s = reader_get_zstr(r);
                    if (!s) return 0;
                    ZVAL_STR(&zv, s);
                    break;
                }
                default:
                    wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC02 zval tag");
                    return 0;
            }
            node = zend_ast_create_zval_with_lineno(&zv, lineno);
            node->attr = (zend_ast_attr)attr;
            *out_ast = node;
            return 1;
        }

        case WALLPHP_TAG_CONSTANT: {
            uint16_t attr = 0;
            uint32_t lineno = 0;
            zend_string *name;
            zend_ast *node;

            if (!reader_get_u16(r, &attr) || !reader_get_u32(r, &lineno)) return 0;
            name = reader_get_zstr(r);
            if (!name) return 0;
            node = zend_ast_create_constant(name, (zend_ast_attr)attr);
            Z_LINENO(((zend_ast_zval *)node)->val) = lineno;
            *out_ast = node;
            return 1;
        }

        case WALLPHP_TAG_LIST: {
            uint16_t kind = 0;
            uint16_t attr = 0;
            uint32_t lineno = 0;
            uint32_t count = 0;
            uint32_t i;
            zend_ast *list;

            if (!reader_get_u16(r, &kind) ||
                !reader_get_u16(r, &attr) ||
                !reader_get_u32(r, &lineno) ||
                !reader_get_u32(r, &count)) {
                return 0;
            }
            if (!((kind >> ZEND_AST_IS_LIST_SHIFT) & 1u) || count > WALLPHP_BC_MAX_LIST) {
                wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC02 list kind or length");
                return 0;
            }
            list = zend_ast_create_list_0((zend_ast_kind)kind);
            list->attr = (zend_ast_attr)attr;
            list->lineno = lineno;
            for (i = 0; i < count; i++) {
                zend_ast *child = NULL;
                if (!deserialize_node(r, &child, depth + 1)) {
                    zend_ast_destroy(list);
                    return 0;
                }
                list = zend_ast_list_add(list, child);
            }
            *out_ast = list;
            return 1;
        }

        case WALLPHP_TAG_DECL: {
            uint16_t kind = 0;
            uint16_t attr = 0;
            uint32_t start_lineno = 0;
            uint32_t end_lineno = 0;
            uint32_t flags = 0;
            uint8_t has_name = 0;
            zend_string *name = NULL;
            zend_ast *c[5] = {NULL, NULL, NULL, NULL, NULL};
            size_t i;
            zend_ast *decl;

            if (!reader_get_u16(r, &kind) ||
                !reader_get_u16(r, &attr) ||
                !reader_get_u32(r, &start_lineno) ||
                !reader_get_u32(r, &end_lineno) ||
                !reader_get_u32(r, &flags) ||
                !reader_get_u8(r, &has_name)) {
                return 0;
            }
            if (!((kind >> ZEND_AST_SPECIAL_SHIFT) & 1u) || kind < ZEND_AST_FUNC_DECL) {
                wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC02 decl kind");
                return 0;
            }
            if (has_name) {
                name = reader_get_zstr(r);
                if (!name) return 0;
            }
            for (i = 0; i < 5u; i++) {
                if (!deserialize_node(r, &c[i], depth + 1)) {
                    size_t j;
                    if (name) zend_string_release(name);
                    for (j = 0; j < i; j++) {
                        if (c[j]) zend_ast_destroy(c[j]);
                    }
                    return 0;
                }
            }
            decl = zend_ast_create_decl(
                (zend_ast_kind)kind,
                flags,
                start_lineno,
                NULL, /* doc_comment permanently stripped */
                name,
                c[0], c[1], c[2], c[3], c[4]
            );
            ((zend_ast_decl *)decl)->end_lineno = end_lineno;
            decl->attr = (zend_ast_attr)attr;
            *out_ast = decl;
            return 1;
        }

        case WALLPHP_TAG_NORMAL: {
            uint16_t kind = 0;
            uint16_t attr = 0;
            uint32_t lineno = 0;
            uint8_t num_children = 0;
            zend_ast *c[WALLPHP_BC_MAX_ARITY];
            uint32_t i;
            zend_ast *node = NULL;

            memset(c, 0, sizeof(c));

            if (!reader_get_u16(r, &kind) ||
                !reader_get_u16(r, &attr) ||
                !reader_get_u32(r, &lineno) ||
                !reader_get_u8(r, &num_children)) {
                return 0;
            }
            if (((kind >> ZEND_AST_SPECIAL_SHIFT) & 1u) ||
                ((kind >> ZEND_AST_IS_LIST_SHIFT) & 1u) ||
                (uint32_t)num_children > WALLPHP_BC_MAX_ARITY ||
                ((uint32_t)kind >> ZEND_AST_NUM_CHILDREN_SHIFT) != (uint32_t)num_children) {
                wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC02 node kind or arity");
                return 0;
            }
            for (i = 0; i < (uint32_t)num_children; i++) {
                if (!deserialize_node(r, &c[i], depth + 1)) {
                    uint32_t j;
                    for (j = 0; j < i; j++) {
                        if (c[j]) zend_ast_destroy(c[j]);
                    }
                    return 0;
                }
            }

#if PHP_VERSION_ID >= 80500
            if (kind == ZEND_AST_CALLABLE_CONVERT && num_children == 0) {
                node = zend_ast_create_fcc();
                node->attr = (zend_ast_attr)attr;
                node->lineno = lineno;
                *out_ast = node;
                return 1;
            }
#endif

            switch (num_children) {
                case 0:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (zend_ast_attr)attr);
                    break;
                case 1:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (zend_ast_attr)attr, c[0]);
                    break;
                case 2:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (zend_ast_attr)attr, c[0], c[1]);
                    break;
                case 3:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (zend_ast_attr)attr, c[0], c[1], c[2]);
                    break;
                case 4:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (zend_ast_attr)attr, c[0], c[1], c[2], c[3]);
                    break;
                case 5:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (zend_ast_attr)attr, c[0], c[1], c[2], c[3], c[4]);
                    break;
#if PHP_VERSION_ID >= 80400
                case 6:
                    node = zend_ast_create_ex((zend_ast_kind)kind, (unsigned)attr, c[0], c[1], c[2], c[3], c[4], c[5]);
                    break;
#endif
                default:
                    return 0;
            }
            node->lineno = lineno;
            *out_ast = node;
            return 1;
        }

        default:
            wallphp_bc_set_err(r->err_buf, r->err_buf_len, "unknown WPHPBC02 AST node tag");
            return 0;
    }
}

zend_ast *wallphp_bc_deserialize_ast(
    const uint8_t *buf,
    size_t len,
    char *err_buf,
    size_t err_buf_len
) {
    wallphp_bc_reader r;
    uint32_t bc_api = 0;
    uint32_t bc_php_ver = 0;
    uint32_t bc_flags = 0;
    zend_ast *root = NULL;

    if (!buf || len < WALLPHP_BC_HEADER_LEN || len > WALLPHP_BC_MAX_BYTES) {
        wallphp_bc_set_err(err_buf, err_buf_len, "invalid WPHPBC02 bytecode buffer size");
        return NULL;
    }
    if (memcmp(buf, WALLPHP_BC_MAGIC, WALLPHP_BC_MAGIC_LEN) != 0) {
        wallphp_bc_set_err(err_buf, err_buf_len, "missing WPHPBC02 bytecode magic header");
        return NULL;
    }

    memset(&r, 0, sizeof(r));
    r.data = buf;
    r.len = len;
    r.pos = WALLPHP_BC_MAGIC_LEN;
    r.err_buf = err_buf;
    r.err_buf_len = err_buf_len;

    if (!reader_get_u32(&r, &bc_api) ||
        !reader_get_u32(&r, &bc_php_ver) ||
        !reader_get_u32(&r, &bc_flags)) {
        return NULL;
    }

    if (bc_api != (uint32_t)ZEND_MODULE_API_NO) {
        if (err_buf && err_buf_len > 0) {
            snprintf(
                err_buf,
                err_buf_len,
                "WPHPBC02 bytecode ABI mismatch: compiled for Zend API %u (PHP %u), running Zend API %u (PHP %s)",
                (unsigned)bc_api,
                (unsigned)bc_php_ver,
                (unsigned)ZEND_MODULE_API_NO,
                PHP_VERSION
            );
        }
        return NULL;
    }
    if (bc_flags != 0u) {
        wallphp_bc_set_err(err_buf, err_buf_len, "unsupported WPHPBC02 header flags");
        return NULL;
    }

    if (!deserialize_node(&r, &root, 0u)) {
        return NULL;
    }
    if (r.pos != r.len) {
        if (root) zend_ast_destroy(root);
        wallphp_bc_set_err(err_buf, err_buf_len, "WPHPBC02 bytecode stream has unexpected trailing bytes");
        return NULL;
    }
    if (!root) {
        /* Empty PHP file: synthesize an empty statement list */
        root = zend_ast_create_list_0(ZEND_AST_STMT_LIST);
    }
    return root;
}
