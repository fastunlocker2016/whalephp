/*
 * WhalePHP First-Party Binary Zend AST-Bytecode Codec (WPHPBC04 / WPHPBC03 / WPHPBC02)
 *
 * Serializes PHP's parsed Zend AST (CG(ast)) into a strict, little-endian binary
 * representation bound to ZEND_MODULE_API_NO with zero PHP source text, zero comments,
 * zero docblocks (all zend_ast_decl.doc_comment pointers are dropped to NULL), and:
 * - WPHPBC03+: deterministic, scope-safe alpha-renaming of local variable identifiers
 *   ($unitPriceCents -> $_w0) with zero AST mutation.
 * - WPHPBC04 (String Vault): per-file random 16-byte nonce + HKDF-SHA256 / SHA-256-CTR
 *   keyed string masking of every non-empty string in the binary bytecode stream.
 * - WPHPBC04 (Opt-in Private Symbol Stripping): conservative renaming of private
 *   constants (_C0), private methods (_m0), and private non-promoted properties (_p0)
 *   on `final class` declarations without traits, reflection, or dynamic dispatch.
 *
 * When compiled with -DWHALEPHP_RUNTIME_ONLY=1 (production customer server loader),
 * the entire serializer and alpha-renamer are compiled out, leaving only the hardened
 * runtime deserializer.
 *
 * At runtime, whalephp deserializes WPHPBC04/WPHPBC03/WPHPBC02 directly into CG(ast_arena)
 * inside zend_ast_process, letting PHP's native zend_compile_top_stmt() + pass_two()
 * generate a 100% native zend_op_array* compatible with PHP 8.1-8.5, OPcache,
 * declare(strict_types=1), attributes, enums, traits, closures, and Laravel 13.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "Zend/zend_ast.h"
#include "Zend/zend_compile.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#ifndef WHALEPHP_RUNTIME_ONLY
#include <openssl/rand.h>
#endif

#include "wallphp_crypto.h"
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

static void wallphp_bc_set_err(char *err_buf, size_t err_buf_len, const char *msg) {
    if (!err_buf || err_buf_len == 0) {
        return;
    }
    snprintf(err_buf, err_buf_len, "%s", msg ? msg : "bytecode codec error");
}

#ifndef WHALEPHP_RUNTIME_ONLY

#define WALLPHP_SCOPE_MAX_VARS     128u
#define WALLPHP_CLASS_MAX_MEMBERS  128u

static int wallphp_ast_is_decl_node(const zend_ast *ast) {
    return zend_ast_is_special((zend_ast *)ast) && ast->kind >= ZEND_AST_FUNC_DECL;
}

static const zend_string *ast_zval_string(const zend_ast *ast) {
    const zend_ast_zval *zv;
    if (!ast || ast->kind != ZEND_AST_ZVAL) {
        return NULL;
    }
    zv = (const zend_ast_zval *)ast;
    if (Z_TYPE(zv->val) != IS_STRING) {
        return NULL;
    }
    return Z_STR(zv->val);
}

static int wallphp_ascii_eq_ci(const char *a, size_t alen, const char *b, size_t blen) {
    size_t i;
    if (alen != blen) return 0;
    for (i = 0; i < alen; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

/* ---------- Deterministic Scope-Safe Local Variable Alpha-Renamer (WPHPBC03+) ---------- */

typedef struct {
    const char *orig_val;
    size_t orig_len;
    char renamed[20];
    size_t renamed_len;
    int pinned;
} wallphp_var_slot;

typedef struct {
    wallphp_var_slot vars[WALLPHP_SCOPE_MAX_VARS];
    size_t count;
    int unsafe;
} wallphp_var_scope;

static int wallphp_is_reserved_php_var(const char *s, size_t len) {
    static const char *reserved[] = {
        "this",
        "GLOBALS",
        "_SERVER",
        "_GET",
        "_POST",
        "_FILES",
        "_COOKIE",
        "_SESSION",
        "_REQUEST",
        "_ENV",
        "http_response_header",
        "argc",
        "argv",
        NULL
    };
    int i;
    for (i = 0; reserved[i] != NULL; i++) {
        size_t rlen = strlen(reserved[i]);
        if (len == rlen && memcmp(s, reserved[i], len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int wallphp_is_dynamic_scope_func(const char *name, size_t len) {
    static const char *banned[] = {
        "compact",
        "extract",
        "get_defined_vars",
        "parse_str",
        NULL
    };
    const char *base = name;
    size_t blen = len;
    int i;

    if (blen > 0 && base[0] == '\\') {
        base++;
        blen--;
    }

    for (i = 0; banned[i] != NULL; i++) {
        size_t klen = strlen(banned[i]);
        if (wallphp_ascii_eq_ci(base, blen, banned[i], klen)) {
            return 1;
        }
    }
    return 0;
}

static int scope_find_var(const wallphp_var_scope *sc, const char *s, size_t len) {
    size_t i;
    for (i = 0; i < sc->count; i++) {
        if (sc->vars[i].orig_len == len && memcmp(sc->vars[i].orig_val, s, len) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void scope_record_var(wallphp_var_scope *sc, const zend_string *zs, int pinned) {
    int idx;
    if (!zs || ZSTR_LEN(zs) == 0) return;
    idx = scope_find_var(sc, ZSTR_VAL(zs), ZSTR_LEN(zs));
    if (idx >= 0) {
        if (pinned) {
            sc->vars[idx].pinned = 1;
        }
        return;
    }
    if (sc->count >= WALLPHP_SCOPE_MAX_VARS) {
        sc->unsafe = 1;
        return;
    }
    sc->vars[sc->count].orig_val = ZSTR_VAL(zs);
    sc->vars[sc->count].orig_len = ZSTR_LEN(zs);
    sc->vars[sc->count].renamed[0] = '\0';
    sc->vars[sc->count].renamed_len = 0;
    sc->vars[sc->count].pinned = pinned || wallphp_is_reserved_php_var(ZSTR_VAL(zs), ZSTR_LEN(zs));
    sc->count++;
}

static void scope_pin_closure_uses(wallphp_var_scope *sc, const zend_ast *uses_ast) {
    const zend_ast_list *list;
    uint32_t i;
    if (!uses_ast || !zend_ast_is_list((zend_ast *)uses_ast)) return;
    list = (const zend_ast_list *)uses_ast;
    for (i = 0; i < list->children; i++) {
        const zend_ast *u = list->child[i];
        if (!u) continue;
        if (u->kind == ZEND_AST_VAR) {
            const zend_string *name = ast_zval_string(u->child[0]);
            if (name) scope_record_var(sc, name, 1);
        } else if (u->kind == ZEND_AST_ZVAL) {
            const zend_string *name = ast_zval_string(u);
            if (name) scope_record_var(sc, name, 1);
        }
    }
}

static void scope_pin_params(wallphp_var_scope *sc, const zend_ast *params_ast) {
    const zend_ast_list *list;
    uint32_t i;
    if (!params_ast || !zend_ast_is_list((zend_ast *)params_ast)) return;
    list = (const zend_ast_list *)params_ast;
    for (i = 0; i < list->children; i++) {
        const zend_ast *p = list->child[i];
        if (p && p->kind == ZEND_AST_PARAM) {
            const zend_string *name = ast_zval_string(p->child[1]);
            if (name) scope_record_var(sc, name, 1);
        }
    }
}

static void scope_scan_body(wallphp_var_scope *sc, const zend_ast *ast, uint32_t depth) {
    if (!ast || sc->unsafe || depth > WALLPHP_BC_MAX_DEPTH) {
        if (depth > WALLPHP_BC_MAX_DEPTH) sc->unsafe = 1;
        return;
    }

    if (ast->kind == ZEND_AST_ZVAL || ast->kind == ZEND_AST_CONSTANT) {
        return;
    }

    if (wallphp_ast_is_decl_node(ast)) {
        const zend_ast_decl *decl = (const zend_ast_decl *)ast;
        if (decl->kind == ZEND_AST_ARROW_FUNC) {
            sc->unsafe = 1;
            return;
        }
        if (decl->kind == ZEND_AST_CLOSURE) {
            scope_pin_closure_uses(sc, decl->child[1]);
            return;
        }
        return;
    }

    if (ast->kind == ZEND_AST_GLOBAL || ast->kind == ZEND_AST_INCLUDE_OR_EVAL) {
        sc->unsafe = 1;
        return;
    }

    if (ast->kind == ZEND_AST_STATIC) {
        const zend_ast *var_node = ast->child[0];
        if (var_node && var_node->kind == ZEND_AST_VAR) {
            const zend_string *name = ast_zval_string(var_node->child[0]);
            if (name) {
                scope_record_var(sc, name, 1);
            } else {
                sc->unsafe = 1;
                return;
            }
        }
        scope_scan_body(sc, ast->child[1], depth + 1);
        return;
    }

    if (ast->kind == ZEND_AST_VAR) {
        const zend_string *name = ast_zval_string(ast->child[0]);
        if (!name) {
            sc->unsafe = 1;
            return;
        }
        scope_record_var(sc, name, 0);
        return;
    }

    if (ast->kind == ZEND_AST_CALL) {
        const zend_ast *callee = ast->child[0];
        if (callee && callee->kind == ZEND_AST_ZVAL) {
            const zend_string *fname = ast_zval_string(callee);
            if (fname && wallphp_is_dynamic_scope_func(ZSTR_VAL(fname), ZSTR_LEN(fname))) {
                sc->unsafe = 1;
                return;
            }
        }
    }

    if (zend_ast_is_list((zend_ast *)ast)) {
        const zend_ast_list *list = (const zend_ast_list *)ast;
        uint32_t i;
        for (i = 0; i < list->children && !sc->unsafe; i++) {
            scope_scan_body(sc, list->child[i], depth + 1);
        }
        return;
    }

    if (!zend_ast_is_special((zend_ast *)ast)) {
        uint32_t n = zend_ast_get_num_children((zend_ast *)ast);
        uint32_t i;
        for (i = 0; i < n && !sc->unsafe; i++) {
            scope_scan_body(sc, ast->child[i], depth + 1);
        }
    }
}

static int scope_build_for_decl(wallphp_var_scope *sc, const zend_ast_decl *decl) {
    size_t i;
    unsigned next_id = 0;
    int any_renamed = 0;

    memset(sc, 0, sizeof(*sc));
    if (decl->kind != ZEND_AST_FUNC_DECL &&
        decl->kind != ZEND_AST_METHOD &&
        decl->kind != ZEND_AST_CLOSURE) {
        return 0;
    }
    if (!decl->child[2]) {
        return 0;
    }

    scope_pin_params(sc, decl->child[0]);
    if (decl->kind == ZEND_AST_CLOSURE) {
        scope_pin_closure_uses(sc, decl->child[1]);
    }
    scope_scan_body(sc, decl->child[2], 0u);
    if (sc->unsafe) {
        return 0;
    }

    for (i = 0; i < sc->count; i++) {
        if (sc->vars[i].pinned) {
            continue;
        }
        for (;;) {
            char cand[20];
            size_t clen = (size_t)snprintf(cand, sizeof(cand), "_w%u", next_id++);
            if (scope_find_var(sc, cand, clen) < 0) {
                memcpy(sc->vars[i].renamed, cand, clen + 1);
                sc->vars[i].renamed_len = clen;
                any_renamed = 1;
                break;
            }
        }
    }
    return any_renamed;
}

static const wallphp_var_slot *scope_lookup_rename(const wallphp_var_scope *sc, const zend_string *zs) {
    int idx;
    if (!sc || !zs) return NULL;
    idx = scope_find_var(sc, ZSTR_VAL(zs), ZSTR_LEN(zs));
    if (idx < 0 || sc->vars[idx].pinned || sc->vars[idx].renamed_len == 0) {
        return NULL;
    }
    return &sc->vars[idx];
}

/* ---------- Opt-In Conservative Final-Class Private Symbol Renamer (WPHPBC04) ---------- */

enum {
    WALLPHP_PRIV_METHOD = 1,
    WALLPHP_PRIV_PROP   = 2,
    WALLPHP_PRIV_CONST  = 3
};

typedef struct {
    int kind;
    const char *orig_val;
    size_t orig_len;
    char renamed[20];
    size_t renamed_len;
    int pinned;
} wallphp_priv_slot;

typedef struct {
    const char *class_name;
    size_t class_name_len;
    wallphp_priv_slot slots[WALLPHP_CLASS_MAX_MEMBERS];
    size_t count;
    int unsafe;
} wallphp_class_scope;

static int class_scope_find(const wallphp_class_scope *cs, int kind, const char *s, size_t len) {
    size_t i;
    for (i = 0; i < cs->count; i++) {
        if (cs->slots[i].kind != kind) continue;
        if (kind == WALLPHP_PRIV_METHOD) {
            if (wallphp_ascii_eq_ci(cs->slots[i].orig_val, cs->slots[i].orig_len, s, len)) {
                return (int)i;
            }
        } else {
            if (cs->slots[i].orig_len == len && memcmp(cs->slots[i].orig_val, s, len) == 0) {
                return (int)i;
            }
        }
    }
    return -1;
}

static void class_scope_record(wallphp_class_scope *cs, int kind, const zend_string *zs, int pinned) {
    int idx;
    if (!zs || ZSTR_LEN(zs) == 0) return;
    idx = class_scope_find(cs, kind, ZSTR_VAL(zs), ZSTR_LEN(zs));
    if (idx >= 0) {
        if (pinned) cs->slots[idx].pinned = 1;
        return;
    }
    if (cs->count >= WALLPHP_CLASS_MAX_MEMBERS) {
        cs->unsafe = 1;
        return;
    }
    cs->slots[cs->count].kind = kind;
    cs->slots[cs->count].orig_val = ZSTR_VAL(zs);
    cs->slots[cs->count].orig_len = ZSTR_LEN(zs);
    cs->slots[cs->count].renamed[0] = '\0';
    cs->slots[cs->count].renamed_len = 0;
    cs->slots[cs->count].pinned = pinned;
    cs->count++;
}

static int wallphp_ast_is_this_var(const zend_ast *ast) {
    const zend_string *name;
    if (!ast || ast->kind != ZEND_AST_VAR) return 0;
    name = ast_zval_string(ast->child[0]);
    return (name != NULL && ZSTR_LEN(name) == 4 && memcmp(ZSTR_VAL(name), "this", 4) == 0);
}

static int wallphp_ast_is_self_class_ref(const wallphp_class_scope *cs, const zend_ast *ast) {
    const zend_string *name;
    if (!cs || !ast || ast->kind != ZEND_AST_ZVAL) return 0;
    name = ast_zval_string(ast);
    if (!name) return 0;
    if (wallphp_ascii_eq_ci(ZSTR_VAL(name), ZSTR_LEN(name), "self", 4) ||
        wallphp_ascii_eq_ci(ZSTR_VAL(name), ZSTR_LEN(name), "static", 6)) {
        return 1;
    }
    if (cs->class_name && cs->class_name_len > 0 &&
        wallphp_ascii_eq_ci(ZSTR_VAL(name), ZSTR_LEN(name), cs->class_name, cs->class_name_len)) {
        return 1;
    }
    return 0;
}

static int wallphp_is_reflection_or_dynamic_func(const char *name, size_t len) {
    static const char *banned[] = {
        "call_user_func",
        "call_user_func_array",
        "get_object_vars",
        "get_class_methods",
        "get_class_vars",
        "method_exists",
        "property_exists",
        "constant",
        "defined",
        "serialize",
        "var_export",
        NULL
    };
    const char *base = name;
    size_t blen = len;
    int i;
    if (blen > 0 && base[0] == '\\') {
        base++;
        blen--;
    }
    for (i = 0; banned[i] != NULL; i++) {
        if (wallphp_ascii_eq_ci(base, blen, banned[i], strlen(banned[i]))) {
            return 1;
        }
    }
    return 0;
}

static void class_scope_scan_expr(wallphp_class_scope *cs, const zend_ast *ast, uint32_t depth) {
    if (!ast || cs->unsafe || depth > WALLPHP_BC_MAX_DEPTH) {
        if (depth > WALLPHP_BC_MAX_DEPTH) cs->unsafe = 1;
        return;
    }
    if (ast->kind == ZEND_AST_ZVAL || ast->kind == ZEND_AST_CONSTANT) {
        return;
    }
    if (wallphp_ast_is_decl_node(ast)) {
        const zend_ast_decl *decl = (const zend_ast_decl *)ast;
        if (decl->kind == ZEND_AST_CLASS) {
            /* Do not descend into nested anonymous classes */
            return;
        }
        /* Scan method/closure/arrow-func bodies for dynamic member/reflection calls */
        class_scope_scan_expr(cs, decl->child[2], depth + 1);
        return;
    }
    if (ast->kind == ZEND_AST_USE_TRAIT) {
        cs->unsafe = 1;
        return;
    }
    if (ast->kind == ZEND_AST_NEW) {
        const zend_string *cname = ast_zval_string(ast->child[0]);
        if (cname && ZSTR_LEN(cname) >= 10) {
            const char *s = ZSTR_VAL(cname);
            size_t l = ZSTR_LEN(cname);
            if (l > 0 && s[0] == '\\') { s++; l--; }
            if (l >= 10 && wallphp_ascii_eq_ci(s, 10, "reflection", 10)) {
                cs->unsafe = 1;
                return;
            }
        }
    }
    if (ast->kind == ZEND_AST_CALL) {
        const zend_string *fname = ast_zval_string(ast->child[0]);
        if (fname && wallphp_is_reflection_or_dynamic_func(ZSTR_VAL(fname), ZSTR_LEN(fname))) {
            cs->unsafe = 1;
            return;
        }
    }
    if (ast->kind == ZEND_AST_PROP || ast->kind == ZEND_AST_NULLSAFE_PROP) {
        const zend_string *pname = ast_zval_string(ast->child[1]);
        if (!pname) {
            cs->unsafe = 1;
            return;
        }
        if (!wallphp_ast_is_this_var(ast->child[0])) {
            /* Pin matching private prop if accessed via non-$this object (e.g. $other->priv) */
            int idx = class_scope_find(cs, WALLPHP_PRIV_PROP, ZSTR_VAL(pname), ZSTR_LEN(pname));
            if (idx >= 0) cs->slots[idx].pinned = 1;
        }
    } else if (ast->kind == ZEND_AST_STATIC_PROP) {
        const zend_string *pname = ast_zval_string(ast->child[1]);
        if (!pname) {
            cs->unsafe = 1;
            return;
        }
        if (!wallphp_ast_is_self_class_ref(cs, ast->child[0])) {
            int idx = class_scope_find(cs, WALLPHP_PRIV_PROP, ZSTR_VAL(pname), ZSTR_LEN(pname));
            if (idx >= 0) cs->slots[idx].pinned = 1;
        }
    } else if (ast->kind == ZEND_AST_METHOD_CALL || ast->kind == ZEND_AST_NULLSAFE_METHOD_CALL) {
        const zend_string *mname = ast_zval_string(ast->child[1]);
        if (!mname) {
            cs->unsafe = 1;
            return;
        }
        if (wallphp_ascii_eq_ci(ZSTR_VAL(mname), ZSTR_LEN(mname), "bindto", 6)) {
            cs->unsafe = 1;
            return;
        }
        if (!wallphp_ast_is_this_var(ast->child[0])) {
            int idx = class_scope_find(cs, WALLPHP_PRIV_METHOD, ZSTR_VAL(mname), ZSTR_LEN(mname));
            if (idx >= 0) cs->slots[idx].pinned = 1;
        }
    } else if (ast->kind == ZEND_AST_STATIC_CALL) {
        const zend_string *mname = ast_zval_string(ast->child[1]);
        if (!mname) {
            cs->unsafe = 1;
            return;
        }
        if (!wallphp_ast_is_self_class_ref(cs, ast->child[0])) {
            int idx = class_scope_find(cs, WALLPHP_PRIV_METHOD, ZSTR_VAL(mname), ZSTR_LEN(mname));
            if (idx >= 0) cs->slots[idx].pinned = 1;
        }
    } else if (ast->kind == ZEND_AST_CLASS_CONST) {
        const zend_string *cname = ast_zval_string(ast->child[1]);
        if (!cname) {
            cs->unsafe = 1;
            return;
        }
        if (!wallphp_ast_is_self_class_ref(cs, ast->child[0])) {
            int idx = class_scope_find(cs, WALLPHP_PRIV_CONST, ZSTR_VAL(cname), ZSTR_LEN(cname));
            if (idx >= 0) cs->slots[idx].pinned = 1;
        }
    }

    if (zend_ast_is_list((zend_ast *)ast)) {
        const zend_ast_list *list = (const zend_ast_list *)ast;
        uint32_t i;
        for (i = 0; i < list->children && !cs->unsafe; i++) {
            class_scope_scan_expr(cs, list->child[i], depth + 1);
        }
        return;
    }
    if (!zend_ast_is_special((zend_ast *)ast)) {
        uint32_t n = zend_ast_get_num_children((zend_ast *)ast);
        uint32_t i;
        for (i = 0; i < n && !cs->unsafe; i++) {
            class_scope_scan_expr(cs, ast->child[i], depth + 1);
        }
    }
}

static int class_scope_build_for_decl(wallphp_class_scope *cs, const zend_ast_decl *class_decl) {
    const zend_ast_list *stmts;
    uint32_t i;
    unsigned next_m = 0, next_p = 0, next_c = 0;
    int any_renamed = 0;

    memset(cs, 0, sizeof(*cs));
    if (!class_decl || class_decl->kind != ZEND_AST_CLASS) return 0;
    /* Only opt-in rename strictly concrete `final class` declarations (never interfaces, traits, enums, anon classes) */
    if ((class_decl->flags & ZEND_ACC_FINAL) == 0) return 0;
    if ((class_decl->flags & (ZEND_ACC_INTERFACE | ZEND_ACC_TRAIT | ZEND_ACC_ANON_CLASS)) != 0) return 0;
#ifdef ZEND_ACC_ENUM
    if ((class_decl->flags & ZEND_ACC_ENUM) != 0) return 0;
#endif
    if (!class_decl->name || !class_decl->child[2] || !zend_ast_is_list((zend_ast *)class_decl->child[2])) {
        return 0;
    }

    cs->class_name = ZSTR_VAL(class_decl->name);
    cs->class_name_len = ZSTR_LEN(class_decl->name);

    stmts = (const zend_ast_list *)class_decl->child[2];
    /* Pass 1: collect all declared members (pinning public/protected/magic, recording private candidates) */
    for (i = 0; i < stmts->children && !cs->unsafe; i++) {
        const zend_ast *st = stmts->child[i];
        if (!st) continue;
        if (st->kind == ZEND_AST_USE_TRAIT) {
            cs->unsafe = 1;
            return 0;
        }
        if (st->kind == ZEND_AST_METHOD) {
            const zend_ast_decl *md = (const zend_ast_decl *)st;
            if (!md->name) continue;
            /* Bail out if class defines dynamic magic interceptors or serialization hooks */
            if (ZSTR_LEN(md->name) >= 2 && ZSTR_VAL(md->name)[0] == '_' && ZSTR_VAL(md->name)[1] == '_') {
                if (!wallphp_ascii_eq_ci(ZSTR_VAL(md->name), ZSTR_LEN(md->name), "__construct", 11) &&
                    !wallphp_ascii_eq_ci(ZSTR_VAL(md->name), ZSTR_LEN(md->name), "__destruct", 10) &&
                    !wallphp_ascii_eq_ci(ZSTR_VAL(md->name), ZSTR_LEN(md->name), "__tostring", 10)) {
                    cs->unsafe = 1;
                    return 0;
                }
                class_scope_record(cs, WALLPHP_PRIV_METHOD, md->name, 1);
            } else {
                int is_priv = (md->flags & ZEND_ACC_PRIVATE) != 0;
                class_scope_record(cs, WALLPHP_PRIV_METHOD, md->name, is_priv ? 0 : 1);
            }
        } else if (st->kind == ZEND_AST_PROP_GROUP) {
            const zend_ast *decl_node = st->child[1];
            int is_priv = ((st->attr & ZEND_ACC_PRIVATE) != 0);
            if (decl_node && zend_ast_is_list((zend_ast *)decl_node)) {
                const zend_ast_list *plist = (const zend_ast_list *)decl_node;
                uint32_t j;
                if ((decl_node->attr & ZEND_ACC_PRIVATE) != 0) is_priv = 1;
                for (j = 0; j < plist->children; j++) {
                    const zend_ast *elem = plist->child[j];
                    if (elem && elem->kind == ZEND_AST_PROP_ELEM) {
                        const zend_string *pname = ast_zval_string(elem->child[0]);
                        int has_hooks = (zend_ast_get_num_children((zend_ast *)elem) >= 4 && elem->child[3] != NULL);
                        if (pname) {
                            class_scope_record(cs, WALLPHP_PRIV_PROP, pname, (is_priv && !has_hooks) ? 0 : 1);
                        }
                    }
                }
            }
        } else if (st->kind == ZEND_AST_CLASS_CONST_GROUP) {
            const zend_ast *decl_node = st->child[0];
            int is_priv = ((st->attr & ZEND_ACC_PRIVATE) != 0);
            if (decl_node && zend_ast_is_list((zend_ast *)decl_node)) {
                const zend_ast_list *clist = (const zend_ast_list *)decl_node;
                uint32_t j;
                if ((decl_node->attr & ZEND_ACC_PRIVATE) != 0) is_priv = 1;
                for (j = 0; j < clist->children; j++) {
                    const zend_ast *elem = clist->child[j];
                    if (elem && elem->kind == ZEND_AST_CONST_ELEM) {
                        const zend_string *cname = ast_zval_string(elem->child[0]);
                        if (cname) {
                            class_scope_record(cs, WALLPHP_PRIV_CONST, cname, is_priv ? 0 : 1);
                        }
                    }
                }
            }
        }
    }

    if (cs->unsafe || cs->count == 0) {
        return 0;
    }

    /* Pass 2: scan class body for dynamic access, reflection, or cross-instance private access */
    class_scope_scan_expr(cs, class_decl->child[2], 0u);
    if (cs->unsafe) {
        return 0;
    }

    /* Pass 3: assign deterministic short identifiers avoiding collisions */
    for (i = 0; i < (uint32_t)cs->count; i++) {
        const char *prefix;
        unsigned *counter;
        if (cs->slots[i].pinned) continue;
        if (cs->slots[i].kind == WALLPHP_PRIV_METHOD) {
            prefix = "_m";
            counter = &next_m;
        } else if (cs->slots[i].kind == WALLPHP_PRIV_PROP) {
            prefix = "_p";
            counter = &next_p;
        } else {
            prefix = "_C";
            counter = &next_c;
        }
        for (;;) {
            char cand[20];
            size_t clen = (size_t)snprintf(cand, sizeof(cand), "%s%u", prefix, (*counter)++);
            if (class_scope_find(cs, cs->slots[i].kind, cand, clen) < 0) {
                memcpy(cs->slots[i].renamed, cand, clen + 1);
                cs->slots[i].renamed_len = clen;
                any_renamed = 1;
                break;
            }
        }
    }

    return any_renamed;
}

static const wallphp_priv_slot *class_scope_lookup(const wallphp_class_scope *cs, int kind, const zend_string *zs) {
    int idx;
    if (!cs || !zs) return NULL;
    idx = class_scope_find(cs, kind, ZSTR_VAL(zs), ZSTR_LEN(zs));
    if (idx < 0 || cs->slots[idx].pinned || cs->slots[idx].renamed_len == 0) {
        return NULL;
    }
    return &cs->slots[idx];
}

/* ---------- Writer ---------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    uint32_t nodes;
    int strip_semantics;
    int use_string_vault;
    int strip_private_symbols;
    uint8_t vault_nonce[16];
    uint32_t vault_idx;
    const wallphp_var_scope *active_scope;
    const wallphp_class_scope *active_class;
    char *err_buf;
    size_t err_buf_len;
} wallphp_bc_writer;

static int writer_reserve(wallphp_bc_writer *w, size_t add) {
    size_t need;
    size_t new_cap;
    uint8_t *next;

    if (add > WALLPHP_BC_MAX_BYTES || w->len > WALLPHP_BC_MAX_BYTES - add) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC bytecode exceeds maximum size cap");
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
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC allocation cap reached");
        return 0;
    }
    next = (uint8_t *)erealloc(w->data, new_cap);
    if (!next) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "out of memory serializing WPHPBC");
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

static int writer_put_raw_str(wallphp_bc_writer *w, const char *s, size_t slen) {
    if (slen > WALLPHP_BC_MAX_STRING) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC string literal exceeds maximum cap");
        return 0;
    }
    if (!writer_put_u32(w, (uint32_t)slen)) return 0;
    if (slen == 0) return 1;

    if (w->use_string_vault) {
        size_t start_off;
        if (!writer_reserve(w, slen)) return 0;
        start_off = w->len;
        memcpy(w->data + start_off, s, slen);
        if (wallphp_native_string_vault_xor(
                w->vault_nonce,
                (uint32_t)ZEND_MODULE_API_NO,
                w->vault_idx++,
                w->data + start_off,
                slen) != WALLPHP_OK) {
            wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC04 string vault XOR failed");
            return 0;
        }
        w->len += slen;
        return 1;
    }
    return writer_put_bytes(w, s, slen);
}

static int writer_put_zstr(wallphp_bc_writer *w, const zend_string *s) {
    return writer_put_raw_str(w, ZSTR_VAL(s), ZSTR_LEN(s));
}

static int serialize_node(wallphp_bc_writer *w, const zend_ast *ast, uint32_t depth);

static int serialize_renamed_string_zval(
    wallphp_bc_writer *w,
    const zend_ast *name_ast,
    const char *renamed,
    size_t renamed_len
) {
    const zend_ast_zval *zv_node = (const zend_ast_zval *)name_ast;
    uint32_t lineno = Z_LINENO(zv_node->val);

    if (++w->nodes > WALLPHP_BC_MAX_NODES) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC AST node count limit exceeded");
        return 0;
    }
    if (!writer_put_u8(w, WALLPHP_TAG_ZVAL)) return 0;
    if (!writer_put_u16(w, (uint16_t)name_ast->attr)) return 0;
    if (!writer_put_u32(w, lineno)) return 0;
    if (!writer_put_u8(w, WALLPHP_ZV_STRING)) return 0;
    return writer_put_raw_str(w, renamed, renamed_len);
}

static int serialize_node(wallphp_bc_writer *w, const zend_ast *ast, uint32_t depth) {
    if (depth > WALLPHP_BC_MAX_DEPTH) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC AST nesting depth limit exceeded");
        return 0;
    }
    if (!ast) {
        return writer_put_u8(w, WALLPHP_TAG_NULL);
    }
    if (++w->nodes > WALLPHP_BC_MAX_NODES) {
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC AST node count limit exceeded");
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
                snprintf(msg, sizeof(msg), "unsupported AST zval type %u for WPHPBC", (unsigned)zt);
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
            wallphp_bc_set_err(w->err_buf, w->err_buf_len, "WPHPBC AST list length limit exceeded");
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
        const wallphp_var_scope *saved_scope = w->active_scope;
        const wallphp_class_scope *saved_class = w->active_class;
        wallphp_var_scope *child_scope = NULL;
        wallphp_class_scope *child_class = NULL;
        const wallphp_priv_slot *method_slot = NULL;
        size_t i;
        int ok = 1;

        if (decl->kind == ZEND_AST_METHOD && w->active_class != NULL && decl->name != NULL) {
            method_slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_METHOD, decl->name);
        }

        if (!writer_put_u8(w, WALLPHP_TAG_DECL)) return 0;
        if (!writer_put_u16(w, (uint16_t)decl->kind)) return 0;
        if (!writer_put_u16(w, (uint16_t)decl->attr)) return 0;
        if (!writer_put_u32(w, decl->start_lineno)) return 0;
        if (!writer_put_u32(w, decl->end_lineno)) return 0;
        if (!writer_put_u32(w, decl->flags)) return 0;
        /* Always drop doc_comment to permanently strip developer docblocks from bytecode */
        if (decl->name) {
            if (!writer_put_u8(w, 1)) return 0;
            if (method_slot != NULL) {
                if (!writer_put_raw_str(w, method_slot->renamed, method_slot->renamed_len)) return 0;
            } else {
                if (!writer_put_zstr(w, decl->name)) return 0;
            }
        } else {
            if (!writer_put_u8(w, 0)) return 0;
        }

        if (w->strip_private_symbols && decl->kind == ZEND_AST_CLASS) {
            child_class = (wallphp_class_scope *)emalloc(sizeof(wallphp_class_scope));
            if (child_class && !class_scope_build_for_decl(child_class, decl)) {
                efree(child_class);
                child_class = NULL;
            }
            w->active_class = child_class;
        } else if (decl->kind == ZEND_AST_CLASS) {
            /* Nested/non-final class clears outer class rename context */
            w->active_class = NULL;
        }

        if (w->strip_semantics &&
            (decl->kind == ZEND_AST_FUNC_DECL ||
             decl->kind == ZEND_AST_METHOD ||
             decl->kind == ZEND_AST_CLOSURE)) {
            child_scope = (wallphp_var_scope *)emalloc(sizeof(wallphp_var_scope));
            if (child_scope && !scope_build_for_decl(child_scope, decl)) {
                efree(child_scope);
                child_scope = NULL;
            }
        }

        for (i = 0; i < 5u; i++) {
            if (i == 2u) {
                w->active_scope = child_scope;
            } else {
                w->active_scope = NULL;
            }
            if (!serialize_node(w, decl->child[i], depth + 1)) {
                ok = 0;
                break;
            }
        }

        w->active_scope = saved_scope;
        w->active_class = saved_class;
        if (child_scope) {
            efree(child_scope);
        }
        if (child_class) {
            efree(child_class);
        }
        return ok;
    }

    if (zend_ast_is_special((zend_ast *)ast)) {
        char msg[96];
        snprintf(msg, sizeof(msg), "unsupported special AST kind %u for WPHPBC", (unsigned)ast->kind);
        wallphp_bc_set_err(w->err_buf, w->err_buf_len, msg);
        return 0;
    }

    /* Normal zend_ast with 0..WALLPHP_BC_MAX_ARITY children */
    {
        uint32_t num_children = zend_ast_get_num_children((zend_ast *)ast);
        uint32_t i;
        if (num_children > WALLPHP_BC_MAX_ARITY) {
            char msg[96];
            snprintf(msg, sizeof(msg), "unsupported AST child arity %u for WPHPBC", (unsigned)num_children);
            wallphp_bc_set_err(w->err_buf, w->err_buf_len, msg);
            return 0;
        }
        if (!writer_put_u8(w, WALLPHP_TAG_NORMAL)) return 0;
        if (!writer_put_u16(w, (uint16_t)ast->kind)) return 0;
        if (!writer_put_u16(w, (uint16_t)ast->attr)) return 0;
        if (!writer_put_u32(w, ast->lineno)) return 0;
        if (!writer_put_u8(w, (uint8_t)num_children)) return 0;

        /* WPHPBC03+: local variable alpha-renaming on simple $var references */
        if (ast->kind == ZEND_AST_VAR && num_children == 1u && w->active_scope != NULL) {
            const zend_string *var_name = ast_zval_string(ast->child[0]);
            const wallphp_var_slot *slot = scope_lookup_rename(w->active_scope, var_name);
            if (slot != NULL) {
                return serialize_renamed_string_zval(w, ast->child[0], slot->renamed, slot->renamed_len);
            }
        }

        /* WPHPBC04: opt-in final-class private declaration & member access rewrites */
        if (w->active_class != NULL) {
            if (ast->kind == ZEND_AST_PROP_ELEM && num_children >= 2u) {
                const zend_string *pname = ast_zval_string(ast->child[0]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_PROP, pname);
                if (slot != NULL) {
                    if (!serialize_renamed_string_zval(w, ast->child[0], slot->renamed, slot->renamed_len)) return 0;
                    for (i = 1; i < num_children; i++) {
                        if (!serialize_node(w, ast->child[i], depth + 1)) return 0;
                    }
                    return 1;
                }
            } else if (ast->kind == ZEND_AST_CONST_ELEM && num_children >= 2u) {
                const zend_string *cname = ast_zval_string(ast->child[0]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_CONST, cname);
                if (slot != NULL) {
                    if (!serialize_renamed_string_zval(w, ast->child[0], slot->renamed, slot->renamed_len)) return 0;
                    for (i = 1; i < num_children; i++) {
                        if (!serialize_node(w, ast->child[i], depth + 1)) return 0;
                    }
                    return 1;
                }
            } else if ((ast->kind == ZEND_AST_PROP || ast->kind == ZEND_AST_NULLSAFE_PROP) &&
                       num_children == 2u && wallphp_ast_is_this_var(ast->child[0])) {
                const zend_string *pname = ast_zval_string(ast->child[1]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_PROP, pname);
                if (slot != NULL) {
                    if (!serialize_node(w, ast->child[0], depth + 1)) return 0;
                    return serialize_renamed_string_zval(w, ast->child[1], slot->renamed, slot->renamed_len);
                }
            } else if (ast->kind == ZEND_AST_STATIC_PROP && num_children == 2u &&
                       wallphp_ast_is_self_class_ref(w->active_class, ast->child[0])) {
                const zend_string *pname = ast_zval_string(ast->child[1]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_PROP, pname);
                if (slot != NULL) {
                    if (!serialize_node(w, ast->child[0], depth + 1)) return 0;
                    return serialize_renamed_string_zval(w, ast->child[1], slot->renamed, slot->renamed_len);
                }
            } else if ((ast->kind == ZEND_AST_METHOD_CALL || ast->kind == ZEND_AST_NULLSAFE_METHOD_CALL) &&
                       num_children == 3u && wallphp_ast_is_this_var(ast->child[0])) {
                const zend_string *mname = ast_zval_string(ast->child[1]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_METHOD, mname);
                if (slot != NULL) {
                    if (!serialize_node(w, ast->child[0], depth + 1)) return 0;
                    if (!serialize_renamed_string_zval(w, ast->child[1], slot->renamed, slot->renamed_len)) return 0;
                    return serialize_node(w, ast->child[2], depth + 1);
                }
            } else if (ast->kind == ZEND_AST_STATIC_CALL && num_children == 3u &&
                       wallphp_ast_is_self_class_ref(w->active_class, ast->child[0])) {
                const zend_string *mname = ast_zval_string(ast->child[1]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_METHOD, mname);
                if (slot != NULL) {
                    if (!serialize_node(w, ast->child[0], depth + 1)) return 0;
                    if (!serialize_renamed_string_zval(w, ast->child[1], slot->renamed, slot->renamed_len)) return 0;
                    return serialize_node(w, ast->child[2], depth + 1);
                }
            } else if (ast->kind == ZEND_AST_CLASS_CONST && num_children == 2u &&
                       wallphp_ast_is_self_class_ref(w->active_class, ast->child[0])) {
                const zend_string *cname = ast_zval_string(ast->child[1]);
                const wallphp_priv_slot *slot = class_scope_lookup(w->active_class, WALLPHP_PRIV_CONST, cname);
                if (slot != NULL) {
                    if (!serialize_node(w, ast->child[0], depth + 1)) return 0;
                    return serialize_renamed_string_zval(w, ast->child[1], slot->renamed, slot->renamed_len);
                }
            }
        }

        for (i = 0; i < num_children; i++) {
            if (!serialize_node(w, ast->child[i], depth + 1)) return 0;
        }
        return 1;
    }
}

int wallphp_bc_serialize_ast_v4(
    const zend_ast *root,
    int strip_semantics,
    int use_string_vault,
    int strip_private_symbols,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
) {
    wallphp_bc_writer w;
    int emit_v4 = (use_string_vault || strip_private_symbols) ? 1 : 0;
    const char *magic = emit_v4 ? WALLPHP_BC_MAGIC_V4 : (strip_semantics ? WALLPHP_BC_MAGIC_V3 : WALLPHP_BC_MAGIC);
    uint32_t hdr_flags = 0u;

    memset(&w, 0, sizeof(w));
    w.strip_semantics = strip_semantics ? 1 : 0;
    w.use_string_vault = use_string_vault ? 1 : 0;
    w.strip_private_symbols = strip_private_symbols ? 1 : 0;
    w.err_buf = err_buf;
    w.err_buf_len = err_buf_len;

    if (strip_semantics) hdr_flags |= WALLPHP_BC_FLAG_SEMANTIC_STRIPPED;
    if (use_string_vault) hdr_flags |= WALLPHP_BC_FLAG_STRING_VAULT;
    if (strip_private_symbols) hdr_flags |= WALLPHP_BC_FLAG_PRIVATE_SYMBOLS;

    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (!out_buf || !out_len) {
        wallphp_bc_set_err(err_buf, err_buf_len, "invalid output pointers for WPHPBC serializer");
        return 0;
    }

    if (emit_v4) {
        if (RAND_bytes(w.vault_nonce, (int)sizeof(w.vault_nonce)) != 1) {
            wallphp_bc_set_err(err_buf, err_buf_len, "CSPRNG failure generating WPHPBC04 vault nonce");
            return 0;
        }
    }

    /* Header: magic[8], zend_module_api_no[4], php_version_id[4], flags[4] (+ vault_nonce[16] for WPHPBC04) */
    if (!writer_put_bytes(&w, magic, WALLPHP_BC_MAGIC_LEN) ||
        !writer_put_u32(&w, (uint32_t)ZEND_MODULE_API_NO) ||
        !writer_put_u32(&w, (uint32_t)PHP_VERSION_ID) ||
        !writer_put_u32(&w, hdr_flags)) {
        if (w.data) efree(w.data);
        return 0;
    }
    if (emit_v4 && !writer_put_bytes(&w, w.vault_nonce, sizeof(w.vault_nonce))) {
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

int wallphp_bc_serialize_ast(
    const zend_ast *root,
    int strip_semantics,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
) {
    return wallphp_bc_serialize_ast_v4(root, strip_semantics, 0, 0, out_buf, out_len, err_buf, err_buf_len);
}

#endif /* !WHALEPHP_RUNTIME_ONLY */

/* ---------- Hardened Runtime Deserializer (WPHPBC04 / WPHPBC03 / WPHPBC02) ---------- */

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    uint32_t nodes;
    uint32_t bc_api;
    int use_string_vault;
    int scrub_debug_info;
    uint8_t vault_nonce[16];
    uint32_t vault_idx;
    char *err_buf;
    size_t err_buf_len;
} wallphp_bc_reader;

static int reader_need(wallphp_bc_reader *r, size_t n) {
    if (n > r->len || r->pos > r->len - n) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "truncated WPHPBC bytecode stream");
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
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC string length exceeds safety cap");
        return NULL;
    }
    if (!reader_need(r, (size_t)slen)) return NULL;

    if (r->use_string_vault && slen > 0) {
        s = zend_string_alloc((size_t)slen, 0);
        if (!s) {
            wallphp_bc_set_err(r->err_buf, r->err_buf_len, "out of memory decoding WPHPBC04 string vault");
            return NULL;
        }
        memcpy(ZSTR_VAL(s), r->data + r->pos, (size_t)slen);
        ZSTR_VAL(s)[slen] = '\0';
        r->pos += (size_t)slen;
        if (wallphp_native_string_vault_xor(
                r->vault_nonce,
                r->bc_api,
                r->vault_idx++,
                (uint8_t *)ZSTR_VAL(s),
                (size_t)slen) != WALLPHP_OK) {
            zend_string_release(s);
            wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC04 string vault unmask failed");
            return NULL;
        }
        return s;
    }

    s = zend_string_init((const char *)(r->data + r->pos), (size_t)slen, 0);
    r->pos += (size_t)slen;
    return s;
}

static int deserialize_node(wallphp_bc_reader *r, zend_ast **out_ast, uint32_t depth) {
    uint8_t tag = 0;
    *out_ast = NULL;

    if (depth > WALLPHP_BC_MAX_DEPTH) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC AST nesting depth exceeded");
        return 0;
    }
    if (!reader_get_u8(r, &tag)) return 0;
    if (tag == WALLPHP_TAG_NULL) {
        *out_ast = NULL;
        return 1;
    }
    if (++r->nodes > WALLPHP_BC_MAX_NODES) {
        wallphp_bc_set_err(r->err_buf, r->err_buf_len, "WPHPBC AST node count limit exceeded");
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
            if (r->scrub_debug_info) lineno = 0;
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
                    wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC zval tag");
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
            if (r->scrub_debug_info) lineno = 0;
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
            if (r->scrub_debug_info) lineno = 0;
            if (!((kind >> ZEND_AST_IS_LIST_SHIFT) & 1u) || count > WALLPHP_BC_MAX_LIST) {
                wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC list kind or length");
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
            if (r->scrub_debug_info) {
                start_lineno = 0;
                end_lineno = 0;
            }
            if (!((kind >> ZEND_AST_SPECIAL_SHIFT) & 1u) || kind < ZEND_AST_FUNC_DECL) {
                wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC decl kind");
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
            if (r->scrub_debug_info) lineno = 0;
            if (((kind >> ZEND_AST_SPECIAL_SHIFT) & 1u) ||
                ((kind >> ZEND_AST_IS_LIST_SHIFT) & 1u) ||
                (uint32_t)num_children > WALLPHP_BC_MAX_ARITY ||
                ((uint32_t)kind >> ZEND_AST_NUM_CHILDREN_SHIFT) != (uint32_t)num_children) {
                wallphp_bc_set_err(r->err_buf, r->err_buf_len, "invalid WPHPBC node kind or arity");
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
            wallphp_bc_set_err(r->err_buf, r->err_buf_len, "unknown WPHPBC AST node tag");
            return 0;
    }
}

zend_ast *wallphp_bc_deserialize_ast_ex(
    const uint8_t *buf,
    size_t len,
    int scrub_debug_info,
    char *err_buf,
    size_t err_buf_len
) {
    wallphp_bc_reader r;
    uint32_t bc_api = 0;
    uint32_t bc_php_ver = 0;
    uint32_t bc_flags = 0;
    zend_ast *root = NULL;
    int is_v2 = 0;
    int is_v3 = 0;
    int is_v4 = 0;

    if (!buf || len < WALLPHP_BC_HEADER_LEN || len > WALLPHP_BC_MAX_BYTES) {
        wallphp_bc_set_err(err_buf, err_buf_len, "invalid WPHPBC bytecode buffer size");
        return NULL;
    }
    is_v2 = (memcmp(buf, WALLPHP_BC_MAGIC, WALLPHP_BC_MAGIC_LEN) == 0);
    is_v3 = (memcmp(buf, WALLPHP_BC_MAGIC_V3, WALLPHP_BC_MAGIC_LEN) == 0);
    is_v4 = (memcmp(buf, WALLPHP_BC_MAGIC_V4, WALLPHP_BC_MAGIC_LEN) == 0);
    if (!is_v2 && !is_v3 && !is_v4) {
        wallphp_bc_set_err(err_buf, err_buf_len, "missing WPHPBC04/WPHPBC03/WPHPBC02 bytecode magic header");
        return NULL;
    }
    if (is_v4 && len < WALLPHP_BC_HEADER_LEN_V4) {
        wallphp_bc_set_err(err_buf, err_buf_len, "truncated WPHPBC04 header");
        return NULL;
    }

    memset(&r, 0, sizeof(r));
    r.data = buf;
    r.len = len;
    r.pos = WALLPHP_BC_MAGIC_LEN;
    r.scrub_debug_info = scrub_debug_info ? 1 : 0;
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
                "WPHPBC bytecode ABI mismatch: compiled for Zend API %u (PHP %u), running Zend API %u (PHP %s)",
                (unsigned)bc_api,
                (unsigned)bc_php_ver,
                (unsigned)ZEND_MODULE_API_NO,
                PHP_VERSION
            );
        }
        return NULL;
    }
    r.bc_api = bc_api;

    if ((is_v2 && bc_flags != 0u) ||
        (is_v3 && (bc_flags & ~WALLPHP_BC_FLAG_SEMANTIC_STRIPPED) != 0u) ||
        (is_v4 && (bc_flags & ~WALLPHP_BC_FLAGS_V4_MASK) != 0u)) {
        wallphp_bc_set_err(err_buf, err_buf_len, "unsupported WPHPBC header flags");
        return NULL;
    }

    if (is_v4) {
        if (!reader_need(&r, sizeof(r.vault_nonce))) return NULL;
        memcpy(r.vault_nonce, r.data + r.pos, sizeof(r.vault_nonce));
        r.pos += sizeof(r.vault_nonce);
        r.use_string_vault = (bc_flags & WALLPHP_BC_FLAG_STRING_VAULT) ? 1 : 0;
    }

    if (!deserialize_node(&r, &root, 0u)) {
        return NULL;
    }
    if (r.pos != r.len) {
        if (root) zend_ast_destroy(root);
        wallphp_bc_set_err(err_buf, err_buf_len, "WPHPBC bytecode stream has unexpected trailing bytes");
        return NULL;
    }
    if (!root) {
        root = zend_ast_create_list_0(ZEND_AST_STMT_LIST);
    }
    return root;
}

zend_ast *wallphp_bc_deserialize_ast(
    const uint8_t *buf,
    size_t len,
    char *err_buf,
    size_t err_buf_len
) {
    return wallphp_bc_deserialize_ast_ex(buf, len, 0, err_buf, err_buf_len);
}
