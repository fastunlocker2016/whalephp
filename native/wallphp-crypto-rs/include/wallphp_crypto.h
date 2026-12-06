#ifndef WALLPHP_CRYPTO_H
#define WALLPHP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WALLPHP_OK                    0
#define WALLPHP_ERR_INVALID_ARG      -1
#define WALLPHP_ERR_VERIFY_OR_DECRYPT -2
#define WALLPHP_ERR_ALLOC            -3
#define WALLPHP_ERR_INTERNAL         -4

#define WALLPHP_FLAG_STRICT_RUNTIME    (1u << 0)
#define WALLPHP_FLAG_DOMAIN_BOUND      (1u << 1)
#define WALLPHP_FLAG_TIME_LIMITED      (1u << 2)
#define WALLPHP_FLAG_COMMENTS_STRIPPED (1u << 3)
#define WALLPHP_FLAG_BYTECODE_PAYLOAD  (1u << 4)
#define WALLPHP_FLAG_OPAQUE_PATH_HASH  (1u << 5)
#define WALLPHP_FLAG_SEMANTIC_STRIPPED (1u << 6)
#define WALLPHP_FLAG_ARMORED_B64       (1u << 7)

const char *wallphp_native_version(void);

int wallphp_native_has_magic(const uint8_t *buf, size_t len);

int wallphp_native_peek_key_id(
    const uint8_t *file_bytes,
    size_t file_len,
    char *out_buf,
    size_t out_buf_len
);

int wallphp_native_open_payload(
    const uint8_t *file_bytes,
    size_t file_len,
    const uint8_t *master_key,
    size_t master_key_len,
    const uint8_t *public_key,
    size_t public_key_len,
    uint32_t php_version_id,
    int64_t now_unix,
    const char *runtime_host,
    const char *actual_file_path,
    int strip_open_tag,
    uint32_t *out_flags,
    uint8_t **out_buf,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
);

void wallphp_native_free_buffer(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* WALLPHP_CRYPTO_H */
