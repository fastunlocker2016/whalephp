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

#define WALLPHP_FLAG_STRICT_RUNTIME           (1u << 0)
#define WALLPHP_FLAG_DOMAIN_BOUND             (1u << 1)
#define WALLPHP_FLAG_TIME_LIMITED             (1u << 2)
#define WALLPHP_FLAG_COMMENTS_STRIPPED        (1u << 3)
#define WALLPHP_FLAG_BYTECODE_PAYLOAD         (1u << 4)
#define WALLPHP_FLAG_OPAQUE_PATH_HASH         (1u << 5)
#define WALLPHP_FLAG_SEMANTIC_STRIPPED        (1u << 6)
#define WALLPHP_FLAG_ARMORED_B64              (1u << 7)
#define WALLPHP_FLAG_STRING_VAULT             (1u << 8)
#define WALLPHP_FLAG_PRIVATE_SYMBOLS_STRIPPED (1u << 9)
#define WALLPHP_FLAG_LICENSE_REQUIRED         (1u << 10)

const char *wallphp_native_version(void);

int wallphp_native_has_magic(const uint8_t *buf, size_t len);

int wallphp_native_peek_key_id(
    const uint8_t *file_bytes,
    size_t file_len,
    char *out_buf,
    size_t out_buf_len
);

int wallphp_native_peek_header_info(
    const uint8_t *file_bytes,
    size_t file_len,
    char *out_key_id,
    size_t out_key_id_len,
    char *out_product_id,
    size_t out_product_id_len,
    uint32_t *out_flags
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

int wallphp_native_verify_signed_crl(
    const uint8_t *crl_bytes,
    size_t crl_len,
    const uint8_t *public_key,
    size_t public_key_len,
    int64_t now_unix,
    const char *check_key_id,
    const char *check_license_id,
    char *err_buf,
    size_t err_buf_len
);

int wallphp_native_verify_runtime_license(
    const uint8_t *lic_bytes,
    size_t lic_len,
    const uint8_t *public_key,
    size_t public_key_len,
    const uint8_t *crl_bytes,
    size_t crl_len,
    uint32_t php_version_id,
    int64_t now_unix,
    const char *runtime_host,
    const char *server_ip,
    const char *machine_fp,
    const char *expected_product_id,
    char *out_license_id,
    size_t out_license_id_len,
    char *out_plan_code,
    size_t out_plan_code_len,
    char *out_features_csv,
    size_t out_features_csv_len,
    int64_t *out_expires_unix,
    char *err_buf,
    size_t err_buf_len
);

int wallphp_native_check_watermark(
    const uint8_t *wm_bytes,
    size_t wm_len,
    const uint8_t *public_key,
    size_t public_key_len,
    const char *machine_fp,
    int64_t now_unix,
    uint8_t **out_updated_buf,
    size_t *out_updated_len,
    char *err_buf,
    size_t err_buf_len
);

int wallphp_native_string_vault_xor(
    const uint8_t *nonce16,
    uint32_t php_api,
    uint32_t entry_index,
    uint8_t *data,
    size_t data_len
);

int wallphp_native_sha256_hex(
    const uint8_t *data,
    size_t data_len,
    char *out_hex65,
    size_t out_hex_len
);

void wallphp_native_free_buffer(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* WALLPHP_CRYPTO_H */
