#ifndef CDTLS_H
#define CDTLS_H
#include <stddef.h>
#include <stdint.h>
typedef struct CDTLS CDTLS;
// Each connection owns a fresh context and BIO pair. Return -1 on fatal error,
// 0 when more transport input is required, and 1 when the operation completes.
CDTLS *cd_tls_create(const uint8_t *identity, size_t identity_length, const uint8_t *key, size_t key_length);
// DER inputs are bounded to 4096 bytes and consumed completely. Role: 0 owner, 1 board.
int cd_identity_validate(const uint8_t *key, size_t key_length, const uint8_t *cert, size_t cert_length);
int cd_certificate_validate(const uint8_t *cert, size_t cert_length, int board);
int cd_identity_generate(uint8_t *key, size_t *key_length, uint8_t *cert, size_t *cert_length);
int cd_identity_sign(const uint8_t *key, size_t key_length, const uint8_t *message, size_t message_length, uint8_t signature[64]);
CDTLS *cd_tls_create_owner(const uint8_t *key, size_t key_length, const uint8_t *cert, size_t cert_length, const uint8_t *pin, size_t pin_length);
void cd_tls_free(CDTLS *tls);
int cd_tls_feed(CDTLS *tls, const uint8_t *bytes, size_t length);
int cd_tls_handshake(CDTLS *tls);
int cd_tls_write(CDTLS *tls, const uint8_t *bytes, size_t length);
int cd_tls_read(CDTLS *tls, uint8_t *bytes, size_t capacity);
int cd_tls_drain(CDTLS *tls, uint8_t *bytes, size_t capacity);
#endif
