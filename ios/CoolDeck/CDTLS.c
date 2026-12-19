#include "CDTLS.h"
#if __has_include(<OpenSSL/OpenSSL.h>)
#include <OpenSSL/ssl.h>
#include <OpenSSL/err.h>
#include <OpenSSL/crypto.h>
#include <OpenSSL/x509v3.h>
#include <OpenSSL/ecdsa.h>
#else
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/x509v3.h>
#include <openssl/ecdsa.h>
#endif
#include <string.h>

#define CD_TLS_BOUND 65536
struct CDTLS {
    SSL_CTX *context;
    SSL *ssl;
    uint8_t identity[32];
    uint8_t key[32];
    int authenticated;
    int failed;
    X509 *pin;
};

static int exact_certificate(X509 *a, X509 *b) {
    unsigned char left[4096], right[4096];
    int left_length = i2d_X509(a, NULL), right_length = i2d_X509(b, NULL);
    if (left_length <= 0 || left_length > 4096 || left_length != right_length) return 0;
    unsigned char *l = left, *r = right;
    return i2d_X509(a, &l) == left_length && i2d_X509(b, &r) == right_length &&
        CRYPTO_memcmp(left, right, (size_t)left_length) == 0;
}

static int psk_session(SSL *ssl, const EVP_MD *md, const unsigned char **identity,
                       size_t *identity_length, SSL_SESSION **session) {
    CDTLS *tls = SSL_get_app_data(ssl);
    const unsigned char cipher_id[] = {0x13, 0x01};
    const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, cipher_id);
    if (!tls || !cipher || (md && EVP_MD_get_type(md) != NID_sha256)) return 0;
    SSL_SESSION *created = SSL_SESSION_new();
    if (!created) return 0;
    if (!SSL_SESSION_set1_master_key(created, tls->key, sizeof(tls->key)) ||
        !SSL_SESSION_set_cipher(created, cipher) ||
        !SSL_SESSION_set_protocol_version(created, TLS1_3_VERSION) ||
        !SSL_SESSION_set_max_early_data(created, 0)) {
        SSL_SESSION_free(created);
        return 0;
    }
    *identity = tls->identity;
    *identity_length = sizeof(tls->identity);
    *session = created; // Ownership transfers to OpenSSL on every invocation.
    return 1;
}

void cd_tls_free(CDTLS *tls) {
    if (!tls) return;
    SSL_free(tls->ssl);
    SSL_CTX_free(tls->context);
    X509_free(tls->pin);
    OPENSSL_clear_free(tls, sizeof(*tls));
}

static CDTLS *create(const uint8_t *identity, const uint8_t *key, X509 *certificate, EVP_PKEY *private_key, X509 *pin) {
    CDTLS *tls = OPENSSL_zalloc(sizeof(*tls));
    if (!tls) return NULL;
    if (identity) memcpy(tls->identity, identity, 32);
    if (key) memcpy(tls->key, key, 32);
    if (pin) { X509_up_ref(pin); tls->pin = pin; }
    tls->context = SSL_CTX_new(TLS_client_method());
    if (!tls->context) goto fail;
    if (!SSL_CTX_set_min_proto_version(tls->context, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(tls->context, TLS1_3_VERSION) ||
        !SSL_CTX_set_ciphersuites(tls->context, "TLS_AES_128_GCM_SHA256") ||
        !SSL_CTX_set1_groups_list(tls->context, "X25519:P-256") ||
        !SSL_CTX_set_max_early_data(tls->context, 0)) goto fail;
    // No trust roots are loaded: a certificate-based fallback must fail verification.
    SSL_CTX_set_verify(tls->context, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(tls->context, SSL_OP_NO_TICKET);
    SSL_CTX_clear_options(tls->context, SSL_OP_ALLOW_NO_DHE_KEX);
    SSL_CTX_set_session_cache_mode(tls->context, SSL_SESS_CACHE_OFF);
    if (pin && (!X509_STORE_add_cert(SSL_CTX_get_cert_store(tls->context), pin) ||
                !SSL_CTX_use_certificate(tls->context, certificate) ||
                !SSL_CTX_use_PrivateKey(tls->context, private_key) ||
                !SSL_CTX_check_private_key(tls->context))) goto fail;
    tls->ssl = SSL_new(tls->context);
    if (!tls->ssl) goto fail;
    BIO *input = BIO_new(BIO_s_mem());
    BIO *output = BIO_new(BIO_s_mem());
    if (!input || !output) { BIO_free(input); BIO_free(output); goto fail; }
    BIO_set_mem_eof_return(input, -1);
    BIO_set_mem_eof_return(output, -1);
    SSL_set_bio(tls->ssl, input, output);
    SSL_set_app_data(tls->ssl, tls);
    if (!pin) SSL_set_psk_use_session_callback(tls->ssl, psk_session);
    SSL_set_connect_state(tls->ssl);
    return tls;
fail:
    cd_tls_free(tls);
    return NULL;
}

static int result(CDTLS *tls, int value) {
    if (value > 0) return 1;
    int error = SSL_get_error(tls->ssl, value);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return 0;
    tls->failed = 1;
    return -1;
}

int cd_tls_feed(CDTLS *tls, const uint8_t *bytes, size_t length) {
    if (!tls || tls->failed || !bytes || !length || length > CD_TLS_BOUND) return -1;
    BIO *input = SSL_get_rbio(tls->ssl);
    if (BIO_ctrl_pending(input) + length > CD_TLS_BOUND) { tls->failed = 1; return -1; }
    if (BIO_write(input, bytes, (int)length) != (int)length) { tls->failed = 1; return -1; }
    return 1;
}

int cd_tls_handshake(CDTLS *tls) {
    if (!tls || tls->failed) return -1;
    if (tls->authenticated) return 1;
    ERR_clear_error();
    int state = result(tls, SSL_do_handshake(tls->ssl));
    if (state != 1) return state;
    const SSL_CIPHER *cipher = SSL_get_current_cipher(tls->ssl);
    X509 *peer = SSL_get0_peer_certificate(tls->ssl);
    int mode_valid = tls->pin ?
        (!SSL_session_reused(tls->ssl) && peer && SSL_get_verify_result(tls->ssl) == X509_V_OK && exact_certificate(peer, tls->pin)) :
        (SSL_session_reused(tls->ssl) && !peer);
    if (SSL_version(tls->ssl) != TLS1_3_VERSION || !mode_valid ||
        !cipher || SSL_CIPHER_get_protocol_id(cipher) != 0x1301 ||
        SSL_get_negotiated_group(tls->ssl) == 0 ||
        SSL_get_early_data_status(tls->ssl) != SSL_EARLY_DATA_NOT_SENT) {
        tls->failed = 1;
        return -1;
    }
    tls->authenticated = 1;
    OPENSSL_cleanse(tls->key, sizeof(tls->key));
    return 1;
}

int cd_tls_write(CDTLS *tls, const uint8_t *bytes, size_t length) {
    if (!tls || tls->failed || !tls->authenticated || !bytes || !length || length > 32768 ||
        BIO_ctrl_pending(SSL_get_wbio(tls->ssl)) > CD_TLS_BOUND - 34816) return -1;
    ERR_clear_error();
    size_t written = 0;
    int state = result(tls, SSL_write_ex(tls->ssl, bytes, length, &written));
    if (state == 1 && written != length) { tls->failed = 1; return -1; }
    return state;
}

int cd_tls_read(CDTLS *tls, uint8_t *bytes, size_t capacity) {
    if (!tls || tls->failed || !tls->authenticated || !bytes || !capacity || capacity > CD_TLS_BOUND) return -1;
    ERR_clear_error();
    size_t count = 0;
    int state = result(tls, SSL_read_ex(tls->ssl, bytes, capacity, &count));
    return state == 1 ? (int)count : state;
}

int cd_tls_drain(CDTLS *tls, uint8_t *bytes, size_t capacity) {
    if (!tls || tls->failed || !bytes || !capacity || capacity > CD_TLS_BOUND) return -1;
    BIO *output = SSL_get_wbio(tls->ssl);
    if (BIO_ctrl_pending(output) > CD_TLS_BOUND) { tls->failed = 1; return -1; }
    if (!BIO_ctrl_pending(output)) return 0;
    int count = BIO_read(output, bytes, (int)capacity);
    return count > 0 ? count : -1;
}

static int p256(EVP_PKEY *key) {
    char group[80];
    size_t length = 0;
    return key && EVP_PKEY_is_a(key, "EC") &&
        EVP_PKEY_get_group_name(key, group, sizeof(group), &length) &&
        (!strcmp(group, "prime256v1") || !strcmp(group, "P-256"));
}

static EVP_PKEY *private_der(const uint8_t *bytes, size_t length) {
    if (!bytes || !length || length > 4096) return NULL;
    const unsigned char *cursor = bytes;
    PKCS8_PRIV_KEY_INFO *info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &cursor, (long)length);
    EVP_PKEY *key = info && cursor == bytes + length ? EVP_PKCS82PKEY(info) : NULL;
    unsigned char canonical[4096];
    unsigned char *encoded = canonical;
    int canonical_length = info ? i2d_PKCS8_PRIV_KEY_INFO(info, NULL) : 0;
    if (canonical_length <= 0 || canonical_length > 4096 || (size_t)canonical_length != length ||
        i2d_PKCS8_PRIV_KEY_INFO(info, &encoded) != canonical_length ||
        CRYPTO_memcmp(bytes, canonical, length)) { EVP_PKEY_free(key); key = NULL; }
    OPENSSL_cleanse(canonical, sizeof(canonical));
    PKCS8_PRIV_KEY_INFO_free(info);
    EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
    int valid = p256(key) && ctx && EVP_PKEY_private_check(ctx) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!valid) { EVP_PKEY_free(key); return NULL; }
    return key;
}

static X509 *certificate_der(const uint8_t *bytes, size_t length, int board) {
    if (!bytes || !length || length > 4096 || (board != 0 && board != 1)) return NULL;
    const unsigned char *cursor = bytes;
    X509 *cert = d2i_X509(NULL, &cursor, (long)length);
    if (!cert) return NULL;
    unsigned char canonical[4096];
    unsigned char *encoded = canonical;
    int canonical_length = i2d_X509(cert, NULL);
    if (canonical_length <= 0 || canonical_length > 4096 || (size_t)canonical_length != length ||
        i2d_X509(cert, &encoded) != canonical_length || CRYPTO_memcmp(bytes, canonical, length)) {
        X509_free(cert); return NULL;
    }
    EVP_PKEY *key = X509_get_pubkey(cert);
    BASIC_CONSTRAINTS *constraints = X509_get_ext_d2i(cert, NID_basic_constraints, NULL, NULL);
    ASN1_BIT_STRING *usage = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
    EXTENDED_KEY_USAGE *extended = X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
    int role = 0;
    if (extended && sk_ASN1_OBJECT_num(extended) == 1)
        role = OBJ_obj2nid(sk_ASN1_OBJECT_value(extended, 0)) == (board ? NID_server_auth : NID_client_auth);
    int valid = cursor == bytes + length && p256(key) &&
        X509_get_signature_nid(cert) == NID_ecdsa_with_SHA256 &&
        X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert)) == 0 &&
        X509_verify(cert, key) == 1 && constraints && !constraints->ca &&
        constraints->pathlen == NULL && usage && ASN1_BIT_STRING_get_bit(usage, 0) &&
        !ASN1_BIT_STRING_get_bit(usage, 5) && role &&
        X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
        X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
    for (int i = 0; valid && i < X509_get_ext_count(cert); ++i) {
        X509_EXTENSION *extension = X509_get_ext(cert, i);
        if (X509_EXTENSION_get_critical(extension) && !X509_supported_extension(extension)) valid = 0;
        for (int j = 0; valid && j < i; ++j)
            if (OBJ_cmp(X509_EXTENSION_get_object(extension),
                        X509_EXTENSION_get_object(X509_get_ext(cert, j))) == 0) valid = 0;
    }
    BASIC_CONSTRAINTS_free(constraints);
    ASN1_BIT_STRING_free(usage);
    EXTENDED_KEY_USAGE_free(extended);
    EVP_PKEY_free(key);
    if (!valid) { X509_free(cert); return NULL; }
    return cert;
}

int cd_certificate_validate(const uint8_t *bytes, size_t length, int board) {
    X509 *cert = certificate_der(bytes, length, board);
    int valid = cert != NULL;
    X509_free(cert);
    return valid;
}

int cd_identity_validate(const uint8_t *bytes, size_t length, const uint8_t *der, size_t der_length) {
    EVP_PKEY *key = private_der(bytes, length);
    X509 *cert = certificate_der(der, der_length, 0);
    int valid = key && cert && X509_check_private_key(cert, key) == 1;
    EVP_PKEY_free(key);
    X509_free(cert);
    return valid;
}

CDTLS *cd_tls_create(const uint8_t *identity, size_t identity_length, const uint8_t *key, size_t key_length) {
    if (!identity || identity_length != 32 || !key || key_length != 32) return NULL;
    for (size_t i = 0; i < identity_length; ++i)
        if (!((identity[i] >= '0' && identity[i] <= '9') || (identity[i] >= 'a' && identity[i] <= 'f'))) return NULL;
    return create(identity, key, NULL, NULL, NULL);
}

CDTLS *cd_tls_create_owner(const uint8_t *bytes, size_t length, const uint8_t *der, size_t der_length, const uint8_t *pin_bytes, size_t pin_length) {
    EVP_PKEY *key = private_der(bytes, length);
    X509 *cert = certificate_der(der, der_length, 0);
    X509 *pin = certificate_der(pin_bytes, pin_length, 1);
    CDTLS *tls = key && cert && pin && X509_check_private_key(cert, key) == 1 ? create(NULL, NULL, cert, key, pin) : NULL;
    EVP_PKEY_free(key);
    X509_free(cert);
    X509_free(pin);
    return tls;
}

static int add_extension(X509 *cert, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
    X509_EXTENSION *extension = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    int valid = extension && X509_add_ext(cert, extension, -1);
    X509_EXTENSION_free(extension);
    return valid;
}

int cd_identity_generate(uint8_t *bytes, size_t *length, uint8_t *der, size_t *der_length) {
    if (!bytes || !length || !der || !der_length) return 0;
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = X509_new();
    PKCS8_PRIV_KEY_INFO *info = NULL;
    int valid = 0;
    if (!key || !cert || !X509_set_version(cert, 2) ||
        !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) ||
        !ASN1_TIME_set_string_X509(X509_getm_notBefore(cert), "20200101000000Z") ||
        !ASN1_TIME_set_string_X509(X509_getm_notAfter(cert), "21200101000000Z") ||
        !X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC, (const unsigned char *)"CoolDeck owner", -1, -1, 0) ||
        !X509_set_issuer_name(cert, X509_get_subject_name(cert)) || !X509_set_pubkey(cert, key) ||
        !add_extension(cert, NID_basic_constraints, "critical,CA:FALSE") ||
        !add_extension(cert, NID_key_usage, "critical,digitalSignature") ||
        !add_extension(cert, NID_ext_key_usage, "clientAuth") ||
        !X509_sign(cert, key, EVP_sha256())) goto end;
    info = EVP_PKEY2PKCS8(key);
    int key_size = info ? i2d_PKCS8_PRIV_KEY_INFO(info, NULL) : 0;
    int cert_size = i2d_X509(cert, NULL);
    if (key_size <= 0 || key_size > 4096 || cert_size <= 0 || cert_size > 4096 ||
        (size_t)key_size > *length || (size_t)cert_size > *der_length) goto end;
    unsigned char *key_cursor = bytes, *cert_cursor = der;
    if (i2d_PKCS8_PRIV_KEY_INFO(info, &key_cursor) != key_size || i2d_X509(cert, &cert_cursor) != cert_size) goto end;
    *length = (size_t)key_size; *der_length = (size_t)cert_size;
    valid = cd_identity_validate(bytes, *length, der, *der_length);
end:
    PKCS8_PRIV_KEY_INFO_free(info);
    X509_free(cert);
    EVP_PKEY_free(key);
    if (!valid) OPENSSL_cleanse(bytes, *length);
    return valid;
}

int cd_identity_sign(const uint8_t *bytes, size_t length, const uint8_t *message, size_t message_length, uint8_t signature[64]) {
    if (!message || !message_length || message_length > 4096 || !signature) return 0;
    EVP_PKEY *key = private_der(bytes, length);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char encoded[80];
    size_t encoded_length = sizeof(encoded);
    int valid = key && ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) &&
        EVP_DigestSign(ctx, encoded, &encoded_length, message, message_length);
    const unsigned char *cursor = encoded;
    ECDSA_SIG *sig = valid ? d2i_ECDSA_SIG(NULL, &cursor, (long)encoded_length) : NULL;
    const BIGNUM *r = NULL, *s = NULL;
    if (sig) ECDSA_SIG_get0(sig, &r, &s);
    valid = sig && cursor == encoded + encoded_length && !BN_is_negative(r) && !BN_is_zero(r) &&
        !BN_is_negative(s) && !BN_is_zero(s) && BN_bn2binpad(r, signature, 32) == 32 && BN_bn2binpad(s, signature + 32, 32) == 32;
    ECDSA_SIG_free(sig);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    OPENSSL_cleanse(encoded, sizeof(encoded));
    if (!valid) OPENSSL_cleanse(signature, 64);
    return valid;
}
