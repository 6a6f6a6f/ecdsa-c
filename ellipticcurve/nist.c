/*
 * prime256v1 and secp384r1 on OpenSSL libcrypto 3.0 or later. This is the only
 * file that includes an OpenSSL header, and it builds with
 * OPENSSL_API_COMPAT=30000 and OPENSSL_NO_DEPRECATED: keys go in through
 * EVP_PKEY_fromdata, signatures through EVP_PKEY_sign and EVP_PKEY_verify over
 * the digest, and points through EC_GROUP and EC_POINT, whose scalar
 * multiplication is constant time.
 *
 * The nonce is OpenSSL's default; nonce-type is never set. Since 3.0,
 * ecdsa_sign_setup draws k from SHA-512 over the private key, the digest and
 * 64 fresh bytes of OpenSSL's DRBG (ossl_bn_gen_dsa_nonce_fixed_top, named
 * BN_generate_dsa_nonce before 3.0.14). A weak RNG alone cannot repeat k, and
 * a repeated message does not repeat the signature: the same hedge the
 * secp256k1 path gets from RFC 6979 with extra entropy.
 *
 * The host may use OpenSSL itself, as libcurl does on Linux. Every entry into
 * OpenSSL from here sits between ERR_set_mark and ERR_pop_to_mark, so the host
 * never finds our errors on its thread's queue and keeps its own. There is no
 * static state, no OPENSSL_init_crypto setting and no OPENSSL_cleanup: OpenSSL's
 * process-wide lifetime belongs to the host.
 */

#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include "internal.h"

/* --------------------------------------------------------------- helpers */

static int nidOf(int curve)
{
    if (curve == STARKECDSA_CURVE_PRIME256V1) {
        return NID_X9_62_prime256v1;
    }
    if (curve == STARKECDSA_CURVE_SECP384R1) {
        return NID_secp384r1;
    }
    return NID_undef;
}

/* NULL for a curve this file does not serve, or when OpenSSL fails. */
static EC_GROUP *newGroup(int curve)
{
    int nid = nidOf(curve);
    if (nid == NID_undef) {
        return NULL;
    }
    return EC_GROUP_new_by_curve_name_ex(NULL, NULL, nid);
}

/* A secret as a constant-time BIGNUM; release it with BN_clear_free. */
static BIGNUM *secretNumber(const unsigned char *secret, size_t width)
{
    BIGNUM *number = BN_secure_new();
    if (number == NULL) {
        return NULL;
    }
    BN_set_flags(number, BN_FLG_CONSTTIME);
    if (BN_bin2bn(secret, (int)width, number) == NULL) {
        BN_clear_free(number);
        return NULL;
    }
    return number;
}

/*
 * Anything that is not a point of the group, the point at infinity included,
 * is STARKECDSA_ERROR_CURVE. oct2point already checks the curve equation;
 * the second check keeps that guarantee explicit. P-256 and P-384 have
 * cofactor 1, so a point on the curve is in the group.
 */
static int readPoint(const EC_GROUP *group, const unsigned char *encoded, size_t length, EC_POINT *point)
{
    if (EC_POINT_oct2point(group, point, encoded, length, NULL) != 1) {
        return STARKECDSA_ERROR_CURVE;
    }
    if (EC_POINT_is_at_infinity(group, point) || EC_POINT_is_on_curve(group, point, NULL) != 1) {
        return STARKECDSA_ERROR_CURVE;
    }
    return STARKECDSA_OK;
}

static size_t encodeUncompressed(const unsigned char *point, size_t width, unsigned char *encoded)
{
    encoded[0] = 0x04;
    memcpy(encoded + 1, point, 2 * width);
    return 1 + 2 * width;
}

static int writePoint(const EC_GROUP *group, const EC_POINT *point, size_t width, unsigned char *out)
{
    unsigned char encoded[1 + STARKECDSA_MAX_POINT_BYTES];
    size_t length = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded, sizeof(encoded), NULL);

    if (length != 1 + 2 * width) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    memcpy(out, encoded + 1, 2 * width);
    return STARKECDSA_OK;
}

/*
 * EVP_PKEY_fromdata takes the group by name, and OSSL_PARAM wants a mutable
 * buffer for it. The table's names are OpenSSL's short names; the longest,
 * "prime256v1", fits STARKECDSA_GROUP_NAME_BYTES with its terminator, as a
 * test asserts.
 */
static void copyGroupName(const StarkecdsaCurve *curve, char *name)
{
    memcpy(name, curve->name, strlen(curve->name) + 1);
}

/*
 * The parameters live on the stack over a buffer this file scrubs, rather than
 * in an OSSL_PARAM_BLD array: OSSL_PARAM_clear_free only exists from OpenSSL
 * 4.0, and OSSL_PARAM_free does not wipe what it frees.
 */
static EVP_PKEY *privateKey(const StarkecdsaCurve *curve, const unsigned char *secret)
{
    char name[STARKECDSA_GROUP_NAME_BYTES];
    unsigned char native[STARKECDSA_MAX_SCALAR_BYTES];
    OSSL_PARAM params[3];
    BIGNUM *number = secretNumber(secret, curve->scalarBytes);
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *key = NULL;
    int width = (int)curve->scalarBytes;
    int imported;

    copyGroupName(curve, name);
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, name, 0);
    params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, native, curve->scalarBytes);
    params[2] = OSSL_PARAM_construct_end();
    imported = number != NULL && context != NULL && BN_bn2nativepad(number, native, width) == width
        && EVP_PKEY_fromdata_init(context) == 1
        && EVP_PKEY_fromdata(context, &key, EVP_PKEY_KEYPAIR, params) == 1;
    starkecdsaScrub(native, sizeof(native));
    BN_clear_free(number);
    EVP_PKEY_CTX_free(context);
    if (!imported) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

static EVP_PKEY *publicKey(const StarkecdsaCurve *curve, const unsigned char *point)
{
    char name[STARKECDSA_GROUP_NAME_BYTES];
    unsigned char encoded[1 + STARKECDSA_MAX_POINT_BYTES];
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *key = NULL;
    size_t length = encodeUncompressed(point, curve->scalarBytes, encoded);
    int imported;

    copyGroupName(curve, name);
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, name, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, encoded, length);
    params[2] = OSSL_PARAM_construct_end();
    imported = context != NULL && EVP_PKEY_fromdata_init(context) == 1
        && EVP_PKEY_fromdata(context, &key, EVP_PKEY_PUBLIC_KEY, params) == 1;
    EVP_PKEY_CTX_free(context);
    if (!imported) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

/* Replaces s with n - s when it sits in the upper half of the order. */
static int normalizeS(const StarkecdsaCurve *curve, unsigned char *s)
{
    BIGNUM *order = BN_bin2bn(curve->order, (int)curve->scalarBytes, NULL);
    BIGNUM *value = BN_bin2bn(s, STARKECDSA_MAX_SCALAR_BYTES, NULL);
    BIGNUM *half = BN_new();
    int ok = order != NULL && value != NULL && half != NULL && BN_rshift1(half, order) == 1;

    if (ok && BN_cmp(value, half) > 0) {
        ok = BN_sub(value, order, value) == 1
            && BN_bn2binpad(value, s, STARKECDSA_MAX_SCALAR_BYTES) == STARKECDSA_MAX_SCALAR_BYTES;
    }
    BN_free(order);
    BN_free(value);
    BN_free(half);
    return ok ? STARKECDSA_OK : STARKECDSA_ERROR_INTERNAL;
}

/* ------------------------------------------------ work inside the marks */

/*
 * The four point operations share one shape, so onGroup holds the error mark
 * and the group for all of them. checkPoint has no output.
 */
typedef int (*PointOperation)(const EC_GROUP *group, size_t width, const unsigned char *in, unsigned char *out);

static int checkPoint(const EC_GROUP *group, size_t width, const unsigned char *point, unsigned char *unused)
{
    unsigned char encoded[1 + STARKECDSA_MAX_POINT_BYTES];
    size_t length = encodeUncompressed(point, width, encoded);
    EC_POINT *parsed = EC_POINT_new(group);
    int status = parsed == NULL ? STARKECDSA_ERROR_INTERNAL : readPoint(group, encoded, length, parsed);

    (void)unused;
    EC_POINT_free(parsed);
    return status;
}

static int publicPoint(const EC_GROUP *group, size_t width, const unsigned char *secret, unsigned char *point)
{
    BIGNUM *scalar = secretNumber(secret, width);
    EC_POINT *product = EC_POINT_new(group);
    int status = STARKECDSA_ERROR_INTERNAL;

    if (scalar != NULL && product != NULL && EC_POINT_mul(group, product, scalar, NULL, NULL, NULL) == 1) {
        status = writePoint(group, product, width, point);
    }
    BN_clear_free(scalar);
    EC_POINT_free(product);
    return status;
}

static int compress(const EC_GROUP *group, size_t width, const unsigned char *point, unsigned char *compressed)
{
    unsigned char encoded[1 + STARKECDSA_MAX_POINT_BYTES];
    size_t length = encodeUncompressed(point, width, encoded);
    EC_POINT *parsed = EC_POINT_new(group);
    int status = parsed == NULL ? STARKECDSA_ERROR_INTERNAL : readPoint(group, encoded, length, parsed);

    if (status == STARKECDSA_OK
        && EC_POINT_point2oct(group, parsed, POINT_CONVERSION_COMPRESSED, compressed, 1 + width, NULL) != 1 + width) {
        status = STARKECDSA_ERROR_INTERNAL;
    }
    EC_POINT_free(parsed);
    return status;
}

static int decompress(const EC_GROUP *group, size_t width, const unsigned char *compressed, unsigned char *point)
{
    EC_POINT *parsed = EC_POINT_new(group);
    int status = parsed == NULL ? STARKECDSA_ERROR_INTERNAL : readPoint(group, compressed, 1 + width, parsed);

    if (status == STARKECDSA_OK) {
        status = writePoint(group, parsed, width, point);
    }
    EC_POINT_free(parsed);
    return status;
}

/*
 * OpenSSL returns the signature as DER; the library's own strict codec reads
 * it back, so r and s come out right-aligned exactly as from_der stores them.
 */
static int sign(const StarkecdsaCurve *curve, const unsigned char *secret,
                const unsigned char *digest, size_t digestLength, unsigned char *r, unsigned char *s)
{
    unsigned char der[STARKECDSA_MAX_SIGNATURE_DER_BYTES];
    size_t derLength = sizeof(der);
    EVP_PKEY *key = privateKey(curve, secret);
    EVP_PKEY_CTX *context = key == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    int status = STARKECDSA_ERROR_INTERNAL;

    if (context != NULL && EVP_PKEY_sign_init(context) == 1
        && EVP_PKEY_sign(context, der, &derLength, digest, digestLength) == 1) {
        status = starkecdsaDerReadSignature(der, derLength, r, s);
    }
    if (status == STARKECDSA_OK) {
        status = normalizeS(curve, s);
    }
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    return status == STARKECDSA_OK ? STARKECDSA_OK : STARKECDSA_ERROR_INTERNAL;
}

/* Callers have already checked r and s against the order. */
static int verify(const StarkecdsaCurve *curve, const unsigned char *point,
                  const unsigned char *digest, size_t digestLength, const unsigned char *r, const unsigned char *s)
{
    unsigned char der[STARKECDSA_MAX_SIGNATURE_DER_BYTES];
    size_t derLength = 0;
    EVP_PKEY *key = publicKey(curve, point);
    EVP_PKEY_CTX *context = key == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    int result = -1;

    starkecdsaDerWriteSignature(r, s, der, &derLength);
    if (context != NULL && EVP_PKEY_verify_init(context) == 1) {
        result = EVP_PKEY_verify(context, der, derLength, digest, digestLength);
    }
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    if (result == 1) {
        return STARKECDSA_OK;
    }
    if (result == 0) {
        return STARKECDSA_ERROR_RANGE;
    }
    return STARKECDSA_ERROR_INTERNAL;
}

/* ----------------------------------------------------------- entry points */

static int onGroup(int curve, PointOperation operation, const unsigned char *in, unsigned char *out)
{
    EC_GROUP *group;
    int status;

    ERR_set_mark();
    group = newGroup(curve);
    status = group == NULL
        ? STARKECDSA_ERROR_INTERNAL
        : operation(group, starkecdsaCurveById(curve)->scalarBytes, in, out);
    EC_GROUP_free(group);
    ERR_pop_to_mark();
    return status;
}

/*
 * After a failed signature: whether OpenSSL's private DRBG, which the nonce
 * draws on, still produces bytes. The error queue cannot answer this: EC and
 * EVP raise their own errors after RAND's, so the last one is never RAND's,
 * and the oldest may be the host's, below our mark.
 */
static int randomWorks(void)
{
    unsigned char probe[1];
    int works = RAND_priv_bytes_ex(NULL, probe, sizeof(probe), 0) == 1;

    starkecdsaScrub(probe, sizeof(probe));
    return works;
}

int starkecdsaNistCheckPoint(int curve, const unsigned char *point)
{
    return onGroup(curve, checkPoint, point, NULL);
}

int starkecdsaNistPublicPoint(int curve, const unsigned char *secret, unsigned char *point)
{
    return onGroup(curve, publicPoint, secret, point);
}

int starkecdsaNistCompress(int curve, const unsigned char *point, unsigned char *compressed)
{
    return onGroup(curve, compress, point, compressed);
}

int starkecdsaNistDecompress(int curve, const unsigned char *compressed, unsigned char *point)
{
    return onGroup(curve, decompress, compressed, point);
}

int starkecdsaNistSign(int curve, const unsigned char *secret, const unsigned char *digest, size_t digestLength,
                       unsigned char *r, unsigned char *s)
{
    int status;

    if (nidOf(curve) == NID_undef) {
        return STARKECDSA_ERROR_CURVE;
    }
    ERR_set_mark();
    status = sign(starkecdsaCurveById(curve), secret, digest, digestLength, r, s);
    if (status != STARKECDSA_OK && !randomWorks()) {
        status = STARKECDSA_ERROR_ENTROPY;
    }
    ERR_pop_to_mark();
    return status;
}

int starkecdsaNistVerify(int curve, const unsigned char *point, const unsigned char *digest, size_t digestLength,
                         const unsigned char *r, const unsigned char *s)
{
    int status;

    if (nidOf(curve) == NID_undef) {
        return STARKECDSA_ERROR_CURVE;
    }
    ERR_set_mark();
    status = verify(starkecdsaCurveById(curve), point, digest, digestLength, r, s);
    ERR_pop_to_mark();
    return status;
}

int starkecdsaSha384(const unsigned char *message, size_t length, unsigned char *digest)
{
    size_t digestLength = 0;
    int ok;

    ERR_set_mark();
    ok = EVP_Q_digest(NULL, "SHA384", NULL, message, length, digest, &digestLength) == 1
        && digestLength == STARKECDSA_SHA384_BYTES;
    ERR_pop_to_mark();
    return ok ? STARKECDSA_OK : STARKECDSA_ERROR_INTERNAL;
}
