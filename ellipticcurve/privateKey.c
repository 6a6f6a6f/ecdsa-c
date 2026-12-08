#include <stdlib.h>
#include <string.h>
#include "internal.h"
#include "secp256k1.h"

#define PEM_LABEL "EC PRIVATE KEY"

/* A secret is valid in [1, n-1]: zero has no inverse, n and above wrap. */
static int secretInRange(const StarkecdsaCurve *curve, const unsigned char *secret)
{
    if (starkecdsaIsZeroBytes(secret, curve->scalarBytes)) {
        return 0;
    }
    return starkecdsaCompareBytes(secret, curve->order, curve->scalarBytes) < 0;
}

static int checkSecp256k1Secret(const unsigned char *secret)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    if (!secp256k1_ec_seckey_verify(ctx, secret)) {
        return STARKECDSA_ERROR_RANGE;
    }
    return STARKECDSA_OK;
}

static int fromSecret(const StarkecdsaCurve *curve, const unsigned char *secret, starkecdsa_private_key **out)
{
    starkecdsa_private_key *key;
    int status;

    if (!secretInRange(curve, secret)) {
        return STARKECDSA_ERROR_RANGE;
    }
    if (curve->id == STARKECDSA_CURVE_SECP256K1) {
        status = checkSecp256k1Secret(secret);
        if (status != STARKECDSA_OK) {
            return status;
        }
    }
    key = (starkecdsa_private_key *)malloc(sizeof(*key));
    if (key == NULL) {
        return STARKECDSA_ERROR_MEMORY;
    }
    memset(key->secret, 0, sizeof(key->secret));
    memcpy(key->secret, secret, curve->scalarBytes);
    key->curve = curve->id;
    *out = key;
    return STARKECDSA_OK;
}

static int secp256k1PublicPoint(const unsigned char *secret, unsigned char *point)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    secp256k1_pubkey pubkey;
    unsigned char serialized[65];
    size_t serializedLength = sizeof(serialized);

    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, secret)) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    if (!secp256k1_ec_pubkey_serialize(ctx, serialized, &serializedLength, &pubkey, SECP256K1_EC_UNCOMPRESSED)) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    if (serializedLength != 65 || serialized[0] != 0x04) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    memcpy(point, serialized + 1, STARKECDSA_POINT_BYTES);
    return STARKECDSA_OK;
}

int starkecdsa_private_key_new(starkecdsa_private_key **out)
{
    return starkecdsa_private_key_new_on_curve(STARKECDSA_CURVE_SECP256K1, out);
}

int starkecdsa_private_key_new_on_curve(int curve, starkecdsa_private_key **out)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    unsigned char secret[STARKECDSA_MAX_SCALAR_BYTES];
    int attempts = 0;

    if (out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    if (domain == NULL) {
        return STARKECDSA_ERROR_CURVE;
    }
    /* Rejection sampling: a draw at or above the order is discarded rather
       than reduced, which would bias the low end of the range. */
    for (attempts = 0; attempts < 64; attempts++) {
        int status = starkecdsaRandomBytes(secret, domain->scalarBytes);
        if (status != STARKECDSA_OK) {
            starkecdsaScrub(secret, sizeof(secret));
            return status;
        }
        if (secretInRange(domain, secret)) {
            status = fromSecret(domain, secret, out);
            starkecdsaScrub(secret, sizeof(secret));
            return status;
        }
    }
    starkecdsaScrub(secret, sizeof(secret));
    return STARKECDSA_ERROR_ENTROPY;
}

int starkecdsa_private_key_from_string(const char *hex, starkecdsa_private_key **out)
{
    return starkecdsa_private_key_from_string_on_curve(hex, STARKECDSA_CURVE_SECP256K1, out);
}

int starkecdsa_private_key_from_string_on_curve(const char *hex, int curve, starkecdsa_private_key **out)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    unsigned char secret[STARKECDSA_MAX_SCALAR_BYTES];
    int status;

    if (hex == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    if (domain == NULL) {
        return STARKECDSA_ERROR_CURVE;
    }
    status = starkecdsaBytesFromHex(hex, secret, domain->scalarBytes);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = fromSecret(domain, secret, out);
    starkecdsaScrub(secret, sizeof(secret));
    return status;
}

int starkecdsa_private_key_from_der(const unsigned char *der, size_t der_len, starkecdsa_private_key **out)
{
    const StarkecdsaCurve *domain = NULL;
    unsigned char secret[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char storedPoint[STARKECDSA_MAX_POINT_BYTES];
    starkecdsa_public_key *derived = NULL;
    int status;

    if (der == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsaDerReadPrivateKey(der, der_len, &domain, secret, storedPoint);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = fromSecret(domain, secret, out);
    starkecdsaScrub(secret, sizeof(secret));
    if (status != STARKECDSA_OK) {
        return status;
    }

    /* The file carries the public key too. If it disagrees with the one the
       secret derives, the file is inconsistent and we refuse it rather than
       silently trusting the secret. */
    status = starkecdsa_private_key_public_key(*out, &derived);
    if (status == STARKECDSA_OK && memcmp(derived->point, storedPoint, 2 * domain->scalarBytes) != 0) {
        status = STARKECDSA_ERROR_KEY_PAIR;
    }
    starkecdsa_public_key_free(derived);
    if (status != STARKECDSA_OK) {
        starkecdsa_private_key_free(*out);
        *out = NULL;
    }
    return status;
}

int starkecdsa_private_key_from_pem(const char *pem, starkecdsa_private_key **out)
{
    unsigned char *der = NULL;
    size_t derLength = 0;
    int status;

    if (pem == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsaPemRead(pem, PEM_LABEL, &der, &derLength);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsa_private_key_from_der(der, derLength, out);
    /* the decoded DER carries the secret */
    starkecdsa_free_secret(der, derLength);
    return status;
}

int starkecdsa_private_key_to_string(const starkecdsa_private_key *key, char **out)
{
    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    return starkecdsaAllocHexFromBytes(key->secret, starkecdsaCurveById(key->curve)->scalarBytes, out);
}

int starkecdsa_private_key_to_der(const starkecdsa_private_key *key, unsigned char **out, size_t *out_len)
{
    starkecdsa_public_key *publicKey = NULL;
    int status;

    if (key == NULL || out == NULL || out_len == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsa_private_key_public_key(key, &publicKey);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsaDerWritePrivateKey(starkecdsaCurveById(key->curve), key->secret, publicKey->point, out, out_len);
    starkecdsa_public_key_free(publicKey);
    return status;
}

int starkecdsa_private_key_to_pem(const starkecdsa_private_key *key, char **out)
{
    unsigned char *der = NULL;
    size_t derLength = 0;
    int status;

    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsa_private_key_to_der(key, &der, &derLength);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsaPemWrite(PEM_LABEL, der, derLength, out);
    starkecdsa_free_secret(der, derLength);
    return status;
}

int starkecdsa_private_key_public_key(const starkecdsa_private_key *key, starkecdsa_public_key **out)
{
    unsigned char point[STARKECDSA_MAX_POINT_BYTES];
    starkecdsa_public_key *result;
    int status;

    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    memset(point, 0, sizeof(point));
    status = key->curve == STARKECDSA_CURVE_SECP256K1
        ? secp256k1PublicPoint(key->secret, point)
        : starkecdsaNistPublicPoint(key->curve, key->secret, point);
    if (status != STARKECDSA_OK) {
        return status;
    }
    result = (starkecdsa_public_key *)malloc(sizeof(*result));
    if (result == NULL) {
        return STARKECDSA_ERROR_MEMORY;
    }
    result->curve = key->curve;
    memcpy(result->point, point, sizeof(point));
    *out = result;
    return STARKECDSA_OK;
}

int starkecdsa_private_key_curve(const starkecdsa_private_key *key)
{
    if (key == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    return key->curve;
}

void starkecdsa_private_key_free(starkecdsa_private_key *key)
{
    if (key == NULL) {
        return;
    }
    starkecdsaScrub(key->secret, sizeof(key->secret));
    free(key);
}
