#include <stdlib.h>
#include <string.h>
#include "internal.h"
#include "secp256k1.h"

#define PEM_LABEL "PUBLIC KEY"

static int checkSecp256k1Point(const unsigned char *point)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    unsigned char serialized[65];
    secp256k1_pubkey pubkey;

    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    serialized[0] = 0x04;
    memcpy(serialized + 1, point, STARKECDSA_POINT_BYTES);
    if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, serialized, sizeof(serialized))) {
        return STARKECDSA_ERROR_CURVE;
    }
    return STARKECDSA_OK;
}

/*
 * Every entry point that builds a public key goes through here, so a point
 * that is not on the curve is rejected once, in one place. Accepting an
 * off-curve point would make verification meaningless.
 */
static int fromPoint(const StarkecdsaCurve *curve, const unsigned char *point, starkecdsa_public_key **out)
{
    starkecdsa_public_key *key;
    int status;

    status = curve->id == STARKECDSA_CURVE_SECP256K1
        ? checkSecp256k1Point(point)
        : starkecdsaNistCheckPoint(curve->id, point);
    if (status != STARKECDSA_OK) {
        return status;
    }
    key = (starkecdsa_public_key *)malloc(sizeof(*key));
    if (key == NULL) {
        return STARKECDSA_ERROR_MEMORY;
    }
    memset(key->point, 0, sizeof(key->point));
    memcpy(key->point, point, 2 * curve->scalarBytes);
    key->curve = curve->id;
    *out = key;
    return STARKECDSA_OK;
}

static int decompressSecp256k1(const unsigned char *compressed, unsigned char *point)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    unsigned char serialized[65];
    size_t serializedLength = sizeof(serialized);
    secp256k1_pubkey pubkey;

    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, compressed, 33)) {
        return STARKECDSA_ERROR_CURVE;
    }
    if (!secp256k1_ec_pubkey_serialize(ctx, serialized, &serializedLength, &pubkey, SECP256K1_EC_UNCOMPRESSED)) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    memcpy(point, serialized + 1, STARKECDSA_POINT_BYTES);
    return STARKECDSA_OK;
}

static int compressSecp256k1(const unsigned char *point, unsigned char *compressed)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    unsigned char uncompressed[65];
    size_t compressedLength = 33;
    secp256k1_pubkey pubkey;

    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    uncompressed[0] = 0x04;
    memcpy(uncompressed + 1, point, STARKECDSA_POINT_BYTES);
    if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, uncompressed, sizeof(uncompressed))) {
        return STARKECDSA_ERROR_CURVE;
    }
    if (!secp256k1_ec_pubkey_serialize(ctx, compressed, &compressedLength, &pubkey, SECP256K1_EC_COMPRESSED)) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    return STARKECDSA_OK;
}

int starkecdsa_public_key_from_string(const char *hex, starkecdsa_public_key **out)
{
    return starkecdsa_public_key_from_string_on_curve(hex, STARKECDSA_CURVE_SECP256K1, out);
}

int starkecdsa_public_key_from_string_on_curve(const char *hex, int curve, starkecdsa_public_key **out)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    unsigned char point[STARKECDSA_MAX_POINT_BYTES];
    const char *cursor;
    size_t pointBytes;
    int status;

    if (hex == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    if (domain == NULL) {
        return STARKECDSA_ERROR_CURVE;
    }
    pointBytes = 2 * domain->scalarBytes;
    cursor = hex;
    /* The sibling libraries print the encoded form as "0004" + X + Y. */
    if (strlen(cursor) == pointBytes * 2 + 4 && strncmp(cursor, "0004", 4) == 0) {
        cursor += 4;
    }
    if (strlen(cursor) != pointBytes * 2) {
        return STARKECDSA_ERROR_ENCODING;
    }
    status = starkecdsaBytesFromHex(cursor, point, pointBytes);
    if (status != STARKECDSA_OK) {
        return status;
    }
    return fromPoint(domain, point, out);
}

int starkecdsa_public_key_from_compressed(const char *hex, starkecdsa_public_key **out)
{
    return starkecdsa_public_key_from_compressed_on_curve(hex, STARKECDSA_CURVE_SECP256K1, out);
}

int starkecdsa_public_key_from_compressed_on_curve(const char *hex, int curve, starkecdsa_public_key **out)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    unsigned char compressed[1 + STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char point[STARKECDSA_MAX_POINT_BYTES];
    size_t compressedBytes;
    int status;

    if (hex == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    if (domain == NULL) {
        return STARKECDSA_ERROR_CURVE;
    }
    compressedBytes = 1 + domain->scalarBytes;
    if (strlen(hex) != compressedBytes * 2) {
        return STARKECDSA_ERROR_ENCODING;
    }
    status = starkecdsaBytesFromHex(hex, compressed, compressedBytes);
    if (status != STARKECDSA_OK) {
        return status;
    }
    if (compressed[0] != 0x02 && compressed[0] != 0x03) {
        return STARKECDSA_ERROR_ENCODING;
    }
    status = curve == STARKECDSA_CURVE_SECP256K1
        ? decompressSecp256k1(compressed, point)
        : starkecdsaNistDecompress(curve, compressed, point);
    if (status != STARKECDSA_OK) {
        return status;
    }
    return fromPoint(domain, point, out);
}

int starkecdsa_public_key_from_der(const unsigned char *der, size_t der_len, starkecdsa_public_key **out)
{
    const StarkecdsaCurve *domain = NULL;
    unsigned char point[STARKECDSA_MAX_POINT_BYTES];
    int status;

    if (der == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsaDerReadPublicKey(der, der_len, &domain, point);
    if (status != STARKECDSA_OK) {
        return status;
    }
    return fromPoint(domain, point, out);
}

int starkecdsa_public_key_from_pem(const char *pem, starkecdsa_public_key **out)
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
    status = starkecdsa_public_key_from_der(der, derLength, out);
    free(der);
    return status;
}

int starkecdsa_public_key_to_string(const starkecdsa_public_key *key, char **out)
{
    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    return starkecdsaAllocHexFromBytes(key->point, 2 * starkecdsaCurveById(key->curve)->scalarBytes, out);
}

int starkecdsa_public_key_to_compressed(const starkecdsa_public_key *key, char **out)
{
    unsigned char compressed[1 + STARKECDSA_MAX_SCALAR_BYTES];
    int status;

    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = key->curve == STARKECDSA_CURVE_SECP256K1
        ? compressSecp256k1(key->point, compressed)
        : starkecdsaNistCompress(key->curve, key->point, compressed);
    if (status != STARKECDSA_OK) {
        return status;
    }
    return starkecdsaAllocHexFromBytes(compressed, 1 + starkecdsaCurveById(key->curve)->scalarBytes, out);
}

int starkecdsa_public_key_to_der(const starkecdsa_public_key *key, unsigned char **out, size_t *out_len)
{
    if (key == NULL || out == NULL || out_len == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    return starkecdsaDerWritePublicKey(starkecdsaCurveById(key->curve), key->point, out, out_len);
}

int starkecdsa_public_key_to_pem(const starkecdsa_public_key *key, char **out)
{
    unsigned char *der = NULL;
    size_t derLength = 0;
    int status;

    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    status = starkecdsa_public_key_to_der(key, &der, &derLength);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsaPemWrite(PEM_LABEL, der, derLength, out);
    free(der);
    return status;
}

int starkecdsa_public_key_curve(const starkecdsa_public_key *key)
{
    if (key == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    return key->curve;
}

void starkecdsa_public_key_free(starkecdsa_public_key *key)
{
    free(key);
}
