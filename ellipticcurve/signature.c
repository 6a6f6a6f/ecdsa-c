#include <stdlib.h>
#include <string.h>
#include "internal.h"

/*
 * r and s are stored exactly as they arrived, never normalized on the way in.
 * That matters for round-tripping: a signature produced by OpenSSL may carry
 * an s in the upper half of the range, and rewriting it to the lower half
 * would still verify but would no longer reproduce the bytes we were handed.
 * Normalization happens transiently inside verify instead.
 */

#define WIDTH_GAP (STARKECDSA_MAX_SCALAR_BYTES - STARKECDSA_SECRET_BYTES)

/* The codec works on the widest scalar; a secp256k1 value sits right-aligned. */
static void widen(const unsigned char *value, unsigned char *wide)
{
    memset(wide, 0, WIDTH_GAP);
    memcpy(wide + WIDTH_GAP, value, STARKECDSA_SECRET_BYTES);
}

static int belowOrder(const unsigned char *wide)
{
    return starkecdsaIsZeroBytes(wide, WIDTH_GAP)
        && starkecdsaCompareBytes(wide + WIDTH_GAP, starkecdsaCurveOrder, STARKECDSA_SECRET_BYTES) < 0;
}

int starkecdsa_signature_to_der(const starkecdsa_signature *signature, int with_recovery_id,
                                unsigned char **out, size_t *out_len)
{
    unsigned char r[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char s[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char encoded[STARKECDSA_MAX_SIGNATURE_DER_BYTES];
    size_t encodedLength = 0;
    unsigned char *buffer;
    size_t offset = 0;

    if (signature == NULL || out == NULL || out_len == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    if (with_recovery_id && (signature->recoveryId < 0 || signature->recoveryId > 3)) {
        return STARKECDSA_ERROR_RANGE;
    }

    widen(signature->r, r);
    widen(signature->s, s);
    starkecdsaDerWriteSignature(r, s, encoded, &encodedLength);

    buffer = (unsigned char *)malloc(encodedLength + 1);
    if (buffer == NULL) {
        return STARKECDSA_ERROR_MEMORY;
    }
    if (with_recovery_id) {
        buffer[offset++] = (unsigned char)(27 + signature->recoveryId);
    }
    memcpy(buffer + offset, encoded, encodedLength);
    *out = buffer;
    *out_len = offset + encodedLength;
    return STARKECDSA_OK;
}

int starkecdsa_signature_from_der(const unsigned char *der, size_t der_len, int with_recovery_id,
                                  starkecdsa_signature **out)
{
    unsigned char r[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char s[STARKECDSA_MAX_SCALAR_BYTES];
    starkecdsa_signature *signature;
    int recoveryId = -1;
    int status;

    if (der == NULL || out == NULL || der_len == 0) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;

    if (with_recovery_id) {
        if (der[0] < 27 || der[0] > 30) {
            return STARKECDSA_ERROR_ENCODING;
        }
        recoveryId = der[0] - 27;
        der += 1;
        der_len -= 1;
        if (der_len == 0) {
            return STARKECDSA_ERROR_ENCODING;
        }
    }

    status = starkecdsaDerReadSignature(der, der_len, r, s);
    if (status != STARKECDSA_OK) {
        return status;
    }
    if (!belowOrder(r) || !belowOrder(s)) {
        return STARKECDSA_ERROR_RANGE;
    }

    signature = (starkecdsa_signature *)malloc(sizeof(*signature));
    if (signature == NULL) {
        return STARKECDSA_ERROR_MEMORY;
    }
    memcpy(signature->r, r + WIDTH_GAP, STARKECDSA_SECRET_BYTES);
    memcpy(signature->s, s + WIDTH_GAP, STARKECDSA_SECRET_BYTES);
    signature->recoveryId = recoveryId;
    *out = signature;
    return STARKECDSA_OK;
}

int starkecdsa_signature_to_base64(const starkecdsa_signature *signature, int with_recovery_id, char **out)
{
    unsigned char *der = NULL;
    size_t derLength = 0;
    int status;

    if (signature == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsa_signature_to_der(signature, with_recovery_id, &der, &derLength);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsaBase64FromBytes(der, derLength, out);
    free(der);
    return status;
}

int starkecdsa_signature_from_base64(const char *base64, int with_recovery_id, starkecdsa_signature **out)
{
    unsigned char *der = NULL;
    size_t derLength = 0;
    int status;

    if (base64 == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;
    status = starkecdsaBytesFromBase64(base64, &der, &derLength);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsa_signature_from_der(der, derLength, with_recovery_id, out);
    free(der);
    return status;
}

int starkecdsa_signature_recovery_id(const starkecdsa_signature *signature)
{
    if (signature == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    if (signature->recoveryId < 0) {
        return STARKECDSA_ERROR_RANGE;
    }
    return signature->recoveryId;
}

void starkecdsa_signature_free(starkecdsa_signature *signature)
{
    free(signature);
}
