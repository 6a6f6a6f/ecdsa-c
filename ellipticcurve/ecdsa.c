#include <stdlib.h>
#include <string.h>
#include "internal.h"
#include "secp256k1.h"
#include "secp256k1_recovery.h"

/*
 * Signing follows the same hedged RFC 6979 the other Stark libraries use:
 * the nonce is derived deterministically from the key and the message, with
 * fresh system entropy mixed into the derivation as RFC 6979 section 3.6
 * allows. That keeps two properties at once -- a broken system RNG cannot
 * produce a repeated nonce, and a repeated message does not produce a
 * repeated signature.
 *
 * libsecp256k1's default nonce function is exactly this construction, and its
 * ndata argument is the extra-entropy input. It also normalizes s into the
 * lower half of the range and reports the recovery id, so the signature shape
 * matches what the Digital-Signature header expects without any arithmetic
 * here.
 *
 * prime256v1 and secp384r1 sign through nist.c, where OpenSSL's default nonce
 * gives the same two properties and s is normalized the same way. Those
 * signatures carry no recovery id.
 */

#define SECP256K1_OFFSET (STARKECDSA_MAX_SCALAR_BYTES - STARKECDSA_SECRET_BYTES)

/* SHA-256 unless the key is on secp384r1, which takes SHA-384 (RFC 5480 section 4). */
static int hashMessage(int curve, const unsigned char *message, size_t length,
                       unsigned char *digest, size_t *digestLength)
{
    if (curve == STARKECDSA_CURVE_SECP384R1) {
        *digestLength = STARKECDSA_SHA384_BYTES;
        return starkecdsaSha384(message, length, digest);
    }
    *digestLength = STARKECDSA_SHA256_BYTES;
    starkecdsaSha256(message, length, digest);
    return STARKECDSA_OK;
}

/* r and s are valid in [1, n-1] of the key's curve; anything else never verifies. */
static int scalarInRange(const StarkecdsaCurve *curve, const unsigned char *value)
{
    size_t gap = STARKECDSA_MAX_SCALAR_BYTES - curve->scalarBytes;
    if (!starkecdsaIsZeroBytes(value, gap) || starkecdsaIsZeroBytes(value + gap, curve->scalarBytes)) {
        return 0;
    }
    return starkecdsaCompareBytes(value + gap, curve->order, curve->scalarBytes) < 0;
}

static int signSecp256k1(const unsigned char *digest, const unsigned char *secret, starkecdsa_signature *signature)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    unsigned char entropy[32];
    secp256k1_ecdsa_recoverable_signature recoverable;
    unsigned char compact[64];
    int status;

    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    status = starkecdsaRandomBytes(entropy, sizeof(entropy));
    if (status != STARKECDSA_OK) {
        return status;
    }
    if (!secp256k1_ecdsa_sign_recoverable(ctx, &recoverable, digest, secret,
                                          secp256k1_nonce_function_rfc6979, entropy)) {
        starkecdsaScrub(entropy, sizeof(entropy));
        return STARKECDSA_ERROR_INTERNAL;
    }
    starkecdsaScrub(entropy, sizeof(entropy));

    if (!secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, compact, &signature->recoveryId,
                                                                 &recoverable)) {
        return STARKECDSA_ERROR_INTERNAL;
    }
    memcpy(signature->r + SECP256K1_OFFSET, compact, STARKECDSA_SECRET_BYTES);
    memcpy(signature->s + SECP256K1_OFFSET, compact + STARKECDSA_SECRET_BYTES, STARKECDSA_SECRET_BYTES);
    return STARKECDSA_OK;
}

static int verifySecp256k1(const unsigned char *digest, const starkecdsa_signature *signature,
                           const unsigned char *point)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    unsigned char serialized[65];
    unsigned char compact[64];
    secp256k1_pubkey pubkey;
    secp256k1_ecdsa_signature parsed;
    secp256k1_ecdsa_signature normalized;

    if (ctx == NULL) {
        return STARKECDSA_ERROR_ENTROPY;
    }

    memcpy(compact, signature->r + SECP256K1_OFFSET, STARKECDSA_SECRET_BYTES);
    memcpy(compact + STARKECDSA_SECRET_BYTES, signature->s + SECP256K1_OFFSET, STARKECDSA_SECRET_BYTES);
    if (!secp256k1_ecdsa_signature_parse_compact(ctx, &parsed, compact)) {
        return STARKECDSA_ERROR_RANGE;
    }

    /*
     * libsecp256k1 refuses a signature whose s sits in the upper half, to keep
     * signatures non-malleable. OpenSSL and other producers do not normalize,
     * and ECDSA verification is unchanged by replacing s with n - s, so
     * normalizing here accepts those signatures without weakening the check.
     */
    secp256k1_ecdsa_signature_normalize(ctx, &normalized, &parsed);

    serialized[0] = 0x04;
    memcpy(serialized + 1, point, STARKECDSA_POINT_BYTES);
    if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, serialized, sizeof(serialized))) {
        return STARKECDSA_ERROR_CURVE;
    }
    if (!secp256k1_ecdsa_verify(ctx, &normalized, digest, &pubkey)) {
        return STARKECDSA_ERROR_RANGE;
    }
    return STARKECDSA_OK;
}

int starkecdsa_sign(const unsigned char *message, size_t message_len,
                    const starkecdsa_private_key *key, starkecdsa_signature **out)
{
    unsigned char digest[STARKECDSA_SHA384_BYTES];
    size_t digestLength = 0;
    starkecdsa_signature *signature;
    int status;

    if (key == NULL || out == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    if (message == NULL && message_len > 0) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    *out = NULL;

    signature = (starkecdsa_signature *)malloc(sizeof(*signature));
    if (signature == NULL) {
        return STARKECDSA_ERROR_MEMORY;
    }
    memset(signature, 0, sizeof(*signature));
    signature->recoveryId = -1;

    status = hashMessage(key->curve, message, message_len, digest, &digestLength);
    if (status == STARKECDSA_OK) {
        status = key->curve == STARKECDSA_CURVE_SECP256K1
            ? signSecp256k1(digest, key->secret, signature)
            : starkecdsaNistSign(key->curve, key->secret, digest, digestLength, signature->r, signature->s);
    }
    starkecdsaScrub(digest, sizeof(digest));
    if (status != STARKECDSA_OK) {
        free(signature);
        return status;
    }
    *out = signature;
    return STARKECDSA_OK;
}

int starkecdsa_verify(const unsigned char *message, size_t message_len,
                      const starkecdsa_signature *signature, const starkecdsa_public_key *key)
{
    const StarkecdsaCurve *curve;
    unsigned char digest[STARKECDSA_SHA384_BYTES];
    size_t digestLength = 0;
    int status;

    if (signature == NULL || key == NULL) {
        return STARKECDSA_ERROR_ARGUMENT;
    }
    if (message == NULL && message_len > 0) {
        return STARKECDSA_ERROR_ARGUMENT;
    }

    /* A signature from another curve lands here too: its r or s is usually
       too wide for this key's order, and otherwise simply does not verify. */
    curve = starkecdsaCurveById(key->curve);
    if (!scalarInRange(curve, signature->r) || !scalarInRange(curve, signature->s)) {
        return STARKECDSA_ERROR_RANGE;
    }

    status = hashMessage(key->curve, message, message_len, digest, &digestLength);
    if (status == STARKECDSA_OK) {
        status = key->curve == STARKECDSA_CURVE_SECP256K1
            ? verifySecp256k1(digest, signature, key->point)
            : starkecdsaNistVerify(key->curve, key->point, digest, digestLength, signature->r, signature->s);
    }
    starkecdsaScrub(digest, sizeof(digest));
    return status;
}
