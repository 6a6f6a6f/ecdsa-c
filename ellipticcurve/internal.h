/*
 * Internal surface. Nothing here is exported from the shared library: the
 * build hides every symbol by default and only the starkecdsa_* entry points
 * in include/starkecdsa.h are made visible, so two Stark libraries loaded into
 * one process cannot collide on these names.
 */

#ifndef STARKECDSA_INTERNAL_H
#define STARKECDSA_INTERNAL_H

#include <stddef.h>
#include "starkecdsa.h"

/* secp256k1 widths, the ones libsecp256k1 takes */
#define STARKECDSA_SECRET_BYTES 32
#define STARKECDSA_POINT_BYTES 64
#define STARKECDSA_SHA256_BYTES 32
#define STARKECDSA_SHA384_BYTES 48
/* the widest curve, secp384r1 */
#define STARKECDSA_MAX_SCALAR_BYTES 48
#define STARKECDSA_MAX_POINT_BYTES 96
/* SEQUENCE header, then two INTEGERs of at most tag, length, sign byte and 48 */
#define STARKECDSA_MAX_SIGNATURE_DER_BYTES 104
/* nist.c copies a curve's name, terminator included, into a buffer this wide */
#define STARKECDSA_GROUP_NAME_BYTES 16

/* The secret fills the curve's first scalarBytes; the rest stays zero. */
struct starkecdsa_private_key {
    int curve;
    unsigned char secret[STARKECDSA_MAX_SCALAR_BYTES];
};

/* X then Y, scalarBytes each: every supported field is as wide as its order. */
struct starkecdsa_public_key {
    int curve;
    unsigned char point[STARKECDSA_MAX_POINT_BYTES];
};

/* Right-aligned, so a value compares against any curve's order. */
struct starkecdsa_signature {
    unsigned char r[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char s[STARKECDSA_MAX_SCALAR_BYTES];
    int recoveryId;
};

/* curve.c -- the curve table and the shared libsecp256k1 context */

typedef struct {
    int id;
    const char *name;
    const unsigned char *oidDer;
    size_t oidDerLength;
    const unsigned char *order;
    size_t scalarBytes;
} StarkecdsaCurve;

/* NULL for an id or OID this library does not support. oidBody is the OID's
   content, without its tag and length bytes. */
const StarkecdsaCurve *starkecdsaCurveById(int id);
const StarkecdsaCurve *starkecdsaCurveByOid(const unsigned char *oidBody, size_t length);

extern const unsigned char starkecdsaPublicKeyOidDer[9];

/*
 * One context for the process, created on first use. libsecp256k1 contexts are
 * immutable after creation and safe to share between threads.
 */
const void *starkecdsaContext(void);

int starkecdsaRandomBytes(unsigned char *out, size_t length);

/* A memset the optimizer cannot remove as a dead store (utils/binary.c). */
void starkecdsaScrub(void *pointer, size_t length);

/* Returns -1, 0 or 1 comparing two fixed-width big-endian values. */
int starkecdsaCompareBytes(const unsigned char *left, const unsigned char *right, size_t length);
int starkecdsaIsZeroBytes(const unsigned char *value, size_t length);

/* utils/sha256.c */

void starkecdsaSha256(const unsigned char *message, size_t length, unsigned char *digest);

/*
 * nist.c -- prime256v1 and secp384r1 on OpenSSL libcrypto, the only file that
 * includes an OpenSSL header. Points are X then Y, secrets the curve's width,
 * r and s right-aligned in STARKECDSA_MAX_SCALAR_BYTES. Each returns a
 * STARKECDSA_* code: an invalid point is STARKECDSA_ERROR_CURVE, a signature
 * that does not match STARKECDSA_ERROR_RANGE, a signature OpenSSL's DRBG could
 * not draw a nonce for STARKECDSA_ERROR_ENTROPY, any other OpenSSL failure
 * STARKECDSA_ERROR_INTERNAL.
 */

int starkecdsaNistPublicPoint(int curve, const unsigned char *secret, unsigned char *point);
int starkecdsaNistCheckPoint(int curve, const unsigned char *point);
int starkecdsaNistCompress(int curve, const unsigned char *point, unsigned char *compressed);
int starkecdsaNistDecompress(int curve, const unsigned char *compressed, unsigned char *point);
int starkecdsaNistSign(int curve, const unsigned char *secret, const unsigned char *digest, size_t digestLength,
                       unsigned char *r, unsigned char *s);
int starkecdsaNistVerify(int curve, const unsigned char *point, const unsigned char *digest, size_t digestLength,
                         const unsigned char *r, const unsigned char *s);
int starkecdsaSha384(const unsigned char *message, size_t length, unsigned char *digest);

/* utils/binary.c */

void starkecdsaHexFromBytes(const unsigned char *bytes, size_t length, char *out);
int starkecdsaBytesFromHex(const char *hex, unsigned char *out, size_t expectedLength);
int starkecdsaAllocHexFromBytes(const unsigned char *bytes, size_t length, char **out);

/* utils/base64.c */

int starkecdsaBase64FromBytes(const unsigned char *bytes, size_t length, char **out);
int starkecdsaBytesFromBase64(const char *base64, unsigned char **out, size_t *outLength);

/* utils/der.c -- only the shapes this library emits and reads */

int starkecdsaDerReadSequence(const unsigned char *der, size_t length, const unsigned char **body, size_t *bodyLength);
int starkecdsaDerReadTag(const unsigned char *der, size_t length, unsigned char tag,
                         const unsigned char **body, size_t *bodyLength, size_t *consumed);

/* The readers take the curve from the OID: any other OID is STARKECDSA_ERROR_CURVE. */
int starkecdsaDerWritePrivateKey(const StarkecdsaCurve *curve, const unsigned char *secret, const unsigned char *point,
                                 unsigned char **out, size_t *outLength);
int starkecdsaDerReadPrivateKey(const unsigned char *der, size_t length, const StarkecdsaCurve **curve,
                                unsigned char *secret, unsigned char *point);

int starkecdsaDerWritePublicKey(const StarkecdsaCurve *curve, const unsigned char *point,
                                unsigned char **out, size_t *outLength);
int starkecdsaDerReadPublicKey(const unsigned char *der, size_t length, const StarkecdsaCurve **curve,
                               unsigned char *point);

/* r and s are right-aligned in STARKECDSA_MAX_SCALAR_BYTES; out has room for
   STARKECDSA_MAX_SIGNATURE_DER_BYTES. */
void starkecdsaDerWriteSignature(const unsigned char *r, const unsigned char *s, unsigned char *out, size_t *outLength);
int starkecdsaDerReadSignature(const unsigned char *der, size_t length, unsigned char *r, unsigned char *s);

/* utils/pem.c */

int starkecdsaPemWrite(const char *label, const unsigned char *der, size_t derLength, char **out);
int starkecdsaPemRead(const char *pem, const char *label, unsigned char **der, size_t *derLength);

#endif /* STARKECDSA_INTERNAL_H */
