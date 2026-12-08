/*
 * The curve table, the one libsecp256k1 context the library shares, and the
 * entropy source.
 *
 * Only the order and the OID are kept as bytes: every other curve parameter
 * lives inside libsecp256k1 or OpenSSL, and duplicating them here would invite
 * the two copies to disagree. The order is needed because range checks on a
 * secret, and on a signature's r and s, happen before either library sees them.
 */

#if defined(__linux__)
#  define _DEFAULT_SOURCE 1
#endif

#include <stdlib.h>
#include <string.h>
#include "internal.h"
#include "secp256k1.h"

/* n = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141 */
static const unsigned char secp256k1Order[32] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41
};

/* OBJECT IDENTIFIER 1.3.132.0.10 */
static const unsigned char secp256k1Oid[7] = {
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a
};

/* n = FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551 */
static const unsigned char prime256v1Order[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
};

/* OBJECT IDENTIFIER 1.2.840.10045.3.1.7 */
static const unsigned char prime256v1Oid[10] = {
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};

/* n = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
       C7634D81 F4372DDF 581A0DB2 48B0A77A ECEC196A CCC52973 */
static const unsigned char secp384r1Order[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
    0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73
};

/* OBJECT IDENTIFIER 1.3.132.0.34 */
static const unsigned char secp384r1Oid[7] = {
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22
};

static const StarkecdsaCurve curves[] = {
    {STARKECDSA_CURVE_SECP256K1, "secp256k1", secp256k1Oid, sizeof(secp256k1Oid), secp256k1Order, 32},
    {STARKECDSA_CURVE_PRIME256V1, "prime256v1", prime256v1Oid, sizeof(prime256v1Oid), prime256v1Order, 32},
    {STARKECDSA_CURVE_SECP384R1, "secp384r1", secp384r1Oid, sizeof(secp384r1Oid), secp384r1Order, 48}
};

#define CURVE_COUNT (sizeof(curves) / sizeof(curves[0]))

/* OBJECT IDENTIFIER 1.2.840.10045.2.1, id-ecPublicKey */
const unsigned char starkecdsaPublicKeyOidDer[9] = {
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
};

const StarkecdsaCurve *starkecdsaCurveById(int id)
{
    size_t index;
    for (index = 0; index < CURVE_COUNT; index++) {
        if (curves[index].id == id) {
            return &curves[index];
        }
    }
    return NULL;
}

const StarkecdsaCurve *starkecdsaCurveByOid(const unsigned char *oidBody, size_t length)
{
    size_t index;
    for (index = 0; index < CURVE_COUNT; index++) {
        const StarkecdsaCurve *curve = &curves[index];
        if (length == curve->oidDerLength - 2 && memcmp(oidBody, curve->oidDer + 2, length) == 0) {
            return curve;
        }
    }
    return NULL;
}

/* -------------------------------------------------------------- entropy */

#if defined(_WIN32)
#  include <windows.h>
#  include <bcrypt.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#  include <stdlib.h>
#else
#  include <stdio.h>
#  include <errno.h>
#  include <sys/types.h>
#  if defined(__linux__)
#    include <sys/random.h>
#  endif
#endif

/*
 * A failure here must stop the operation: falling back to something weaker
 * would quietly turn hedged signing into a nonce-reuse hazard.
 */
int starkecdsaRandomBytes(unsigned char *out, size_t length)
{
    if (out == NULL || length == 0) {
        return STARKECDSA_ERROR_ARGUMENT;
    }

#if defined(_WIN32)
    if (BCryptGenRandom(NULL, out, (ULONG)length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return STARKECDSA_ERROR_ENTROPY;
    }
    return STARKECDSA_OK;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, length);
    return STARKECDSA_OK;
#else
#  if defined(__linux__)
    {
        /* getrandom needs no file descriptor and works in a chroot with no
           /dev; a short read or EINTR is retried, and only ENOSYS (a kernel
           older than 3.17) falls through to the device below. */
        size_t filled = 0;
        while (filled < length) {
            ssize_t taken = getrandom(out + filled, length - filled, 0);
            if (taken < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            filled += (size_t)taken;
        }
        if (filled == length) {
            return STARKECDSA_OK;
        }
        if (errno != ENOSYS) {
            return STARKECDSA_ERROR_ENTROPY;
        }
    }
#  endif
    {
        FILE *source = fopen("/dev/urandom", "rb");
        size_t taken;
        if (source == NULL) {
            return STARKECDSA_ERROR_ENTROPY;
        }
        taken = fread(out, 1, length, source);
        fclose(source);
        if (taken != length) {
            return STARKECDSA_ERROR_ENTROPY;
        }
        return STARKECDSA_OK;
    }
#endif
}

/* -------------------------------------------------------------- context */

static secp256k1_context *context;

/*
 * libsecp256k1's default illegal-argument callback prints to stderr and calls
 * abort(). A library loaded into a payment terminal's process may not do that,
 * so the callback returns; the API function then returns 0 and the caller
 * gets an error code. The error callback is left at its default on purpose:
 * it fires only when libsecp256k1's own self-test or an internal consistency
 * check fails, after which the library documents itself as unusable, and
 * continuing to sign with it would be the worse outcome.
 */
static void ignoreIllegalArgument(const char *message, void *data)
{
    (void)message;
    (void)data;
}

/*
 * Runs exactly once per process, under the platform's once primitive, before
 * the pointer is published. The context is randomized so the generator
 * multiplications libsecp256k1 performs with a secret scalar are blinded; if
 * randomization or entropy fails, no context is published and every entry
 * point reports STARKECDSA_ERROR_ENTROPY rather than using an unblinded one.
 * Once created the context is immutable and shared between threads, which
 * libsecp256k1 documents as safe.
 */
static void createContext(void)
{
    unsigned char seed[32];
    secp256k1_context *candidate = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (candidate == NULL) {
        return;
    }
    secp256k1_context_set_illegal_callback(candidate, ignoreIllegalArgument, NULL);
    if (starkecdsaRandomBytes(seed, sizeof(seed)) != STARKECDSA_OK
        || !secp256k1_context_randomize(candidate, seed)) {
        starkecdsaScrub(seed, sizeof(seed));
        secp256k1_context_destroy(candidate);
        return;
    }
    starkecdsaScrub(seed, sizeof(seed));
    context = candidate;
}

#if defined(_WIN32)
static INIT_ONCE once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK createContextOnce(PINIT_ONCE initOnce, PVOID parameter, PVOID *result)
{
    (void)initOnce;
    (void)parameter;
    (void)result;
    createContext();
    return TRUE;
}

const void *starkecdsaContext(void)
{
    InitOnceExecuteOnce(&once, createContextOnce, NULL, NULL);
    return context;
}
#else
#  include <pthread.h>
static pthread_once_t once = PTHREAD_ONCE_INIT;

const void *starkecdsaContext(void)
{
    pthread_once(&once, createContext);
    return context;
}
#endif

/* --------------------------------------------------------------- library */

int starkecdsa_abi_version(void)
{
    return STARKECDSA_ABI_VERSION;
}

const char *starkecdsa_version(void)
{
    return STARKECDSA_VERSION;
}

const char *starkecdsa_curve_name(int curve)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    if (domain == NULL) {
        return NULL;
    }
    return domain->name;
}

const char *starkecdsa_strerror(int code)
{
    switch (code) {
    case STARKECDSA_OK:
        return "ok";
    case STARKECDSA_ERROR_ARGUMENT:
        return "a required argument was null or out of range";
    case STARKECDSA_ERROR_MEMORY:
        return "out of memory";
    case STARKECDSA_ERROR_ENTROPY:
        return "the system random number generator was unavailable";
    case STARKECDSA_ERROR_ENCODING:
        return "the input was not valid DER, PEM, hex or base64";
    case STARKECDSA_ERROR_RANGE:
        return "the value was outside the range the curve allows";
    case STARKECDSA_ERROR_KEY_PAIR:
        return "the public key does not match the private key it was stored with";
    case STARKECDSA_ERROR_CURVE:
        return "the curve is not supported, or the point is not on it";
    case STARKECDSA_ERROR_INTERNAL:
        return "the elliptic curve library rejected an operation";
    default:
        return "unknown error";
    }
}

void starkecdsa_free(void *pointer)
{
    free(pointer);
}

void starkecdsa_free_secret(void *pointer, size_t length)
{
    if (pointer == NULL) {
        return;
    }
    starkecdsaScrub(pointer, length);
    free(pointer);
}
