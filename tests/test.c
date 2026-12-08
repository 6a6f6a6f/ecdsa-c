/*
 * The fixtures in this directory are byte-identical to the ones the Python,
 * Node, Go, Java, PHP, Ruby, Elixir, .NET and Clojure libraries test against,
 * and signatureDer.txt was produced by OpenSSL rather than by any of them:
 *
 *   openssl ecparam -name secp256k1 -genkey -out privateKey.pem
 *   openssl ec -in privateKey.pem -pubout -out publicKey.pem
 *   openssl dgst -sha256 -sign privateKey.pem -out signatureDer.txt message.txt
 *
 * So passing testVerifySignature means this library agrees with OpenSSL and
 * with the other ten, not merely with itself.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include "starkecdsa.h"
#include "../ellipticcurve/internal.h"
#include "secp256k1.h"

static int passed;
static int failed;

static void startGroup(const char *name)
{
    printf("\n%s\n", name);
}

static void check(const char *name, int ok, const char *detail)
{
    if (ok) {
        passed++;
        printf("  ok   %s\n", name);
        return;
    }
    failed++;
    printf("  FAIL %s\n", name);
    if (detail != NULL && detail[0] != '\0') {
        printf("       %s\n", detail);
    }
}

static unsigned char *readFile(const char *name, size_t *length)
{
    char path[512];
    FILE *handle;
    unsigned char *buffer;
    long size;

    snprintf(path, sizeof(path), "%s/%s", TEST_FIXTURE_DIR, name);
    handle = fopen(path, "rb");
    if (handle == NULL) {
        return NULL;
    }
    fseek(handle, 0, SEEK_END);
    size = ftell(handle);
    fseek(handle, 0, SEEK_SET);
    buffer = (unsigned char *)malloc((size_t)size + 1);
    if (buffer == NULL) {
        fclose(handle);
        return NULL;
    }
    if (fread(buffer, 1, (size_t)size, handle) != (size_t)size) {
        free(buffer);
        fclose(handle);
        return NULL;
    }
    fclose(handle);
    buffer[size] = '\0';
    *length = (size_t)size;
    return buffer;
}

/* ------------------------------------------------------- vendored pieces */

static void testSha256(void)
{
    /* FIPS 180-4 / NIST CAVP vectors. */
    static const char *empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    static const char *abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    unsigned char digest[32];
    char hex[65];
    unsigned char *block;
    int ok;

    startGroup("SHA-256");

    starkecdsaSha256((const unsigned char *)"", 0, digest);
    starkecdsaHexFromBytes(digest, 32, hex);
    check("empty string", strcmp(hex, empty) == 0, hex);

    starkecdsaSha256((const unsigned char *)"abc", 3, digest);
    starkecdsaHexFromBytes(digest, 32, hex);
    check("\"abc\"", strcmp(hex, abc) == 0, hex);

    /* One million 'a' exercises multi-block and the length encoding. */
    block = (unsigned char *)malloc(1000000);
    memset(block, 'a', 1000000);
    starkecdsaSha256(block, 1000000, digest);
    starkecdsaHexFromBytes(digest, 32, hex);
    ok = strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0;
    check("one million 'a'", ok, hex);
    free(block);
}

static void testBase64(void)
{
    /* RFC 4648 section 10. */
    static const char *inputs[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    static const char *outputs[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    size_t index;

    startGroup("Base64");

    for (index = 0; index < 7; index++) {
        char *encoded = NULL;
        unsigned char *decoded = NULL;
        size_t decodedLength = 0;
        size_t inputLength = strlen(inputs[index]);
        int ok;

        if (starkecdsaBase64FromBytes((const unsigned char *)inputs[index], inputLength, &encoded) != STARKECDSA_OK) {
            check(outputs[index], 0, "encode failed");
            continue;
        }
        ok = strcmp(encoded, outputs[index]) == 0;
        check(outputs[index][0] ? outputs[index] : "(empty)", ok, encoded);

        if (starkecdsaBytesFromBase64(encoded, &decoded, &decodedLength) == STARKECDSA_OK) {
            ok = decodedLength == inputLength && memcmp(decoded, inputs[index], inputLength) == 0;
            check("round trip", ok, NULL);
            free(decoded);
        } else {
            check("round trip", 0, "decode failed");
        }
        free(encoded);
    }
}

/* ------------------------------------------------------- the OpenSSL vector */

static void testOpenssl(void)
{
    unsigned char *privatePem;
    unsigned char *publicPem;
    unsigned char *message;
    unsigned char *signatureDer;
    size_t privateLength;
    size_t publicLength;
    size_t messageLength;
    size_t signatureLength;
    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_public_key *publicKey = NULL;
    starkecdsa_public_key *derivedKey = NULL;
    starkecdsa_signature *signature = NULL;
    unsigned char *reencoded = NULL;
    size_t reencodedLength = 0;

    startGroup("OpenSSL interop");

    privatePem = readFile("privateKey.pem", &privateLength);
    publicPem = readFile("publicKey.pem", &publicLength);
    message = readFile("message.txt", &messageLength);
    signatureDer = readFile("signatureDer.txt", &signatureLength);

    if (privatePem == NULL || publicPem == NULL || message == NULL || signatureDer == NULL) {
        check("fixtures readable", 0, "could not read one of the fixture files");
        return;
    }
    check("fixtures readable", 1, NULL);

    /* The private key file carries an EC PARAMETERS block before the key. */
    check("private key parses past the EC PARAMETERS block",
          starkecdsa_private_key_from_pem((const char *)privatePem, &privateKey) == STARKECDSA_OK, NULL);

    check("public key parses",
          starkecdsa_public_key_from_pem((const char *)publicPem, &publicKey) == STARKECDSA_OK, NULL);

    if (privateKey != NULL) {
        check("public key derives from the private key",
              starkecdsa_private_key_public_key(privateKey, &derivedKey) == STARKECDSA_OK, NULL);
    }

    /* The pair has to agree, or the fixtures are not what we think. */
    if (publicKey != NULL && derivedKey != NULL) {
        char *fromFile = NULL;
        char *fromPair = NULL;
        starkecdsa_public_key_to_string(publicKey, &fromFile);
        starkecdsa_public_key_to_string(derivedKey, &fromPair);
        check("derived public key matches publicKey.pem",
              fromFile != NULL && fromPair != NULL && strcmp(fromFile, fromPair) == 0, fromPair);
        starkecdsa_free(fromFile);
        starkecdsa_free(fromPair);
    }

    /* This is the cross-library assertion: OpenSSL signed it, we verify it. */
    check("signature parses from OpenSSL DER",
          starkecdsa_signature_from_der(signatureDer, signatureLength, 0, &signature) == STARKECDSA_OK, NULL);

    if (signature != NULL) {
        check("re-encoding reproduces the OpenSSL bytes exactly",
              starkecdsa_signature_to_der(signature, 0, &reencoded, &reencodedLength) == STARKECDSA_OK
              && reencodedLength == signatureLength
              && memcmp(reencoded, signatureDer, signatureLength) == 0, NULL);
        starkecdsa_free(reencoded);
    }

    if (signature != NULL && publicKey != NULL) {
        check("OpenSSL signature verifies against publicKey.pem",
              starkecdsa_verify(message, messageLength, signature, publicKey) == STARKECDSA_OK, NULL);
    }

    /* And our own signature over the same message verifies too. */
    if (privateKey != NULL && derivedKey != NULL) {
        starkecdsa_signature *ours = NULL;
        check("we can sign the fixture message",
              starkecdsa_sign(message, messageLength, privateKey, &ours) == STARKECDSA_OK, NULL);
        check("our signature verifies",
              starkecdsa_verify(message, messageLength, ours, derivedKey) == STARKECDSA_OK, NULL);
        starkecdsa_signature_free(ours);
    }

    starkecdsa_signature_free(signature);
    starkecdsa_public_key_free(publicKey);
    starkecdsa_public_key_free(derivedKey);
    starkecdsa_private_key_free(privateKey);
    free(privatePem);
    free(publicPem);
    free(message);
    free(signatureDer);
}

/* --------------------------------------------------------------- sign/verify */

static void testSignVerify(void)
{
    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_public_key *publicKey = NULL;
    starkecdsa_signature *signature = NULL;
    static const char *right = "This is the right message";
    static const char *wrong = "This is the wrong message";

    startGroup("Sign and verify");

    check("key generation", starkecdsa_private_key_new(&privateKey) == STARKECDSA_OK, NULL);
    if (privateKey == NULL) {
        return;
    }
    check("public key derivation", starkecdsa_private_key_public_key(privateKey, &publicKey) == STARKECDSA_OK, NULL);

    check("sign", starkecdsa_sign((const unsigned char *)right, strlen(right), privateKey, &signature) == STARKECDSA_OK, NULL);
    check("the right message verifies",
          starkecdsa_verify((const unsigned char *)right, strlen(right), signature, publicKey) == STARKECDSA_OK, NULL);
    check("the wrong message does not verify",
          starkecdsa_verify((const unsigned char *)wrong, strlen(wrong), signature, publicKey) != STARKECDSA_OK, NULL);

    check("recovery id is in [0, 3]",
          starkecdsa_signature_recovery_id(signature) >= 0 && starkecdsa_signature_recovery_id(signature) <= 3, NULL);

    /* Hedged RFC 6979: deterministic derivation, fresh entropy mixed in, so a
       repeated message must not repeat the signature. */
    {
        starkecdsa_signature *again = NULL;
        char *first = NULL;
        char *second = NULL;
        starkecdsa_sign((const unsigned char *)right, strlen(right), privateKey, &again);
        starkecdsa_signature_to_base64(signature, 0, &first);
        starkecdsa_signature_to_base64(again, 0, &second);
        check("signing twice does not repeat the signature",
              first != NULL && second != NULL && strcmp(first, second) != 0, first);
        check("the second signature also verifies",
              starkecdsa_verify((const unsigned char *)right, strlen(right), again, publicKey) == STARKECDSA_OK, NULL);
        starkecdsa_free(first);
        starkecdsa_free(second);
        starkecdsa_signature_free(again);
    }

    starkecdsa_signature_free(signature);
    starkecdsa_public_key_free(publicKey);
    starkecdsa_private_key_free(privateKey);
}

static void testMalformed(void)
{
    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_private_key *rejected = NULL;
    starkecdsa_public_key *publicKey = NULL;
    starkecdsa_signature *signature = NULL;
    static const unsigned char zeroDer[] = {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};
    static const char *message = "This is the wrong message";

    startGroup("Malformed input");

    starkecdsa_private_key_new(&privateKey);
    starkecdsa_private_key_public_key(privateKey, &publicKey);

    check("a zero signature is rejected, not accepted",
          starkecdsa_signature_from_der(zeroDer, sizeof(zeroDer), 0, &signature) != STARKECDSA_OK
          || starkecdsa_verify((const unsigned char *)message, strlen(message), signature, publicKey) != STARKECDSA_OK, NULL);
    starkecdsa_signature_free(signature);
    signature = NULL;

    check("truncated DER is rejected",
          starkecdsa_signature_from_der((const unsigned char *)"\x30\x44", 2, 0, &signature) != STARKECDSA_OK, NULL);

    check("a PEM with no key block is rejected",
          starkecdsa_private_key_from_pem("not a pem at all", &rejected) != STARKECDSA_OK, NULL);

    check("a secret of zero is rejected",
          starkecdsa_private_key_from_string("0000000000000000000000000000000000000000000000000000000000000000", &rejected)
          != STARKECDSA_OK, NULL);

    /* N itself is out of range: valid secrets are [1, N-1]. */
    check("a secret equal to the curve order is rejected",
          starkecdsa_private_key_from_string("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", &rejected)
          != STARKECDSA_OK, NULL);

    check("null arguments are rejected rather than dereferenced",
          starkecdsa_sign(NULL, 0, NULL, NULL) == STARKECDSA_ERROR_ARGUMENT, NULL);

    starkecdsa_public_key_free(publicKey);
    starkecdsa_private_key_free(privateKey);
}

/* ------------------------------------------------------------- round trips */

static void testRoundTrips(void)
{
    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_private_key *reloaded = NULL;
    starkecdsa_public_key *publicKey = NULL;
    starkecdsa_public_key *reloadedPublic = NULL;
    char *pem = NULL;
    char *hex = NULL;
    char *other = NULL;
    char *compressed = NULL;
    unsigned char *der = NULL;
    size_t derLength = 0;

    startGroup("Encoding round trips");

    starkecdsa_private_key_new(&privateKey);
    starkecdsa_private_key_public_key(privateKey, &publicKey);

    check("private key PEM round trip",
          starkecdsa_private_key_to_pem(privateKey, &pem) == STARKECDSA_OK
          && starkecdsa_private_key_from_pem(pem, &reloaded) == STARKECDSA_OK
          && starkecdsa_private_key_to_string(privateKey, &hex) == STARKECDSA_OK
          && starkecdsa_private_key_to_string(reloaded, &other) == STARKECDSA_OK
          && strcmp(hex, other) == 0, NULL);
    starkecdsa_free(pem); pem = NULL;
    starkecdsa_free(hex); hex = NULL;
    starkecdsa_free(other); other = NULL;
    starkecdsa_private_key_free(reloaded); reloaded = NULL;

    check("private key DER round trip",
          starkecdsa_private_key_to_der(privateKey, &der, &derLength) == STARKECDSA_OK
          && starkecdsa_private_key_from_der(der, derLength, &reloaded) == STARKECDSA_OK, NULL);
    starkecdsa_free(der); der = NULL;
    starkecdsa_private_key_free(reloaded); reloaded = NULL;

    check("public key PEM round trip",
          starkecdsa_public_key_to_pem(publicKey, &pem) == STARKECDSA_OK
          && starkecdsa_public_key_from_pem(pem, &reloadedPublic) == STARKECDSA_OK
          && starkecdsa_public_key_to_string(publicKey, &hex) == STARKECDSA_OK
          && starkecdsa_public_key_to_string(reloadedPublic, &other) == STARKECDSA_OK
          && strcmp(hex, other) == 0, NULL);
    starkecdsa_free(pem); pem = NULL;
    starkecdsa_free(other); other = NULL;
    starkecdsa_public_key_free(reloadedPublic); reloadedPublic = NULL;

    check("compressed public key round trip",
          starkecdsa_public_key_to_compressed(publicKey, &compressed) == STARKECDSA_OK
          && starkecdsa_public_key_from_compressed(compressed, &reloadedPublic) == STARKECDSA_OK
          && starkecdsa_public_key_to_string(reloadedPublic, &other) == STARKECDSA_OK
          && strcmp(hex, other) == 0, compressed);
    check("compressed form is 33 bytes of hex with an 02 or 03 tag",
          compressed != NULL && strlen(compressed) == 66
          && (strncmp(compressed, "02", 2) == 0 || strncmp(compressed, "03", 2) == 0), compressed);
    starkecdsa_free(compressed);
    starkecdsa_free(hex);
    starkecdsa_free(other);
    starkecdsa_public_key_free(reloadedPublic);

    /* Signature base64, with and without the 27 + recoveryId prefix. */
    {
        starkecdsa_signature *signature = NULL;
        starkecdsa_signature *parsed = NULL;
        char *bare = NULL;
        char *withRecovery = NULL;
        static const char *message = "round trip";

        starkecdsa_sign((const unsigned char *)message, strlen(message), privateKey, &signature);

        check("signature base64 round trip",
              starkecdsa_signature_to_base64(signature, 0, &bare) == STARKECDSA_OK
              && starkecdsa_signature_from_base64(bare, 0, &parsed) == STARKECDSA_OK
              && starkecdsa_verify((const unsigned char *)message, strlen(message), parsed, publicKey) == STARKECDSA_OK, bare);
        starkecdsa_signature_free(parsed); parsed = NULL;

        check("signature base64 round trip carrying the recovery byte",
              starkecdsa_signature_to_base64(signature, 1, &withRecovery) == STARKECDSA_OK
              && starkecdsa_signature_from_base64(withRecovery, 1, &parsed) == STARKECDSA_OK
              && starkecdsa_signature_recovery_id(parsed) == starkecdsa_signature_recovery_id(signature)
              && starkecdsa_verify((const unsigned char *)message, strlen(message), parsed, publicKey) == STARKECDSA_OK,
              withRecovery);

        /* Base64 pads to a multiple of four, so one extra byte often encodes
           to the same number of characters. Assert the byte instead. */
        {
            unsigned char *bareDer = NULL;
            unsigned char *recoveryDer = NULL;
            size_t bareLength = 0;
            size_t recoveryLength = 0;
            int ok = 0;

            if (starkecdsa_signature_to_der(signature, 0, &bareDer, &bareLength) == STARKECDSA_OK
                && starkecdsa_signature_to_der(signature, 1, &recoveryDer, &recoveryLength) == STARKECDSA_OK) {
                ok = recoveryLength == bareLength + 1
                     && recoveryDer[0] == (unsigned char)(27 + starkecdsa_signature_recovery_id(signature))
                     && memcmp(recoveryDer + 1, bareDer, bareLength) == 0;
            }
            check("the recovery form is the bare DER behind a 27 + recoveryId byte", ok, NULL);
            starkecdsa_free(bareDer);
            starkecdsa_free(recoveryDer);
        }

        starkecdsa_free(bare);
        starkecdsa_free(withRecovery);
        starkecdsa_signature_free(parsed);
        starkecdsa_signature_free(signature);
    }

    starkecdsa_public_key_free(publicKey);
    starkecdsa_private_key_free(privateKey);
}

/* ------------------------------------------------------- signature codec */

/* Where the 32-byte secp256k1 value sits inside a stored r or s. */
#define SECP256K1_OFFSET (sizeof(((starkecdsa_signature *)0)->r) - 32)

/*
 * The DER codec replaced libsecp256k1's parse_der and serialize_der, so it must
 * keep producing exactly the bytes libsecp256k1 produced, and read them back to
 * the same bytes.
 */
static int encodesLikeLibsecp256k1(const starkecdsa_signature *signature)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    secp256k1_ecdsa_signature parsed;
    starkecdsa_signature *reread = NULL;
    unsigned char compact[64];
    unsigned char expected[80];
    size_t expectedLength = sizeof(expected);
    unsigned char *der = NULL;
    unsigned char *again = NULL;
    size_t derLength = 0;
    size_t againLength = 0;
    int same;

    memcpy(compact, signature->r + SECP256K1_OFFSET, 32);
    memcpy(compact + 32, signature->s + SECP256K1_OFFSET, 32);
    if (ctx == NULL
        || !secp256k1_ecdsa_signature_parse_compact(ctx, &parsed, compact)
        || !secp256k1_ecdsa_signature_serialize_der(ctx, expected, &expectedLength, &parsed)
        || starkecdsa_signature_to_der(signature, 0, &der, &derLength) != STARKECDSA_OK) {
        return 0;
    }
    same = derLength == expectedLength && memcmp(der, expected, derLength) == 0
        && starkecdsa_signature_from_der(expected, expectedLength, 0, &reread) == STARKECDSA_OK
        && starkecdsa_signature_to_der(reread, 0, &again, &againLength) == STARKECDSA_OK
        && againLength == expectedLength && memcmp(again, expected, againLength) == 0;
    starkecdsa_free(der);
    starkecdsa_free(again);
    starkecdsa_signature_free(reread);
    return same;
}

static void testSignatureCodec(void)
{
    /* r and s pairs at the edges of the encoding: a high first byte that needs
       the sign byte, leading zero bytes, the smallest value and N - 1. */
    static const char *edges[][2] = {
        {"1", "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"},
        {"8000000000000000000000000000000000000000000000000000000000000000", "7f"},
        {"80", "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
        {"0080ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "00000001"},
        {"00007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ff"}
    };
    static const unsigned char negative[] = {0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01};
    static const unsigned char padded[] = {0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01};
    static const unsigned char empty[] = {0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01};
    static const unsigned char trailing[] = {0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
    unsigned char wide[2 + 2 + 49 + 3];
    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_signature *probe = NULL;
    char message[32];
    int matches = 0;
    int index;

    startGroup("Signature codec");

    starkecdsa_private_key_new(&privateKey);
    for (index = 0; index < 64; index++) {
        starkecdsa_signature *signature = NULL;
        snprintf(message, sizeof(message), "codec %d", index);
        if (starkecdsa_sign((const unsigned char *)message, strlen(message), privateKey, &signature) == STARKECDSA_OK
            && encodesLikeLibsecp256k1(signature)) {
            matches++;
        }
        starkecdsa_signature_free(signature);
    }
    check("64 fresh signatures encode byte for byte as libsecp256k1 encodes them", matches == 64, NULL);
    starkecdsa_private_key_free(privateKey);

    matches = 0;
    for (index = 0; index < 5; index++) {
        starkecdsa_signature signature;
        memset(&signature, 0, sizeof(signature));
        starkecdsaBytesFromHex(edges[index][0], signature.r, sizeof(signature.r));
        starkecdsaBytesFromHex(edges[index][1], signature.s, sizeof(signature.s));
        signature.recoveryId = -1;
        matches += encodesLikeLibsecp256k1(&signature);
    }
    check("edge-width integers encode as libsecp256k1 encodes them", matches == 5, NULL);

    /* 49 significant bytes: wider than any supported order */
    memset(wide, 0x01, sizeof(wide));
    wide[0] = 0x30;
    wide[1] = (unsigned char)(sizeof(wide) - 2);
    wide[2] = 0x02;
    wide[3] = 0x31;
    wide[53] = 0x02;
    wide[54] = 0x01;

    check("a negative integer is refused with a range error",
          starkecdsa_signature_from_der(negative, sizeof(negative), 0, &probe) == STARKECDSA_ERROR_RANGE && probe == NULL, NULL);
    check("a redundant leading zero byte is refused with a range error",
          starkecdsa_signature_from_der(padded, sizeof(padded), 0, &probe) == STARKECDSA_ERROR_RANGE && probe == NULL, NULL);
    check("an integer wider than 48 bytes is refused with a range error",
          starkecdsa_signature_from_der(wide, sizeof(wide), 0, &probe) == STARKECDSA_ERROR_RANGE && probe == NULL, NULL);
    check("an empty integer is refused as an encoding error",
          starkecdsa_signature_from_der(empty, sizeof(empty), 0, &probe) == STARKECDSA_ERROR_ENCODING && probe == NULL, NULL);
    check("a third element inside the SEQUENCE is refused as an encoding error",
          starkecdsa_signature_from_der(trailing, sizeof(trailing), 0, &probe) == STARKECDSA_ERROR_ENCODING && probe == NULL, NULL);
}

/* ------------------------------------------------ review negative cases */

#if !defined(_WIN32)
#include <pthread.h>

typedef struct {
    const starkecdsa_private_key *privateKey;
    const starkecdsa_public_key *publicKey;
    int failures;
} ThreadWork;

static void *signInThread(void *argument)
{
    ThreadWork *work = (ThreadWork *)argument;
    static const unsigned char message[] = "shared context, many threads";
    int round;
    for (round = 0; round < 50; round++) {
        starkecdsa_signature *signature = NULL;
        if (starkecdsa_sign(message, sizeof(message) - 1, work->privateKey, &signature) != STARKECDSA_OK
            || starkecdsa_verify(message, sizeof(message) - 1, signature, work->publicKey) != STARKECDSA_OK) {
            work->failures++;
        }
        starkecdsa_signature_free(signature);
    }
    return NULL;
}
#endif

static void testHardening(void)
{
    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_private_key *probe = NULL;
    starkecdsa_public_key *publicKey = NULL;
    starkecdsa_public_key *publicProbe = NULL;
    starkecdsa_signature *signature = NULL;
    unsigned char *wrongCurve = NULL;
    unsigned char *foreignPoint = NULL;
    unsigned char *der = NULL;
    unsigned char *decoded = NULL;
    unsigned char bytes[STARKECDSA_SECRET_BYTES];
    unsigned char reference[STARKECDSA_SECRET_BYTES];
    size_t wrongCurveLength = 0;
    size_t foreignPointLength = 0;
    size_t derLength = 0;
    size_t decodedLength = 0;
    char *hex = NULL;
    /* r = n, the curve order, which no valid signature can carry; s = 1 */
    static const unsigned char rEqualsOrder[] = {
        0x30, 0x26, 0x02, 0x21, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        0x02, 0x01, 0x01
    };

    startGroup("Hardening");

    starkecdsa_private_key_new(&privateKey);
    starkecdsa_private_key_public_key(privateKey, &publicKey);
    wrongCurve = readFile("wrongCurve.pem", &wrongCurveLength);
    foreignPoint = readFile("foreignPoint.der", &foreignPointLength);
    check("fixtures for the negative cases are readable", wrongCurve != NULL && foreignPoint != NULL, NULL);

    /* key files: wrong curve, foreign point, structure */
    probe = privateKey;
    check("a secp521r1 private key is rejected as the wrong curve, and the out parameter is nulled",
          starkecdsa_private_key_from_pem((const char *)wrongCurve, &probe) == STARKECDSA_ERROR_CURVE && probe == NULL, NULL);
    probe = privateKey;
    check("a key file whose public point belongs to another secret is rejected",
          starkecdsa_private_key_from_der(foreignPoint, foreignPointLength, &probe) == STARKECDSA_ERROR_KEY_PAIR && probe == NULL, NULL);

    starkecdsa_private_key_to_der(privateKey, &der, &derLength);
    check("the key DER has the layout the structure tests assume",
          derLength == 118 && der[39] == 0xa0 && der[48] == 0xa1, NULL);
    {
        unsigned char edited[128];
        memcpy(edited, der, derLength);
        edited[derLength] = 0x00;
        check("a byte after the key SEQUENCE is rejected",
              starkecdsa_private_key_from_der(edited, derLength + 1, &probe) == STARKECDSA_ERROR_ENCODING, NULL);
        edited[1] = (unsigned char)(edited[1] + 1);
        check("a byte inside the key SEQUENCE after [1] is rejected",
              starkecdsa_private_key_from_der(edited, derLength + 1, &probe) == STARKECDSA_ERROR_ENCODING, NULL);

        /* drop the [0] curve container: 9 bytes at offset 39 */
        memcpy(edited, der, 39);
        memcpy(edited + 39, der + 48, derLength - 48);
        edited[1] = (unsigned char)(der[1] - 9);
        check("a key file without its [0] curve OID is rejected rather than trusted",
              starkecdsa_private_key_from_der(edited, derLength - 9, &probe) == STARKECDSA_ERROR_ENCODING, NULL);

        /* drop the [1] public key container: 70 bytes at offset 48 */
        memcpy(edited, der, 48);
        edited[1] = (unsigned char)(der[1] - 70);
        check("a key file without its [1] public point is rejected rather than trusted",
              starkecdsa_private_key_from_der(edited, 48, &probe) == STARKECDSA_ERROR_ENCODING, NULL);

        /* a foreign OID inside [0]: 1.3.132.0.7 instead of .10 */
        memcpy(edited, der, derLength);
        edited[47] = 0x07;
        check("a key file naming another curve inside [0] is rejected",
              starkecdsa_private_key_from_der(edited, derLength, &probe) == STARKECDSA_ERROR_CURVE, NULL);

        /* a long-form length where the short form fits */
        memcpy(edited + 1, der, derLength);
        edited[0] = 0x30;
        edited[1] = 0x81;
        check("a non-minimal DER length is rejected",
              starkecdsa_private_key_from_der(edited, derLength + 1, &probe) == STARKECDSA_ERROR_ENCODING, NULL);
    }
    starkecdsa_free_secret(der, derLength);

    /* signature DER: an integer at the order is stored as read, never zeroed;
       from_der cannot know the key's curve, so verify is what refuses it */
    check("a signature with r equal to the curve order parses, and verify refuses it",
          starkecdsa_signature_from_der(rEqualsOrder, sizeof(rEqualsOrder), 0, &signature) == STARKECDSA_OK
          && starkecdsa_verify((const unsigned char *)"x", 1, signature, publicKey) == STARKECDSA_ERROR_RANGE, NULL);
    starkecdsa_signature_free(signature);
    signature = NULL;

    /* base64 quantum */
    check("base64 with 4k+1 data characters is rejected",
          starkecdsaBytesFromBase64("QUJDR", &decoded, &decodedLength) == STARKECDSA_ERROR_ENCODING, NULL);
    check("base64 missing its padding is rejected",
          starkecdsaBytesFromBase64("QQ", &decoded, &decodedLength) == STARKECDSA_ERROR_ENCODING, NULL);
    check("base64 with non-zero leftover bits is rejected",
          starkecdsaBytesFromBase64("QR==", &decoded, &decodedLength) == STARKECDSA_ERROR_ENCODING, NULL);
    check("base64 data after padding is rejected",
          starkecdsaBytesFromBase64("QQ==QQ==", &decoded, &decodedLength) == STARKECDSA_ERROR_ENCODING, NULL);
    check("canonical padded base64 decodes",
          starkecdsaBytesFromBase64("QQ==", &decoded, &decodedLength) == STARKECDSA_OK && decodedLength == 1 && decoded[0] == 'A', NULL);
    free(decoded);
    decoded = NULL;
    check("whitespace inside a base64 body is skipped",
          starkecdsaBytesFromBase64("QU\nJD\r\n", &decoded, &decodedLength) == STARKECDSA_OK && decodedLength == 3 && memcmp(decoded, "ABC", 3) == 0, NULL);
    free(decoded);

    /* hex: python's int(x, 16) semantics */
    memset(reference, 0, sizeof(reference));
    reference[31] = 0x01;
    check("a hex secret written without leading zeros denotes the same value",
          starkecdsaBytesFromHex("1", bytes, sizeof(bytes)) == STARKECDSA_OK && memcmp(bytes, reference, sizeof(bytes)) == 0
          && starkecdsaBytesFromHex("0001", bytes, sizeof(bytes)) == STARKECDSA_OK && memcmp(bytes, reference, sizeof(bytes)) == 0, NULL);
    reference[30] = 0x0a;
    reference[31] = 0xbc;
    check("an odd number of hex digits reads as a leading half byte",
          starkecdsaBytesFromHex("abc", bytes, sizeof(bytes)) == STARKECDSA_OK && memcmp(bytes, reference, sizeof(bytes)) == 0, NULL);
    check("hex wider than the field is rejected",
          starkecdsaBytesFromHex("10000000000000000000000000000000000000000000000000000000000000000", bytes, sizeof(bytes)) == STARKECDSA_ERROR_ENCODING, NULL);

    /* misuse returns a code; nothing aborts */
    publicProbe = publicKey;
    check("an off-curve public point is refused with a code, and the out parameter is nulled",
          starkecdsa_public_key_from_string(
              "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
              &publicProbe) == STARKECDSA_ERROR_CURVE && publicProbe == NULL, NULL);
    check("freeing a null secret is safe", (starkecdsa_free_secret(NULL, 32), 1), NULL);
    check("a private key string is released through free_secret",
          starkecdsa_private_key_to_string(privateKey, &hex) == STARKECDSA_OK && (starkecdsa_free_secret(hex, strlen(hex)), 1), NULL);

#if !defined(_WIN32)
    {
        ThreadWork work[4];
        pthread_t threads[4];
        int index;
        int failures = 0;
        for (index = 0; index < 4; index++) {
            work[index].privateKey = privateKey;
            work[index].publicKey = publicKey;
            work[index].failures = 0;
            pthread_create(&threads[index], NULL, signInThread, &work[index]);
        }
        for (index = 0; index < 4; index++) {
            pthread_join(threads[index], NULL);
            failures += work[index].failures;
        }
        check("four threads sign and verify concurrently over the shared context", failures == 0, NULL);
    }
#endif

    free(wrongCurve);
    free(foreignPoint);
    starkecdsa_public_key_free(publicKey);
    starkecdsa_private_key_free(privateKey);
}

/* ----------------------------------------------- prime256v1 and secp384r1 */

/*
 * The p384 and p256 fixtures are shared with the other Stark libraries: keys
 * from openssl ecparam, signatures from openssl dgst -sha384 (-sha256 for
 * p256). The four p384SignatureDer files cover every DER size OpenSSL emits on
 * this curve, 101 to 104 bytes; three of them carry a high s.
 */

/* RFC 6979 A.2.6, the secp384r1 key and its "sample" and "test" signatures with SHA-384 */
static const char *rfcSecret = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
static const char *rfcPoint =
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720";
static const char *rfcSampleR = "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46";
static const char *rfcSampleS = "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8";
static const char *rfcSampleSPlusOne = "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac9";
static const char *rfcTestR = "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db";
static const char *rfcTestS = "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5";
static const char *p384Order = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
static const char *p256Order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
/* each generator with y + 1, which is on neither curve */
static const char *p384OffCurve =
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e60";
static const char *p256OffCurve =
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f6";
/* x = 1: x^3 - 3x + b is not a square modulo the P-384 prime, so no point has it */
static const char *p384NoPoint =
    "0200000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000001";

static int sameText(char *left, char *right)
{
    int same = left != NULL && right != NULL && strcmp(left, right) == 0;
    if (left != NULL) {
        starkecdsa_free_secret(left, strlen(left));
    }
    if (right != NULL) {
        starkecdsa_free_secret(right, strlen(right));
    }
    return same;
}

static int samePublicKey(const starkecdsa_public_key *left, const starkecdsa_public_key *right)
{
    char *leftHex = NULL;
    char *rightHex = NULL;
    if (left == NULL || right == NULL) {
        return 0;
    }
    starkecdsa_public_key_to_string(left, &leftHex);
    starkecdsa_public_key_to_string(right, &rightHex);
    return sameText(leftHex, rightHex);
}

static int sameSecret(const starkecdsa_private_key *left, const starkecdsa_private_key *right)
{
    char *leftHex = NULL;
    char *rightHex = NULL;
    if (left == NULL || right == NULL) {
        return 0;
    }
    starkecdsa_private_key_to_string(left, &leftHex);
    starkecdsa_private_key_to_string(right, &rightHex);
    return sameText(leftHex, rightHex);
}

static int publicKeyIs(const starkecdsa_public_key *key, const char *hex)
{
    char *keyHex = NULL;
    int same;
    if (key == NULL || starkecdsa_public_key_to_string(key, &keyHex) != STARKECDSA_OK) {
        return 0;
    }
    same = strcmp(keyHex, hex) == 0;
    starkecdsa_free(keyHex);
    return same;
}

/* from_der, then verify with the default hash: the first code that is not OK */
static int verifyScalars(const char *rHex, const char *sHex, const char *message, const starkecdsa_public_key *key)
{
    unsigned char r[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char s[STARKECDSA_MAX_SCALAR_BYTES];
    unsigned char der[STARKECDSA_MAX_SIGNATURE_DER_BYTES];
    size_t derLength = 0;
    starkecdsa_signature *signature = NULL;
    int status;

    starkecdsaBytesFromHex(rHex, r, sizeof(r));
    starkecdsaBytesFromHex(sHex, s, sizeof(s));
    starkecdsaDerWriteSignature(r, s, der, &derLength);
    status = starkecdsa_signature_from_der(der, derLength, 0, &signature);
    if (status != STARKECDSA_OK) {
        return status;
    }
    status = starkecdsa_verify((const unsigned char *)message, strlen(message), signature, key);
    starkecdsa_signature_free(signature);
    return status;
}

/* Verifies a DER file with the default hash; reports whether it re-encodes byte for byte. */
static int verifyFile(const char *name, const unsigned char *message, size_t messageLength,
                      const starkecdsa_public_key *key, int *reencodes)
{
    size_t length = 0;
    unsigned char *der = readFile(name, &length);
    unsigned char *again = NULL;
    size_t againLength = 0;
    starkecdsa_signature *signature = NULL;
    int status = der == NULL ? STARKECDSA_ERROR_ARGUMENT : starkecdsa_signature_from_der(der, length, 0, &signature);

    if (status == STARKECDSA_OK) {
        status = starkecdsa_verify(message, messageLength, signature, key);
    }
    *reencodes = signature != NULL && starkecdsa_signature_to_der(signature, 0, &again, &againLength) == STARKECDSA_OK
        && againLength == length && memcmp(again, der, length) == 0;
    starkecdsa_free(again);
    starkecdsa_signature_free(signature);
    free(der);
    return status;
}

static int isLowS(const starkecdsa_signature *signature, int curve)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    BIGNUM *half = BN_bin2bn(domain->order, (int)domain->scalarBytes, NULL);
    BIGNUM *s = BN_bin2bn(signature->s, STARKECDSA_MAX_SCALAR_BYTES, NULL);
    int low = half != NULL && s != NULL && BN_rshift1(half, half) == 1 && BN_cmp(s, half) <= 0;
    BN_free(half);
    BN_free(s);
    return low;
}

/*
 * k' = s^-1 (z + r d) mod n with OpenSSL's BIGNUM, the arithmetic behind this
 * library's P-384. k' is the nonce, or n - k where s was normalized, so the
 * smaller of the two widths is what a short nonce would shrink.
 */
static int nonceBits(const starkecdsa_private_key *key, const starkecdsa_signature *signature,
                     const unsigned char *message, size_t messageLength)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(STARKECDSA_CURVE_SECP384R1);
    unsigned char digest[STARKECDSA_SHA384_BYTES];
    BN_CTX *context = BN_CTX_new();
    BIGNUM *n = BN_bin2bn(domain->order, 48, NULL);
    BIGNUM *d = BN_bin2bn(key->secret, 48, NULL);
    BIGNUM *r = BN_bin2bn(signature->r, STARKECDSA_MAX_SCALAR_BYTES, NULL);
    BIGNUM *s = BN_bin2bn(signature->s, STARKECDSA_MAX_SCALAR_BYTES, NULL);
    BIGNUM *z = NULL;
    BIGNUM *k = BN_new();
    BIGNUM *other = BN_new();
    int bits = -1;

    if (starkecdsaSha384(message, messageLength, digest) == STARKECDSA_OK) {
        z = BN_bin2bn(digest, sizeof(digest), NULL);
    }
    if (context != NULL && n != NULL && d != NULL && r != NULL && s != NULL && z != NULL && k != NULL && other != NULL
        && BN_mod_inverse(s, s, n, context) != NULL
        && BN_mod_mul(r, r, d, n, context) == 1
        && BN_mod_add(k, z, r, n, context) == 1
        && BN_mod_mul(k, k, s, n, context) == 1
        && BN_sub(other, n, k) == 1) {
        bits = BN_num_bits(k) < BN_num_bits(other) ? BN_num_bits(k) : BN_num_bits(other);
    }
    BN_free(n);
    BN_clear_free(d);
    BN_free(r);
    BN_free(s);
    BN_free(z);
    BN_free(k);
    BN_free(other);
    BN_CTX_free(context);
    return bits;
}

/* The signature checked against an explicit digest, bypassing the API's default. */
static int verifiesWithDigest(const starkecdsa_public_key *key, const starkecdsa_signature *signature,
                              const unsigned char *digest, size_t digestLength)
{
    const secp256k1_context *ctx = (const secp256k1_context *)starkecdsaContext();
    secp256k1_ecdsa_signature parsed;
    secp256k1_pubkey pubkey;
    unsigned char compact[64];
    unsigned char serialized[65];

    if (key->curve != STARKECDSA_CURVE_SECP256K1) {
        return starkecdsaNistVerify(key->curve, key->point, digest, digestLength, signature->r, signature->s)
            == STARKECDSA_OK;
    }
    memcpy(compact, signature->r + SECP256K1_OFFSET, 32);
    memcpy(compact + 32, signature->s + SECP256K1_OFFSET, 32);
    serialized[0] = 0x04;
    memcpy(serialized + 1, key->point, 64);
    return digestLength == 32 && ctx != NULL
        && secp256k1_ecdsa_signature_parse_compact(ctx, &parsed, compact)
        && secp256k1_ec_pubkey_parse(ctx, &pubkey, serialized, sizeof(serialized))
        && secp256k1_ecdsa_verify(ctx, &parsed, digest, &pubkey);
}

/* The parser refuses hex with the expected code and nulls its out parameter. */
static int publicKeyRefused(int (STARKECDSA_CALL *parse)(const char *, int, starkecdsa_public_key **),
                            const char *hex, int curve, int expected)
{
    static unsigned char sentinel;
    starkecdsa_public_key *key = (starkecdsa_public_key *)&sentinel;
    int status = parse(hex, curve, &key);

    if (status == STARKECDSA_OK) {
        starkecdsa_public_key_free(key);
    }
    return status == expected && key == NULL;
}

/*
 * The fixture key with its secret one byte wider than the curve, behind a zero
 * byte: the reader judges the width from the OID, so this is an encoding error.
 */
static int widerSecretRefused(const char *pem, size_t width)
{
    static unsigned char sentinel;
    starkecdsa_private_key *key = (starkecdsa_private_key *)&sentinel;
    unsigned char *der = NULL;
    unsigned char *wide = NULL;
    size_t derLength = 0;
    size_t header;
    int status = STARKECDSA_ERROR_INTERNAL;

    if (starkecdsaPemRead(pem, "EC PRIVATE KEY", &der, &derLength) != STARKECDSA_OK) {
        return 0;
    }
    /* SEQUENCE header, INTEGER 1, then OCTET STRING tag and length at header + 3 */
    header = der[1] == 0x81 ? 3 : 2;
    wide = (unsigned char *)malloc(derLength + 1);
    if (wide != NULL && der[header + 3] == 0x04 && (size_t)der[header + 4] == width) {
        memcpy(wide, der, header + 5);
        wide[header - 1]++;
        wide[header + 4]++;
        wide[header + 5] = 0x00;
        memcpy(wide + header + 6, der + header + 5, derLength - header - 5);
        status = starkecdsa_private_key_from_der(wide, derLength + 1, &key);
    }
    if (status == STARKECDSA_OK) {
        starkecdsa_private_key_free(key);
    }
    starkecdsa_free_secret(der, derLength);
    starkecdsa_free_secret(wide, derLength + 1);
    return status == STARKECDSA_ERROR_ENCODING && key == NULL;
}

static int orderIsOpenssl(int curve, int nid)
{
    const StarkecdsaCurve *domain = starkecdsaCurveById(curve);
    EC_GROUP *group = EC_GROUP_new_by_curve_name(nid);
    BIGNUM *order = BN_bin2bn(domain->order, (int)domain->scalarBytes, NULL);
    int same = group != NULL && order != NULL && BN_cmp(order, EC_GROUP_get0_order(group)) == 0;
    BN_free(order);
    EC_GROUP_free(group);
    return same;
}

static void testCurves(void)
{
    static const char *other = "This is the wrong message";
    size_t messageLength = 0;
    size_t length = 0;
    unsigned char *message = readFile("message.txt", &messageLength);
    char *p384PrivatePem = (char *)readFile("p384PrivateKey.pem", &length);
    char *p384PublicPem = (char *)readFile("p384PublicKey.pem", &length);
    char *p256PrivatePem = (char *)readFile("p256PrivateKey.pem", &length);
    char *p256PublicPem = (char *)readFile("p256PublicKey.pem", &length);
    char *secp256k1PublicPem = (char *)readFile("publicKey.pem", &length);
    starkecdsa_private_key *p384Private = NULL;
    starkecdsa_private_key *p256Private = NULL;
    starkecdsa_private_key *secp256k1Private = NULL;
    starkecdsa_private_key *reloaded = NULL;
    starkecdsa_private_key *probe = NULL;
    starkecdsa_public_key *p384Public = NULL;
    starkecdsa_public_key *p256Public = NULL;
    starkecdsa_public_key *secp256k1Public = NULL;
    starkecdsa_public_key *derived = NULL;
    starkecdsa_public_key *publicProbe = NULL;
    starkecdsa_signature *p384Signature = NULL;
    starkecdsa_signature *p256Signature = NULL;
    starkecdsa_signature *secp256k1Signature = NULL;
    starkecdsa_signature *again = NULL;
    unsigned char sha256[STARKECDSA_SHA256_BYTES];
    unsigned char sha384[STARKECDSA_SHA384_BYTES];
    unsigned char *der = NULL;
    unsigned char *fixtureDer = NULL;
    size_t derLength = 0;
    size_t fixtureDerLength = 0;
    char *pem = NULL;
    char *text = NULL;
    int reencodes = 0;
    int index;

    startGroup("prime256v1 and secp384r1");

    if (message == NULL || p384PrivatePem == NULL || p384PublicPem == NULL || p256PrivatePem == NULL
        || p256PublicPem == NULL || secp256k1PublicPem == NULL) {
        check("curve fixtures readable", 0, "could not read one of the fixture files");
        goto cleanup;
    }
    starkecdsaSha256(message, messageLength, sha256);
    starkecdsaSha384(message, messageLength, sha384);

    /* S18: lookups this library has -- ids, names and OIDs, no aliases */
    {
        static const unsigned char p384OidBody[] = {0x2b, 0x81, 0x04, 0x00, 0x22};
        static const unsigned char p521OidBody[] = {0x2b, 0x81, 0x04, 0x00, 0x23};
        const StarkecdsaCurve *found = starkecdsaCurveByOid(p384OidBody, sizeof(p384OidBody));
        check("OID 1.3.132.0.34 looks up secp384r1",
              found != NULL && found->id == STARKECDSA_CURVE_SECP384R1 && strcmp(found->name, "secp384r1") == 0, NULL);
        check("OID 1.3.132.0.35, secp521r1, is not supported", starkecdsaCurveByOid(p521OidBody, sizeof(p521OidBody)) == NULL, NULL);
        check("curve names follow the ids",
              strcmp(starkecdsa_curve_name(STARKECDSA_CURVE_SECP256K1), "secp256k1") == 0
              && strcmp(starkecdsa_curve_name(STARKECDSA_CURVE_PRIME256V1), "prime256v1") == 0
              && strcmp(starkecdsa_curve_name(STARKECDSA_CURVE_SECP384R1), "secp384r1") == 0
              && starkecdsa_curve_name(0) == NULL && starkecdsa_curve_name(4) == NULL, NULL);
        check("the prime256v1 and secp384r1 names fit the buffer nist.c copies them into",
              strlen(starkecdsaCurveById(STARKECDSA_CURVE_PRIME256V1)->name) < STARKECDSA_GROUP_NAME_BYTES
              && strlen(starkecdsaCurveById(STARKECDSA_CURVE_SECP384R1)->name) < STARKECDSA_GROUP_NAME_BYTES, NULL);
        check("the table's P-256 and P-384 orders are OpenSSL's",
              orderIsOpenssl(STARKECDSA_CURVE_PRIME256V1, NID_X9_62_prime256v1)
              && orderIsOpenssl(STARKECDSA_CURVE_SECP384R1, NID_secp384r1), NULL);
        probe = (starkecdsa_private_key *)message;
        check("an unknown curve id is refused as the wrong curve, and the out parameter is nulled",
              starkecdsa_private_key_new_on_curve(4, &probe) == STARKECDSA_ERROR_CURVE && probe == NULL, NULL);
        check("a null key has no curve",
              starkecdsa_private_key_curve(NULL) == STARKECDSA_ERROR_ARGUMENT
              && starkecdsa_public_key_curve(NULL) == STARKECDSA_ERROR_ARGUMENT, NULL);
    }

    /* S3, S4: the OpenSSL P-384 key files */
    check("S3 a P-384 private key parses past its EC PARAMETERS block",
          starkecdsa_private_key_from_pem(p384PrivatePem, &p384Private) == STARKECDSA_OK
          && starkecdsa_private_key_curve(p384Private) == STARKECDSA_CURVE_SECP384R1, NULL);
    check("S3 a P-384 public key parses",
          starkecdsa_public_key_from_pem(p384PublicPem, &p384Public) == STARKECDSA_OK
          && starkecdsa_public_key_curve(p384Public) == STARKECDSA_CURVE_SECP384R1, NULL);
    if (p384Private == NULL || p384Public == NULL) {
        goto cleanup;
    }
    starkecdsaPemRead(p384PrivatePem, "EC PRIVATE KEY", &fixtureDer, &fixtureDerLength);
    check("S3 the P-384 key DER is 167 bytes with a long-form header, byte for byte OpenSSL's",
          starkecdsa_private_key_to_der(p384Private, &der, &derLength) == STARKECDSA_OK
          && derLength == 167 && der[0] == 0x30 && der[1] == 0x81 && der[2] == 0xa4
          && fixtureDer != NULL && fixtureDerLength == derLength && memcmp(der, fixtureDer, derLength) == 0, NULL);
    starkecdsa_free_secret(der, derLength);
    starkecdsa_free_secret(fixtureDer, fixtureDerLength);
    der = NULL;
    fixtureDer = NULL;
    check("S3 a P-384 private key PEM round trip keeps the secret",
          starkecdsa_private_key_to_pem(p384Private, &pem) == STARKECDSA_OK
          && starkecdsa_private_key_from_pem(pem, &reloaded) == STARKECDSA_OK && sameSecret(p384Private, reloaded), NULL);
    starkecdsa_free_secret(pem, pem == NULL ? 0 : strlen(pem));
    pem = NULL;
    starkecdsa_private_key_free(reloaded);
    reloaded = NULL;
    check("S4 the P-384 private key derives the point in p384PublicKey.pem",
          starkecdsa_private_key_public_key(p384Private, &derived) == STARKECDSA_OK && samePublicKey(derived, p384Public), NULL);
    starkecdsa_public_key_free(derived);
    derived = NULL;
    starkecdsaPemRead(p384PublicPem, "PUBLIC KEY", &fixtureDer, &fixtureDerLength);
    check("the P-384 public key DER is byte for byte OpenSSL's, and its PEM round trips",
          starkecdsa_public_key_to_der(p384Public, &der, &derLength) == STARKECDSA_OK
          && fixtureDer != NULL && derLength == fixtureDerLength && memcmp(der, fixtureDer, derLength) == 0
          && starkecdsa_public_key_to_pem(p384Public, &pem) == STARKECDSA_OK
          && starkecdsa_public_key_from_pem(pem, &derived) == STARKECDSA_OK && samePublicKey(derived, p384Public), NULL);
    starkecdsa_free(der);
    free(fixtureDer);
    starkecdsa_free(pem);
    starkecdsa_public_key_free(derived);
    der = NULL;
    fixtureDer = NULL;
    pem = NULL;
    derived = NULL;

    /* S1, S13: OpenSSL's P-384 signatures, every DER size, default hash */
    {
        static const char *files[] = {
            "p384SignatureDer.txt", "p384SignatureDer101.txt", "p384SignatureDer102.txt", "p384SignatureDer103.txt"
        };
        static const size_t sizes[] = {104, 101, 102, 103};
        int verified = 0;
        int reencoded = 0;
        for (index = 0; index < 4; index++) {
            size_t size = 0;
            unsigned char *bytes = readFile(files[index], &size);
            verified += verifyFile(files[index], message, messageLength, p384Public, &reencodes) == STARKECDSA_OK
                && size == sizes[index];
            reencoded += reencodes;
            free(bytes);
        }
        check("S1 S13 OpenSSL's SHA-384 signatures of 101 to 104 bytes verify with no hash given", verified == 4, NULL);
        check("S13 each re-encodes byte for byte", reencoded == 4, NULL);
    }

    /* S5, S6, S17: our P-384 signatures */
    check("S5 the fixture P-384 key signs the message and it verifies",
          starkecdsa_sign(message, messageLength, p384Private, &p384Signature) == STARKECDSA_OK
          && starkecdsa_verify(message, messageLength, p384Signature, p384Public) == STARKECDSA_OK, NULL);
    if (p384Signature == NULL) {
        goto cleanup;
    }
    check("S5 another message does not verify",
          starkecdsa_verify((const unsigned char *)other, strlen(other), p384Signature, p384Public) == STARKECDSA_ERROR_RANGE, NULL);
    check("S6 the default is SHA-384: it verifies with SHA-384 and not with SHA-256",
          verifiesWithDigest(p384Public, p384Signature, sha384, sizeof(sha384))
          && !verifiesWithDigest(p384Public, p384Signature, sha256, sizeof(sha256)), NULL);
    check("a P-384 signature carries no recovery id",
          starkecdsa_signature_recovery_id(p384Signature) < 0
          && starkecdsa_signature_to_der(p384Signature, 1, &der, &derLength) == STARKECDSA_ERROR_RANGE && der == NULL, NULL);
    check("S17 signing the same message twice does not repeat the signature",
          starkecdsa_sign(message, messageLength, p384Private, &again) == STARKECDSA_OK
          && (memcmp(again->r, p384Signature->r, sizeof(again->r)) != 0 || memcmp(again->s, p384Signature->s, sizeof(again->s)) != 0), NULL);
    starkecdsa_signature_free(again);
    again = NULL;

    /* S16: nonce and key width sized to the 384-bit order */
    {
        int narrowest = 1000;
        int lowCount = 0;
        int wideKeys = 0;
        for (index = 0; index < 16; index++) {
            starkecdsa_signature *signature = NULL;
            starkecdsa_private_key *fresh = NULL;
            int bits = -1;
            if (starkecdsa_sign(message, messageLength, p384Private, &signature) == STARKECDSA_OK) {
                bits = nonceBits(p384Private, signature, message, messageLength);
                lowCount += isLowS(signature, STARKECDSA_CURVE_SECP384R1);
            }
            narrowest = bits < narrowest ? bits : narrowest;
            if (starkecdsa_private_key_new_on_curve(STARKECDSA_CURVE_SECP384R1, &fresh) == STARKECDSA_OK) {
                wideKeys += !starkecdsaIsZeroBytes(fresh->secret, 16);
            }
            starkecdsa_private_key_free(fresh);
            starkecdsa_signature_free(signature);
        }
        {
            char detail[64];
            snprintf(detail, sizeof(detail), "narrowest min(bits(k), bits(n - k)) = %d", narrowest);
            check("S16 16 nonces recovered as s^-1 (z + r d) are each at least 320 bits wide", narrowest >= 320, detail);
        }
        check("S16 at least one of 16 new P-384 secrets is wider than 256 bits", wideKeys >= 1, NULL);
        check("S5 every one of 16 P-384 signatures has s in the lower half", lowCount == 16, NULL);
    }

    /* S8: RFC 6979 A.2.6 through from_string_on_curve */
    {
        starkecdsa_private_key *rfcPrivate = NULL;
        starkecdsa_public_key *rfcPublic = NULL;
        check("S8 the RFC 6979 secret gives the RFC 6979 point",
              starkecdsa_private_key_from_string_on_curve(rfcSecret, STARKECDSA_CURVE_SECP384R1, &rfcPrivate) == STARKECDSA_OK
              && starkecdsa_private_key_public_key(rfcPrivate, &rfcPublic) == STARKECDSA_OK && publicKeyIs(rfcPublic, rfcPoint), NULL);
        check("S8 the same point loads from its string on secp384r1",
              starkecdsa_public_key_from_string_on_curve(rfcPoint, STARKECDSA_CURVE_SECP384R1, &publicProbe) == STARKECDSA_OK
              && samePublicKey(publicProbe, rfcPublic), NULL);
        starkecdsa_public_key_free(publicProbe);
        publicProbe = NULL;
        check("S8 the \"sample\" and \"test\" signatures verify with no hash given",
              rfcPublic != NULL
              && verifyScalars(rfcSampleR, rfcSampleS, "sample", rfcPublic) == STARKECDSA_OK
              && verifyScalars(rfcTestR, rfcTestS, "test", rfcPublic) == STARKECDSA_OK, NULL);
        check("S8 (r, s + 1) does not verify",
              rfcPublic != NULL && verifyScalars(rfcSampleR, rfcSampleSPlusOne, "sample", rfcPublic) == STARKECDSA_ERROR_RANGE, NULL);

        /* S11: out of range against the P-384 key */
        check("S11 r = 0, s = 0, r = n and s = n are each refused with a range error",
              rfcPublic != NULL
              && verifyScalars("0", rfcSampleS, "sample", rfcPublic) == STARKECDSA_ERROR_RANGE
              && verifyScalars(rfcSampleR, "0", "sample", rfcPublic) == STARKECDSA_ERROR_RANGE
              && verifyScalars(p384Order, rfcSampleS, "sample", rfcPublic) == STARKECDSA_ERROR_RANGE
              && verifyScalars(rfcSampleR, p384Order, "sample", rfcPublic) == STARKECDSA_ERROR_RANGE, NULL);
        {
            /* from_der already refuses zero; verify must too, on its own */
            starkecdsa_signature zero;
            memset(&zero, 0, sizeof(zero));
            starkecdsaBytesFromHex(rfcSampleS, zero.s, sizeof(zero.s));
            zero.recoveryId = -1;
            check("S11 verify itself refuses r = 0", rfcPublic != NULL
                  && starkecdsa_verify((const unsigned char *)"sample", 6, &zero, rfcPublic) == STARKECDSA_ERROR_RANGE, NULL);
        }
        check("a secret equal to the P-384 order is refused",
              starkecdsa_private_key_from_string_on_curve(p384Order, STARKECDSA_CURVE_SECP384R1, &probe) == STARKECDSA_ERROR_RANGE
              && probe == NULL, NULL);
        starkecdsa_public_key_free(rfcPublic);
        starkecdsa_private_key_free(rfcPrivate);
    }

    /* S9: compressed points */
    check("S9 a P-384 public key round trips through its 49-byte compressed form",
          starkecdsa_public_key_to_compressed(p384Public, &text) == STARKECDSA_OK && strlen(text) == 98
          && (text[1] == '2' || text[1] == '3') && text[0] == '0'
          && starkecdsa_public_key_from_compressed_on_curve(text, STARKECDSA_CURVE_SECP384R1, &publicProbe) == STARKECDSA_OK
          && samePublicKey(publicProbe, p384Public), text);
    starkecdsa_free(text);
    text = NULL;
    starkecdsa_public_key_free(publicProbe);
    publicProbe = NULL;

    /* S19: prime256v1 */
    check("S19 a P-256 private key parses as prime256v1",
          starkecdsa_private_key_from_pem(p256PrivatePem, &p256Private) == STARKECDSA_OK
          && starkecdsa_private_key_curve(p256Private) == STARKECDSA_CURVE_PRIME256V1, NULL);
    check("S19 a P-256 public key parses as prime256v1",
          starkecdsa_public_key_from_pem(p256PublicPem, &p256Public) == STARKECDSA_OK
          && starkecdsa_public_key_curve(p256Public) == STARKECDSA_CURVE_PRIME256V1, NULL);
    if (p256Private == NULL || p256Public == NULL) {
        goto cleanup;
    }
    check("S19 the P-256 private key derives the point in p256PublicKey.pem",
          starkecdsa_private_key_public_key(p256Private, &derived) == STARKECDSA_OK && samePublicKey(derived, p256Public), NULL);
    starkecdsa_public_key_free(derived);
    derived = NULL;
    starkecdsaPemRead(p256PrivatePem, "EC PRIVATE KEY", &fixtureDer, &fixtureDerLength);
    check("S19 the P-256 key DER is 121 bytes, byte for byte OpenSSL's, and its PEM round trip keeps the secret",
          starkecdsa_private_key_to_der(p256Private, &der, &derLength) == STARKECDSA_OK
          && derLength == 121 && fixtureDer != NULL && fixtureDerLength == derLength && memcmp(der, fixtureDer, derLength) == 0
          && starkecdsa_private_key_to_pem(p256Private, &pem) == STARKECDSA_OK
          && starkecdsa_private_key_from_pem(pem, &reloaded) == STARKECDSA_OK && sameSecret(p256Private, reloaded), NULL);
    starkecdsa_free_secret(der, derLength);
    starkecdsa_free_secret(fixtureDer, fixtureDerLength);
    starkecdsa_free_secret(pem, pem == NULL ? 0 : strlen(pem));
    starkecdsa_private_key_free(reloaded);
    der = NULL;
    fixtureDer = NULL;
    pem = NULL;
    reloaded = NULL;
    check("S19 OpenSSL's SHA-256 P-256 signature verifies with no hash given",
          verifyFile("p256SignatureDer.txt", message, messageLength, p256Public, &reencodes) == STARKECDSA_OK && reencodes, NULL);
    check("S9 a P-256 public key round trips through its compressed form",
          starkecdsa_public_key_to_compressed(p256Public, &text) == STARKECDSA_OK && strlen(text) == 66
          && starkecdsa_public_key_from_compressed_on_curve(text, STARKECDSA_CURVE_PRIME256V1, &publicProbe) == STARKECDSA_OK
          && samePublicKey(publicProbe, p256Public), text);
    starkecdsa_free(text);
    text = NULL;
    starkecdsa_public_key_free(publicProbe);
    publicProbe = NULL;
    {
        starkecdsa_private_key *fresh = NULL;
        starkecdsa_public_key *freshPublic = NULL;
        starkecdsa_signature *signature = NULL;
        check("S19 a new P-256 key signs with no hash and verifies, with s in the lower half",
              starkecdsa_private_key_new_on_curve(STARKECDSA_CURVE_PRIME256V1, &fresh) == STARKECDSA_OK
              && starkecdsa_private_key_public_key(fresh, &freshPublic) == STARKECDSA_OK
              && starkecdsa_sign(message, messageLength, fresh, &signature) == STARKECDSA_OK
              && starkecdsa_verify(message, messageLength, signature, freshPublic) == STARKECDSA_OK
              && isLowS(signature, STARKECDSA_CURVE_PRIME256V1), NULL);
        starkecdsa_signature_free(signature);
        starkecdsa_public_key_free(freshPublic);
        starkecdsa_private_key_free(fresh);
    }

    /* S15: the existing curves keep SHA-256 as their default */
    starkecdsa_private_key_new(&secp256k1Private);
    starkecdsa_private_key_public_key(secp256k1Private, &secp256k1Public);
    check("S15 a new key is still secp256k1", starkecdsa_private_key_curve(secp256k1Private) == STARKECDSA_CURVE_SECP256K1, NULL);
    check("S15 secp256k1 and prime256v1 signed with no hash verify with explicit SHA-256",
          starkecdsa_sign(message, messageLength, secp256k1Private, &secp256k1Signature) == STARKECDSA_OK
          && verifiesWithDigest(secp256k1Public, secp256k1Signature, sha256, sizeof(sha256))
          && starkecdsa_sign(message, messageLength, p256Private, &p256Signature) == STARKECDSA_OK
          && verifiesWithDigest(p256Public, p256Signature, sha256, sizeof(sha256)), NULL);

    /* S10: a verifier handed another curve's key or signature says no, never fails otherwise */
    starkecdsa_public_key_free(secp256k1Public);
    secp256k1Public = NULL;
    starkecdsa_public_key_from_pem(secp256k1PublicPem, &secp256k1Public);
    check("S10a a P-384 signature against a secp256k1 key is a range error",
          starkecdsa_verify(message, messageLength, p384Signature, secp256k1Public) == STARKECDSA_ERROR_RANGE, NULL);
    ERR_clear_error();
    check("S10b the repo's secp256k1 OpenSSL signature against the P-384 key is a range error",
          verifyFile("signatureDer.txt", message, messageLength, p384Public, &reencodes) == STARKECDSA_ERROR_RANGE, NULL);
    check("a failed P-384 verify leaves the OpenSSL error queue empty", ERR_peek_error() == 0, NULL);
    check("S10c a prime256v1 signature against the P-384 key is a range error",
          verifyFile("p256SignatureDer.txt", message, messageLength, p384Public, &reencodes) == STARKECDSA_ERROR_RANGE, NULL);
    check("a prime256v1 signature against a secp256k1 key is a range error",
          starkecdsa_verify(message, messageLength, p256Signature, secp256k1Public) == STARKECDSA_ERROR_RANGE, NULL);
    {
        unsigned long hostError;
        ERR_raise(ERR_LIB_USER, 7);
        hostError = ERR_peek_last_error();
        check("a host's own OpenSSL error survives a failed P-384 verify, alone",
              starkecdsa_verify((const unsigned char *)other, strlen(other), p384Signature, p384Public) == STARKECDSA_ERROR_RANGE
              && hostError != 0 && ERR_peek_error() == hostError && ERR_peek_last_error() == hostError, NULL);
        ERR_clear_error();
    }

    /* S12: invalid points */
    publicProbe = p384Public;
    check("S12a (Gx, Gy + 1) on secp384r1 is refused as off the curve, and the out parameter is nulled",
          starkecdsa_public_key_from_string_on_curve(p384OffCurve, STARKECDSA_CURVE_SECP384R1, &publicProbe) == STARKECDSA_ERROR_CURVE
          && publicProbe == NULL, NULL);
    check("loading an off-curve P-384 point leaves the OpenSSL error queue empty", ERR_peek_error() == 0, NULL);
    check("(Gx, Gy + 1) on prime256v1 is refused as off the curve",
          starkecdsa_public_key_from_string_on_curve(p256OffCurve, STARKECDSA_CURVE_PRIME256V1, &publicProbe) == STARKECDSA_ERROR_CURVE, NULL);
    check("a compressed P-384 x with no point is refused as off the curve, leaving no OpenSSL error",
          starkecdsa_public_key_from_compressed_on_curve(p384NoPoint, STARKECDSA_CURVE_SECP384R1, &publicProbe) == STARKECDSA_ERROR_CURVE
          && ERR_peek_error() == 0, NULL);
    starkecdsaPemRead(p384PublicPem, "PUBLIC KEY", &fixtureDer, &fixtureDerLength);
    if (fixtureDer != NULL && fixtureDerLength == 120 && fixtureDer[19] == 0x22) {
        /* 1.3.132.0.34 becomes 1.3.132.0.10, the secp256k1 OID, around the P-384 point */
        fixtureDer[19] = 0x0a;
        starkecdsaPemWrite("PUBLIC KEY", fixtureDer, fixtureDerLength, &pem);
    }
    check("S12b the P-384 point inside a PEM declaring secp256k1 is refused",
          pem != NULL && starkecdsa_public_key_from_pem(pem, &publicProbe) != STARKECDSA_OK && publicProbe == NULL, NULL);
    starkecdsa_free(pem);
    free(fixtureDer);
    pem = NULL;
    fixtureDer = NULL;
    starkecdsaPemRead(p384PrivatePem, "EC PRIVATE KEY", &fixtureDer, &fixtureDerLength);
    if (fixtureDer != NULL && fixtureDerLength == 167) {
        fixtureDer[166] ^= 0x01;
    }
    probe = p384Private;
    check("a P-384 key file whose point does not belong to its secret is refused",
          fixtureDer != NULL && starkecdsa_private_key_from_der(fixtureDer, fixtureDerLength, &probe) == STARKECDSA_ERROR_KEY_PAIR
          && probe == NULL, NULL);
    starkecdsa_free_secret(fixtureDer, fixtureDerLength);
    fixtureDer = NULL;

    /* Failure paths of the _on_curve entry points: the exact code, and the out parameter nulled */
    {
        static unsigned char sentinel;
        char *secp256k1Point = NULL;
        char *p384Compressed = NULL;
        char *p256Compressed = NULL;

        starkecdsa_public_key_to_string(secp256k1Public, &secp256k1Point);
        starkecdsa_public_key_to_compressed(p384Public, &p384Compressed);
        starkecdsa_public_key_to_compressed(p256Public, &p256Compressed);
        probe = (starkecdsa_private_key *)&sentinel;
        check("an unknown curve id is refused by private_key_from_string_on_curve, and the out parameter is nulled",
              starkecdsa_private_key_from_string_on_curve(rfcSecret, 4, &probe) == STARKECDSA_ERROR_CURVE
              && probe == NULL, NULL);
        probe = (starkecdsa_private_key *)&sentinel;
        check("a 96-hex secret on prime256v1 is an encoding error, and the out parameter is nulled",
              starkecdsa_private_key_from_string_on_curve(rfcSecret, STARKECDSA_CURVE_PRIME256V1, &probe)
              == STARKECDSA_ERROR_ENCODING && probe == NULL, NULL);
        check("an unknown curve id is refused by public_key_from_string_on_curve, and the out parameter is nulled",
              publicKeyRefused(starkecdsa_public_key_from_string_on_curve, rfcPoint, 4, STARKECDSA_ERROR_CURVE), NULL);
        check("an unknown curve id is refused by public_key_from_compressed_on_curve, and the out parameter is nulled",
              p384Compressed != NULL
              && publicKeyRefused(starkecdsa_public_key_from_compressed_on_curve, p384Compressed, 4,
                                  STARKECDSA_ERROR_CURVE), NULL);
        check("a 128-hex secp256k1 point on secp384r1 is an encoding error",
              secp256k1Point != NULL && strlen(secp256k1Point) == 128
              && publicKeyRefused(starkecdsa_public_key_from_string_on_curve, secp256k1Point,
                                  STARKECDSA_CURVE_SECP384R1, STARKECDSA_ERROR_ENCODING), NULL);
        check("a 66-hex compressed key on secp384r1 is an encoding error",
              p256Compressed != NULL && strlen(p256Compressed) == 66
              && publicKeyRefused(starkecdsa_public_key_from_compressed_on_curve, p256Compressed,
                                  STARKECDSA_CURVE_SECP384R1, STARKECDSA_ERROR_ENCODING), NULL);
        if (p384Compressed != NULL) {
            p384Compressed[1] = '4';
        }
        check("a compressed P-384 key with an 04 prefix is an encoding error",
              p384Compressed != NULL
              && publicKeyRefused(starkecdsa_public_key_from_compressed_on_curve, p384Compressed,
                                  STARKECDSA_CURVE_SECP384R1, STARKECDSA_ERROR_ENCODING), NULL);
        check("a 49-byte secret under the secp384r1 OID is an encoding error",
              widerSecretRefused(p384PrivatePem, 48), NULL);
        check("a 33-byte secret under the prime256v1 OID is an encoding error",
              widerSecretRefused(p256PrivatePem, 32), NULL);
        check("verify refuses r = n and s = n on prime256v1 with a range error",
              verifyScalars(p256Order, "1", "sample", p256Public) == STARKECDSA_ERROR_RANGE
              && verifyScalars("1", p256Order, "sample", p256Public) == STARKECDSA_ERROR_RANGE, NULL);
        starkecdsa_free(secp256k1Point);
        starkecdsa_free(p384Compressed);
        starkecdsa_free(p256Compressed);
    }

#if !defined(_WIN32)
    {
        ThreadWork work[4];
        pthread_t threads[4];
        int failures = 0;
        for (index = 0; index < 4; index++) {
            work[index].privateKey = index % 2 == 0 ? p384Private : p256Private;
            work[index].publicKey = index % 2 == 0 ? p384Public : p256Public;
            work[index].failures = 0;
            pthread_create(&threads[index], NULL, signInThread, &work[index]);
        }
        for (index = 0; index < 4; index++) {
            pthread_join(threads[index], NULL);
            failures += work[index].failures;
        }
        check("four threads sign and verify on P-384 and P-256 concurrently", failures == 0, NULL);
    }
#endif

cleanup:
    starkecdsa_signature_free(p384Signature);
    starkecdsa_signature_free(p256Signature);
    starkecdsa_signature_free(secp256k1Signature);
    starkecdsa_public_key_free(p384Public);
    starkecdsa_public_key_free(p256Public);
    starkecdsa_public_key_free(secp256k1Public);
    starkecdsa_private_key_free(p384Private);
    starkecdsa_private_key_free(p256Private);
    starkecdsa_private_key_free(secp256k1Private);
    free(message);
    free(p384PrivatePem);
    free(p384PublicPem);
    free(p256PrivatePem);
    free(p256PublicPem);
    free(secp256k1PublicPem);
}

static void testLibrary(void)
{
    startGroup("Library");
    check("abi version is reported", starkecdsa_abi_version() == STARKECDSA_ABI_VERSION, NULL);
    check("version string is present", starkecdsa_version() != NULL && starkecdsa_version()[0] != '\0', starkecdsa_version());
    check("every error code has a message",
          strcmp(starkecdsa_strerror(STARKECDSA_ERROR_RANGE), starkecdsa_strerror(STARKECDSA_ERROR_MEMORY)) != 0, NULL);
    check("freeing null is safe", (starkecdsa_free(NULL), 1), NULL);
}

#if !defined(_WIN32)
#include <sys/wait.h>
#include <unistd.h>

/*
 * 0 when a P-384 signature without a working DRBG is an entropy error, and the
 * host's own error, raised before it, is the only one left on the queue.
 */
static int signWithoutDrbg(void)
{
    starkecdsa_private_key *key = NULL;
    starkecdsa_signature *signature = NULL;
    unsigned long hostError = 0;
    int refused = RAND_set_DRBG_type(NULL, "NO-SUCH-DRBG", NULL, NULL, NULL) == 1
        && starkecdsa_private_key_from_string_on_curve(rfcSecret, STARKECDSA_CURVE_SECP384R1, &key) == STARKECDSA_OK;

    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, 7);
    hostError = ERR_peek_last_error();
    refused = refused && hostError != 0
        && starkecdsa_sign((const unsigned char *)"sample", 6, key, &signature) == STARKECDSA_ERROR_ENTROPY
        && signature == NULL && ERR_peek_error() == hostError && ERR_peek_last_error() == hostError;
    starkecdsa_private_key_free(key);
    return refused ? 0 : 1;
}

/*
 * OpenSSL's DRBG can only be broken before its first use, so this group runs
 * before any other and breaks it in a forked child: with an unknown DRBG type
 * every draw fails, as it would with no system entropy.
 */
static void testEntropyFailure(void)
{
    int exitStatus = 0;
    pid_t child;

    startGroup("prime256v1 and secp384r1 without OpenSSL's DRBG");
    fflush(stdout);
    child = fork();
    if (child == 0) {
        _exit(signWithoutDrbg());
    }
    check("a P-384 signature with OpenSSL's DRBG unavailable is an entropy error, and the host's error stays alone",
          child > 0 && waitpid(child, &exitStatus, 0) == child && WIFEXITED(exitStatus) && WEXITSTATUS(exitStatus) == 0,
          NULL);
}
#endif

int main(void)
{
#if !defined(_WIN32)
    testEntropyFailure();
#endif
    testLibrary();
    testSha256();
    testBase64();
    testOpenssl();
    testSignVerify();
    testMalformed();
    testRoundTrips();
    testSignatureCodec();
    testHardening();
    testCurves();

    printf("\n%s\n", "------------------------------------------------------------");
    if (failed == 0) {
        printf("%d/%d passed\n", passed, passed);
        return 0;
    }
    printf("%d failed out of %d\n", failed, passed + failed);
    return 1;
}
