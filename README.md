## A lightweight ECDSA implementation in C

### Overview

This is a C99 implementation of the elliptic curve digital signature algorithm
over secp256k1, prime256v1 (NIST P-256) and secp384r1 (NIST P-384), used to
authenticate requests to the Stark Bank and Stark Infra APIs. It is the C member
of the same family as our Python, Node, PHP, Java, Ruby, Elixir, .NET, Go and
Clojure libraries, and it is tested against the same fixtures they are.

It exists for the callers the other libraries cannot reach: point-of-sale and
PDV terminals, embedded targets, and desktop software that binds a shared
library rather than a package. The public header is C, so the result is
consumable as a DLL, a shared object or a static archive from anything with a C
FFI.

### Security

The curve arithmetic is not ours. On secp256k1, signing and verification
delegate to [libsecp256k1](https://github.com/bitcoin-core/secp256k1), the
library Bitcoin Core has run in production since 2015: constant-time by design
in every operation that touches a secret, and among the most widely deployed and
reviewed elliptic-curve code in existence. Writing 256 bit modular arithmetic
by hand is the single most dangerous thing a library like this can do, and we
do not do it. The one libsecp256k1 context is created once per process, under
the platform's once-primitive, and randomized with system entropy so that the
scalar multiplications are blinded. If that entropy is unavailable no context
is created and every secp256k1 entry point fails with `STARKECDSA_ERROR_ENTROPY`.

On prime256v1 and secp384r1 the arithmetic is [OpenSSL](https://www.openssl.org)
libcrypto 3.0 or later, through its non-deprecated EVP and EC_POINT API only,
in one file, `ellipticcurve/nist.c`. OpenSSL's scalar multiplication on these
curves is constant time: dedicated assembly for P-256 on x86_64 and arm64, a
Montgomery ladder otherwise. Every call into OpenSSL sits between
`ERR_set_mark` and `ERR_pop_to_mark`, so a host that uses OpenSSL itself, as
libcurl does on Linux, never finds this library's errors on its error queue
and keeps its own. The library sets no OpenSSL option, keeps no OpenSSL state
and never calls `OPENSSL_cleanup`; OpenSSL's process-wide lifetime belongs to
the host.

Nonces are hedged on every curve. On secp256k1 they follow RFC 6979: derived
deterministically from the key and the message, with fresh system entropy
mixed into the derivation as section 3.6 allows. On prime256v1 and secp384r1
they are OpenSSL's default: SHA-512 over the private key, the digest and 64
fresh bytes from OpenSSL's random generator. Either way a repeated message does
not repeat the signature, while a failing system RNG still cannot produce a
repeated nonce. If the RNG is unavailable, signing fails rather than falling
back to something weaker. Signatures come out with s in the lower half of the
order on every curve.

SHA-256 and base64 are implemented here, at around two hundred lines of
fixed-width integer work with no secret-dependent branching. SHA-256 is
checked against the three FIPS 180-4 example digests, base64 against the
RFC 4648 section 10 vectors, and both end to end against a signature OpenSSL
produced. SHA-384, used only on secp384r1, comes from OpenSSL.

Key files are read by a parser that accepts exactly the two shapes Stark key
files use. It requires the curve OID and the public point to be present,
checks the point against the secret, and rejects trailing bytes, non-minimal
lengths and any base64 spelling other than the canonical one. Signature
integers that no curve accepts are refused when read, and verify refuses an r
or s that is not below the key's order. A key issued for any curve other than
the three fails with `STARKECDSA_ERROR_CURVE`, a corrupted pair with
`STARKECDSA_ERROR_KEY_PAIR`.

#### Limitations

- Secrets live in ordinary heap memory. They are wiped when released, and every
  buffer that carries key material must be released with
  `starkecdsa_free_secret`, but nothing is locked against paging or core dumps.
- The library is safe to call from several threads at once. Its only shared
  state is the libsecp256k1 context, created exactly once and immutable after;
  OpenSSL guards its own.
- No entry point terminates the process. libsecp256k1's illegal-argument
  callback is replaced by one that returns, so misuse comes back as a code,
  and every OpenSSL failure comes back as one too.
- Entropy comes from `BCryptGenRandom`, `arc4random_buf`, or `getrandom` with
  `/dev/urandom` behind it. There is no user-supplied RNG and no fallback.
  prime256v1 and secp384r1 nonces come from OpenSSL's DRBG instead, which the
  host can configure; when it cannot produce bytes, signing fails with
  `STARKECDSA_ERROR_ENTROPY`.

To report a vulnerability, see [SECURITY.md](SECURITY.md). Third-party
licences are listed in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).

### Installation

libsecp256k1 and OpenSSL libcrypto 3.0 or later are the dependencies.

```bash
brew install secp256k1 openssl@3                 # macOS
apt-get install libsecp256k1-dev libssl-dev      # Debian and Ubuntu
```

Then:

```bash
make                # libstarkecdsa.a
make shared         # libstarkecdsa.dylib, or libstarkecdsa.so.1 on Linux
make test           # build and run the suite
```

Point the build at a libsecp256k1 or an OpenSSL in a non-standard place with
`make SECP256K1_PREFIX=/path/to/prefix OPENSSL_PREFIX=/path/to/prefix`. A
program that links `libstarkecdsa.a`, such as core-c and the C SDKs, must be
built with the same `OPENSSL_PREFIX`, so that the headers and the libcrypto it
links come from one OpenSSL.

On Windows, `make test` runs under MSYS2's UCRT64 environment, as CI does,
against MSYS2's OpenSSL and a libsecp256k1 built from source with its recovery
module (MSYS2 does not package it). For the DLL there is no Makefile target:
compile the eleven sources under `ellipticcurve/` with
`/DSTARKECDSA_BUILD_SHARED /DOPENSSL_API_COMPAT=30000 /DOPENSSL_NO_DEPRECATED
/Iinclude /Iellipticcurve` and the OpenSSL include directory, and link `secp256k1.lib`, `libcrypto.lib` (OpenSSL 3.0 or later,
for example from vcpkg) and `bcrypt.lib`; a static `libcrypto.lib` also needs
the system libraries OpenSSL lists for it. Consumers of the DLL define
`STARKECDSA_USE_SHARED` before including the header; every entry point is
`__cdecl` on Win32, spelled out as `STARKECDSA_CALL` so a Delphi or .NET host
can declare its imports to match.

A Windows host that links OpenSSL libcrypto statically must call
`OPENSSL_thread_stop()` on each thread that used this library before the
thread exits. OpenSSL frees its per-thread state, the error queue this library
marks and the DRBGs among it, on `DLL_THREAD_DETACH`, which only libcrypto's
own DLL receives; without the call that state leaks. A host that links
`libcrypto-3.dll` needs nothing. A starkecdsa DLL exports only `starkecdsa_*`,
so its host cannot reach a libcrypto linked statically into it: build the DLL
against `libcrypto-3.dll`.

### Curves

| Curve | Also known as | Default hash | Engine |
|---|---|---|---|
| secp256k1 | | SHA-256 | libsecp256k1 |
| prime256v1 | NIST P-256 | SHA-256 | OpenSSL |
| secp384r1 | NIST P-384 | SHA-384 | OpenSSL |

secp256k1 is the curve the Stark APIs use today, and every entry point without
`_on_curve` means it, so new keys are still secp256k1. The PEM and DER readers
take the curve from the key's OID; `starkecdsa_private_key_new_on_curve`,
`_from_string_on_curve` and the public key's `_from_string_on_curve` and
`_from_compressed_on_curve` take a `STARKECDSA_CURVE_*` id. `starkecdsa_sign`
and `starkecdsa_verify` hash with the key's default, as the other Stark
libraries do when no hash is given. Only secp256k1 signatures carry a recovery
id.

### Sample code

```c
#include <stdio.h>
#include <string.h>
#include "starkecdsa.h"

int main(void)
{
    const char *pem =
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHQCAQEEIODvZuS34wFbt0X53+P5EnSj6tMjfVK01dD1dgDH02RzoAcGBSuBBAAK\n"
        "oUQDQgAE/nvHu/SQQaos9TUljQsUuKI15Zr5SabPrbwtbfT/408rkVVzq8vAisbB\n"
        "RmpeRREXj5aog/Mq8RrdYy75W9q/Ig==\n"
        "-----END EC PRIVATE KEY-----\n";
    const char *message = "{\"transfer\":{\"amount\":100}}";

    starkecdsa_private_key *privateKey = NULL;
    starkecdsa_public_key *publicKey = NULL;
    starkecdsa_signature *signature = NULL;
    char *header = NULL;

    if (starkecdsa_private_key_from_pem(pem, &privateKey) != STARKECDSA_OK) {
        return 1;
    }
    if (starkecdsa_sign((const unsigned char *)message, strlen(message), privateKey, &signature) != STARKECDSA_OK) {
        return 1;
    }

    /* This is what the Digital-Signature request header carries. */
    starkecdsa_signature_to_base64(signature, 0, &header);
    printf("Digital-Signature: %s\n", header);

    starkecdsa_private_key_public_key(privateKey, &publicKey);
    printf("verifies: %s\n",
           starkecdsa_verify((const unsigned char *)message, strlen(message), signature, publicKey) == STARKECDSA_OK
               ? "yes" : "no");

    starkecdsa_free(header);
    starkecdsa_signature_free(signature);
    starkecdsa_public_key_free(publicKey);
    starkecdsa_private_key_free(privateKey);
    return 0;
}
```

Every function returns `STARKECDSA_OK` or a negative code that
`starkecdsa_strerror` describes. Every buffer the library hands back is
released with `starkecdsa_free`, and never with the caller's own `free`: on
Windows the two can belong to different C runtimes.

### Binding from another language

The header is deliberately plain. It declares no `long`, no `bool`, no inline
functions and no structs that cross the boundary, so the types are the same
width under LP64 and LLP64 and every object is an opaque pointer. A shared
build exports only the thirty-eight `starkecdsa_*` entry points; everything else,
including libsecp256k1, stays hidden, so two Stark libraries in one process
cannot collide.

### OpenSSL

Keys and signatures interoperate with OpenSSL, and the test suite proves it
against signatures OpenSSL produced on each curve:

```bash
openssl ecparam -name secp256k1 -genkey -out privateKey.pem
openssl ec -in privateKey.pem -pubout -out publicKey.pem
openssl dgst -sha256 -sign privateKey.pem -out signatureDer.txt message.txt

openssl ecparam -name secp384r1 -genkey -out p384PrivateKey.pem
openssl dgst -sha384 -sign p384PrivateKey.pem -out p384SignatureDer.txt message.txt
```

Note that a private key file written this way begins with an `EC PARAMETERS`
block before the key itself, which this library skips.

Two byte-level differences from the Python sibling are deliberate and inert:
private key strings and DER here are always full width (64 hex characters, a
32 byte OCTET STRING) where Python strips leading zero bytes, and PEM output
here starts at the `-----BEGIN` line where Python's begins with a newline.
Both libraries parse either form, so keys, signatures and derived public keys
agree; only the serialized bytes of a key differ, for roughly one key in 256.

### Run unit tests

```bash
make test
```
