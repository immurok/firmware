#include "immurok_ssh_crypto.h"
#include "immurok_crypto_stack.h"
#include "immurok_entropy.h"
#include "immurok_rng.h"
#include "immurok_scratch.h"
#include "bearssl.h"
#include "monocypher.h"
#include <string.h>

#define P384_STACK_FLOOR  512u
#define ED25519_STACK_FLOOR 1536u

typedef struct {
    uint8_t seed[48];
    uint8_t private_key[48];
    uint8_t public_key[97];
    int result;
} p384_key_context_t;

typedef struct {
    const uint8_t *private_key;
    uint8_t public_key[97];
    int result;
} p384_validate_context_t;

typedef struct {
    const uint8_t *private_key;
    const uint8_t *hash;
    uint8_t *signature;
    int result;
} p384_sign_context_t;

typedef struct {
    br_sha512_context hash;
    uint8_t scalar[32];
    uint8_t nonce[32];
    uint8_t point[32];
    uint8_t phase;
} ed25519_sign_state_t;

typedef struct {
    const uint8_t *seed;
    uint8_t *private_key;
    uint8_t *public_key;
    int result;
} ed25519_key_context_t;

typedef struct {
    const uint8_t *seed;
    const uint8_t *public_key;
    int result;
} ed25519_validate_context_t;

typedef struct {
    const uint8_t *seed;
} ed25519_start_context_t;

typedef struct {
    const uint8_t *data;
    size_t len;
} ed25519_update_context_t;

typedef struct {
    const uint8_t *public_key;
} ed25519_finish_first_context_t;

typedef struct {
    uint8_t *signature;
} ed25519_finish_second_context_t;

typedef struct {
    br_sha384_context *hash;
} p384_hash_context_t;

typedef struct {
    br_sha384_context *hash;
    const uint8_t *data;
    size_t len;
} p384_hash_update_context_t;

typedef struct {
    br_sha384_context *hash;
    uint8_t *digest;
} p384_hash_final_context_t;

_Static_assert(sizeof(ed25519_sign_state_t) + 7u <= SCRATCH_SHA256_LEN,
               "Ed25519 stream state exceeds shared crypto scratch");
_Static_assert(sizeof(br_sha384_context) <= SCRATCH_SHA256_LEN,
               "SHA-384 context exceeds shared crypto scratch");

static uint8_t *crypto_scratch(void)
{
    uintptr_t address = (uintptr_t)SCRATCH_AT(SCRATCH_SHA256_OFF);
    return (uint8_t *)((address + 7u) & ~(uintptr_t)7u);
}

static ed25519_sign_state_t *ed25519_state(void)
{
    return (ed25519_sign_state_t *)crypto_scratch();
}

static br_sha384_context *p384_hash_context(void)
{
    return (br_sha384_context *)crypto_scratch();
}

static int p384_make_key(void *opaque)
{
    p384_key_context_t *context = opaque;
    br_hmac_drbg_context rng;
    br_ec_private_key private_key;
    br_ec_public_key public_key;
    const br_prng_class **rng_class = (const br_prng_class **)&rng;
    size_t private_len;
    size_t public_len;

    br_hmac_drbg_init(&rng, &br_sha384_vtable, context->seed,
                      sizeof(context->seed));
    private_len = br_ec_keygen(rng_class, &br_ec_prime_i31,
                               &private_key, context->private_key,
                               BR_EC_secp384r1);
    if (private_len != sizeof(context->private_key))
        goto fail;

    public_len = br_ec_compute_pub(&br_ec_prime_i31, &public_key,
                                   context->public_key, &private_key);
    if (public_len != sizeof(context->public_key) ||
        context->public_key[0] != 0x04)
        goto fail;

    crypto_wipe(&rng, sizeof(rng));
    context->result = 0;
    return 0;

fail:
    crypto_wipe(&rng, sizeof(rng));
    crypto_wipe(&private_key, sizeof(private_key));
    crypto_wipe(context->private_key, sizeof(context->private_key));
    return -1;
}

static int p384_derive_public(void *opaque)
{
    p384_validate_context_t *context = opaque;
    br_ec_private_key private_key = {
        BR_EC_secp384r1, (unsigned char *)context->private_key, 48
    };
    br_ec_public_key public_key;

    if (br_ec_compute_pub(&br_ec_prime_i31, &public_key,
                          context->public_key, &private_key) !=
            sizeof(context->public_key) ||
        context->public_key[0] != 0x04)
        return -1;

    context->result = 0;
    return 0;
}

static int p384_sign_digest(void *opaque)
{
    p384_sign_context_t *context = opaque;
    br_ec_private_key private_key = {
        BR_EC_secp384r1, (unsigned char *)context->private_key, 48
    };

    if (br_ecdsa_i31_sign_raw(&br_ec_prime_i31, &br_sha384_vtable,
                              context->hash, &private_key,
                              context->signature) != 96)
        return -1;

    context->result = 0;
    return 0;
}

static int p384_hash_init(void *opaque)
{
    p384_hash_context_t *context = opaque;
    br_sha384_init(context->hash);
    return 0;
}

static int p384_hash_update(void *opaque)
{
    p384_hash_update_context_t *context = opaque;
    br_sha384_update(context->hash, context->data, context->len);
    return 0;
}

static int p384_hash_final(void *opaque)
{
    p384_hash_final_context_t *context = opaque;
    br_sha384_out(context->hash, context->digest);
    return 0;
}

int immurok_ssh_p384_generate(uint8_t private_key[48], uint8_t public_key[96])
{
    p384_key_context_t context = { 0 };

    if (!private_key || !public_key || immurok_scratch_is_busy())
        return -1;

    immurok_entropy_reseed();
    if (!immurok_rng_fill(context.seed, sizeof(context.seed))) {
        crypto_wipe(&context, sizeof(context));
        return -1;
    }
    if (immurok_crypto_call_on_scratch_stack(p384_make_key, &context,
                                              P384_STACK_FLOOR) != 0)
        goto fail;

    memcpy(private_key, context.private_key, 48);
    memcpy(public_key, &context.public_key[1], 96);
    crypto_wipe(&context, sizeof(context));
    return 0;

fail:
    crypto_wipe(&context, sizeof(context));
    return -1;
}

int immurok_ssh_p384_validate(const uint8_t private_key[48],
                              const uint8_t public_key[96])
{
    p384_validate_context_t context = { .private_key = private_key };
    int result;

    if (!private_key || !public_key || immurok_scratch_is_busy())
        return -1;
    result = immurok_crypto_call_on_scratch_stack(p384_derive_public, &context,
                                                   P384_STACK_FLOOR);
    if (result == 0 &&
        memcmp(&context.public_key[1], public_key, 96) != 0)
        result = -1;
    crypto_wipe(context.public_key, sizeof(context.public_key));
    return result;
}

int immurok_ssh_p384_sign(const uint8_t private_key[48],
                          const uint8_t hash[48], uint8_t signature[96])
{
    p384_sign_context_t context = {
        .private_key = private_key, .hash = hash, .signature = signature
    };
    int result;

    if (!private_key || !hash || !signature || immurok_scratch_is_busy())
        return -1;
    result = immurok_crypto_call_on_scratch_stack(p384_sign_digest, &context,
                                                   P384_STACK_FLOOR);
    if (result != 0)
        crypto_wipe(signature, 96);
    return result;
}

int immurok_ssh_p384_hash_init(void)
{
    p384_hash_context_t context = { .hash = p384_hash_context() };

    if (immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(p384_hash_init, &context,
                                                 ED25519_STACK_FLOOR);
}

int immurok_ssh_p384_hash_update(const uint8_t *data, size_t len)
{
    p384_hash_update_context_t context = {
        .hash = p384_hash_context(), .data = data, .len = len
    };

    if ((!data && len) || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(p384_hash_update, &context,
                                                 ED25519_STACK_FLOOR);
}

int immurok_ssh_p384_hash_final(uint8_t hash[48])
{
    p384_hash_final_context_t context = {
        .hash = p384_hash_context(), .digest = hash
    };

    if (!hash || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(p384_hash_final, &context,
                                                 ED25519_STACK_FLOOR);
}

static void ed25519_derive_from_seed(const uint8_t seed[32],
                                    uint8_t scalar[32],
                                    uint8_t public_key[32])
{
    br_sha512_context hash;
    uint8_t expanded[64];

    br_sha512_init(&hash);
    br_sha512_update(&hash, seed, 32);
    br_sha512_out(&hash, expanded);
    crypto_eddsa_trim_scalar(scalar, expanded);
    crypto_eddsa_scalarbase(public_key, scalar);
    crypto_wipe(&hash, sizeof(hash));
    crypto_wipe(expanded, sizeof(expanded));
}

static int ed25519_make_key(void *opaque)
{
    ed25519_key_context_t *context = opaque;
    uint8_t scalar[32];

    ed25519_derive_from_seed(context->seed, scalar, context->public_key);
    memcpy(context->private_key, context->seed, 32);
    crypto_wipe(scalar, sizeof(scalar));
    context->result = 0;
    return 0;
}

static int ed25519_derive_public(void *opaque)
{
    ed25519_validate_context_t *context = opaque;
    uint8_t scalar[32];
    uint8_t public_key[32];

    ed25519_derive_from_seed(context->seed, scalar, public_key);
    context->result = memcmp(public_key, context->public_key, 32) == 0 ? 0 : -1;
    crypto_wipe(scalar, sizeof(scalar));
    crypto_wipe(public_key, sizeof(public_key));
    return context->result;
}

static int ed25519_start(void *opaque)
{
    ed25519_start_context_t *context = opaque;
    ed25519_sign_state_t *state = ed25519_state();
    uint8_t expanded[64];

    memset(state, 0, sizeof(*state));
    br_sha512_init(&state->hash);
    br_sha512_update(&state->hash, context->seed, 32);
    br_sha512_out(&state->hash, expanded);
    crypto_eddsa_trim_scalar(state->scalar, expanded);
    br_sha512_init(&state->hash);
    br_sha512_update(&state->hash, &expanded[32], 32);
    state->phase = 1;
    crypto_wipe(expanded, sizeof(expanded));
    return 0;
}

static int ed25519_update(void *opaque)
{
    ed25519_update_context_t *context = opaque;
    ed25519_sign_state_t *state = ed25519_state();

    if (state->phase != 1 && state->phase != 2)
        return -1;
    br_sha512_update(&state->hash, context->data, context->len);
    return 0;
}

static int ed25519_finish_first(void *opaque)
{
    ed25519_finish_first_context_t *context = opaque;
    ed25519_sign_state_t *state = ed25519_state();
    uint8_t digest[64];

    if (state->phase != 1)
        return -1;
    br_sha512_out(&state->hash, digest);
    crypto_eddsa_reduce(state->nonce, digest);
    crypto_eddsa_scalarbase(state->point, state->nonce);
    br_sha512_init(&state->hash);
    br_sha512_update(&state->hash, state->point, 32);
    br_sha512_update(&state->hash, context->public_key, 32);
    state->phase = 2;
    crypto_wipe(digest, sizeof(digest));
    return 0;
}

static int ed25519_finish_second(void *opaque)
{
    ed25519_finish_second_context_t *context = opaque;
    ed25519_sign_state_t *state = ed25519_state();
    uint8_t digest[64];
    uint8_t h[32];

    if (state->phase != 2)
        return -1;
    br_sha512_out(&state->hash, digest);
    crypto_eddsa_reduce(h, digest);
    memcpy(context->signature, state->point, 32);
    crypto_eddsa_mul_add(&context->signature[32], h, state->scalar,
                         state->nonce);
    crypto_wipe(digest, sizeof(digest));
    crypto_wipe(h, sizeof(h));
    crypto_wipe(state, sizeof(*state));
    return 0;
}

int immurok_ssh_ed25519_generate(uint8_t seed[32], uint8_t public_key[32])
{
    ed25519_key_context_t context = {
        .seed = NULL, .private_key = seed, .public_key = public_key
    };
    uint8_t random_seed[32];
    int result;

    if (!seed || !public_key || immurok_scratch_is_busy())
        return -1;
    immurok_entropy_reseed();
    if (!immurok_rng_fill(random_seed, sizeof(random_seed)))
        return -1;
    context.seed = random_seed;
    result = immurok_crypto_call_on_scratch_stack(ed25519_make_key, &context,
                                                   ED25519_STACK_FLOOR);
    crypto_wipe(random_seed, sizeof(random_seed));
    if (result != 0) {
        crypto_wipe(seed, 32);
        crypto_wipe(public_key, 32);
    }
    return result;
}

int immurok_ssh_ed25519_validate(const uint8_t seed[32],
                                 const uint8_t public_key[32])
{
    ed25519_validate_context_t context = {
        .seed = seed, .public_key = public_key, .result = -1
    };

    if (!seed || !public_key || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(ed25519_derive_public, &context,
                                                 ED25519_STACK_FLOOR);
}

int immurok_ssh_ed25519_sign_start(const uint8_t seed[32])
{
    ed25519_start_context_t context = { .seed = seed };

    if (!seed || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(ed25519_start, &context,
                                                 ED25519_STACK_FLOOR);
}

int immurok_ssh_ed25519_sign_update(const uint8_t *data, size_t len)
{
    ed25519_update_context_t context = { .data = data, .len = len };

    if ((!data && len) || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(ed25519_update, &context,
                                                 ED25519_STACK_FLOOR);
}

int immurok_ssh_ed25519_sign_finish_first(const uint8_t public_key[32])
{
    ed25519_finish_first_context_t context = { .public_key = public_key };

    if (!public_key || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(ed25519_finish_first, &context,
                                                 ED25519_STACK_FLOOR);
}

int immurok_ssh_ed25519_sign_finish_second(uint8_t signature[64])
{
    ed25519_finish_second_context_t context = { .signature = signature };

    if (!signature || immurok_scratch_is_busy())
        return -1;
    return immurok_crypto_call_on_scratch_stack(ed25519_finish_second, &context,
                                                 ED25519_STACK_FLOOR);
}

void immurok_ssh_crypto_abort(void)
{
    crypto_wipe(crypto_scratch(), SCRATCH_SHA256_LEN);
}
