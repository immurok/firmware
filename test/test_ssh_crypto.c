#include "immurok_entropy.h"
#include "immurok_rng.h"
#include "immurok_scratch.h"
#include "immurok_ssh_crypto.h"
#include "bearssl.h"
#include "monocypher-ed25519.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

uint8_t immurok_keystore_work_buf[4096] __attribute__((aligned(8)));

int immurok_scratch_is_busy(void) { return 0; }
void immurok_scratch_mark_busy(uint8_t busy) { (void)busy; }
void immurok_scratch_assert_free(const char *who) { (void)who; }
void immurok_entropy_reseed(void) {}

static void test_p384(void)
{
    static const uint8_t seed[] = "ssh crypto test seed";
    static const uint8_t part_a[] = "P-384 hash ";
    static const uint8_t part_b[] = "stream check";
    uint8_t private_key[48];
    uint8_t public_key[96];
    uint8_t bad_public_key[96];
    uint8_t public_point[97];
    uint8_t hash[48];
    uint8_t signature[96];
    br_ec_public_key public_key_view;

    immurok_rng_reset_for_test();
    immurok_rng_add(seed, sizeof(seed));
    assert(immurok_ssh_p384_generate(private_key, public_key) == 0);
    assert(immurok_ssh_p384_validate(private_key, public_key) == 0);

    memcpy(bad_public_key, public_key, sizeof(bad_public_key));
    bad_public_key[0] ^= 1;
    assert(immurok_ssh_p384_validate(private_key, bad_public_key) != 0);

    assert(immurok_ssh_p384_hash_init() == 0);
    assert(immurok_ssh_p384_hash_update(part_a, sizeof(part_a) - 1) == 0);
    assert(immurok_ssh_p384_hash_update(part_b, sizeof(part_b) - 1) == 0);
    assert(immurok_ssh_p384_hash_final(hash) == 0);
    assert(immurok_ssh_p384_sign(private_key, hash, signature) == 0);

    public_key_view.curve = BR_EC_secp384r1;
    public_point[0] = 0x04;
    memcpy(public_point + 1, public_key, sizeof(public_key));
    public_key_view.q = public_point;
    public_key_view.qlen = sizeof(public_point);
    assert(br_ecdsa_i31_vrfy_raw(&br_ec_prime_i31, hash, sizeof(hash),
                                  &public_key_view,
                                  signature, sizeof(signature)) == 1);
}

static void test_ed25519(void)
{
    static const uint8_t message[] =
        "Ed25519 signing streams the original SSH agent message.";
    uint8_t seed[32];
    uint8_t seed_copy[32];
    uint8_t secret_key[64];
    uint8_t public_key[32];
    uint8_t signature[64];
    uint8_t reference_signature[64];

    immurok_rng_reset_for_test();
    immurok_rng_add((const uint8_t *)"ed25519 seed", 12);
    assert(immurok_ssh_ed25519_generate(seed, public_key) == 0);
    assert(immurok_ssh_ed25519_validate(seed, public_key) == 0);
    memcpy(seed_copy, seed, sizeof(seed_copy));
    crypto_ed25519_key_pair(secret_key, public_key, seed_copy);

    assert(immurok_ssh_ed25519_sign_start(seed) == 0);
    assert(immurok_ssh_ed25519_sign_update(message, 19) == 0);
    assert(immurok_ssh_ed25519_sign_update(message + 19,
                                           sizeof(message) - 1 - 19) == 0);
    assert(immurok_ssh_ed25519_sign_finish_first(public_key) == 0);
    assert(immurok_ssh_ed25519_sign_update(message, 19) == 0);
    assert(immurok_ssh_ed25519_sign_update(message + 19,
                                           sizeof(message) - 1 - 19) == 0);
    assert(immurok_ssh_ed25519_sign_finish_second(signature) == 0);
    assert(crypto_ed25519_check(signature, public_key, message,
                                sizeof(message) - 1) == 0);
    crypto_ed25519_sign(reference_signature, secret_key, message,
                        sizeof(message) - 1);
    assert(memcmp(signature, reference_signature, sizeof(signature)) == 0);

    signature[0] ^= 1;
    assert(crypto_ed25519_check(signature, public_key, message,
                                sizeof(message) - 1) != 0);
    crypto_wipe(secret_key, sizeof(secret_key));
    crypto_wipe(seed_copy, sizeof(seed_copy));
}

int main(void)
{
    test_p384();
    test_ed25519();
    puts("ssh crypto tests passed");
    return 0;
}
