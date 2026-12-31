#ifndef IMMUROK_SSH_CRYPTO_H
#define IMMUROK_SSH_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define IMMUROK_SSH_ALG_P256     0u
#define IMMUROK_SSH_ALG_P384     1u
#define IMMUROK_SSH_ALG_ED25519  2u

int immurok_ssh_p384_generate(uint8_t private_key[48], uint8_t public_key[96]);
int immurok_ssh_p384_validate(const uint8_t private_key[48],
                              const uint8_t public_key[96]);
int immurok_ssh_p384_sign(const uint8_t private_key[48],
                          const uint8_t hash[48], uint8_t signature[96]);

int immurok_ssh_p384_hash_init(void);
int immurok_ssh_p384_hash_update(const uint8_t *data, size_t len);
int immurok_ssh_p384_hash_final(uint8_t hash[48]);

int immurok_ssh_ed25519_generate(uint8_t seed[32], uint8_t public_key[32]);
int immurok_ssh_ed25519_validate(const uint8_t seed[32],
                                 const uint8_t public_key[32]);
int immurok_ssh_ed25519_sign_start(const uint8_t seed[32]);
int immurok_ssh_ed25519_sign_update(const uint8_t *data, size_t len);
int immurok_ssh_ed25519_sign_finish_first(const uint8_t public_key[32]);
int immurok_ssh_ed25519_sign_finish_second(uint8_t signature[64]);
void immurok_ssh_crypto_abort(void);

#endif
