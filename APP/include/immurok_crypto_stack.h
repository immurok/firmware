#ifndef IMMUROK_CRYPTO_STACK_H
#define IMMUROK_CRYPTO_STACK_H

#include <stdint.h>

typedef int (*immurok_crypto_stack_fn)(void *context);

int immurok_crypto_call_on_scratch_stack(immurok_crypto_stack_fn fn,
                                         void *context,
                                         uint16_t stack_floor);

#endif
