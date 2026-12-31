#include "immurok_crypto_stack.h"
#include "immurok_scratch.h"
#include <string.h>

#define CRYPTO_STACK_GUARD_SIZE 32u

#ifndef IMMUROK_HOST_TEST
extern int immurok_crypto_call_on_stack(immurok_crypto_stack_fn fn,
                                        void *context, void *stack_top);
#endif

int immurok_crypto_call_on_scratch_stack(immurok_crypto_stack_fn fn,
                                         void *context,
                                         uint16_t stack_floor)
{
#ifndef IMMUROK_HOST_TEST
    uint8_t *work_buf = immurok_keystore_work_buf;
    uintptr_t normal_sp;
    uintptr_t top;
    uint8_t *guard;
#endif
    int result;
    int guard_ok = 1;

    if (!fn || stack_floor < CRYPTO_STACK_GUARD_SIZE ||
        stack_floor >= 4096u || immurok_scratch_is_busy())
        return -1;

#ifndef IMMUROK_HOST_TEST
    __asm__ volatile("mv %0, sp" : "=r"(normal_sp));
    if (normal_sp < (uintptr_t)(work_buf + 4096u))
        return -1;
    top = (uintptr_t)(work_buf + 4096u) & ~(uintptr_t)0x0Fu;
    guard = work_buf + stack_floor - CRYPTO_STACK_GUARD_SIZE;
    memset(guard, 0xA5, CRYPTO_STACK_GUARD_SIZE);
    result = immurok_crypto_call_on_stack(fn, context, (void *)top);
    for (uint8_t i = 0; i < CRYPTO_STACK_GUARD_SIZE; i++) {
        if (guard[i] != 0xA5)
            guard_ok = 0;
    }
    memset(guard, 0, CRYPTO_STACK_GUARD_SIZE);
#else
    result = fn(context);
#endif

    return guard_ok ? result : -2;
}
