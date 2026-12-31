/*
 * SHA-256 Implementation
 * Public domain implementation based on FIPS 180-4
 */

#include "sha256.h"
#include "immurok_scratch.h"
#include <string.h>

#ifdef IMMUROK_HOST_TEST
static sha256_ctx_t s_host_scratch_ctx;
static uint32_t s_host_schedule[64];
#define SHA256_SCRATCH_CTX (&s_host_scratch_ctx)
#define SHA256_SCHEDULE    s_host_schedule
#else
_Static_assert(SCRATCH_SHA256_LEN >= sizeof(sha256_ctx_t) + 64u * sizeof(uint32_t),
               "SHA-256 scratch region is too small");
_Static_assert(SCRATCH_SHA256_OFF + SCRATCH_SHA256_LEN <= 4096u,
               "SHA-256 scratch region exceeds work buffer");
#define SHA256_SCRATCH_CTX ((sha256_ctx_t *)SCRATCH_AT(SCRATCH_SHA256_OFF))
#define SHA256_SCHEDULE    ((uint32_t *)(SCRATCH_AT(SCRATCH_SHA256_OFF) + sizeof(sha256_ctx_t)))
#endif

// SHA-256 constants (first 32 bits of fractional parts of cube roots of first 64 primes)
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

// Initial hash values (first 32 bits of fractional parts of square roots of first 8 primes)
static const uint32_t H0[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

// Rotate right
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

// SHA-256 functions
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)       (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x)       (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x)      (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x)      (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

// Process a single 512-bit block
static void sha256_transform(sha256_ctx_t *ctx, const uint8_t *block)
{
    uint32_t *W = SHA256_SCHEDULE;
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t t1, t2;
    int i;

    // Prepare message schedule
    for (i = 0; i < 16; i++) {
        W[i] = ((uint32_t)block[i * 4 + 0] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (i = 16; i < 64; i++) {
        W[i] = SIG1(W[i - 2]) + W[i - 7] + SIG0(W[i - 15]) + W[i - 16];
    }

    // Initialize working variables
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    // 64 rounds
    for (i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e, f, g) + K[i] + W[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    // Update state
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

sha256_ctx_t *sha256_scratch_ctx(void)
{
    return SHA256_SCRATCH_CTX;
}

void sha256_init(sha256_ctx_t *ctx)
{
    memcpy(ctx->state, H0, sizeof(H0));
    ctx->count = 0;
}

void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t index = (size_t)(ctx->count & 0x3F);
    ctx->count += len;

    // Fill buffer and transform
    if (index) {
        size_t left = SHA256_BLOCK_SIZE - index;
        if (len < left) {
            memcpy(ctx->buffer + index, data, len);
            return;
        }
        memcpy(ctx->buffer + index, data, left);
        sha256_transform(ctx, ctx->buffer);
        data += left;
        len -= left;
    }

    // Transform complete blocks
    while (len >= SHA256_BLOCK_SIZE) {
        sha256_transform(ctx, data);
        data += SHA256_BLOCK_SIZE;
        len -= SHA256_BLOCK_SIZE;
    }

    // Buffer remaining
    if (len) {
        memcpy(ctx->buffer, data, len);
    }
}

void sha256_final(sha256_ctx_t *ctx, uint8_t *digest)
{
    uint64_t bits = ctx->count * 8;

    // Padding
    static const uint8_t padding[64] = { 0x80 };
    sha256_update(ctx, padding, 1);

    // Pad with zeros
    while ((ctx->count & 0x3F) != 56) {
        uint8_t zero = 0;
        sha256_update(ctx, &zero, 1);
    }

    // Append length (big-endian)
    uint8_t length[8];
    length[0] = (uint8_t)(bits >> 56);
    length[1] = (uint8_t)(bits >> 48);
    length[2] = (uint8_t)(bits >> 40);
    length[3] = (uint8_t)(bits >> 32);
    length[4] = (uint8_t)(bits >> 24);
    length[5] = (uint8_t)(bits >> 16);
    length[6] = (uint8_t)(bits >> 8);
    length[7] = (uint8_t)(bits);
    sha256_update(ctx, length, 8);

    // Output digest (big-endian)
    for (int i = 0; i < 8; i++) {
        digest[i * 4 + 0] = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }

    // Clear context
    memset(ctx, 0, sizeof(*ctx));
}

void sha256(const uint8_t *data, size_t len, uint8_t *digest)
{
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
}

/* ==========================================================================
 * HMAC-SHA256
 *
 * 原本是 APP/immurok_security.c 里的 static 函数。它是通用原语，放在那里
 * 导致 immurok_pin.c 等模块无法复用（且那个文件依赖 SDK 头，主机测不了）。
 * 移到这里导出，immurok_security.c 照常调用。
 *
 * 静态缓冲区是刻意的：本函数会从 BLE 回调调用，而 CH592F 栈仅 512B。
 * ========================================================================== */
void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len,
                        uint8_t *out)
{
    sha256_ctx_t *ctx = sha256_scratch_ctx();
    static uint8_t k_pad[SHA256_BLOCK_SIZE];  // 64B → BSS (called from BLE callback, 512B stack)
    static uint8_t tk[SHA256_DIGEST_SIZE];    // 32B → BSS

    if (key_len > SHA256_BLOCK_SIZE) {
        sha256(key, key_len, tk);
        key = tk;
        key_len = SHA256_DIGEST_SIZE;
    }

    // Inner hash: H((K ^ ipad) || data)
    memset(k_pad, 0x36, SHA256_BLOCK_SIZE);
    for (size_t i = 0; i < key_len; i++)
        k_pad[i] ^= key[i];

    sha256_init(ctx);
    sha256_update(ctx, k_pad, SHA256_BLOCK_SIZE);
    sha256_update(ctx, data, data_len);
    sha256_final(ctx, tk);

    // Outer hash: H((K ^ opad) || inner)
    memset(k_pad, 0x5c, SHA256_BLOCK_SIZE);
    for (size_t i = 0; i < key_len; i++)
        k_pad[i] ^= key[i];

    sha256_init(ctx);
    sha256_update(ctx, k_pad, SHA256_BLOCK_SIZE);
    sha256_update(ctx, tk, SHA256_DIGEST_SIZE);
    sha256_final(ctx, out);
}
