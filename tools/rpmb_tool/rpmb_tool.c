/*
 * rpmb_tool.c — RPMB read/write tool for TCL TV (MediaTek MT5867/MStar)
 * ARM32 static binary, uses MStar custom RPMB ioctls.
 *
 * MStar kernel does NOT support standard MMC_IOC_CMD on /dev/mmcblk0rpmb.
 * It uses custom ioctls (decoded from /vendor/bin/tee-supplicant):
 *   0xB340 — CLAIM_HOST (acquire eMMC before RPMB sequence)
 *   0xB341 — RELEASE_HOST (release eMMC after RPMB sequence)
 *   0x4000B342 — WRITE_REQ (send 512-byte RPMB request frame)
 *   0x4000B343 | (blkcnt<<16) — WRITE_DATA (send write data, with block count)
 *   0x8000B344 | (blkcnt<<16) — READ_RESP (read 512-byte RPMB response)
 *
 * Commands:
 *   counter <dev>                  — read write counter
 *   read <dev> <block>             — read one RPMB block, show data hex
 *   dump <dev> <count>             — read blocks 0..count-1
 *   verify <dev>                   — read block 0 and verify HMAC with derived key
 *   write <dev> <block> <value>    — write uint16 device_state to block 0
 *                                    (reads first, modifies bytes 0-1, preserves rest)
 *
 * RPMB HMAC key derivation (verified from MBOOT+SBOOT disassembly):
 *   AES-128-ECB(key="MStarCommonTAKey", pt="MStarHmacKey\0\0\0\0") → 16 bytes
 *   Full 32-byte key = encrypted || reverse(encrypted)
 *
 * Build: arm-linux-gnueabihf-gcc -static -O2 -o rpmb_tool rpmb_tool.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <errno.h>

/* MStar custom RPMB ioctl numbers (decoded from tee-supplicant disassembly) */
#define MSTAR_MMC_CLAIM_HOST       0x0000B340u
#define MSTAR_MMC_RELEASE_HOST     0x0000B341u
#define MSTAR_RPMB_WRITE_REQ       0x4000B342u
#define MSTAR_RPMB_WRITE_DATA_BASE 0x4000B343u
#define MSTAR_RPMB_READ_RESP_BASE  0x8000B344u

/* RPMB frame layout (512 bytes) */
#define RPMB_FRAME_SIZE    512
#define RPMB_STUFF_OFF     0
#define RPMB_STUFF_SIZE    196
#define RPMB_MAC_OFF       196
#define RPMB_MAC_SIZE      32
#define RPMB_DATA_OFF      228
#define RPMB_DATA_SIZE     256
#define RPMB_NONCE_OFF     484
#define RPMB_NONCE_SIZE    16
#define RPMB_WCOUNTER_OFF  500
#define RPMB_WCOUNTER_SIZE 4
#define RPMB_ADDR_OFF      504
#define RPMB_ADDR_SIZE     2
#define RPMB_BLKCNT_OFF    506
#define RPMB_BLKCNT_SIZE   2
#define RPMB_RESULT_OFF    508
#define RPMB_RESULT_SIZE   2
#define RPMB_REQRESP_OFF   510
#define RPMB_REQRESP_SIZE  2

/* RPMB request/response types */
#define RPMB_REQ_KEY        0x0001
#define RPMB_REQ_WCOUNTER   0x0002
#define RPMB_REQ_WRITE      0x0003
#define RPMB_REQ_READ       0x0004
#define RPMB_REQ_RESULT     0x0005
#define RPMB_RESP_KEY       0x0100
#define RPMB_RESP_WCOUNTER  0x0200
#define RPMB_RESP_WRITE     0x0300
#define RPMB_RESP_READ      0x0400

/* ========== HMAC-SHA256 implementation ========== */

/* SHA-256 */
static const uint32_t sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define CH(x,y,z)  (((x)&(y))^((~(x))&(z)))
#define MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define EP0(x) (ROR32(x,2)^ROR32(x,13)^ROR32(x,22))
#define EP1(x) (ROR32(x,6)^ROR32(x,11)^ROR32(x,25))
#define SIG0(x) (ROR32(x,7)^ROR32(x,18)^((x)>>3))
#define SIG1(x) (ROR32(x,17)^ROR32(x,19)^((x)>>10))

typedef struct {
    uint32_t state[8];
    uint8_t  buf[64];
    uint64_t total;
} sha256_ctx;

static void sha256_init(sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
    ctx->total = 0;
}

static void sha256_transform(sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i*4]<<24) | ((uint32_t)block[i*4+1]<<16) |
               ((uint32_t)block[i*4+2]<<8) | block[i*4+3];
    for (i = 16; i < 64; i++)
        w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
    for (i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e,f,g) + sha256_k[i] + w[i];
        t2 = EP0(a) + MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    size_t fill = ctx->total & 63;
    ctx->total += len;
    if (fill && fill + len >= 64) {
        memcpy(ctx->buf + fill, data, 64 - fill);
        sha256_transform(ctx, ctx->buf);
        data += 64 - fill;
        len -= 64 - fill;
        fill = 0;
    }
    while (len >= 64) {
        sha256_transform(ctx, data);
        data += 64;
        len -= 64;
    }
    if (len)
        memcpy(ctx->buf + fill, data, len);
}

static void sha256_final(sha256_ctx *ctx, uint8_t hash[32]) {
    uint64_t bits = ctx->total * 8;
    size_t fill = ctx->total & 63;
    uint8_t pad = (fill < 56) ? (56 - fill) : (120 - fill);
    uint8_t tmp[128];
    int i;
    memset(tmp, 0, sizeof(tmp));
    tmp[0] = 0x80;
    sha256_update(ctx, tmp, pad);
    for (i = 0; i < 8; i++)
        tmp[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(ctx, tmp, 8);
    for (i = 0; i < 8; i++) {
        hash[i*4]   = (uint8_t)(ctx->state[i] >> 24);
        hash[i*4+1] = (uint8_t)(ctx->state[i] >> 16);
        hash[i*4+2] = (uint8_t)(ctx->state[i] >> 8);
        hash[i*4+3] = (uint8_t)(ctx->state[i]);
    }
}

/* HMAC-SHA256 */
static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len,
                        uint8_t mac[32]) {
    sha256_ctx ctx;
    uint8_t k_ipad[64], k_opad[64], tk[32];
    size_t i;

    if (key_len > 64) {
        sha256_init(&ctx);
        sha256_update(&ctx, key, key_len);
        sha256_final(&ctx, tk);
        key = tk;
        key_len = 32;
    }

    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5c, 64);
    for (i = 0; i < key_len; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    sha256_init(&ctx);
    sha256_update(&ctx, k_ipad, 64);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, mac);

    sha256_init(&ctx);
    sha256_update(&ctx, k_opad, 64);
    sha256_update(&ctx, mac, 32);
    sha256_final(&ctx, mac);
}

/* ========== AES-128-ECB (single block, for key derivation) ========== */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_rcon[11] = {
    0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36
};

static uint8_t xtime(uint8_t x) { return (x<<1) ^ ((x>>7)*0x1b); }

static void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t state[16], rk[16];
    int i, r;
    memcpy(state, in, 16);
    memcpy(rk, key, 16);

    for (i = 0; i < 16; i++) state[i] ^= rk[i];

    for (r = 1; r <= 10; r++) {
        /* Key expansion for this round */
        uint8_t t[4];
        t[0] = aes_sbox[rk[13]] ^ aes_rcon[r];
        t[1] = aes_sbox[rk[14]];
        t[2] = aes_sbox[rk[15]];
        t[3] = aes_sbox[rk[12]];
        for (i = 0; i < 4; i++) rk[i] ^= t[i];
        for (i = 4; i < 16; i++) rk[i] ^= rk[i-4];

        /* SubBytes */
        for (i = 0; i < 16; i++) state[i] = aes_sbox[state[i]];

        /* ShiftRows */
        uint8_t tmp;
        tmp = state[1]; state[1]=state[5]; state[5]=state[9]; state[9]=state[13]; state[13]=tmp;
        tmp = state[2]; state[2]=state[10]; state[10]=tmp;
        tmp = state[6]; state[6]=state[14]; state[14]=tmp;
        tmp = state[15]; state[15]=state[11]; state[11]=state[7]; state[7]=state[3]; state[3]=tmp;

        /* MixColumns (skip on last round) */
        if (r < 10) {
            for (i = 0; i < 16; i += 4) {
                uint8_t a0=state[i], a1=state[i+1], a2=state[i+2], a3=state[i+3];
                uint8_t x0=xtime(a0), x1=xtime(a1), x2=xtime(a2), x3=xtime(a3);
                state[i]   = x0 ^ x1^a1 ^ a2 ^ a3;
                state[i+1] = a0 ^ x1 ^ x2^a2 ^ a3;
                state[i+2] = a0 ^ a1 ^ x2 ^ x3^a3;
                state[i+3] = x0^a0 ^ a1 ^ a2 ^ x3;
            }
        }

        /* AddRoundKey */
        for (i = 0; i < 16; i++) state[i] ^= rk[i];
    }

    memcpy(out, state, 16);
}

/* ========== RPMB key derivation ========== */

static uint8_t rpmb_key[32];

static void derive_rpmb_key(void) {
    const uint8_t aes_key[16] = "MStarCommonTAKey";
    uint8_t plaintext[16];
    uint8_t encrypted[16];
    int i;

    memset(plaintext, 0, 16);
    memcpy(plaintext, "MStarHmacKey", 12);

    aes128_encrypt_block(aes_key, plaintext, encrypted);

    memcpy(rpmb_key, encrypted, 16);
    for (i = 0; i < 16; i++)
        rpmb_key[16 + i] = encrypted[15 - i];
}

/* ========== Big-endian helpers ========== */

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint16_t get_be16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) |
           ((uint32_t)p[2]<<8) | p[3];
}

/* ========== MStar RPMB ioctl operations ========== */

/*
 * mstar_rpmb_read_op — send RPMB request frame and read response.
 * Used for: get write counter (req_resp=2), authenticated read (req_resp=4).
 *
 * Sequence (from tee-supplicant GET_COUNTER_VAL / AUTH_DATA_READ):
 *   1. ioctl(fd, 0xB340, 0)         — CLAIM_HOST
 *   2. ioctl(fd, 0x4000B342, req)   — WRITE_REQ: send request frame
 *   3. ioctl(fd, 0x8001B344, resp)  — READ_RESP: read response (1 block)
 *   4. ioctl(fd, 0xB341, 0)         — RELEASE_HOST
 */
static int mstar_rpmb_read_op(int fd, uint8_t req[512], uint8_t resp[512]) {
    int ret;

    ret = ioctl(fd, MSTAR_MMC_CLAIM_HOST, 0);
    if (ret) {
        fprintf(stderr, "CLAIM_HOST failed: %s\n", strerror(errno));
        return -1;
    }

    ret = ioctl(fd, MSTAR_RPMB_WRITE_REQ, req);
    if (ret) {
        fprintf(stderr, "WRITE_REQ failed: %s\n", strerror(errno));
        goto release;
    }

    ret = ioctl(fd, MSTAR_RPMB_READ_RESP_BASE | (1u << 16), resp);
    if (ret) {
        fprintf(stderr, "READ_RESP failed: %s\n", strerror(errno));
        goto release;
    }

release:
    if (ioctl(fd, MSTAR_MMC_RELEASE_HOST, 0))
        fprintf(stderr, "RELEASE_HOST failed: %s\n", strerror(errno));
    return ret ? -1 : 0;
}

/*
 * mstar_rpmb_write_op — send authenticated write data and read result.
 * Used for: authenticated write (req_resp=3).
 *
 * Sequence (from tee-supplicant AUTH_DATA_WRITE):
 *   1. ioctl(fd, 0xB340, 0)              — CLAIM_HOST
 *   2. ioctl(fd, 0x4001B343, write_frame) — WRITE_DATA: send write frame (1 block)
 *   3. ioctl(fd, 0x4000B342, result_req)  — WRITE_REQ: send result-read request
 *   4. ioctl(fd, 0x8001B344, resp)        — READ_RESP: read write result (1 block)
 *   5. ioctl(fd, 0xB341, 0)              — RELEASE_HOST
 */
static int mstar_rpmb_write_op(int fd, uint8_t write_frame[512], uint8_t resp[512]) {
    uint8_t result_req[512];
    int ret;

    ret = ioctl(fd, MSTAR_MMC_CLAIM_HOST, 0);
    if (ret) {
        fprintf(stderr, "CLAIM_HOST failed: %s\n", strerror(errno));
        return -1;
    }

    ret = ioctl(fd, MSTAR_RPMB_WRITE_DATA_BASE | (1u << 16), write_frame);
    if (ret) {
        fprintf(stderr, "WRITE_DATA failed: %s\n", strerror(errno));
        goto release;
    }

    memset(result_req, 0, sizeof(result_req));
    put_be16(result_req + RPMB_REQRESP_OFF, RPMB_REQ_RESULT);
    ret = ioctl(fd, MSTAR_RPMB_WRITE_REQ, result_req);
    if (ret) {
        fprintf(stderr, "WRITE_REQ (result-read) failed: %s\n", strerror(errno));
        goto release;
    }

    ret = ioctl(fd, MSTAR_RPMB_READ_RESP_BASE | (1u << 16), resp);
    if (ret) {
        fprintf(stderr, "READ_RESP (result) failed: %s\n", strerror(errno));
        goto release;
    }

release:
    if (ioctl(fd, MSTAR_MMC_RELEASE_HOST, 0))
        fprintf(stderr, "RELEASE_HOST failed: %s\n", strerror(errno));
    return ret ? -1 : 0;
}

/* ========== RPMB operations ========== */

static int rpmb_get_counter(int fd, uint32_t *counter) {
    uint8_t req[512], resp[512];
    uint16_t result, resp_type;

    memset(req, 0, sizeof(req));
    put_be16(req + RPMB_REQRESP_OFF, RPMB_REQ_WCOUNTER);

    if (mstar_rpmb_read_op(fd, req, resp))
        return -1;

    resp_type = get_be16(resp + RPMB_REQRESP_OFF);
    result = get_be16(resp + RPMB_RESULT_OFF);

    if (resp_type != RPMB_RESP_WCOUNTER) {
        fprintf(stderr, "Unexpected response type: 0x%04x (expected 0x%04x)\n",
                resp_type, RPMB_RESP_WCOUNTER);
        return -1;
    }
    if (result != 0) {
        fprintf(stderr, "RPMB counter result error: 0x%04x\n", result);
        return -1;
    }

    *counter = get_be32(resp + RPMB_WCOUNTER_OFF);
    return 0;
}

static int rpmb_read_block(int fd, uint16_t addr, uint8_t resp[512]) {
    uint8_t req[512];
    uint16_t result, resp_type;

    memset(req, 0, sizeof(req));
    put_be16(req + RPMB_REQRESP_OFF, RPMB_REQ_READ);
    put_be16(req + RPMB_ADDR_OFF, addr);

    if (mstar_rpmb_read_op(fd, req, resp))
        return -1;

    resp_type = get_be16(resp + RPMB_REQRESP_OFF);
    result = get_be16(resp + RPMB_RESULT_OFF);

    if (resp_type != RPMB_RESP_READ) {
        fprintf(stderr, "Unexpected response type: 0x%04x (expected 0x%04x)\n",
                resp_type, RPMB_RESP_READ);
        return -1;
    }
    if (result != 0) {
        fprintf(stderr, "RPMB read result error: 0x%04x\n", result);
        return -1;
    }

    return 0;
}

static int rpmb_write_block(int fd, uint16_t addr, const uint8_t data[256]) {
    uint8_t req[512], resp[512];
    uint32_t counter;
    uint16_t result, resp_type;

    /* Step 1: get current write counter */
    if (rpmb_get_counter(fd, &counter)) {
        fprintf(stderr, "Failed to get write counter\n");
        return -1;
    }
    printf("Write counter: %u\n", counter);

    /* Step 2: build authenticated write frame */
    memset(req, 0, sizeof(req));
    memcpy(req + RPMB_DATA_OFF, data, RPMB_DATA_SIZE);
    put_be32(req + RPMB_WCOUNTER_OFF, counter);
    put_be16(req + RPMB_ADDR_OFF, addr);
    put_be16(req + RPMB_BLKCNT_OFF, 1);
    put_be16(req + RPMB_REQRESP_OFF, RPMB_REQ_WRITE);

    /* Step 3: compute HMAC over bytes 228-511 (data+nonce+counter+addr+blkcnt+result+reqresp) */
    hmac_sha256(rpmb_key, 32,
                req + RPMB_DATA_OFF,
                RPMB_FRAME_SIZE - RPMB_DATA_OFF,
                req + RPMB_MAC_OFF);

    printf("HMAC computed, sending authenticated write...\n");

    /* Step 4: send authenticated write (WRITE_DATA + result-read + READ_RESP) */
    if (mstar_rpmb_write_op(fd, req, resp))
        return -1;

    resp_type = get_be16(resp + RPMB_REQRESP_OFF);
    result = get_be16(resp + RPMB_RESULT_OFF);

    if (resp_type != RPMB_RESP_WRITE) {
        fprintf(stderr, "Unexpected response type: 0x%04x (expected 0x%04x)\n",
                resp_type, RPMB_RESP_WRITE);
        return -1;
    }
    if (result != 0) {
        fprintf(stderr, "RPMB write result error: 0x%04x\n", result);
        if (result & 0x0002) fprintf(stderr, "  -> Authentication failure\n");
        if (result & 0x0004) fprintf(stderr, "  -> Counter failure\n");
        if (result & 0x0008) fprintf(stderr, "  -> Data failure\n");
        if (result & 0x0010) fprintf(stderr, "  -> Write failure\n");
        if (result & 0x0080) fprintf(stderr, "  -> Write counter expired\n");
        return -1;
    }

    printf("Write successful!\n");
    return 0;
}

/* ========== Command handlers ========== */

static void print_hex(const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        printf("%02x", data[i]);
        if ((i + 1) % 16 == 0) printf("\n");
        else if ((i + 1) % 8 == 0) printf("  ");
        else printf(" ");
    }
    if (len % 16) printf("\n");
}

static int cmd_counter(const char *dev) {
    int fd;
    uint32_t counter;

    fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open"); return 1; }

    if (rpmb_get_counter(fd, &counter)) { close(fd); return 1; }

    printf("Write counter: %u (0x%08x)\n", counter, counter);
    close(fd);
    return 0;
}

static int cmd_read(const char *dev, uint16_t addr) {
    int fd;
    uint8_t resp[512];

    fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open"); return 1; }

    if (rpmb_read_block(fd, addr, resp)) { close(fd); return 1; }

    printf("RPMB block %u data (256 bytes):\n", addr);
    print_hex(resp + RPMB_DATA_OFF, RPMB_DATA_SIZE);
    printf("\nMAC:  "); print_hex(resp + RPMB_MAC_OFF, RPMB_MAC_SIZE);
    printf("Addr: %u\n", get_be16(resp + RPMB_ADDR_OFF));

    uint16_t dev_state = resp[RPMB_DATA_OFF] | ((uint16_t)resp[RPMB_DATA_OFF + 1] << 8);
    printf("\ndevice_state (LE uint16 at data[0:2]): 0x%04x (%s)\n",
           dev_state, dev_state == 1 ? "LOCKED" : dev_state == 0 ? "UNLOCKED" : "UNKNOWN");

    close(fd);
    return 0;
}

static int cmd_dump(const char *dev, int count) {
    int fd, i;
    uint8_t resp[512];

    fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open"); return 1; }

    for (i = 0; i < count; i++) {
        printf("=== Block %d ===\n", i);
        if (rpmb_read_block(fd, (uint16_t)i, resp)) {
            fprintf(stderr, "Failed to read block %d\n", i);
            close(fd);
            return 1;
        }
        print_hex(resp + RPMB_DATA_OFF, RPMB_DATA_SIZE);
        printf("\n");
    }

    close(fd);
    return 0;
}

static int cmd_verify(const char *dev) {
    int fd;
    uint8_t resp[512], computed_mac[32];

    fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open"); return 1; }

    if (rpmb_read_block(fd, 0, resp)) { close(fd); return 1; }
    close(fd);

    printf("=== Full RPMB response frame (512 bytes) ===\n");
    print_hex(resp, 512);

    printf("\n=== Parsed fields ===\n");
    printf("Stuff (0-195):   all zero=%s\n",
           memcmp(resp, (uint8_t[196]){0}, 196) == 0 ? "YES" : "NO");
    printf("MAC   (196-227): ");
    print_hex(resp + RPMB_MAC_OFF, 32);
    printf("Data  (228-483): first 16: ");
    print_hex(resp + RPMB_DATA_OFF, 16);
    printf("Nonce (484-499): ");
    print_hex(resp + RPMB_NONCE_OFF, 16);
    printf("WCounter(500-503): 0x%08x (%u)\n",
           get_be32(resp + RPMB_WCOUNTER_OFF), get_be32(resp + RPMB_WCOUNTER_OFF));
    printf("Addr  (504-505): 0x%04x\n", get_be16(resp + RPMB_ADDR_OFF));
    printf("BlkCnt(506-507): 0x%04x\n", get_be16(resp + RPMB_BLKCNT_OFF));
    printf("Result(508-509): 0x%04x\n", get_be16(resp + RPMB_RESULT_OFF));
    printf("ReqResp(510-511): 0x%04x\n", get_be16(resp + RPMB_REQRESP_OFF));

    printf("\n=== HMAC verification ===\n");
    printf("HMAC input range: bytes %d-%d (%d bytes)\n",
           RPMB_DATA_OFF, RPMB_FRAME_SIZE - 1, RPMB_FRAME_SIZE - RPMB_DATA_OFF);

    printf("Response MAC:  ");
    print_hex(resp + RPMB_MAC_OFF, 32);

    hmac_sha256(rpmb_key, 32,
                resp + RPMB_DATA_OFF,
                RPMB_FRAME_SIZE - RPMB_DATA_OFF,
                computed_mac);

    printf("Computed MAC:  ");
    print_hex(computed_mac, 32);

    if (memcmp(resp + RPMB_MAC_OFF, computed_mac, 32) == 0) {
        printf("\n*** HMAC VERIFIED — key is correct! ***\n");
        return 0;
    } else {
        printf("\n*** HMAC MISMATCH — key derivation is WRONG ***\n");
        return 1;
    }
}

static int cmd_write_device_state(const char *dev, uint16_t new_state) {
    int fd;
    uint8_t resp[512], data[256];
    uint16_t old_state;

    if (new_state != 0 && new_state != 1) {
        fprintf(stderr, "device_state must be 0 (UNLOCKED) or 1 (LOCKED)\n");
        return 1;
    }

    fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open"); return 1; }

    /* Step 1: read current block 0 */
    printf("Reading current RPMB block 0...\n");
    if (rpmb_read_block(fd, 0, resp)) { close(fd); return 1; }

    memcpy(data, resp + RPMB_DATA_OFF, 256);
    old_state = data[0] | ((uint16_t)data[1] << 8);
    printf("Current device_state: 0x%04x (%s)\n", old_state,
           old_state == 1 ? "LOCKED" : old_state == 0 ? "UNLOCKED" : "UNKNOWN");

    if (old_state == new_state) {
        printf("Already at desired state, nothing to do.\n");
        close(fd);
        return 0;
    }

    /* Step 2: modify only bytes 0-1 (device_state LE) and 2-3 (clear) */
    data[0] = (uint8_t)(new_state & 0xff);
    data[1] = (uint8_t)(new_state >> 8);
    data[2] = 0;
    data[3] = 0;
    /* bytes 4-255: preserved from current read */

    printf("Writing device_state: 0x%04x (%s)...\n", new_state,
           new_state == 0 ? "UNLOCKED" : "LOCKED");

    /* Step 3: authenticated write */
    if (rpmb_write_block(fd, 0, data)) { close(fd); return 1; }

    /* Step 4: re-read and verify */
    printf("Re-reading to verify...\n");
    if (rpmb_read_block(fd, 0, resp)) { close(fd); return 1; }

    uint16_t verify_state = resp[RPMB_DATA_OFF] | ((uint16_t)resp[RPMB_DATA_OFF + 1] << 8);
    if (verify_state == new_state) {
        printf("VERIFIED: device_state = 0x%04x (%s)\n", verify_state,
               verify_state == 0 ? "UNLOCKED" : "LOCKED");
    } else {
        fprintf(stderr, "VERIFICATION FAILED: read back 0x%04x, expected 0x%04x\n",
                verify_state, new_state);
        close(fd);
        return 1;
    }

    close(fd);
    return 0;
}

/* ========== Main ========== */

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s counter <dev>              Read write counter\n"
        "  %s read <dev> <block>          Read RPMB block\n"
        "  %s dump <dev> <count>          Dump blocks 0..count-1\n"
        "  %s verify <dev>                Verify HMAC key on block 0\n"
        "  %s write <dev> <block> <value> Write device_state (0=UNLOCKED, 1=LOCKED)\n",
        prog, prog, prog, prog, prog);
}

int main(int argc, char *argv[]) {
    derive_rpmb_key();

    printf("RPMB key (derived): ");
    print_hex(rpmb_key, 32);
    printf("\n");
    fflush(stdout);

    if (argc < 3) { usage(argv[0]); return 1; }

    if (strcmp(argv[1], "counter") == 0) {
        return cmd_counter(argv[2]);
    } else if (strcmp(argv[1], "read") == 0) {
        if (argc < 4) { usage(argv[0]); return 1; }
        return cmd_read(argv[2], (uint16_t)atoi(argv[3]));
    } else if (strcmp(argv[1], "dump") == 0) {
        if (argc < 4) { usage(argv[0]); return 1; }
        return cmd_dump(argv[2], atoi(argv[3]));
    } else if (strcmp(argv[1], "verify") == 0) {
        return cmd_verify(argv[2]);
    } else if (strcmp(argv[1], "write") == 0) {
        if (argc < 5) { usage(argv[0]); return 1; }
        uint16_t val = (uint16_t)strtol(argv[4], NULL, 0);
        return cmd_write_device_state(argv[2], val);
    } else {
        usage(argv[0]);
        return 1;
    }
}
