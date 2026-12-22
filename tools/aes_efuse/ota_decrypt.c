/*
 * ota_decrypt.c — Kernel module to decrypt OTA firmware with EFUSE key
 *
 * Uses MI_CIPHER exported API (from mik.ko) with CORRECT struct layouts.
 * Reads first 4096 bytes of encrypted firmware, decrypts with EFUSE key
 * via AES-128-ECB, dumps first 64 bytes to dmesg to identify file format.
 *
 * FIXES vs efuse_cipher.c:
 *   1. ConfigEngine struct: eKeySrc at offset 8 (not 60!)
 *   2. Decrypt params: {u32Size, pSrcVA, pDstVA} = 3x u32 (not PA!)
 *   3. Uses MI_CIPHER_Decrypt (not Encrypt)
 *   4. Passes kernel VA, not PA — MI_OS_Va2Pa() runs internally
 *
 * Build:
 *   arm-linux-gnueabihf-gcc -nostdlib -ffreestanding -fno-stack-protector \
 *     -march=armv7-a -marm -mfloat-abi=soft -fno-PIC -fno-PIE \
 *     -mno-pic-data-is-text-relative -DMODULE -D__KERNEL__ \
 *     -c -o ota_decrypt.ko ota_decrypt.c
 */

typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;

__asm__(".section .plt, \"ax\"\n\t.byte 0\n\t.previous\n");
__asm__(".section .init.plt, \"ax\"\n\t.byte 0\n\t.previous\n");

static const char __attribute__((section(".modinfo"), used))
    ml[] = "license=GPL";
static const char __attribute__((section(".modinfo"), used))
    mv[] = "vermagic=4.19.116+ SMP preempt mod_unload modversions ARMv7 ";

struct modversion_info { unsigned long crc; char name[60]; };
static const struct modversion_info __attribute__((section("__versions"), used))
vv[] = {
    { 0x0577f672, "module_layout"          },
    { 0x6093ba62, "MI_CIPHER_Init"         },
    { 0x95ed2b3b, "MI_CIPHER_Open"         },
    { 0x4ede66d7, "MI_CIPHER_ConfigEngine" },
    { 0xae3cb6ce, "MI_CIPHER_Decrypt"      },
    { 0x00f5989d, "MI_CIPHER_Close"        },
    { 0x66d8331a, "MI_CIPHER_DeInit"       },
};

int init_module(void);
void cleanup_module(void);
struct __ms {
    char p0[12]; char name[56]; char p1[152];
    void (*init)(void); char p2[284];
    void (*ext)(void); char p3[64];
};
static struct __ms __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
__this_module = {
    .name = "ota_decrypt",
    .init = (void(*)(void))init_module,
    .ext  = (void(*)(void))cleanup_module
};

/* Fixed kernel addresses (no KASLR) */
#define PR   ((int(*)(const char*, ...))0xc019b5d8)
#define KLN  ((void*(*)(const char*))0xc01dce84)

/*
 * MI_CIPHER imports — CORRECT signatures from decompilation:
 *   MI_CIPHER_Init(char *param) — param points to 1 byte: 0=no-MMA, 1=MMA
 *   MI_CIPHER_Open(int *params, u32 *handle) — params={name_ptr, deviceId, keySize}
 *   MI_CIPHER_ConfigEngine(u32 handle, int *config) — config=19xu32 struct
 *   MI_CIPHER_Decrypt(u32 handle, int *params) — params={size, srcVA, dstVA}
 *   MI_CIPHER_Close(u32 handle)
 *   MI_CIPHER_DeInit(void)
 */
extern void MI_CIPHER_Init(void *param);
extern int  MI_CIPHER_Open(void *params, u32 *handle);
extern void MI_CIPHER_ConfigEngine(u32 handle, void *config);
extern void MI_CIPHER_Decrypt(u32 handle, void *params);
extern void MI_CIPHER_Close(u32 handle);
extern void MI_CIPHER_DeInit(void);

static void my_memset(void *d, u8 v, u32 n) { u8 *p = d; while (n--) *p++ = v; }
static void my_memcpy(void *d, const void *s, u32 n) { u8 *pd = d; const u8 *ps = s; while (n--) *pd++ = *ps++; }

static u32 saved_handle;
static int need_cleanup;

/* First 64 bytes of OTA firmware V8-T221T05-LF1V361-370.zip (encrypted) */
static const u8 ota_encrypted_head[] = {
    0x2c,0x53,0x93,0xe2,0x33,0xc3,0x9a,0x9f,0x64,0x04,0xe6,0xd7,0x8f,0xf4,0xf1,0x04,
    0x73,0x27,0x25,0xdb,0xac,0x8e,0x1c,0x0a,0xa9,0x20,0x33,0x49,0x9e,0x9e,0x6b,0xe8,
    0x25,0x9a,0x7f,0xba,0xf2,0xab,0x2a,0xbe,0x21,0xe1,0x4b,0xf1,0xab,0x68,0xc3,0x0c,
    0x60,0x9f,0x8e,0x64,0x14,0xb1,0xab,0xdb,0x87,0x9f,0xe3,0xf1,0xc5,0x0e,0xb3,0x82,
};

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    void *(*kln)(const char *) = KLN;
    int ret;

    pr("OTA_DECRYPT: === MODULE LOADED ===\n");

    /* ---- Step 1: Allocate buffer and load encrypted data ---- */
    pr("OTA_DECRYPT: [1/5] Allocating buffer...\n");

    unsigned long (*gfp_fn)(unsigned int, unsigned int) =
        (unsigned long(*)(unsigned int, unsigned int))0xc0287db0;
    void (*free_fn)(unsigned long, unsigned int) =
        (void(*)(unsigned long, unsigned int))0xc0287e18;
    void (*flush_fn)(unsigned long, unsigned long) =
        (void(*)(unsigned long, unsigned long))0xc011f0fc;
    void (*chip_flush)(void) = kln("Chip_Flush_Memory");

    /* Allocate 1 page (4096 bytes) for decrypt buffer */
    unsigned long buf_va = gfp_fn(0xCC0 /* GFP_KERNEL */, 0);
    if (!buf_va) {
        pr("OTA_DECRYPT: ERROR — alloc failed\n");
        return -1;
    }
    pr("OTA_DECRYPT:   buf_va=0x%lx\n", buf_va);

    /* Copy first 64 encrypted bytes into buffer (padded to 4096 for alignment) */
    my_memset((void *)buf_va, 0, 4096);
    my_memcpy((void *)buf_va, ota_encrypted_head, 64);

    /* Fill rest of page with known pattern to detect DMA overwrites */
    my_memset((void *)(buf_va + 64), 0xAA, 4096 - 64);

    /* Flush caches before DMA */
    flush_fn(buf_va, buf_va + 4096);
    if (chip_flush) chip_flush();

    pr("OTA_DECRYPT:   loaded 64 encrypted bytes, pattern-filled rest\n");
    pr("OTA_DECRYPT:   enc: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       ota_encrypted_head[0],  ota_encrypted_head[1],  ota_encrypted_head[2],  ota_encrypted_head[3],
       ota_encrypted_head[4],  ota_encrypted_head[5],  ota_encrypted_head[6],  ota_encrypted_head[7],
       ota_encrypted_head[8],  ota_encrypted_head[9],  ota_encrypted_head[10], ota_encrypted_head[11],
       ota_encrypted_head[12], ota_encrypted_head[13], ota_encrypted_head[14], ota_encrypted_head[15]);

    /* ---- Step 2: MI_CIPHER Init ---- */
    pr("OTA_DECRYPT: [2/5] MI_CIPHER Init...\n");

    /* Init expects a pointer to 1 byte. 0 = non-MMA mode (simpler) */
    u8 init_param = 0;
    MI_CIPHER_Init(&init_param);
    pr("OTA_DECRYPT:   Init done (may skip if already initialized)\n");

    /* ---- Step 3: MI_CIPHER Open ---- */
    pr("OTA_DECRYPT: [3/5] MI_CIPHER Open...\n");

    /*
     * Open params: {name_ptr, deviceId, keySize}
     *   name_ptr = 0 (NULL = no name)
     *   deviceId = 0 (required)
     *   keySize  = 0 (defaults to 16 internally)
     */
    u32 open_params[3] = {0, 0, 0};
    u32 handle = 0;
    ret = MI_CIPHER_Open(open_params, &handle);
    pr("OTA_DECRYPT:   Open() = %d, handle=0x%08x\n", ret, handle);

    if (ret != 0 || (handle & 0xFF000000) != 0x25000000) {
        pr("OTA_DECRYPT: ERROR — Open failed (ret=%d handle=0x%x)\n", ret, handle);
        free_fn(buf_va, 0);
        return -1;
    }
    saved_handle = handle;
    need_cleanup = 1;

    /* ---- Step 4: ConfigEngine — AES-128-ECB with EFUSE key ---- */
    pr("OTA_DECRYPT: [4/5] ConfigEngine: AES-128-ECB EFUSE (eKeySrc=1)...\n");

    /*
     * Config struct (19 x u32 = 76 bytes):
     *   [0]  eType    = 0 (AES)
     *   [1]  eMode    = 0 (ECB)
     *   [2]  eKeySrc  = 1 (Key Ladder = EFUSE!)  <-- THE CRITICAL FIELD
     *   [3]  keyLen   = 16
     *   [4-7]  key[16]  = zeros (ignored for EFUSE)
     *   [8-11] IV[16]   = zeros (not needed for ECB)
     *   [12-18] subsample = zeros
     */
    u32 config[19];
    my_memset(config, 0, sizeof(config));
    config[0] = 0;    /* eType = AES */
    config[1] = 0;    /* eMode = ECB */
    config[2] = 1;    /* eKeySrc = KL (Key Ladder = EFUSE) */
    config[3] = 16;   /* u32KeyLen = 16 (AES-128) */

    MI_CIPHER_ConfigEngine(handle, config);
    pr("OTA_DECRYPT:   ConfigEngine done\n");

    /* Verify slot state: print config summary */
    pr("OTA_DECRYPT:   config: type=%u mode=%u keySrc=%u keyLen=%u\n",
       config[0], config[1], config[2], config[3]);

    /* ---- Step 5: Decrypt first 64 bytes ---- */
    pr("OTA_DECRYPT: [5/5] Decrypting 64 bytes with EFUSE key...\n");

    /*
     * Decrypt params struct: {u32Size, pSrcVA, pDstVA}
     *   u32Size = 64 (4 AES blocks)
     *   pSrcVA  = buf_va (kernel virtual address)
     *   pDstVA  = 0 (in-place decryption)
     *
     * MI_CIPHER_Decrypt converts VA→PA internally via MI_OS_Va2Pa().
     */
    u32 decrypt_params[3];
    decrypt_params[0] = 64;         /* size */
    decrypt_params[1] = (u32)buf_va; /* src VA */
    decrypt_params[2] = 0;          /* dst VA = 0 → in-place */

    pr("OTA_DECRYPT:   params: size=%u src_va=0x%08x dst_va=0x%08x\n",
       decrypt_params[0], decrypt_params[1], decrypt_params[2]);

    MI_CIPHER_Decrypt(handle, decrypt_params);

    /* Invalidate caches to read DMA result */
    if (chip_flush) chip_flush();
    flush_fn(buf_va, buf_va + 4096);

    /* Dump first 64 decrypted bytes */
    u8 *out = (u8 *)buf_va;

    pr("OTA_DECRYPT: === DECRYPTED RESULT ===\n");
    pr("OTA_DECRYPT: bytes 00-15: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[0],out[1],out[2],out[3],out[4],out[5],out[6],out[7],
       out[8],out[9],out[10],out[11],out[12],out[13],out[14],out[15]);
    pr("OTA_DECRYPT: bytes 16-31: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[16],out[17],out[18],out[19],out[20],out[21],out[22],out[23],
       out[24],out[25],out[26],out[27],out[28],out[29],out[30],out[31]);
    pr("OTA_DECRYPT: bytes 32-47: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[32],out[33],out[34],out[35],out[36],out[37],out[38],out[39],
       out[40],out[41],out[42],out[43],out[44],out[45],out[46],out[47]);
    pr("OTA_DECRYPT: bytes 48-63: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[48],out[49],out[50],out[51],out[52],out[53],out[54],out[55],
       out[56],out[57],out[58],out[59],out[60],out[61],out[62],out[63]);

    /* Check for known magic bytes */
    if (out[0] == 0x50 && out[1] == 0x4B) {
        pr("OTA_DECRYPT: *** MAGIC: ZIP (PK) ***\n");
    } else if (out[0] == 0x1F && out[1] == 0x8B) {
        pr("OTA_DECRYPT: *** MAGIC: GZIP ***\n");
    } else if (out[0] == 0x89 && out[1] == 0x50 && out[2] == 0x4E && out[3] == 0x47) {
        pr("OTA_DECRYPT: *** MAGIC: PNG ***\n");
    } else if (out[0] == 0x7F && out[1] == 0x45 && out[2] == 0x4C && out[3] == 0x46) {
        pr("OTA_DECRYPT: *** MAGIC: ELF ***\n");
    } else if (out[0] == 0xFD && out[1] == 0x37 && out[2] == 0x7A && out[3] == 0x58) {
        pr("OTA_DECRYPT: *** MAGIC: XZ ***\n");
    } else if (out[0] == 0x42 && out[1] == 0x5A && out[2] == 0x68) {
        pr("OTA_DECRYPT: *** MAGIC: BZIP2 ***\n");
    } else if (out[0] == 0x28 && out[1] == 0xB5 && out[2] == 0x2F && out[3] == 0xFD) {
        pr("OTA_DECRYPT: *** MAGIC: ZSTD ***\n");
    } else if (out[0] == 0x4D && out[1] == 0x53 && out[2] == 0x74 && out[3] == 0x61) {
        pr("OTA_DECRYPT: *** MAGIC: MStar (MStarUpgrade?) ***\n");
    } else {
        /* Print as ASCII for text headers */
        pr("OTA_DECRYPT: as ASCII: %c%c%c%c%c%c%c%c%c%c%c%c%c%c%c%c\n",
           (out[0] >= 0x20 && out[0] < 0x7F) ? out[0] : '.',
           (out[1] >= 0x20 && out[1] < 0x7F) ? out[1] : '.',
           (out[2] >= 0x20 && out[2] < 0x7F) ? out[2] : '.',
           (out[3] >= 0x20 && out[3] < 0x7F) ? out[3] : '.',
           (out[4] >= 0x20 && out[4] < 0x7F) ? out[4] : '.',
           (out[5] >= 0x20 && out[5] < 0x7F) ? out[5] : '.',
           (out[6] >= 0x20 && out[6] < 0x7F) ? out[6] : '.',
           (out[7] >= 0x20 && out[7] < 0x7F) ? out[7] : '.',
           (out[8] >= 0x20 && out[8] < 0x7F) ? out[8] : '.',
           (out[9] >= 0x20 && out[9] < 0x7F) ? out[9] : '.',
           (out[10] >= 0x20 && out[10] < 0x7F) ? out[10] : '.',
           (out[11] >= 0x20 && out[11] < 0x7F) ? out[11] : '.',
           (out[12] >= 0x20 && out[12] < 0x7F) ? out[12] : '.',
           (out[13] >= 0x20 && out[13] < 0x7F) ? out[13] : '.',
           (out[14] >= 0x20 && out[14] < 0x7F) ? out[14] : '.',
           (out[15] >= 0x20 && out[15] < 0x7F) ? out[15] : '.');
        pr("OTA_DECRYPT: *** UNKNOWN FORMAT — check bytes above ***\n");
    }

    /* Also check if buffer was modified at all */
    int changed = 0;
    for (int i = 0; i < 64; i++) {
        if (out[i] != ota_encrypted_head[i]) { changed = 1; break; }
    }
    pr("OTA_DECRYPT: buffer %s after decrypt\n",
       changed ? "MODIFIED" : "UNCHANGED (decrypt may have failed silently)");

    /* ---- Cleanup ---- */
    pr("OTA_DECRYPT: Cleaning up...\n");
    MI_CIPHER_Close(handle);
    need_cleanup = 0;
    free_fn(buf_va, 0);

    pr("OTA_DECRYPT: === MODULE DONE ===\n");
    return 0;
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    int (*pr)(const char *, ...) = PR;
    pr("OTA_DECRYPT: module unloaded\n");
    if (need_cleanup) {
        MI_CIPHER_Close(saved_handle);
    }
}
