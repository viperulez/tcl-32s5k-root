/*
 * ota_decrypt_v2.c — Decrypt OTA firmware with EFUSE key via MDrv_AESDMA
 *
 * BYPASSES MI_CIPHER entirely — calls MDrv_AESDMA exported functions directly.
 * This avoids MI_OS_Va2Pa which only works for MI/MMA-allocated memory.
 *
 * Address conversion: kernel VA → CPU PA → MIU bus address
 *   cpu_pa = va - PAGE_OFFSET + PHYS_OFFSET = va - 0xC0000000 + 0x20200000
 *   miu_addr = cpu_pa - ARM_MIU0_BUS_BASE = cpu_pa - 0x20000000
 *   Combined: miu_addr = va - 0xBFE00000
 *
 * Sources verified:
 *   - halAESDMA.c (linux-chenxing/linux-ssc325): HAL register writes
 *   - drvAESDMA.h (linux-chenxing/uboot_msc313e): enums
 *   - crypto_aes.c (kogan-tv-gpl): call sequence
 *   - mik_cipher_decompiled.c: SelEng value table, 8-param SetFileInOut
 *   - linux-chenxing.org/ip/crypto.html: register docs
 *   - /proc/iomem: PHYS_OFFSET = 0x20200000
 *
 * Build:
 *   arm-linux-gnueabihf-gcc -nostdlib -ffreestanding -fno-stack-protector \
 *     -march=armv7-a -marm -mfloat-abi=soft -fno-PIC -fno-PIE \
 *     -mno-pic-data-is-text-relative -DMODULE -D__KERNEL__ \
 *     -c -o ota_decrypt_v2.ko ota_decrypt_v2.c
 */

typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
typedef unsigned short u16;

__asm__(".section .plt, \"ax\"\n\t.byte 0\n\t.previous\n");
__asm__(".section .init.plt, \"ax\"\n\t.byte 0\n\t.previous\n");

static const char __attribute__((section(".modinfo"), used))
    ml[] = "license=GPL";
static const char __attribute__((section(".modinfo"), used))
    mv[] = "vermagic=4.19.116+ SMP preempt mod_unload modversions ARMv7 ";

struct modversion_info { unsigned long crc; char name[60]; };

/*
 * CRC values from: arm-linux-gnueabihf-nm utpa2k.ko | grep __crc_MDrv_AESDMA
 * Extracted from TV's /vendor/lib/modules/utpa2k.ko
 */
static const struct modversion_info __attribute__((section("__versions"), used))
vv[] = {
    { 0x0577f672, "module_layout"              },
    { 0xfc688a26, "MDrv_AESDMA_Reset"          },
    { 0x875a56d7, "MDrv_AESDMA_SelEng"         },
    { 0xeb4c820c, "MDrv_AESDMA_SetKey_Ex"      },
    { 0xd63b2019, "MDrv_AESDMA_SetFileInOut"   },
    { 0x32069ebd, "MDrv_AESDMA_Start"          },
    { 0xc539317e, "MDrv_AESDMA_IsFinished"     },
};

extern int  MDrv_AESDMA_Reset(void);
extern int  MDrv_AESDMA_SelEng(u32 mode, u32 is_decrypt);
extern int  MDrv_AESDMA_SetKey_Ex(void *key, u32 key_len);
extern int  MDrv_AESDMA_SetFileInOut(u32 src_lo, u32 src_hi,
                                      u32 size, u32 end_lo,
                                      u32 dst_lo, u32 dst_hi,
                                      u32 dend_lo, u32 dend_hi);
extern int  MDrv_AESDMA_Start(u32 enable);
extern int  MDrv_AESDMA_IsFinished(void);

int init_module(void);
void cleanup_module(void);
struct __ms {
    char p0[12]; char name[56]; char p1[152];
    void (*init)(void); char p2[284];
    void (*ext)(void); char p3[64];
};
static struct __ms __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
__this_module = {
    .name = "ota_decrypt_v2",
    .init = (void(*)(void))init_module,
    .ext  = (void(*)(void))cleanup_module
};

/* Kernel fixed addresses (no KASLR on this TV) */
#define PR   ((int(*)(const char*, ...))0xc019b5d8)
#define KLN  ((void*(*)(const char*))0xc01dce84)

/* ARM32 address conversion constants (from /proc/iomem) */
#define PAGE_OFFSET     0xC0000000U
#define PHYS_OFFSET     0x20200000U
#define MIU0_BUS_BASE   0x20000000U

/* Convert kernel VA to MIU bus address */
static inline u32 va_to_miu(u32 va)
{
    /* cpu_pa = va - PAGE_OFFSET + PHYS_OFFSET */
    /* miu = cpu_pa - MIU0_BUS_BASE */
    return va - PAGE_OFFSET + PHYS_OFFSET - MIU0_BUS_BASE;
}

/* Convert kernel VA to CPU physical address */
static inline u32 va_to_pa(u32 va)
{
    return va - PAGE_OFFSET + PHYS_OFFSET;
}

static void my_memset(void *d, u8 v, u32 n) { u8 *p = d; while (n--) *p++ = v; }
static void my_memcpy(void *d, const void *s, u32 n) { u8 *pd = d; const u8 *ps = s; while (n--) *pd++ = *ps++; }

/* First 64 bytes of OTA firmware V8-T221T05-LF1V361-370.zip (encrypted) */
static const u8 ota_encrypted_head[] = {
    0x2c,0x53,0x93,0xe2,0x33,0xc3,0x9a,0x9f,0x64,0x04,0xe6,0xd7,0x8f,0xf4,0xf1,0x04,
    0x73,0x27,0x25,0xdb,0xac,0x8e,0x1c,0x0a,0xa9,0x20,0x33,0x49,0x9e,0x9e,0x6b,0xe8,
    0x25,0x9a,0x7f,0xba,0xf2,0xab,0x2a,0xbe,0x21,0xe1,0x4b,0xf1,0xab,0x68,0xc3,0x0c,
    0x60,0x9f,0x8e,0x64,0x14,0xb1,0xab,0xdb,0x87,0x9f,0xe3,0xf1,0xc5,0x0e,0xb3,0x82,
};

/*
 * SelEng values from decompiled MI_CIPHER_ConfigEngine:
 *   AES(type=0) + ECB(mode=0) → SelEng = 0
 *   AES(type=0) + CBC(mode=0x100) → SelEng = 2
 *   AES(type=0) + CTR(mode=0x101) → SelEng = 9
 */
#define SELENG_AES_ECB  0

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    int ret;

    pr("OTA_V2: === MODULE LOADED ===\n");

    /* ---- Step 1: Allocate buffer ---- */
    pr("OTA_V2: [1/7] Allocating buffer...\n");

    unsigned long (*gfp_fn)(unsigned int, unsigned int) =
        (unsigned long(*)(unsigned int, unsigned int))0xc0287db0;
    void (*free_fn)(unsigned long, unsigned int) =
        (void(*)(unsigned long, unsigned int))0xc0287e18;

    /* Cache maintenance */
    void (*flush_dcache)(unsigned long, unsigned long) =
        (void(*)(unsigned long, unsigned long))0xc011f0fc;
    void (*inv_dcache)(unsigned long, unsigned long) =
        (void(*)(unsigned long, unsigned long))0xc011f0fc;
    void (*chip_flush)(void) = KLN("Chip_Flush_Memory");

    unsigned long buf_va = gfp_fn(0xCC0 /* GFP_KERNEL */, 0);
    if (!buf_va) {
        pr("OTA_V2: ERROR — alloc failed\n");
        return -1;
    }

    u32 cpu_pa = va_to_pa(buf_va);
    u32 miu_addr = va_to_miu(buf_va);

    pr("OTA_V2:   buf_va=0x%08lx cpu_pa=0x%08x miu=0x%08x\n",
       buf_va, cpu_pa, miu_addr);

    /* Sanity checks on computed addresses */
    if (cpu_pa < 0x20200000U || cpu_pa > 0x60000000U) {
        pr("OTA_V2: ERROR — cpu_pa 0x%08x out of DRAM range!\n", cpu_pa);
        free_fn(buf_va, 0);
        return -1;
    }
    if (miu_addr > 0x40000000U) {
        pr("OTA_V2: ERROR — miu_addr 0x%08x out of MIU range!\n", miu_addr);
        free_fn(buf_va, 0);
        return -1;
    }
    pr("OTA_V2:   address sanity OK\n");

    /* Fill buffer */
    my_memset((void *)buf_va, 0, 4096);
    my_memcpy((void *)buf_va, ota_encrypted_head, 64);
    my_memset((void *)(buf_va + 64), 0xAA, 4096 - 64);

    pr("OTA_V2:   enc[0:15]: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       ota_encrypted_head[0],  ota_encrypted_head[1],  ota_encrypted_head[2],  ota_encrypted_head[3],
       ota_encrypted_head[4],  ota_encrypted_head[5],  ota_encrypted_head[6],  ota_encrypted_head[7],
       ota_encrypted_head[8],  ota_encrypted_head[9],  ota_encrypted_head[10], ota_encrypted_head[11],
       ota_encrypted_head[12], ota_encrypted_head[13], ota_encrypted_head[14], ota_encrypted_head[15]);

    /* ---- Step 2: Flush caches before DMA ---- */
    pr("OTA_V2: [2/7] Flushing caches...\n");
    flush_dcache(buf_va, buf_va + 4096);
    if (chip_flush) chip_flush();
    pr("OTA_V2:   caches flushed\n");

    /* ---- Step 3: AESDMA Reset ---- */
    pr("OTA_V2: [3/7] MDrv_AESDMA_Reset...\n");
    ret = MDrv_AESDMA_Reset();
    pr("OTA_V2:   Reset() = %d\n", ret);
    if (ret != 0) {
        pr("OTA_V2: ERROR — Reset failed (%d)\n", ret);
        free_fn(buf_va, 0);
        return -1;
    }

    /* ---- Step 4: Select engine: AES-ECB decrypt ---- */
    pr("OTA_V2: [4/7] MDrv_AESDMA_SelEng(%d, 1=decrypt)...\n", SELENG_AES_ECB);
    ret = MDrv_AESDMA_SelEng(SELENG_AES_ECB, 1);
    pr("OTA_V2:   SelEng() = %d\n", ret);
    if (ret != 0) {
        pr("OTA_V2: ERROR — SelEng failed (%d)\n", ret);
        free_fn(buf_va, 0);
        return -1;
    }

    /* ---- Step 5: Set EFUSE key ---- */
    pr("OTA_V2: [5/7] MDrv_AESDMA_SetKey_Ex(NULL, 0) → EFUSE key...\n");
    ret = MDrv_AESDMA_SetKey_Ex((void *)0, 0);
    pr("OTA_V2:   SetKey_Ex() = %d\n", ret);
    if (ret != 0) {
        pr("OTA_V2: ERROR — SetKey_Ex failed (%d)\n", ret);
        free_fn(buf_va, 0);
        return -1;
    }

    /* ---- Step 6: Set DMA addresses (in-place, MIU addresses) ---- */
    /*
     * From decompiled _MI_CIPHER_ProcessReal, 8-param call:
     *   SetFileInOut(srcPA_lo, srcPA_hi, size, end_lo,
     *                dstPA_lo, dstPA_hi, dend_lo, dend_hi)
     *
     * For in-place: src = dst
     * end_lo = dst_lo + size - 1 (inclusive)
     * All _hi = 0 (32-bit addresses < 4GB)
     */
    u32 size = 64;
    u32 end_addr = miu_addr + size - 1;

    pr("OTA_V2: [6/7] MDrv_AESDMA_SetFileInOut(0x%08x, 0, %u, 0x%08x, 0x%08x, 0, 0x%08x, 0)...\n",
       miu_addr, size, end_addr, miu_addr, end_addr);

    ret = MDrv_AESDMA_SetFileInOut(miu_addr, 0, size, end_addr,
                                    miu_addr, 0, end_addr, 0);
    pr("OTA_V2:   SetFileInOut() = %d\n", ret);
    if (ret != 0) {
        pr("OTA_V2: ERROR — SetFileInOut failed (%d), addresses may be wrong\n", ret);
        pr("OTA_V2:   Will try CPU PA instead of MIU...\n");

        /* Retry with CPU PA instead of MIU address */
        end_addr = cpu_pa + size - 1;
        pr("OTA_V2:   Retry: SetFileInOut(0x%08x, 0, %u, 0x%08x, ...)\n",
           cpu_pa, size, end_addr);
        ret = MDrv_AESDMA_SetFileInOut(cpu_pa, 0, size, end_addr,
                                        cpu_pa, 0, end_addr, 0);
        pr("OTA_V2:   SetFileInOut retry = %d\n", ret);
        if (ret != 0) {
            pr("OTA_V2: ERROR — Both MIU and CPU PA failed. Aborting.\n");
            free_fn(buf_va, 0);
            return -1;
        }
        pr("OTA_V2:   CPU PA accepted!\n");
    }

    /* ---- Step 7: Start DMA and wait ---- */
    pr("OTA_V2: [7/7] Starting AESDMA...\n");

    /* Flush again right before start (as crypto_aes.c does) */
    flush_dcache(buf_va, buf_va + 4096);
    if (chip_flush) chip_flush();

    ret = MDrv_AESDMA_Start(1);
    pr("OTA_V2:   Start() = %d\n", ret);
    if (ret != 0) {
        pr("OTA_V2: ERROR — Start failed (%d)\n", ret);
        free_fn(buf_va, 0);
        return -1;
    }

    /* Poll for completion (timeout ~400ms = 2000 * 200us) */
    int timeout = 2000;
    int finished;
    do {
        /* Inline delay ~200us */
        volatile int delay = 1000;
        while (delay-- > 0) { __asm__ volatile("nop"); }

        finished = MDrv_AESDMA_IsFinished();
        timeout--;
    } while (finished != 0 && timeout > 0);

    pr("OTA_V2:   IsFinished=%d timeout_remaining=%d\n", finished, timeout);

    if (timeout <= 0) {
        pr("OTA_V2: WARNING — DMA timed out! Reading buffer anyway.\n");
    }

    /* Invalidate caches to read DMA result */
    if (chip_flush) chip_flush();
    inv_dcache(buf_va, buf_va + 4096);

    /* ---- Dump decrypted bytes ---- */
    u8 *out = (u8 *)buf_va;

    pr("OTA_V2: === DECRYPTED RESULT ===\n");
    pr("OTA_V2: bytes 00-15: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[0],out[1],out[2],out[3],out[4],out[5],out[6],out[7],
       out[8],out[9],out[10],out[11],out[12],out[13],out[14],out[15]);
    pr("OTA_V2: bytes 16-31: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[16],out[17],out[18],out[19],out[20],out[21],out[22],out[23],
       out[24],out[25],out[26],out[27],out[28],out[29],out[30],out[31]);
    pr("OTA_V2: bytes 32-47: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[32],out[33],out[34],out[35],out[36],out[37],out[38],out[39],
       out[40],out[41],out[42],out[43],out[44],out[45],out[46],out[47]);
    pr("OTA_V2: bytes 48-63: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       out[48],out[49],out[50],out[51],out[52],out[53],out[54],out[55],
       out[56],out[57],out[58],out[59],out[60],out[61],out[62],out[63]);

    /* Check for known magic bytes */
    if (out[0] == 0x50 && out[1] == 0x4B)
        pr("OTA_V2: *** MAGIC: ZIP (PK) ***\n");
    else if (out[0] == 0x1F && out[1] == 0x8B)
        pr("OTA_V2: *** MAGIC: GZIP ***\n");
    else if (out[0] == 0x7F && out[1] == 0x45 && out[2] == 0x4C && out[3] == 0x46)
        pr("OTA_V2: *** MAGIC: ELF ***\n");
    else if (out[0] == 0xFD && out[1] == 0x37 && out[2] == 0x7A && out[3] == 0x58)
        pr("OTA_V2: *** MAGIC: XZ ***\n");
    else if (out[0] == 0x42 && out[1] == 0x5A && out[2] == 0x68)
        pr("OTA_V2: *** MAGIC: BZIP2 ***\n");
    else if (out[0] == 0x28 && out[1] == 0xB5 && out[2] == 0x2F && out[3] == 0xFD)
        pr("OTA_V2: *** MAGIC: ZSTD ***\n");
    else if (out[0] == 0x4D && out[1] == 0x53 && out[2] == 0x74 && out[3] == 0x61)
        pr("OTA_V2: *** MAGIC: MStar (MStarUpgrade?) ***\n");
    else {
        pr("OTA_V2: as ASCII: %c%c%c%c%c%c%c%c%c%c%c%c%c%c%c%c\n",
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
        pr("OTA_V2: *** UNKNOWN FORMAT ***\n");
    }

    /* Check if buffer was modified */
    int changed = 0;
    for (int i = 0; i < 64; i++) {
        if (out[i] != ota_encrypted_head[i]) { changed = 1; break; }
    }
    pr("OTA_V2: buffer %s after decrypt\n",
       changed ? "MODIFIED ✓" : "UNCHANGED (decrypt may have failed)");

    /* ---- Cleanup ---- */
    pr("OTA_V2: Freeing buffer...\n");
    free_fn(buf_va, 0);

    pr("OTA_V2: === MODULE DONE ===\n");
    return 0;
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    int (*pr)(const char *, ...) = PR;
    pr("OTA_V2: module unloaded\n");
}
