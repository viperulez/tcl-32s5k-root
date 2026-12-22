/*
 * efuse_cipher.c — Kernel module to derive RPMB HMAC key
 *
 * Uses MI_CIPHER exported API (from mik.ko) with __get_free_pages buffers.
 * Operation: AES-128-ECB(EFUSE_KEY, "MStarHmacKey\0\0\0\0")
 * Result: 16-byte RPMB HMAC key, logged via printk.
 *
 * Build:
 *   arm-linux-gnueabihf-gcc -nostdlib -ffreestanding -fno-stack-protector \
 *     -march=armv7-a -marm -mfloat-abi=soft -fno-PIC -fno-PIE \
 *     -mno-pic-data-is-text-relative -DMODULE -D__KERNEL__ \
 *     -c -o efuse_cipher.ko efuse_cipher.c
 */

typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
typedef int s32;
#define NULL ((void *)0)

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
    { 0x07f74039, "MI_CIPHER_Encrypt"      },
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
    .name = "efuse_cipher",
    .init = (void(*)(void))init_module,
    .ext  = (void(*)(void))cleanup_module
};

/* Fixed kernel addresses (no KASLR) */
#define PR   ((int(*)(const char*, ...))0xc019b5d8)
#define KLN  ((void*(*)(const char*))0xc01dce84)

/* MI_CIPHER imports (resolved via __versions CRC) */
extern int MI_CIPHER_Init(void);
extern int MI_CIPHER_Open(const void *params, u32 *handle);
extern int MI_CIPHER_ConfigEngine(u32 handle, const void *config);
extern int MI_CIPHER_Encrypt(u32 handle, const void *data, void *key2, u32 key2_len);
extern int MI_CIPHER_Close(u32 handle);
extern int MI_CIPHER_DeInit(void);

/* Config struct (76 bytes, validated from userspace) */
struct cipher_config {
    u32 eAlgFamily;         /* 0=AES */
    u32 eMode;              /* 0=ECB */
    u32 reserved08;
    u32 u32KeySize;         /* 16=AES-128 */
    u8  key[16];
    u8  iv[16];
    u32 u32CtrLo;
    u32 u32CtrHi;
    u32 u32Extra;
    u32 eKeySrc;            /* 0=MEM, 1=KL (EFUSE) */
    u32 u32KLParam0;
    u32 u32KLParam1;
    u32 u32KLParam2;
};

/* Encrypt data struct (28 bytes, from disassembly) */
struct encrypt_data {
    u32 data_size;          /* 0x00 */
    u32 pad;                /* 0x04 */
    u64 src_pa;             /* 0x08 */
    u64 dst_pa;             /* 0x10 */
    u32 unused;             /* 0x18 */
};

static void my_memset(void *d, u8 v, u32 n) { u8 *p = d; while (n--) *p++ = v; }
static void my_memcpy(void *d, const void *s, u32 n) { u8 *pd = d; const u8 *ps = s; while (n--) *pd++ = *ps++; }

static u32 saved_handle;
static int need_cleanup;

static void try_encrypt(int (*pr)(const char *, ...), u32 handle,
                        u64 src_pa, u64 dst_pa, const char *label,
                        unsigned long dst_va,
                        void (*flush)(unsigned long, unsigned long),
                        void (*chip_flush)(void))
{
    struct encrypt_data enc;
    my_memset(&enc, 0, sizeof(enc));
    enc.data_size = 16;
    enc.src_pa = src_pa;
    enc.dst_pa = dst_pa;

    pr("EFUSE_CIPHER:   [%s] size=%u src=0x%llx dst=0x%llx\n",
       label, enc.data_size,
       (unsigned long long)enc.src_pa, (unsigned long long)enc.dst_pa);

    int ret = MI_CIPHER_Encrypt(handle, &enc, NULL, 0);
    pr("EFUSE_CIPHER:   [%s] MI_CIPHER_Encrypt = %d\n", label, ret);

    /* Invalidate cache to read DMA result */
    if (chip_flush) chip_flush();
    flush(dst_va, dst_va + 4096);

    u8 *out = (u8 *)dst_va;
    int changed = 0;
    for (int i = 0; i < 16; i++) if (out[i] != 0xCC) changed = 1;

    pr("EFUSE_CIPHER:   [%s] result: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x\n",
       label,
       out[0],out[1],out[2],out[3],out[4],out[5],out[6],out[7],
       out[8],out[9],out[10],out[11],out[12],out[13],out[14],out[15]);
    pr("EFUSE_CIPHER:   [%s] DMA %s buffer (ret=%d)\n",
       label, changed ? "MODIFIED" : "did NOT modify", ret);

    if (ret == 0 && changed) {
        pr("EFUSE_CIPHER: *** SUCCESS [%s] ***\n", label);
        pr("EFUSE_CIPHER: *** RPMB HMAC KEY = %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x ***\n",
           out[0],out[1],out[2],out[3],out[4],out[5],out[6],out[7],
           out[8],out[9],out[10],out[11],out[12],out[13],out[14],out[15]);
    }
}

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    void *(*kln)(const char *) = KLN;
    int ret;

    pr("EFUSE_CIPHER: === MODULE LOADED ===\n");

    /* ---- Step 1: Resolve kernel helpers ---- */
    pr("EFUSE_CIPHER: [1/5] Resolving kernel helpers...\n");
    unsigned long (*gfp_fn)(unsigned int, unsigned int) =
        (unsigned long(*)(unsigned int, unsigned int))0xc0287db0;
    void (*free_fn)(unsigned long, unsigned int) =
        (void(*)(unsigned long, unsigned int))0xc0287e18;
    void (*flush_fn)(unsigned long, unsigned long) =
        (void(*)(unsigned long, unsigned long))0xc011f0fc;
    void (*chip_flush)(void) = kln("Chip_Flush_Memory");

    pr("EFUSE_CIPHER:   gfp=%px free=%px flush=%px chip_flush=%px\n",
       gfp_fn, free_fn, flush_fn, chip_flush);

    /* ---- Step 2: Allocate buffers ---- */
    pr("EFUSE_CIPHER: [2/5] Allocating buffers via __get_free_pages...\n");
    unsigned long src_va = gfp_fn(0xCC0 /* GFP_KERNEL */, 0);
    unsigned long dst_va = gfp_fn(0xCC0 /* GFP_KERNEL */, 0);

    if (!src_va || !dst_va) {
        pr("EFUSE_CIPHER: ERROR — alloc failed src=%lx dst=%lx\n", src_va, dst_va);
        if (src_va) free_fn(src_va, 0);
        if (dst_va) free_fn(dst_va, 0);
        return -1;
    }
    pr("EFUSE_CIPHER:   src_va=0x%lx dst_va=0x%lx\n", src_va, dst_va);

    /* Compute addresses in all formats */
    u32 src_ba = (u32)src_va - 0xBFE00000U;  /* bus addr (confirmed in aes_kmod_safe) */
    u32 dst_ba = (u32)dst_va - 0xBFE00000U;
    u32 src_cpupa = (u32)src_va - 0xC0000000U + 0x20200000U; /* CPU phys addr */
    u32 dst_cpupa = (u32)dst_va - 0xC0000000U + 0x20200000U;

    pr("EFUSE_CIPHER:   src: BA=0x%08x CPUPA=0x%08x\n", src_ba, src_cpupa);
    pr("EFUSE_CIPHER:   dst: BA=0x%08x CPUPA=0x%08x\n", dst_ba, dst_cpupa);

    /* Write plaintext: "MStarHmacKey\0\0\0\0" */
    my_memset((void *)src_va, 0, 4096);
    u8 pt[16] = {'M','S','t','a','r','H','m','a','c','K','e','y',0,0,0,0};
    my_memcpy((void *)src_va, pt, 16);

    /* Fill dst with 0xCC pattern to detect DMA writes */
    my_memset((void *)dst_va, 0xCC, 4096);

    /* Flush caches */
    flush_fn(src_va, src_va + 4096);
    flush_fn(dst_va, dst_va + 4096);
    if (chip_flush) chip_flush();

    pr("EFUSE_CIPHER:   plaintext: %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
       pt[0],pt[1],pt[2],pt[3],pt[4],pt[5],pt[6],pt[7],
       pt[8],pt[9],pt[10],pt[11],pt[12],pt[13],pt[14],pt[15]);

    /* ---- Step 3: Initialize MI_CIPHER ---- */
    pr("EFUSE_CIPHER: [3/5] MI_CIPHER Init + Open...\n");
    ret = MI_CIPHER_Init();
    pr("EFUSE_CIPHER:   Init() = %d\n", ret);

    u32 handle = 0;
    u32 open_params[3] = {0, 0, 0};
    ret = MI_CIPHER_Open(open_params, &handle);
    pr("EFUSE_CIPHER:   Open() = %d, handle=0x%x\n", ret, handle);
    if (ret != 0) {
        pr("EFUSE_CIPHER: ERROR — Open failed\n");
        free_fn(src_va, 0); free_fn(dst_va, 0);
        return -1;
    }
    saved_handle = handle;
    need_cleanup = 1;

    /* ---- Step 4: Configure AES-128-ECB EFUSE ---- */
    pr("EFUSE_CIPHER: [4/5] ConfigEngine: AES-128-ECB EFUSE...\n");
    struct cipher_config cfg;
    my_memset(&cfg, 0, sizeof(cfg));
    cfg.eAlgFamily = 0;    /* AES */
    cfg.eMode      = 0;    /* ECB */
    cfg.u32KeySize = 16;   /* AES-128 */
    cfg.eKeySrc    = 1;    /* EFUSE key ladder */

    ret = MI_CIPHER_ConfigEngine(handle, &cfg);
    pr("EFUSE_CIPHER:   ConfigEngine(keysrc=1) = %d\n", ret);

    if (ret != 0) {
        pr("EFUSE_CIPHER:   Trying keysrc=2...\n");
        cfg.eKeySrc = 2;
        ret = MI_CIPHER_ConfigEngine(handle, &cfg);
        pr("EFUSE_CIPHER:   ConfigEngine(keysrc=2) = %d\n", ret);
    }
    if (ret != 0) {
        pr("EFUSE_CIPHER:   Trying keysrc=3...\n");
        cfg.eKeySrc = 3;
        ret = MI_CIPHER_ConfigEngine(handle, &cfg);
        pr("EFUSE_CIPHER:   ConfigEngine(keysrc=3) = %d\n", ret);
    }
    if (ret != 0) {
        pr("EFUSE_CIPHER: ERROR — ConfigEngine failed all keysrc values\n");
        MI_CIPHER_Close(handle); MI_CIPHER_DeInit();
        need_cleanup = 0;
        free_fn(src_va, 0); free_fn(dst_va, 0);
        return -1;
    }

    /* ---- Step 5: Encrypt — try multiple PA formats ---- */
    pr("EFUSE_CIPHER: [5/5] Encrypt — trying multiple PA formats...\n");

    /*
     * Format A: Bus Address (32-bit, as u64)
     * This is what the AESDMA hardware uses internally.
     */
    try_encrypt(pr, handle,
                (u64)src_ba, (u64)dst_ba,
                "BA32", dst_va, flush_fn, chip_flush);

    /* Reset dst for next attempt */
    my_memset((void *)dst_va, 0xCC, 4096);
    flush_fn(dst_va, dst_va + 4096);
    if (chip_flush) chip_flush();

    /*
     * Format B: CPU Physical Address (32-bit, as u64)
     */
    try_encrypt(pr, handle,
                (u64)src_cpupa, (u64)dst_cpupa,
                "CPUPA32", dst_va, flush_fn, chip_flush);

    /* Reset dst */
    my_memset((void *)dst_va, 0xCC, 4096);
    flush_fn(dst_va, dst_va + 4096);
    if (chip_flush) chip_flush();

    /*
     * Format C: Bus Address with MIU0 bit 33 set
     * MMA returns PAs like 0x2_XXXXXXXX — the high nibble 0x2 means MIU0.
     * Maybe MI_CIPHER expects this format.
     */
    try_encrypt(pr, handle,
                (u64)src_ba | 0x200000000ULL, (u64)dst_ba | 0x200000000ULL,
                "BA+MIU0", dst_va, flush_fn, chip_flush);

    /* Reset dst */
    my_memset((void *)dst_va, 0xCC, 4096);
    flush_fn(dst_va, dst_va + 4096);
    if (chip_flush) chip_flush();

    /*
     * Format D: CPU PA with MIU0 bit 33
     */
    try_encrypt(pr, handle,
                (u64)src_cpupa | 0x200000000ULL, (u64)dst_cpupa | 0x200000000ULL,
                "CPUPA+MIU0", dst_va, flush_fn, chip_flush);

    /* ---- Cleanup ---- */
    pr("EFUSE_CIPHER: Cleaning up...\n");
    MI_CIPHER_Close(handle);
    MI_CIPHER_DeInit();
    need_cleanup = 0;
    free_fn(src_va, 0);
    free_fn(dst_va, 0);

    pr("EFUSE_CIPHER: === MODULE DONE ===\n");
    return 0;
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    int (*pr)(const char *, ...) = PR;
    pr("EFUSE_CIPHER: module unloaded\n");
    if (need_cleanup) {
        MI_CIPHER_Close(saved_handle);
        MI_CIPHER_DeInit();
    }
}
