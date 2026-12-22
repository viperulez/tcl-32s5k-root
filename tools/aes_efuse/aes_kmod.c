/*
 * aes_kmod.c — Kernel module for AES-128-ECB with EFUSE key
 *
 * Compiled without kernel headers. Uses kallsyms_lookup_name (hardcoded
 * address, no KASLR on this ARM32 kernel) to resolve all symbols at runtime.
 *
 * Target: TCL 32S5K, kernel 4.19.116+ SMP preempt ARMv7
 *
 * Usage: insmod aes_kmod.ko [mode=1|2]
 *   mode=1: SW key "MStarCommonTAKey" (verify: expect 598405758a27d737a2b7295706a68aea)
 *   mode=2: EFUSE key (get real RPMB HMAC key)
 */

/* PLT sections required by ARM kernel module loader */
__asm__(".section .plt, \"ax\"\n\t.byte 0\n\t.previous\n");
__asm__(".section .init.plt, \"ax\"\n\t.byte 0\n\t.previous\n");

/* Minimal type definitions — no kernel headers */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long gfp_t;

#define NULL ((void *)0)
#define GFP_KERNEL 0xCC0

/* Module metadata — the kernel reads these from .modinfo section */
static const char __attribute__((section(".modinfo"), used))
    modinfo_license[] = "license=GPL";
static const char __attribute__((section(".modinfo"), used))
    modinfo_vermagic[] = "vermagic=4.19.116+ SMP preempt mod_unload modversions ARMv7 ";

/* __versions section: required by CONFIG_MODVERSIONS=y */
struct modversion_info {
    unsigned long crc;
    char name[60];
};
static const struct modversion_info __attribute__((section("__versions"), used))
____versions[] = {
    { 0x0577f672, "module_layout" }
};

/* .gnu.linkonce.this_module: struct module for the kernel loader.
 * Layout from mtprealloc_mt7663.ko analysis:
 *   offset 0x00: state (4), list (8) = 12 bytes
 *   offset 0x0c: name[56]
 *   offset 0xdc: init function pointer (filled by relocation)
 *   offset 0x1fc: exit function pointer (filled by relocation)
 *   total: 0x240 = 576 bytes
 */
int init_module(void);
void cleanup_module(void);

struct __module_stub {
    char pre_name[12];
    char name[56];
    char pad_to_init[220 - 68];
    void (*init)(void);
    char pad_to_exit[508 - 224];
    void (*exit)(void);
    char pad_to_end[576 - 512];
};

static struct __module_stub __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
__this_module = {
    .name = "aes_kmod",
    .init = (void (*)(void))init_module,
    .exit = (void (*)(void))cleanup_module,
};

/* Hardcoded kernel addresses (no KASLR) */
#define KLN_ADDR     ((void * (*)(const char *))0xc01dce84)
#define PRINTK_ADDR  ((int (*)(const char *, ...))0xc019b5d8)
#define GFP_ADDR     ((unsigned long (*)(gfp_t, unsigned int))0xc0287db0)
#define FP_ADDR      ((void (*)(unsigned long, unsigned int))0xc0287e18)

/* Function pointer types for AESDMA HAL */
typedef void (*fn_void)(void);
typedef void (*fn_int)(int);
typedef void (*fn_int2)(int, int);
typedef void (*fn_u32_int_u32)(u32, int, u32);
typedef void (*fn_key)(const u8 *);
typedef int  (*fn_ret_int)(void);
typedef int  (*fn_seleng)(int);

/* PAGE_OFFSET = 0xC0000000 on ARM32 w/ 3G/1G split
 * BA = VA - PAGE_OFFSET for kernel lowmem (MIU0) */
#define VA_TO_BA(va) ((u32)(va) - 0xC0000000)

/* AES_MODE: 1=SW key test, 2=EFUSE key (compile with -DAES_MODE=1 or =2) */
#ifndef AES_MODE
#define AES_MODE 2
#endif

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    void *(*kln)(const char *) = KLN_ADDR;
    int (*pr)(const char *, ...) = PRINTK_ADDR;
    unsigned long (*get_free_pages)(gfp_t, unsigned int) = GFP_ADDR;
    void (*free_pg)(unsigned long, unsigned int) = FP_ADDR;

    fn_void     enable_clk;
    fn_void     hal_reset;
    fn_void     sel_seckey;
    fn_key      set_cipher_key;
    fn_seleng   sel_eng;
    fn_int2     set_miu_path;
    fn_u32_int_u32 set_filein;
    fn_u32_int_u32 set_fileout;
    fn_void     hw_patch;
    fn_int      aes_start;
    fn_ret_int  is_finished;

    unsigned long buf_va;
    u32 buf_ba;
    u8 *buf;
    int i, fin;

    pr("AES_KMOD: init mode=%d\n", AES_MODE);

    /* Resolve all HAL symbols */
    enable_clk    = (fn_void)    kln("AESDMA_Enable_Clk");
    hal_reset     = (fn_void)    kln("AESDMA_Reset");
    sel_seckey    = (fn_void)    kln("AESDMA_Sel_SecureKey");
    set_cipher_key= (fn_key)     kln("AESDMA_Set_CipherKey");
    sel_eng       = (fn_seleng)  kln("_MDrv_AESDMA_SelEng");
    set_miu_path  = (fn_int2)    kln("AESDMA_Set_MIU_Path");
    set_filein    = (fn_u32_int_u32)kln("AESDMA_Set_FileinDesc");
    set_fileout   = (fn_u32_int_u32)kln("AESDMA_Set_FileoutDesc");
    hw_patch      = (fn_void)    kln("AESDMA_HW_Patch");
    aes_start     = (fn_int)     kln("AESDMA_Start");
    is_finished   = (fn_ret_int) kln("AESDMA_Get_AESDMA_IsFinished");

    /* Verify all symbols found */
    if (!enable_clk || !hal_reset || !sel_seckey || !set_cipher_key ||
        !sel_eng || !set_miu_path || !set_filein || !set_fileout ||
        !hw_patch || !aes_start || !is_finished) {
        pr("AES_KMOD: FATAL — symbol lookup failed!\n");
        pr("AES_KMOD:  clk=%p rst=%p seckey=%p cipkey=%p\n",
           enable_clk, hal_reset, sel_seckey, set_cipher_key);
        pr("AES_KMOD:  eng=%p miu=%p fin=%p fout=%p\n",
           sel_eng, set_miu_path, set_filein, set_fileout);
        pr("AES_KMOD:  hwp=%p start=%p done=%p\n",
           hw_patch, aes_start, is_finished);
        return -1;
    }
    pr("AES_KMOD: all symbols resolved\n");

    /* Allocate 1 page for DMA buffer */
    buf_va = get_free_pages(GFP_KERNEL, 0);
    if (!buf_va) {
        pr("AES_KMOD: alloc failed\n");
        return -1;
    }
    buf = (u8 *)buf_va;
    buf_ba = VA_TO_BA(buf_va);
    pr("AES_KMOD: buf VA=%p BA=0x%08x\n", (void *)buf_va, buf_ba);

    /* Zero the buffer */
    for (i = 0; i < 4096; i++) buf[i] = 0;

    /* Write plaintext: "MStarHmacKey\0\0\0\0" (16 bytes) */
    buf[0]='M'; buf[1]='S'; buf[2]='t'; buf[3]='a';
    buf[4]='r'; buf[5]='H'; buf[6]='m'; buf[7]='a';
    buf[8]='c'; buf[9]='K'; buf[10]='e'; buf[11]='y';
    /* bytes 12-15 already zero */

    pr("AES_KMOD: plaintext ready\n");

    /* Enable clock */
    enable_clk();
    pr("AES_KMOD: clk OK\n");

    /* HAL reset */
    hal_reset();
    pr("AES_KMOD: reset OK\n");

    /* Select key */
    if (AES_MODE == 1) {
        u8 key[16] = {'M','S','t','a','r','C','o','m',
                       'm','o','n','T','A','K','e','y'};
        set_cipher_key(key);
        pr("AES_KMOD: SW key set\n");
    } else {
        sel_seckey();
        pr("AES_KMOD: EFUSE key selected\n");
    }

    /* ECB mode */
    sel_eng(0);
    pr("AES_KMOD: ECB mode\n");

    /* MIU path: both src and dst on MIU0 */
    set_miu_path(0, 0);
    pr("AES_KMOD: MIU path(0,0) OK\n");

    /* Set DMA descriptors: input at BA, output at BA+0x100 */
    set_filein(buf_ba, 0, 16);
    pr("AES_KMOD: FileinDesc OK\n");

    set_fileout(buf_ba + 0x100, 0, 16);
    pr("AES_KMOD: FileoutDesc OK\n");

    /* HW patch */
    hw_patch();
    pr("AES_KMOD: HW_Patch OK\n");

    /* Start DMA */
    aes_start(1);
    pr("AES_KMOD: Start OK\n");

    /* Poll for completion */
    fin = 0;
    for (i = 0; i < 100000; i++) {
        fin = is_finished();
        if (fin) break;
    }
    pr("AES_KMOD: finished=%d (loops=%d)\n", fin, i);

    /* Print result */
    pr("AES_KMOD: IN  = %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
       buf[0],buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],
       buf[8],buf[9],buf[10],buf[11],buf[12],buf[13],buf[14],buf[15]);

    u8 *out = buf + 0x100;
    pr("AES_KMOD: OUT = %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
       out[0],out[1],out[2],out[3],out[4],out[5],out[6],out[7],
       out[8],out[9],out[10],out[11],out[12],out[13],out[14],out[15]);

    if (AES_MODE == 1)
        pr("AES_KMOD: EXP = 598405758a27d737a2b7295706a68aea\n");

    /* Cleanup */
    free_pg(buf_va, 0);
    pr("AES_KMOD: done, buf freed\n");

    return 0;
}

void __attribute__((section(".exit.text"))) cleanup_module(void)
{
    int (*pr)(const char *, ...) = PRINTK_ADDR;
    pr("AES_KMOD: unloaded\n");
}
