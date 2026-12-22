/*
 * aes_kmod_safe.c — Minimal kernel module: only resolves symbols, NO DMA
 * Safe test to verify insmod + kln + printk work correctly.
 */
typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned long gfp_t;
#define NULL ((void *)0)

__asm__(".section .plt, \"ax\"\n\t.byte 0\n\t.previous\n");
__asm__(".section .init.plt, \"ax\"\n\t.byte 0\n\t.previous\n");

static const char __attribute__((section(".modinfo"), used))
    ml[] = "license=GPL";
static const char __attribute__((section(".modinfo"), used))
    mv[] = "vermagic=4.19.116+ SMP preempt mod_unload modversions ARMv7 ";

struct modversion_info { unsigned long crc; char name[60]; };
static const struct modversion_info __attribute__((section("__versions"), used))
vv[] = { { 0x0577f672, "module_layout" } };

int init_module(void);
void cleanup_module(void);
struct __ms { char p0[12]; char name[56]; char p1[152]; void (*init)(void); char p2[284]; void (*ext)(void); char p3[64]; };
static struct __ms __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
__this_module = { .name = "aes_kmod_safe", .init = (void(*)(void))init_module, .ext = (void(*)(void))cleanup_module };

#define KLN  ((void*(*)(const char*))0xc01dce84)
#define PR   ((int(*)(const char*, ...))0xc019b5d8)

/* PHASE controls what we test:
 * 0 = only printk (no kln at all)
 * 1 = kln lookups only
 * 2 = + allocate buffer
 * 3 = + Enable_Clk + Reset
 * 4 = + set key + ECB
 * 5 = + MIU path + descriptors
 * 6 = + HW_Patch + Start + poll
 */
#ifndef PHASE
#define PHASE 0
#endif

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;

    pr("AES_KMOD: phase %d begin\n", PHASE);

#if PHASE >= 1
    void *(*kln)(const char *) = KLN;
    void *fn[11];

    fn[0] = kln("AESDMA_Enable_Clk");
    fn[1] = kln("AESDMA_Reset");
    fn[2] = kln("AESDMA_Sel_SecureKey");
    fn[3] = kln("AESDMA_Set_CipherKey");
    fn[4] = kln("_MDrv_AESDMA_SelEng");
    fn[5] = kln("AESDMA_Set_MIU_Path");
    fn[6] = kln("AESDMA_Set_FileinDesc");
    fn[7] = kln("AESDMA_Set_FileoutDesc");
    fn[8] = kln("AESDMA_HW_Patch");
    fn[9] = kln("AESDMA_Start");
    fn[10]= kln("AESDMA_Get_AESDMA_IsFinished");

    /* no flush_cache_all — crashes; use inline ARM cache ops */

    pr("AES_KMOD: clk=%px rst=%px sec=%px\n", fn[0], fn[1], fn[2]);
    pr("AES_KMOD: cip=%px eng=%px miu=%px\n", fn[3], fn[4], fn[5]);
    pr("AES_KMOD: fin=%px fout=%px hwp=%px\n", fn[6], fn[7], fn[8]);
    pr("AES_KMOD: start=%px done=%px\n", fn[9], fn[10]);

    int ok = 1;
    for (int i = 0; i < 11; i++) if (!fn[i]) ok = 0;
    if (!ok) { pr("AES_KMOD: SOME SYMBOLS NOT FOUND\n"); return -1; }
    pr("AES_KMOD: all 11 symbols OK\n");
#endif

#if PHASE >= 2
    unsigned long (*gfp)(gfp_t, unsigned int) =
        (unsigned long(*)(gfp_t,unsigned int))0xc0287db0;
    unsigned long bva = gfp(0xCC0, 0);
    if (!bva) { pr("AES_KMOD: alloc fail\n"); return -1; }

    /* PHYS_OFFSET = 0x20200000 (confirmed: kernel code at PA 0x20208000)
     * PA = VA - 0xC0000000 + 0x20200000
     * BA = PA - 0x20000000 = VA - 0xBFE00000 */
    u32 bba = (u32)bva - 0xBFE00000;
    pr("AES_KMOD: buf VA=%px BA=%08x\n", (void*)bva, bba);

    u8 *buf = (u8 *)bva;
    for (int i = 0; i < 4096; i++) buf[i] = 0;
    buf[0]='M'; buf[1]='S'; buf[2]='t'; buf[3]='a';
    buf[4]='r'; buf[5]='H'; buf[6]='m'; buf[7]='a';
    buf[8]='c'; buf[9]='K'; buf[10]='e'; buf[11]='y';
    pr("AES_KMOD: plaintext ready\n");
#endif

#if PHASE >= 3
    /* ===== Exact flow from _MDrv_CIPHER_DMACalc (disassembled utpa2k.ko) ===== */
    typedef void (*fv)(void);
    typedef int (*fi1)(u32, int);
    typedef int (*fi0)(int);

    /* Resolve ALL symbols needed for the CORRECT DMA flow */
    void *sem_init = kln("MDrv_SEM_Init");
    void *sem_lock = kln("MDrv_SEM_Lock");
    void *sem_unlock = kln("MDrv_SEM_Unlock");
    void *mult_reset = kln("AESDMA_MultEng_Reset");
    void *set_eng = kln("AESDMA_Set_CIPHER_ENG");
    void *mult_start = kln("AESDMA_MultEng_Start");
    void *mult_fin = kln("AESDMA_MultEng_IsFinished");
    void *dcache_flush = kln("MsOS_Dcache_Flush");
    void *flush_mem = kln("MsOS_FlushMemory");

    pr("AES_KMOD: sem_init=%px lock=%px unlock=%px\n", sem_init, sem_lock, sem_unlock);
    pr("AES_KMOD: mrst=%px seng=%px mstart=%px mfin=%px\n", mult_reset, set_eng, mult_start, mult_fin);
    pr("AES_KMOD: dcf=%px fmem=%px\n", dcache_flush, flush_mem);

    if (!sem_init || !sem_lock || !sem_unlock || !mult_reset || !set_eng ||
        !mult_start || !mult_fin || !dcache_flush || !flush_mem) {
        pr("AES_KMOD: MISSING SYMBOLS\n");
        ((void(*)(unsigned long,unsigned int))0xc0287e18)(bva, 0);
        return -1;
    }

    /* Step 1: Enable clock */
    ((fv)fn[0])();
    pr("AES_KMOD: Enable_Clk OK\n");

    /* Step 2: Skip SEM_Init (already initialized by the driver) */

    /* Step 3: Flush MIU pipe before locking */
    ((fv)flush_mem)();
    pr("AES_KMOD: FlushMem pre OK\n");

    /* Step 4: Acquire HW semaphore 0x3697000F (CIPHER module) — non-blocking */
    int sret = ((fi1)sem_lock)(0x3697000F, 0);
    pr("AES_KMOD: SEM_Lock(000F)=%d\n", sret);

    /* Step 5: MultEng_Reset(0) — reset engine 0, clears state */
    ((fi0)mult_reset)(0);
    pr("AES_KMOD: MultEng_Reset(0) OK\n");

    /* Step 6: Set cipher engine — AES-ECB ENCRYPT (mode=0, decrypt=0) */
    ((void(*)(int,int))set_eng)(0, 0);
    pr("AES_KMOD: Set_CIPHER_ENG(ECB,enc) OK\n");
#endif

#if PHASE >= 4
    /* Step 7: Set SW cipher key */
    {
        u8 key[16] = {'M','S','t','a','r','C','o','m','m','o','n','T','A','K','e','y'};
        ((void(*)(const u8*))fn[3])(key);
    }
    pr("AES_KMOD: CipherKey OK\n");
#endif

#if PHASE >= 5
    /* Step 8: Set descriptors (confirmed signatures from disassembly) */
    ((void(*)(u32,u32,u32))fn[6])(bba, 0, 16);
    pr("AES_KMOD: FileinDesc OK\n");
    ((void(*)(u32,u32,u32,u32))fn[7])(bba + 0x100, 0, bba + 0x100 + 16, 0);
    pr("AES_KMOD: FileoutDesc OK\n");
#endif

#if PHASE >= 6
    /* Output area is already zeroed from step 2.
     * If DMA fires, output will be AES result (non-zero).
     * If DMA doesn't fire, output stays 0x00. */

    /* Step 9: ARM L1/L2 clean+invalidate */
    {
        void (*dma_flush)(unsigned long, unsigned long) =
            (void(*)(unsigned long, unsigned long))0xc011f0fc;
        dma_flush(bva, bva + 4096);
        __asm__ __volatile__("dsb" ::: "memory");
    }
    /* Step 10: MIU pipe flush */
    ((fv)flush_mem)();
    /* Step 11: HW_Patch */
    ((fv)fn[8])();
    pr("AES_KMOD: pre-DMA done\n");

    /* Step 12: Fire with ALL CPU interrupts disabled.
     * Direct register writes matching exact RIU sync pattern from
     * AESDMA_Start/MultEng_Start disassembly. No function calls during
     * critical section to avoid any unexpected side effects. */
    {
        volatile unsigned short *fire_reg =
            *(volatile unsigned short **)kln("_AESDMACtrl");
        pr("AES_KMOD: fire_reg=%px\n", fire_reg);

        /* Disable ALL interrupts on this CPU */
        unsigned long irq_flags;
        __asm__ __volatile__(
            "mrs %0, cpsr\n\t"
            "cpsid if"
            : "=r"(irq_flags) :: "memory", "cc");

        /* Clear fire bits: exact RIU sync from AESDMA_Start */
        {
            volatile unsigned short sync, val;
            sync = fire_reg[2]; val = fire_reg[0];  /* read sync, read fire */
            fire_reg[2] = sync;                      /* write-back sync (CRITICAL!) */
            sync = fire_reg[2]; val = fire_reg[0];  /* re-read pair */
            val &= 0xFEFE;                          /* clear bits 0 and 8 */
            fire_reg[0] = val;                      /* write cleared */
        }

        /* Set fire bits: 0x0101 — exact RIU sync from AESDMA_Start */
        {
            volatile unsigned short sync, val;
            sync = fire_reg[2]; val = fire_reg[0];  /* read sync, read fire */
            fire_reg[2] = sync;                      /* write-back sync (CRITICAL!) */
            sync = fire_reg[2]; val = fire_reg[0];  /* re-read pair */
            val |= 0x0101;                          /* set bits 0 and 8 */
            fire_reg[0] = val;                      /* FIRE! */
        }

        /* Poll done status directly (reg + 0xBC, bit 0) */
        int iters = 0;
        for (int i = 0; i < 2000000; i++) {
            if (fire_reg[0xBC / 2] & 1) { iters = i; break; }
            iters = i;
        }

        /* Read output immediately (with IRQs still disabled) */
        u8 *out_p = buf + 0x100;
        u8 r[16];
        for (int i = 0; i < 16; i++) r[i] = out_p[i];

        /* Re-enable interrupts */
        __asm__ __volatile__(
            "msr cpsr_c, %0"
            :: "r"(irq_flags) : "memory", "cc");

        int done = (fire_reg[0xBC / 2] & 1);
        pr("AES_KMOD: done=%d iters=%d\n", done, iters);
        pr("AES_KMOD: RAW=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],
           r[8],r[9],r[10],r[11],r[12],r[13],r[14],r[15]);
    }

    /* Step 13: SEM_Unlock + Reset */
    ((void(*)(u32))sem_unlock)(0x3697000F);
    ((fi0)mult_reset)(0);
    pr("AES_KMOD: unlock+reset OK\n");

    /* Step 15: Post-DMA — flush + invalidate output */
    {
        void (*dma_flush)(unsigned long, unsigned long) =
            (void(*)(unsigned long, unsigned long))0xc011f0fc;
        dma_flush(bva, bva + 4096);
        __asm__ __volatile__("dsb" ::: "memory");
    }
    ((fv)flush_mem)();
    pr("AES_KMOD: post-DMA flush OK\n");

    u8 *out = buf + 0x100;
    pr("AES_KMOD: OUT=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
       out[0],out[1],out[2],out[3],out[4],out[5],out[6],out[7],
       out[8],out[9],out[10],out[11],out[12],out[13],out[14],out[15]);
    pr("AES_KMOD: EXP=598405758a27d737a2b7295706a68aea\n");
#endif

#if PHASE >= 2
    ((void(*)(unsigned long,unsigned int))0xc0287e18)(bva, 0);
    pr("AES_KMOD: buf freed\n");
#endif

    pr("AES_KMOD: phase %d done\n", PHASE);
    return 0;
}

void __attribute__((section(".exit.text"))) cleanup_module(void)
{
    ((int(*)(const char*, ...))0xc019b5d8)("AES_KMOD: unloaded\n");
}
