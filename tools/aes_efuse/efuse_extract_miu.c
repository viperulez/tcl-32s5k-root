/*
 * efuse_extract.c — AESDMA EFUSE key extraction for TCL 32S5K
 *
 * Compile per gate:
 *   arm-linux-gnueabihf-gcc -nostdlib -ffreestanding -fno-stack-protector \
 *     -march=armv7-a -marm -mfloat-abi=soft -fno-PIC -fno-PIE \
 *     -mno-pic-data-is-text-relative -DMODULE -D__KERNEL__ \
 *     -DPHASE=10 -c -o efuse_a.ko efuse_extract.c
 *
 * Gate A (PHASE=10): symbol check + PA range validation, NO DMA
 * Gate B (PHASE=20): SW key NIST AES-128-ECB encrypt test
 * Gate C (PHASE=30): EFUSE ENCRYPT "MStarCommonTAKey" -> AESBootKey
 */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long ulong;
#define NULL ((void *)0)

__asm__(".section .plt, \"ax\"\n\t.byte 0\n\t.previous\n");
__asm__(".section .init.plt, \"ax\"\n\t.byte 0\n\t.previous\n");

static const char __attribute__((section(".modinfo"), used))
    ml[] = "license=GPL";
static const char __attribute__((section(".modinfo"), used))
    mv[] = "vermagic=4.19.116+ SMP preempt mod_unload modversions ARMv7 ";

struct modversion_info { unsigned long crc; char name[60]; };
static const struct modversion_info __attribute__((section("__versions"), used))
vv[] = { { 0x2f7574a5, "module_layout" } };

int init_module(void);
void cleanup_module(void);
struct __ms { char p0[12]; char name[56]; char p1[152]; void (*init)(void); char p2[284]; void (*ext)(void); char p3[64]; };
static struct __ms __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
__this_module = {
#if PHASE == 10
    .name = "efuse_a",
#elif PHASE == 15
    .name = "efuse_dbg",
#elif PHASE == 20 || PHASE == 25
    .name = "efuse_b",
#else
    .name = "efuse_c",
#endif
    .init = (void(*)(void))init_module, .ext = (void(*)(void))cleanup_module };

#define KLN   ((void*(*)(const char*))0xc01cb8d8)
#define PR    ((int(*)(const char*, ...))0xc018f80c)
#define GFP   ((ulong(*)(unsigned int, unsigned int))0xc02601cc)
#define FREEP ((void(*)(ulong, unsigned int))0xc0260204)

#define PAGE_OFFSET  0xC0000000U
#define PHYS_OFFSET  0x20200000U
#define PA_MIN       0x20200000U
#define PA_MAX       0x407FFFFFU

#ifndef PHASE
#define PHASE 10
#endif

static void cache_flush_range(ulong va, u32 size)
{
    ulong addr, end = va + size;
    for (addr = va & ~63UL; addr < end; addr += 64)
        __asm__ __volatile__("mcr p15, 0, %0, c7, c14, 1" :: "r"(addr) : "memory");
    __asm__ __volatile__("dsb\nisb" ::: "memory");
}

static void byte_reverse(u8 *buf, u32 len)
{
    u32 i;
    for (i = 0; i < len / 2; i++) {
        u8 tmp = buf[i];
        buf[i] = buf[len - 1 - i];
        buf[len - 1 - i] = tmp;
    }
}

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    void *(*kln)(const char *) = KLN;
    int i;

    pr("EFUSE: === Gate %s (phase %d) ===\n",
       PHASE == 10 ? "A" : PHASE == 15 ? "B-DBG" : PHASE == 20 ? "B" : "C", PHASE);

    /* ---- 1. Resolve bank address ---- */
    /* _AESDMACtrl variable not exported on V370; use known MMIO address directly. */
    u32 *ctrl_p = (u32 *)kln("_AESDMACtrl");

    u32 bank;
    if (ctrl_p) {
        bank = *(volatile u32 *)ctrl_p;
        pr("EFUSE: bank=%08x (from symbol)\n", bank);
    } else {
        bank = 0xFD247940U;
        pr("EFUSE: bank=%08x (hardcoded MMIO)\n", bank);
    }
    if (!bank) { pr("EFUSE: FATAL bank=NULL\n"); return -1; }

    /* Sanity: read STATUS register — should be 0x0001 (idle) */
    {
        volatile u16 status = *(volatile u16 *)(bank + 0xBC);
        pr("EFUSE: status_reg=%04x (expect 0001=idle)\n", status);
    }

    /* ---- 2. Allocate src + dst pages ---- */
    ulong src_va = GFP(0xCC0, 0);
    ulong dst_va = GFP(0xCC0, 0);
    if (!src_va || !dst_va) {
        pr("EFUSE: FATAL alloc src=%lx dst=%lx\n", src_va, dst_va);
        if (src_va) FREEP(src_va, 0);
        if (dst_va) FREEP(dst_va, 0);
        return -1;
    }

    u32 src_pa = (u32)src_va - PAGE_OFFSET + PHYS_OFFSET;
    u32 dst_pa = (u32)dst_va - PAGE_OFFSET + PHYS_OFFSET;

    pr("EFUSE: src VA=%08lx PA=%08x\n", src_va, src_pa);
    pr("EFUSE: dst VA=%08lx PA=%08x\n", dst_va, dst_pa);

    /* ---- 3. PA range guard ---- */
    if (src_pa < PA_MIN || src_pa > PA_MAX ||
        dst_pa < PA_MIN || dst_pa > PA_MAX) {
        pr("EFUSE: FATAL PA out of range [%08x-%08x]\n", PA_MIN, PA_MAX);
        FREEP(src_va, 0); FREEP(dst_va, 0);
        return -1;
    }
    pr("EFUSE: PA range OK\n");

    /* Zero both buffers */
    { u8 *s = (u8*)src_va; u8 *d = (u8*)dst_va; for (i=0;i<4096;i++) { s[i]=0; d[i]=0; } }

#if PHASE == 10
    /* ==== GATE A: symbols + PA only, no DMA ==== */
    pr("EFUSE: reg04=%04x reg38=%04x regBC=%04x\n",
       *(volatile u16*)(bank+0x04), *(volatile u16*)(bank+0x38),
       *(volatile u16*)(bank+0xBC));
    pr("EFUSE: Gate A PASS\n");

#elif PHASE == 15
    /* ==== GATE B-DEBUG: step-by-step register writes, NO DMA fire ==== */
    pr("EFUSE: DBG step 1: write 0x0000 to reg+0x00\n");
    *(volatile u16 *)(bank + 0x00) = 0x0000;
    pr("EFUSE: DBG step 2: write 0x8000 to reg+0x04\n");
    *(volatile u16 *)(bank + 0x04) = 0x8000;
    pr("EFUSE: DBG step 3: write 0x8100 to reg+0x04 (AES-ECB-ENC)\n");
    *(volatile u16 *)(bank + 0x04) = 0x8100;
    pr("EFUSE: DBG step 4: read reg+0x38\n");
    {
        volatile u16 l = *(volatile u16 *)(bank + 0x38);
        pr("EFUSE: DBG reg38=%04x\n", l);
        l &= ~(u16)0x10B0;
        pr("EFUSE: DBG step 5: write %04x to reg+0x38 (SW key, no IRQ)\n", l);
        *(volatile u16 *)(bank + 0x38) = l;
    }
    pr("EFUSE: DBG step 6: write key to regs 0x40-0x5C\n");
    {
        static const u8 nk[16] = {
            0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
            0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
        };
        for (i = 0; i < 8; i++) {
            *(volatile u16 *)(bank + 0x40 + i*4) =
                (u16)nk[i*2] | ((u16)nk[i*2+1] << 8);
        }
    }
    pr("EFUSE: DBG step 7: write PA addrs to regs\n");
    *(volatile u16 *)(bank + 0x08) = (u16)(src_pa  & 0xFFFF);
    *(volatile u16 *)(bank + 0x0C) = (u16)(src_pa  >> 16);
    *(volatile u16 *)(bank + 0x10) = (u16)(16 & 0xFFFF);
    *(volatile u16 *)(bank + 0x14) = 0;
    *(volatile u16 *)(bank + 0x18) = (u16)(dst_pa  & 0xFFFF);
    *(volatile u16 *)(bank + 0x1C) = (u16)(dst_pa  >> 16);
    *(volatile u16 *)(bank + 0x20) = (u16)((dst_pa + 15) & 0xFFFF);
    *(volatile u16 *)(bank + 0x24) = (u16)((dst_pa + 15) >> 16);
    pr("EFUSE: DBG step 8: dump all regs\n");
    pr("EFUSE: DBG r00=%04x r04=%04x r08=%04x r0C=%04x\n",
       *(volatile u16*)(bank+0x00), *(volatile u16*)(bank+0x04),
       *(volatile u16*)(bank+0x08), *(volatile u16*)(bank+0x0C));
    pr("EFUSE: DBG r10=%04x r14=%04x r18=%04x r1C=%04x\n",
       *(volatile u16*)(bank+0x10), *(volatile u16*)(bank+0x14),
       *(volatile u16*)(bank+0x18), *(volatile u16*)(bank+0x1C));
    pr("EFUSE: DBG r20=%04x r24=%04x r38=%04x rBC=%04x\n",
       *(volatile u16*)(bank+0x20), *(volatile u16*)(bank+0x24),
       *(volatile u16*)(bank+0x38), *(volatile u16*)(bank+0xBC));
    pr("EFUSE: DBG NO DMA FIRE — all register writes passed\n");
    pr("EFUSE: Gate B-DEBUG PASS\n");

#elif PHASE == 20 || PHASE == 25 || PHASE == 30
    /* ==== GATE B or C: DMA operation ==== */
    /* All register offsets verified from utpa2k.ko disassembly:
     * AESDMA_Set_CIPHER_ENG, AESDMA_Set_FileinDesc, AESDMA_Set_FileoutDesc,
     * AESDMA_Set_CipherKey, AESDMA_Sel_SecureKey, AESDMA_Start,
     * AESDMA_Enable_Clk, AESDMA_Get_AESDMA_IsFinished */

    /* 4. Enable AESDMA clock FIRST (from AESDMA_Enable_Clk relocs) */
    {
        /* _AESDMAClk bank at 0xFD201460, offset +4 */
        volatile u16 *clk_base = (volatile u16 *)0xFD201460U;
        volatile u16 *clk_hi = (volatile u16 *)0xFD201464U;
        u16 cv = *clk_hi;
        pr("EFUSE: clk+4=%04x (before)\n", cv);
        cv &= ~(u16)0x01F0;   /* clear bits 4-8 */
        cv |= (u16)0x1000;    /* set bit 12 */
        *clk_hi = cv;
        { u16 s = *clk_base; *clk_base = s; } /* RIU sync */
        pr("EFUSE: clk+4=%04x (after enable)\n", *clk_hi);

        /* _DMASECURECtrl at 0xFD227B40, offset +0x3C: clear bit 15 */
        volatile u16 *sec3c = (volatile u16 *)(0xFD227B40U + 0x3C);
        volatile u16 *sec38 = (volatile u16 *)(0xFD227B40U + 0x38);
        u16 sh = *sec3c;
        u16 sl = *sec38;
        sh &= ~(u16)0x8000;
        *sec3c = sh;
        *sec38 = sl; /* RIU sync */
        pr("EFUSE: DMASec+3C=%04x +38=%04x\n", *sec3c, *sec38);
    }

    /* 5. Full reset (from AESDMA_Reset in utpa2k.ko disassembly) */
    {
        u32 off;
        /* Step 1: Zero regs 0x00-0x98 of _AESDMACtrl */
        for (off = 0x00; off <= 0x98; off += 4)
            *(volatile u16 *)(bank + off) = 0x0000;
        /* Step 2: _AESDSCMB7Ctrl MIU path + init */
        *(volatile u16 *)(0xFD2E7B00U + 0x58) = 0x0000;
        *(volatile u16 *)(0xFD2E7B00U + 0x04) = 0x0000;
        *(volatile u16 *)(0xFD2E7B00U + 0x00) = 0x0000;
        /* Step 3: _AESDSCMB6Ctrl init */
        *(volatile u16 *)(0xFD2E7A00U + 0x04) = 0x0000;
        *(volatile u16 *)(0xFD2E7A00U + 0x00) = 0x0201;
        /* Step 4: _DMASECURECtrl security regs */
        *(volatile u16 *)(0xFD227B40U + 0xA0) = 0x0000;
        *(volatile u16 *)(0xFD227B40U + 0xA4) = 0x0000;
        /* Step 5: _AESDMACtrlEx zero */
        for (off = 0x00; off <= 0x1C; off += 4)
            *(volatile u16 *)(0xFD245980U + off) = 0x0000;
        /* Step 6: Clear bits 9,12 of reg+0x38 (from Reset step 9) */
        *(volatile u16 *)(bank + 0x38) =
            *(volatile u16 *)(bank + 0x38) & (u16)0xEDFF;
        /* Restore reg+0x04 bit 15 (0x8000 = boot default, possibly an enable bit) */
        *(volatile u16 *)(bank + 0x04) = 0x8000;
        pr("EFUSE: reset done, r00=%04x r04=%04x r38=%04x rBC=%04x\n",
           *(volatile u16*)(bank+0x00), *(volatile u16*)(bank+0x04),
           *(volatile u16*)(bank+0x38), *(volatile u16*)(bank+0xBC));
    }

    /* 6. Set cipher mode: AES-128-ECB encrypt
     * From AESDMA_Set_CIPHER_ENG switch table:
     *   table[0] = 0x00000001 → reg+0x00 bit 0 (AES select), reg+0x04 = 0
     * Then: clear bit 1 of reg+0x00 */
    {
        volatile u16 h4, r0;
        /* RIU sync read */
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        /* reg+0x04: mask with 0x8CF3 (clear cipher bits 2,3,8,9,12,13) + merge table high=0 */
        h4 &= (u16)0x8CF3;
        *(volatile u16 *)(bank + 0x04) = h4;
        /* RIU sync */
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        /* reg+0x00: clear bit 1, set bit 0 (AES-128-ECB) */
        r0 = (r0 & ~(u16)2) | (u16)1;
        *(volatile u16 *)(bank + 0x00) = r0;
        pr("EFUSE: cipher: r00=%04x r04=%04x\n", r0, h4);
    }

    /* 7. Set key source via reg+0x38 (from AESDMA_Sel_SecureKey) */
    {
        volatile u16 kh, kl;
        /* RIU sync read */
        kh = *(volatile u16 *)(bank + 0x3C);
        kl = *(volatile u16 *)(bank + 0x38);
        *(volatile u16 *)(bank + 0x3C) = kh; /* sync */
        kl = *(volatile u16 *)(bank + 0x38);
#if PHASE == 20 || PHASE == 25
        /* SW key: clear bits 4,5,7,12 (matches Gate B-DEBUG 0x10B0 mask)
         * bits 4-5 = KEY_SEL=00 (cipher/SW), bit 7 = IRQ off, bit 12 = EFUSE off */
        kl &= ~(u16)0x10B0;
        pr("EFUSE: key=SW reg38=%04x\n", kl);
#else
        /* EFUSE: clear 4,5,7,12 then set bit 12 only
         * bit 12 = EFUSE select (confirmed from V370 decompilation)
         * bit 4 intentionally NOT set — ambiguous (MIU path vs KEY_SEL)
         * If Gate C fails with only bit 12, retry with 0x1010 (add bit 4) */
        kl &= ~(u16)0x10B0;
        kl |= (u16)0x1000;
        pr("EFUSE: key=EFUSE reg38=%04x\n", kl);
#endif
        *(volatile u16 *)(bank + 0x38) = kl;
    }

#if PHASE == 20 || PHASE == 25
    /* 8a. Write NIST AES-128 key to key registers 0x40-0x5C
     * (from AESDMA_Set_CipherKey: 8 × strh to [bank+0x40..+0x5C]) */
    {
        static const u8 nk[16] = {
            0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
            0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
        };
        for (i = 0; i < 8; i++)
            *(volatile u16 *)(bank + 0x40 + i*4) =
                (u16)nk[i*2] | ((u16)nk[i*2+1] << 8);
    }
    /* 8b. Write NIST plaintext to src */
    {
        static const u8 np[16] = {
            0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
            0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a
        };
        u8 *s = (u8*)src_va;
        for (i = 0; i < 16; i++) s[i] = np[i];
    }
#else /* PHASE == 30 */
    /* 8. Write "MStarCommonTAKey" to src */
    {
        static const u8 tk[16] = {
            'M','S','t','a','r','C','o','m','m','o','n','T','A','K','e','y'
        };
        u8 *s = (u8*)src_va;
        for (i = 0; i < 16; i++) s[i] = tk[i];
    }
#endif

    u32 dma_size = 16;

    /* 9. MIU path already set to 0 by reset step 2 */

    /* 10. Flush src+dst cache BEFORE writing addresses */
    cache_flush_range(src_va, 4096);
    cache_flush_range(dst_va, 4096);

    /* 11. Write DMA addresses — MIU offset variant (PA - MIU0_BUS_BASE)
     * Testing: AESDMA engine may expect MIU-relative addresses, not raw PA.
     * MIU0_BUS_BASE = 0x20000000. */
    u32 miu_base = 0x20000000U;
    u32 src_miu = src_pa - miu_base;
    u32 dst_miu = dst_pa - miu_base;
    u32 dst_end_miu = dst_miu + dma_size - 1;

    pr("EFUSE: MIU TEST: src_pa=%08x src_miu=%08x dst_miu=%08x\n",
       src_pa, src_miu, dst_miu);

    *(volatile u16 *)(bank + 0x08) = (u16)(src_miu  & 0xFFFF);
    *(volatile u16 *)(bank + 0x0C) = (u16)(src_miu  >> 16);
    *(volatile u16 *)(bank + 0x10) = (u16)(dma_size & 0xFFFF);
    *(volatile u16 *)(bank + 0x14) = (u16)(dma_size >> 16);
    *(volatile u16 *)(bank + 0x18) = (u16)(dst_miu  & 0xFFFF);
    *(volatile u16 *)(bank + 0x1C) = (u16)(dst_miu  >> 16);
    *(volatile u16 *)(bank + 0x20) = (u16)(dst_end_miu & 0xFFFF);
    *(volatile u16 *)(bank + 0x24) = (u16)(dst_end_miu >> 16);

    pr("EFUSE: DMA src_miu=%08x size=%u dst_miu=%08x-%08x\n",
       src_miu, dma_size, dst_miu, dst_end_miu);
    pr("EFUSE: regs: r00=%04x r04=%04x r38=%04x rBC=%04x\n",
       *(volatile u16*)(bank+0x00), *(volatile u16*)(bank+0x04),
       *(volatile u16*)(bank+0x38), *(volatile u16*)(bank+0xBC));

#if PHASE == 25
    /* GATE B-NOFIRE: everything set up, dump regs, NO DMA fire */
    pr("EFUSE: === NOFIRE DUMP ===\n");
    for (i = 0; i <= 0x5C; i += 4)
        pr("EFUSE: reg+%02x = %04x\n", i, *(volatile u16*)(bank + i));
    pr("EFUSE: reg+BC = %04x\n", *(volatile u16*)(bank + 0xBC));
    pr("EFUSE: Gate B-NOFIRE PASS — all setup OK, no DMA fired\n");
    goto out_reset;
#endif
    /* 12. FIRE DMA (from AESDMA_Start: clear then set bits 0,8 with RIU sync) */
    int done = 0, iters = 0;
    pr("EFUSE: firing DMA...\n");
    {
        volatile u16 h4, r0;
        /* Step 1: RIU sync + clear fire bits (AND 0xFEFE) */
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        *(volatile u16 *)(bank + 0x04) = h4; /* sync write-back */
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        r0 &= (u16)0xFEFE;
        *(volatile u16 *)(bank + 0x00) = r0;

        /* Step 2: RIU sync + set fire bits (OR 0x0101) */
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        *(volatile u16 *)(bank + 0x04) = h4; /* sync write-back */
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        r0 |= (u16)0x0101;
        *(volatile u16 *)(bank + 0x00) = r0;

        /* Poll done bit (reg+0xBC bit 0, from AESDMA_Get_AESDMA_IsFinished) */
        for (i = 0; i < 500000; i++) {
            if (*(volatile u16 *)(bank + 0xBC) & 1) {
                done = 1; iters = i; break;
            }
            iters = i;
        }
    }

    pr("EFUSE: done=%d iters=%d\n", done, iters);

    if (!done) {
        pr("EFUSE: FATAL DMA timeout\n");
        goto out_reset;
    }

    /* 12. Invalidate dst cache */
    cache_flush_range(dst_va, 4096);

    /* 13. Read and verify result */
    {
        u8 *d = (u8 *)dst_va;
        pr("EFUSE: OUT=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7],
           d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]);

#if PHASE == 20
        /* NIST expected ciphertext: 3ad77bb40d7a3660a89ecaf32466ef97 */
        static const u8 exp[16] = {
            0x3a,0xd7,0x7b,0xb4, 0x0d,0x7a,0x36,0x60,
            0xa8,0x9e,0xca,0xf3, 0x24,0x66,0xef,0x97
        };
        int match = 1;
        for (i = 0; i < 16; i++) if (d[i] != exp[i]) { match = 0; break; }
        pr("EFUSE: EXP=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           exp[0],exp[1],exp[2],exp[3],exp[4],exp[5],exp[6],exp[7],
           exp[8],exp[9],exp[10],exp[11],exp[12],exp[13],exp[14],exp[15]);
        pr("EFUSE: Gate B %s\n", match ? "PASS" : "FAIL");

#elif PHASE == 30
        /* Raw EFUSE encrypt result */
        pr("EFUSE: RAW (before reverse):\n");
        pr("EFUSE: RAW=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7],
           d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]);

        u8 abk[16];
        for (i = 0; i < 16; i++) abk[i] = d[i];
        byte_reverse(abk, 16);
        pr("EFUSE: AESBootKey=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           abk[0],abk[1],abk[2],abk[3],abk[4],abk[5],abk[6],abk[7],
           abk[8],abk[9],abk[10],abk[11],abk[12],abk[13],abk[14],abk[15]);

        /* Sanity: not zeros, not FF, not same as input */
        int bad = 1;
        for (i = 0; i < 16; i++) if (d[i] != 0x00) { bad = 0; break; }
        if (bad) { pr("EFUSE: WARNING all-zeros!\n"); }
        else {
            bad = 1;
            for (i = 0; i < 16; i++) if (d[i] != 0xFF) { bad = 0; break; }
            if (bad) pr("EFUSE: WARNING all-FF!\n");
        }

        /* Check against MBOOT default reversed key */
        static const u8 def[16] = {
            0xe0,0x10,0x01,0xff, 0x0f,0xaa,0x55,0xfc,
            0x92,0x4d,0x53,0x54, 0x41,0xff,0x07,0x00
        };
        int is_default = 1;
        for (i = 0; i < 16; i++) if (abk[i] != def[i]) { is_default = 0; break; }
        if (is_default)
            pr("EFUSE: NOTE: matches default key (EFUSE may be unprogrammed)\n");
        else
            pr("EFUSE: AESBootKey is DEVICE-SPECIFIC (not default)\n");

        pr("EFUSE: Gate C PASS — validate on PC with self-test vector\n");
#endif
    }

out_reset:
    /* 14. Clear DMA address registers */
    *(volatile u16 *)(bank + 0x08) = 0;
    *(volatile u16 *)(bank + 0x0C) = 0;
    *(volatile u16 *)(bank + 0x10) = 0;
    *(volatile u16 *)(bank + 0x14) = 0;
    *(volatile u16 *)(bank + 0x18) = 0;
    *(volatile u16 *)(bank + 0x1C) = 0;
    *(volatile u16 *)(bank + 0x20) = 0;
    *(volatile u16 *)(bank + 0x24) = 0;
    *(volatile u16 *)(bank + 0x00) = 0x0000;
    *(volatile u16 *)(bank + 0x04) = 0x8000;
    pr("EFUSE: DMA state cleaned\n");

#endif /* PHASE >= 20 */

    FREEP(src_va, 0);
    FREEP(dst_va, 0);
    pr("EFUSE: phase %d done\n", PHASE);
    return -1; /* intentional: auto-unload after one-shot work */
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    ((int(*)(const char*, ...))0xc018f80c)("EFUSE: unloaded\n");
}
