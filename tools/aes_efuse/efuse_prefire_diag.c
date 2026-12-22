/* Pre-fire diagnostic: dump ALL security regs, then fire.
 * Uses PA addresses (same as efuse_extract.c PHASE 20).
 * Goal: capture register state in dmesg before crash. */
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
__this_module = { .name = "efuse_diag",
    .init = (void(*)(void))init_module, .ext = (void(*)(void))cleanup_module };

#define PR    ((int(*)(const char*, ...))0xc018f80c)
#define GFP   ((ulong(*)(unsigned int, unsigned int))0xc02601cc)
#define FREEP ((void(*)(ulong, unsigned int))0xc0260204)
#define PAGE_OFFSET  0xC0000000U
#define PHYS_OFFSET  0x20200000U

static void cache_flush_range(ulong va, u32 size)
{
    ulong addr, end = va + size;
    for (addr = va & ~63UL; addr < end; addr += 64)
        __asm__ __volatile__("mcr p15, 0, %0, c7, c14, 1" :: "r"(addr) : "memory");
    __asm__ __volatile__("dsb\nisb" ::: "memory");
}

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    int i;
    u32 bank = 0xFD247940U;

    pr("DIAG: === Pre-fire diagnostic ===\n");

    /* 1. Read security registers BEFORE any writes */
    pr("DIAG: --- BEFORE RESET ---\n");
    pr("DIAG: CTRL regs (bank=%08x):\n", bank);
    for (i = 0; i <= 0x5C; i += 4)
        pr("DIAG: ctrl+%02x = %04x\n", i, *(volatile u16*)(bank + i));
    pr("DIAG: ctrl+BC = %04x\n", *(volatile u16*)(bank + 0xBC));

    pr("DIAG: DMASECURECtrl (0xFD227B40):\n");
    for (i = 0; i <= 0xBC; i += 4)
        pr("DIAG: sec+%02x = %04x\n", i, *(volatile u16*)(0xFD227B40U + i));

    pr("DIAG: AESDMAClk (0xFD201460):\n");
    for (i = 0; i <= 0x08; i += 4)
        pr("DIAG: clk+%02x = %04x\n", i, *(volatile u16*)(0xFD201460U + i));

    pr("DIAG: AESDSCMB7 (0xFD2E7B00):\n");
    for (i = 0; i <= 0x5C; i += 4)
        pr("DIAG: scmb7+%02x = %04x\n", i, *(volatile u16*)(0xFD2E7B00U + i));

    /* 2. Enable clock */
    {
        volatile u16 *clk_hi = (volatile u16 *)0xFD201464U;
        u16 cv = *clk_hi;
        cv &= ~(u16)0x01F0;
        cv |= (u16)0x1000;
        *clk_hi = cv;
        volatile u16 *clk_base = (volatile u16 *)0xFD201460U;
        u16 s = *clk_base; *clk_base = s;
    }

    /* 3. Clear DMASECURECtrl+3C bit 15 */
    {
        volatile u16 *sec3c = (volatile u16 *)(0xFD227B40U + 0x3C);
        volatile u16 *sec38 = (volatile u16 *)(0xFD227B40U + 0x38);
        u16 sh = *sec3c;
        u16 sl = *sec38;
        sh &= ~(u16)0x8000;
        *sec3c = sh;
        *sec38 = sl;
    }

    /* 4. Full reset */
    {
        u32 off;
        for (off = 0x00; off <= 0x98; off += 4)
            *(volatile u16 *)(bank + off) = 0x0000;
        *(volatile u16 *)(0xFD2E7B00U + 0x58) = 0x0000;
        *(volatile u16 *)(0xFD2E7B00U + 0x04) = 0x0000;
        *(volatile u16 *)(0xFD2E7B00U + 0x00) = 0x0000;
        *(volatile u16 *)(0xFD2E7A00U + 0x04) = 0x0000;
        *(volatile u16 *)(0xFD2E7A00U + 0x00) = 0x0201;
        *(volatile u16 *)(0xFD227B40U + 0xA0) = 0x0000;
        *(volatile u16 *)(0xFD227B40U + 0xA4) = 0x0000;
        for (off = 0x00; off <= 0x1C; off += 4)
            *(volatile u16 *)(0xFD245980U + off) = 0x0000;
        *(volatile u16 *)(bank + 0x38) =
            *(volatile u16 *)(bank + 0x38) & (u16)0xEDFF;
        *(volatile u16 *)(bank + 0x04) = 0x8000;
    }

    /* 5. Set cipher AES-128-ECB encrypt */
    {
        volatile u16 h4, r0;
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        h4 &= (u16)0x8CF3;
        *(volatile u16 *)(bank + 0x04) = h4;
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        r0 = (r0 & ~(u16)2) | (u16)1;
        *(volatile u16 *)(bank + 0x00) = r0;
    }

    /* 6. SW key, clear IRQ */
    {
        volatile u16 kh, kl;
        kh = *(volatile u16 *)(bank + 0x3C);
        kl = *(volatile u16 *)(bank + 0x38);
        *(volatile u16 *)(bank + 0x3C) = kh;
        kl = *(volatile u16 *)(bank + 0x38);
        kl &= ~(u16)0x10B0;
        *(volatile u16 *)(bank + 0x38) = kl;
    }

    /* 7. NIST key */
    {
        static const u8 nk[16] = {
            0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
            0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
        };
        for (i = 0; i < 8; i++)
            *(volatile u16 *)(bank + 0x40 + i*4) =
                (u16)nk[i*2] | ((u16)nk[i*2+1] << 8);
    }

    /* 8. Allocate + fill buffers */
    ulong src_va = GFP(0xCC0, 0);
    ulong dst_va = GFP(0xCC0, 0);
    if (!src_va || !dst_va) {
        pr("DIAG: FATAL alloc\n");
        if (src_va) FREEP(src_va, 0);
        if (dst_va) FREEP(dst_va, 0);
        return -1;
    }

    u32 src_pa = (u32)src_va - PAGE_OFFSET + PHYS_OFFSET;
    u32 dst_pa = (u32)dst_va - PAGE_OFFSET + PHYS_OFFSET;

    { u8 *s = (u8*)src_va; u8 *d = (u8*)dst_va; for (i=0;i<4096;i++) { s[i]=0; d[i]=0; } }
    {
        static const u8 np[16] = {
            0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
            0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a
        };
        u8 *s = (u8*)src_va;
        for (i = 0; i < 16; i++) s[i] = np[i];
    }

    cache_flush_range(src_va, 4096);
    cache_flush_range(dst_va, 4096);

    /* 9. Write addresses */
    u32 dma_size = 16;
    u32 dst_end = dst_pa + dma_size - 1;
    *(volatile u16 *)(bank + 0x08) = (u16)(src_pa & 0xFFFF);
    *(volatile u16 *)(bank + 0x0C) = (u16)(src_pa >> 16);
    *(volatile u16 *)(bank + 0x10) = (u16)(dma_size & 0xFFFF);
    *(volatile u16 *)(bank + 0x14) = (u16)(dma_size >> 16);
    *(volatile u16 *)(bank + 0x18) = (u16)(dst_pa & 0xFFFF);
    *(volatile u16 *)(bank + 0x1C) = (u16)(dst_pa >> 16);
    *(volatile u16 *)(bank + 0x20) = (u16)(dst_end & 0xFFFF);
    *(volatile u16 *)(bank + 0x24) = (u16)(dst_end >> 16);

    /* 10. FULL REGISTER DUMP AFTER SETUP (before fire) */
    pr("DIAG: --- AFTER SETUP (before fire) ---\n");
    pr("DIAG: src_pa=%08x dst_pa=%08x size=%u\n", src_pa, dst_pa, dma_size);
    for (i = 0; i <= 0x5C; i += 4)
        pr("DIAG: ctrl+%02x = %04x\n", i, *(volatile u16*)(bank + i));
    pr("DIAG: ctrl+BC = %04x\n", *(volatile u16*)(bank + 0xBC));

    pr("DIAG: DMASECURECtrl AFTER:\n");
    for (i = 0x38; i <= 0xA4; i += 4)
        pr("DIAG: sec+%02x = %04x\n", i, *(volatile u16*)(0xFD227B40U + i));

    pr("DIAG: AESDMAClk AFTER:\n");
    pr("DIAG: clk+00 = %04x clk+04 = %04x\n",
       *(volatile u16*)(0xFD201460U), *(volatile u16*)(0xFD201464U));

    pr("DIAG: AESDSCMB7+58 = %04x\n",
       *(volatile u16*)(0xFD2E7B00U + 0x58));

    /* 11. FIRE — this is where it crashes */
    pr("DIAG: === FIRING DMA NOW ===\n");
    {
        volatile u16 h4, r0;
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        *(volatile u16 *)(bank + 0x04) = h4;
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        r0 &= (u16)0xFEFE;
        *(volatile u16 *)(bank + 0x00) = r0;

        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        *(volatile u16 *)(bank + 0x04) = h4;
        h4 = *(volatile u16 *)(bank + 0x04);
        r0 = *(volatile u16 *)(bank + 0x00);
        r0 |= (u16)0x0101;
        pr("DIAG: writing r00=%04x (fire bits)\n", r0);
        *(volatile u16 *)(bank + 0x00) = r0;
        pr("DIAG: fire written, polling...\n");
    }

    /* 12. Poll done */
    int done = 0;
    for (i = 0; i < 500000; i++) {
        if (*(volatile u16 *)(bank + 0xBC) & 1) {
            done = 1; break;
        }
    }
    pr("DIAG: done=%d iters=%d\n", done, i);

    cache_flush_range(dst_va, 4096);
    {
        u8 *d = (u8*)dst_va;
        pr("DIAG: OUT=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7],
           d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15]);
    }

    /* Cleanup */
    *(volatile u16 *)(bank + 0x08) = 0;
    *(volatile u16 *)(bank + 0x0C) = 0;
    *(volatile u16 *)(bank + 0x10) = 0;
    *(volatile u16 *)(bank + 0x14) = 0;
    *(volatile u16 *)(bank + 0x18) = 0;
    *(volatile u16 *)(bank + 0x1C) = 0;
    *(volatile u16 *)(bank + 0x20) = 0;
    *(volatile u16 *)(bank + 0x24) = 0;
    *(volatile u16 *)(bank + 0x00) = 0;
    *(volatile u16 *)(bank + 0x04) = 0x8000;

    FREEP(src_va, 0);
    FREEP(dst_va, 0);
    pr("DIAG: done\n");
    return -1;
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    ((int(*)(const char*, ...))0xc018f80c)("DIAG: unloaded\n");
}
