/*
 * aesdma_test.c — READ-ONLY: MIU config + register write test.
 * NO DMA START. Only reads bank pointers, MIU vars, writes regs, reads back.
 */
typedef unsigned int u32;
typedef unsigned short u16;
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
    { 0x0577f672, "module_layout"              },
    { 0x9e68cc60, "MDrv_AESDMA_Init"           },
    { 0xfc688a26, "MDrv_AESDMA_Reset"          },
};

extern int  MDrv_AESDMA_Init(u32 key, u32 niv);
extern int  MDrv_AESDMA_Reset(void);

int init_module(void);
void cleanup_module(void);
struct __ms {
    char p0[12]; char name[56]; char p1[152];
    void (*init)(void); char p2[284];
    void (*ext)(void); char p3[64];
};
static struct __ms __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
__this_module = {
    .name = "aesdma_test",
    .init = (void(*)(void))init_module,
    .ext  = (void(*)(void))cleanup_module
};

#define PR   ((int(*)(const char*, ...))0xc019b5d8)
#define KLN  ((void*(*)(const char*))0xc01dce84)

#define PAGE_OFFSET     0xC0000000U
#define PHYS_OFFSET     0x20200000U
#define MIU0_BUS_BASE   0x20000000U

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    int ret;

    pr("AESDMA_TEST: === MIU + REG TEST (no DMA start) ===\n");

    /* 1. Read MIU configuration variables */
    u32 *p;
    p = (u32 *)KLN("_u32MIU_num");
    if (p) pr("AESDMA_TEST: MIU_num = %u (hi=%u)\n", *(volatile u32 *)p, *(volatile u32 *)((u32)p + 4));
    else   pr("AESDMA_TEST: MIU_num NOT FOUND\n");

    p = (u32 *)KLN("_u32MIU1_Addr");
    if (p) pr("AESDMA_TEST: MIU1_Addr = %08x:%08x\n", *(volatile u32 *)((u32)p + 4), *(volatile u32 *)p);

    p = (u32 *)KLN("_u32MIU2_Addr");
    if (p) pr("AESDMA_TEST: MIU2_Addr = %08x:%08x\n", *(volatile u32 *)((u32)p + 4), *(volatile u32 *)p);

    /* Also read MDrv_SYS MIU info */
    u32 (*get_miu0len)(void) = (u32(*)(void))KLN("MDrv_SYS_GetMIU0Length");
    u32 (*get_miu1base)(void) = (u32(*)(void))KLN("MDrv_SYS_GetMIU1Base");
    u32 (*get_miu1busbase)(void) = (u32(*)(void))KLN("MDrv_SYS_GetMIU1BusBase");
    if (get_miu0len) pr("AESDMA_TEST: SYS_MIU0_Len = %08x\n", get_miu0len());
    if (get_miu1base) pr("AESDMA_TEST: SYS_MIU1_Base = %08x\n", get_miu1base());
    if (get_miu1busbase) pr("AESDMA_TEST: SYS_MIU1_BusBase = %08x\n", get_miu1busbase());

    /* 2. Init + Reset */
    ret = MDrv_AESDMA_Init(0, 0);
    pr("AESDMA_TEST: Init=%d\n", ret);
    ret = MDrv_AESDMA_Reset();
    pr("AESDMA_TEST: Reset=%d\n", ret);

    /* 3. Get bank pointer dynamically */
    u32 *ctrl_p = (u32 *)KLN("_AESDMACtrl");
    if (!ctrl_p) { pr("AESDMA_TEST: NO _AESDMACtrl\n"); return 0; }
    u32 bank = *(volatile u32 *)ctrl_p;
    pr("AESDMA_TEST: bank=%08x\n", bank);
    if (!bank) return 0;

    /* 4. Allocate test memory */
    unsigned long (*gfp_fn)(unsigned int, unsigned int) =
        (unsigned long(*)(unsigned int, unsigned int))0xc0287db0;
    void (*free_fn)(unsigned long, unsigned int) =
        (void(*)(unsigned long, unsigned int))0xc0287e18;

    unsigned long src_va = gfp_fn(0xCC0, 0);
    unsigned long dst_va = gfp_fn(0xCC0, 0);
    if (!src_va || !dst_va) {
        pr("AESDMA_TEST: alloc failed\n");
        if (src_va) free_fn(src_va, 0);
        if (dst_va) free_fn(dst_va, 0);
        return 0;
    }

    u32 src_pa = (u32)src_va - PAGE_OFFSET + PHYS_OFFSET;
    u32 dst_pa = (u32)dst_va - PAGE_OFFSET + PHYS_OFFSET;
    u32 src_miu = src_pa - MIU0_BUS_BASE;
    u32 dst_miu = dst_pa - MIU0_BUS_BASE;

    pr("AESDMA_TEST: src_va=%08x src_pa=%08x src_miu=%08x\n",
       (u32)src_va, src_pa, src_miu);
    pr("AESDMA_TEST: dst_va=%08x dst_pa=%08x dst_miu=%08x\n",
       (u32)dst_va, dst_pa, dst_miu);

    /* 5. Write cipher mode + EFUSE (safe, tested before) */
    {
        volatile u16 h = *(volatile u16 *)(bank + 0x3C);
        volatile u16 l = *(volatile u16 *)(bank + 0x38);
        *(volatile u16 *)(bank + 0x3C) = h;
        h = *(volatile u16 *)(bank + 0x3C);
        l = *(volatile u16 *)(bank + 0x38);
        l = (l & ~(u16)0x00B0) | 0x1000;
        *(volatile u16 *)(bank + 0x38) = l;
    }
    *(volatile u16 *)(bank + 0x04) = 0x8300;
    {
        volatile u16 r0 = *(volatile u16 *)(bank + 0x00);
        r0 &= ~(u16)2;
        *(volatile u16 *)(bank + 0x00) = r0;
    }

    /* 6. Write PA addresses to registers (NO START!) */
    *(volatile u16 *)(bank + 0x08) = (u16)(src_pa & 0xFFFF);
    *(volatile u16 *)(bank + 0x0C) = (u16)(src_pa >> 16);
    *(volatile u16 *)(bank + 0x10) = (u16)((src_pa + 63) & 0xFFFF);
    *(volatile u16 *)(bank + 0x14) = (u16)((src_pa + 63) >> 16);
    *(volatile u16 *)(bank + 0x18) = (u16)(dst_pa & 0xFFFF);
    *(volatile u16 *)(bank + 0x1C) = (u16)(dst_pa >> 16);
    *(volatile u16 *)(bank + 0x20) = (u16)((dst_pa + 63) & 0xFFFF);
    *(volatile u16 *)(bank + 0x24) = (u16)((dst_pa + 63) >> 16);

    /* Read back */
    pr("AESDMA_TEST: PA regs: src=%04x:%04x end=%04x:%04x\n",
       *(volatile u16 *)(bank + 0x0C), *(volatile u16 *)(bank + 0x08),
       *(volatile u16 *)(bank + 0x14), *(volatile u16 *)(bank + 0x10));
    pr("AESDMA_TEST: PA regs: dst=%04x:%04x dend=%04x:%04x\n",
       *(volatile u16 *)(bank + 0x1C), *(volatile u16 *)(bank + 0x18),
       *(volatile u16 *)(bank + 0x24), *(volatile u16 *)(bank + 0x20));

    /* 7. Now overwrite with MIU addresses */
    *(volatile u16 *)(bank + 0x08) = (u16)(src_miu & 0xFFFF);
    *(volatile u16 *)(bank + 0x0C) = (u16)(src_miu >> 16);
    *(volatile u16 *)(bank + 0x10) = (u16)((src_miu + 63) & 0xFFFF);
    *(volatile u16 *)(bank + 0x14) = (u16)((src_miu + 63) >> 16);
    *(volatile u16 *)(bank + 0x18) = (u16)(dst_miu & 0xFFFF);
    *(volatile u16 *)(bank + 0x1C) = (u16)(dst_miu >> 16);
    *(volatile u16 *)(bank + 0x20) = (u16)((dst_miu + 63) & 0xFFFF);
    *(volatile u16 *)(bank + 0x24) = (u16)((dst_miu + 63) >> 16);

    pr("AESDMA_TEST: MIU regs: src=%04x:%04x end=%04x:%04x\n",
       *(volatile u16 *)(bank + 0x0C), *(volatile u16 *)(bank + 0x08),
       *(volatile u16 *)(bank + 0x14), *(volatile u16 *)(bank + 0x10));
    pr("AESDMA_TEST: MIU regs: dst=%04x:%04x dend=%04x:%04x\n",
       *(volatile u16 *)(bank + 0x1C), *(volatile u16 *)(bank + 0x18),
       *(volatile u16 *)(bank + 0x24), *(volatile u16 *)(bank + 0x20));

    pr("AESDMA_TEST: reg04=%04x reg38=%04x BC=%04x\n",
       *(volatile u16 *)(bank + 0x04),
       *(volatile u16 *)(bank + 0x38),
       *(volatile u16 *)(bank + 0xBC));

    /* Reset addresses to avoid any stale config */
    *(volatile u16 *)(bank + 0x08) = 0;
    *(volatile u16 *)(bank + 0x0C) = 0;
    *(volatile u16 *)(bank + 0x10) = 0;
    *(volatile u16 *)(bank + 0x14) = 0;
    *(volatile u16 *)(bank + 0x18) = 0;
    *(volatile u16 *)(bank + 0x1C) = 0;
    *(volatile u16 *)(bank + 0x20) = 0;
    *(volatile u16 *)(bank + 0x24) = 0;

    pr("AESDMA_TEST: === NO DMA START DONE ===\n");
    free_fn(src_va, 0);
    free_fn(dst_va, 0);
    return 0;
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    int (*pr)(const char *, ...) = PR;
    pr("AESDMA_TEST: unloaded\n");
}
