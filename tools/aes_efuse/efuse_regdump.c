/* READ-ONLY register dump: AESDMA, EFUSE, IRQ config, security.
 * NO writes, NO DMA, completely safe. */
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
__this_module = { .name = "efuse_regdump",
    .init = (void(*)(void))init_module, .ext = (void(*)(void))cleanup_module };

#define PR    ((int(*)(const char*, ...))0xc018f80c)

static void dump_bank(int (*pr)(const char*,...), const char *name, u32 base, int count)
{
    int i;
    pr("RDUMP: --- %s (base=%08x) ---\n", name, base);
    for (i = 0; i < count; i += 4) {
        u16 v0 = *(volatile u16 *)(base + i*4);
        u16 v1 = (i+1 < count) ? *(volatile u16 *)(base + (i+1)*4) : 0;
        u16 v2 = (i+2 < count) ? *(volatile u16 *)(base + (i+2)*4) : 0;
        u16 v3 = (i+3 < count) ? *(volatile u16 *)(base + (i+3)*4) : 0;
        pr("RDUMP: +%02x: %04x %04x %04x %04x\n", i, v0, v1, v2, v3);
    }
}

int __attribute__((section(".init.text"), used, externally_visible)) init_module(void)
{
    int (*pr)(const char *, ...) = PR;
    int i;

    pr("RDUMP: === Comprehensive register dump (READ-ONLY) ===\n");

    /* 1. AESDMA Control registers (_AESDMACtrl) */
    dump_bank(pr, "AESDMACtrl", 0xFD247940U, 48);
    /* Extra high registers */
    pr("RDUMP: AESDMACtrl+BC = %04x (done flag)\n",
       *(volatile u16*)(0xFD247940U + 0xBC));

    /* 2. AESDMA Key registers (bank+0x40 to bank+0x5C) */
    pr("RDUMP: --- AESDMA Key Regs ---\n");
    for (i = 0; i < 8; i++)
        pr("RDUMP: key[%d] = %04x\n", i,
           *(volatile u16*)(0xFD247940U + 0x40 + i*4));

    /* 3. DMASECURECtrl */
    dump_bank(pr, "DMASECURECtrl", 0xFD227B40U, 48);

    /* 4. AESDMAClk */
    pr("RDUMP: --- AESDMAClk ---\n");
    pr("RDUMP: clk+00=%04x clk+04=%04x clk+08=%04x\n",
       *(volatile u16*)0xFD201460U,
       *(volatile u16*)0xFD201464U,
       *(volatile u16*)0xFD201468U);

    /* 5. AESDSCMB7 */
    dump_bank(pr, "AESDSCMB7", 0xFD2E7B00U, 24);

    /* 6. AESDSCMB6 */
    dump_bank(pr, "AESDSCMB6", 0xFD2E7A00U, 8);

    /* 7. Check for EFUSE controller banks */
    /* Common MStar EFUSE addresses: 0x1038xx, 0x0038xx */
    /* RIU: 0xFD000000 + bank*0x200 */
    /* Bank 0x1038 → 0xFD000000 + 0x1038*0x200 = 0xFD207000 */
    /* Bank 0x0038 → 0xFD000000 + 0x0038*0x200 = 0xFD007000 */
    /* Bank 0x2004 (EFUSE for some MTK) → 0xFD000000 + 0x2004*0x200 = 0xFD400800 */
    dump_bank(pr, "EFUSE_0x1038", 0xFD207000U, 32);
    dump_bank(pr, "EFUSE_0x0038", 0xFD007000U, 32);

    /* 8. OTP/EFUSE bank 0x004E (common on MT92xx) */
    /* Bank 0x004E → 0xFD000000 + 0x4E*0x200 = 0xFD009C00 */
    dump_bank(pr, "OTP_0x004E", 0xFD009C00U, 32);

    /* 9. MAILBOX / PM_EFUSE banks (PM domain) */
    /* PM RIU base typically 0xFD000000 for PM banks too */
    /* Check bank 0x002000 area (EFUSE keys) */
    
    /* 10. Check IRQ status for AESDMA */
    /* AESDMA IRQ is typically in bank 0x1019 (FIQ) or 0x101E (IRQ) */
    pr("RDUMP: --- IRQ/FIQ status ---\n");
    /* Bank 0x1019 → 0xFD203200 */
    pr("RDUMP: FIQ(0x1019) mask: ");
    for (i = 0; i < 8; i++)
        pr("%04x ", *(volatile u16*)(0xFD203200U + i*4));
    pr("\n");
    pr("RDUMP: FIQ(0x1019) status: ");
    for (i = 8; i < 16; i++)
        pr("%04x ", *(volatile u16*)(0xFD203200U + i*4));
    pr("\n");

    /* Bank 0x101E → 0xFD203C00 */
    pr("RDUMP: IRQ(0x101E) mask: ");
    for (i = 0; i < 8; i++)
        pr("%04x ", *(volatile u16*)(0xFD203C00U + i*4));
    pr("\n");
    pr("RDUMP: IRQ(0x101E) status: ");
    for (i = 8; i < 16; i++)
        pr("%04x ", *(volatile u16*)(0xFD203C00U + i*4));
    pr("\n");

    pr("RDUMP: === Done ===\n");
    return -1; /* unload immediately */
}

void __attribute__((section(".exit.text"), used, externally_visible)) cleanup_module(void)
{
    ((int(*)(const char*, ...))0xc018f80c)("RDUMP: unloaded\n");
}
