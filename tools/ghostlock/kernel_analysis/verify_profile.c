/*
 * GhostLock Profile Runtime Verification Tool
 * Run on TCL 32S5K with root access to verify/calibrate profile values.
 *
 * Build: arm-linux-gnueabihf-gcc -static -O2 -o verify_profile verify_profile.c
 * Run:   ./verify_profile  (as root on TV)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <errno.h>

static int kmem_fd = -1;

static int kmem_open(void) {
    kmem_fd = open("/dev/kmem", O_RDONLY);
    if (kmem_fd < 0) {
        kmem_fd = open("/proc/kcore", O_RDONLY);
        if (kmem_fd < 0) {
            fprintf(stderr, "Cannot open /dev/kmem or /proc/kcore: %s\n", strerror(errno));
            fprintf(stderr, "Trying /dev/mem as fallback...\n");
            kmem_fd = open("/dev/mem", O_RDONLY);
            if (kmem_fd < 0) {
                fprintf(stderr, "Cannot open /dev/mem: %s\n", strerror(errno));
                return -1;
            }
        }
    }
    return 0;
}

static int kread_u32(uint32_t kaddr, uint32_t *out) {
    if (lseek(kmem_fd, (off_t)kaddr, SEEK_SET) < 0)
        return -1;
    if (read(kmem_fd, out, 4) != 4)
        return -1;
    return 0;
}

static void check_mem_map(void) {
    printf("\n=== MEMORY MODEL ===\n");

    uint32_t mem_map_val = 0;
    if (kread_u32(0xc13302c8, &mem_map_val) == 0) {
        printf("mem_map (0xc13302c8): 0x%08x\n", mem_map_val);
        if (mem_map_val == 0) {
            printf("  WARNING: mem_map is NULL! SPARSEMEM not setting global mem_map.\n");
            printf("  Need SPARSEMEM-aware page-to-VA conversion.\n");
        } else if (mem_map_val >= 0xc0000000 && mem_map_val < 0xf0000000) {
            printf("  OK: mem_map points to kernel memory\n");
        } else {
            printf("  UNEXPECTED value\n");
        }
    } else {
        printf("  FAILED to read mem_map\n");
    }

    uint32_t mem_section_val = 0;
    if (kread_u32(0xc1331008, &mem_section_val) == 0) {
        printf("mem_section (0xc1331008): 0x%08x\n", mem_section_val);
    }

    printf("\nSPARSEMEM sections (reading section_mem_map for sections 2-5):\n");
    if (mem_section_val && mem_section_val >= 0xc0000000) {
        for (int sec = 0; sec < 8; sec++) {
            uint32_t sec_ptr = 0;
            if (kread_u32(mem_section_val + sec * 4, &sec_ptr) == 0 && sec_ptr) {
                uint32_t sec_mem_map = 0;
                if (kread_u32(sec_ptr, &sec_mem_map) == 0) {
                    printf("  section[%d]: ptr=0x%08x, section_mem_map=0x%08x\n",
                           sec, sec_ptr, sec_mem_map & ~0x3);
                }
            }
        }
    }
}

static void check_futex_hash(void) {
    printf("\n=== FUTEX HASH ===\n");

    uint32_t hashsize = 0, queues = 0;
    if (kread_u32(0xc12212d8, &hashsize) == 0)
        printf("futex_hashsize (0xc12212d8): %u (0x%x)\n", hashsize, hashsize);
    else
        printf("  FAILED to read futex_hashsize\n");

    if (kread_u32(0xc12212d0, &queues) == 0)
        printf("futex_queues (0xc12212d0): 0x%08x\n", queues);
    else
        printf("  FAILED to read futex_queues\n");
}

static void check_selinux(void) {
    printf("\n=== SELINUX STATE ===\n");

    uint32_t state_word = 0;
    if (kread_u32(0xc1339670, &state_word) == 0) {
        printf("selinux_state (0xc1339670): 0x%08x\n", state_word);
        printf("  disabled:     %u (byte +0)\n", (state_word >> 0) & 0xFF);
        printf("  enforcing:    %u (byte +1)\n", (state_word >> 8) & 0xFF);
        printf("  checkreqprot: %u (byte +2)\n", (state_word >> 16) & 0xFF);
        printf("  initialized:  %u (byte +3)\n", (state_word >> 24) & 0xFF);
    } else {
        printf("  FAILED to read selinux_state\n");
    }

    uint32_t ss_ptr = 0;
    if (kread_u32(0xc1339670 + 0x10, &ss_ptr) == 0) {
        printf("selinux_state.ss (@ +0x10): 0x%08x\n", ss_ptr);
        if (ss_ptr >= 0xc0000000) {
            uint32_t status_page = 0;
            if (kread_u32(ss_ptr + 0x118, &status_page) == 0)
                printf("  ss->status_page (@ ss+0x118): 0x%08x\n", status_page);
        }
    }
}

static void check_page_struct_size(void) {
    printf("\n=== PAGE STRUCT SIZE ===\n");

    uint32_t mem_map_val = 0;
    if (kread_u32(0xc13302c8, &mem_map_val) != 0 || mem_map_val == 0) {
        printf("  Cannot determine: mem_map is NULL or unreadable\n");
        return;
    }

    uint32_t page0_flags = 0, page1_flags = 0;
    for (int stride = 32; stride <= 48; stride += 4) {
        if (kread_u32(mem_map_val, &page0_flags) == 0 &&
            kread_u32(mem_map_val + stride, &page1_flags) == 0) {
            printf("  stride %2d: page[0].flags=0x%08x, page[1].flags=0x%08x\n",
                   stride, page0_flags, page1_flags);
        }
    }
    printf("  Expected: page_struct_size = 36 (look for valid flags at stride 36)\n");
}

static void check_init_task(void) {
    printf("\n=== INIT_TASK VERIFICATION ===\n");

    char comm[17] = {0};
    for (int i = 0; i < 16; i++) {
        uint32_t word = 0;
        if (kread_u32(0xc1229700 + 0x50C + (i & ~3), &word) == 0)
            comm[i] = (word >> ((i & 3) * 8)) & 0xFF;
    }
    printf("init_task.comm: \"%s\" (expected: \"swapper\" or \"swapper/0\")\n", comm);

    uint32_t cred_ptr = 0;
    if (kread_u32(0xc1229700 + 0x508, &cred_ptr) == 0) {
        printf("init_task.cred: 0x%08x (expected: 0xc1234930 = init_cred)\n", cred_ptr);
    }
}

static void check_pfn_offset(void) {
    printf("\n=== PFN OFFSET ===\n");

    uint32_t val = 0;
    if (kread_u32(0xc0c023a0, &val) == 0)
        printf("Value at 0xc0c023a0 (profile pfn_offset): 0x%08x (expect 0x00020000)\n", val);
    else
        printf("  FAILED to read 0xc0c023a0\n");

    printf("\nPhysical memory from /proc/iomem:\n");
    FILE *f = fopen("/proc/iomem", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, "System RAM") || strstr(line, "Kernel"))
                printf("  %s", line);
        }
        fclose(f);
    }
}

int main(void) {
    printf("GhostLock Profile Verifier for TCL 32S5K\n");
    printf("=========================================\n");

    if (kmem_open() < 0) {
        printf("\nFallback: trying to read from /proc/kallsyms for some values\n");
        return 1;
    }

    check_init_task();
    check_mem_map();
    check_futex_hash();
    check_selinux();
    check_page_struct_size();
    check_pfn_offset();

    if (kmem_fd >= 0)
        close(kmem_fd);

    printf("\n=== DONE ===\n");
    printf("Update gl_profile_tcl32s5k.h with verified values.\n");
    return 0;
}
