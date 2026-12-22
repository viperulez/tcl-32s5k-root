/* LD_PRELOAD shim: override MsOS_VA2PA to use /proc/self/pagemap */
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

/*
 * MsOS_VA2PA prototype from libutopia.so disassembly:
 *   uint64_t MsOS_VA2PA(uint32_t va)
 * Returns 64-bit PA in r0:r1 (ARM EABI), or 0xFFFFFFFFFFFFFFFF on failure.
 *
 * MI_OS_Va2Pa calls it and stores the result via strd to the output pointer.
 */
uint64_t MsOS_VA2PA(uint32_t va) {
    uint64_t pgsz = sysconf(_SC_PAGESIZE);
    uint64_t vaddr = (uint64_t)va;
    uint64_t page_num = vaddr / pgsz;

    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "[SHIM] pagemap open failed\n");
        return 0xFFFFFFFFFFFFFFFFULL;
    }

    uint64_t entry = 0;
    if (pread(fd, &entry, 8, page_num * 8) != 8) {
        close(fd);
        fprintf(stderr, "[SHIM] pagemap read failed for VA 0x%x\n", va);
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    close(fd);

    if (!(entry & (1ULL << 63))) {
        fprintf(stderr, "[SHIM] page not present for VA 0x%x\n", va);
        return 0xFFFFFFFFFFFFFFFFULL;
    }

    uint64_t pfn = entry & ((1ULL << 55) - 1);
    uint64_t pa = pfn * pgsz + (vaddr % pgsz);

    fprintf(stderr, "[SHIM] VA 0x%08x → PA 0x%llx\n", va, (unsigned long long)pa);
    return pa;
}
