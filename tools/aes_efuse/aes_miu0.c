/* AES EFUSE via AESDMA — MIU0 buffer allocation
 * Allocates many pages, scans pagemap for one with PA in MIU0 range
 * (PA 0x20200000-0x407fffff = BA 0x00200000-0x207fffff)
 * No NormalReset, no MsOS_VA2PA
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

#define MIU0_BUS_BASE 0x20000000U
#define MIU0_PA_MIN   0x20200000U
#define MIU0_PA_MAX   0x407fffffU
#define PAGES_TO_ALLOC 4096  /* 16 MB, should span both MIU regions */
#define PAGE_SIZE      4096

static unsigned int get_pa(int pmfd, void *va) {
    unsigned long long info;
    off_t off = ((unsigned long)va / PAGE_SIZE) * 8;
    if (pread(pmfd, &info, 8, off) != 8) return 0;
    if (!(info & (1ULL << 63))) return 0;
    return (unsigned int)((info & ((1ULL << 55) - 1)) * PAGE_SIZE);
}

int main(int argc, char **argv) {
    int mode = argc > 1 ? atoi(argv[1]) : 0;
    fprintf(stderr, "=== AES MIU0 mode=%d ===\n", mode);

    /* Step 1: Find a page in MIU0 */
    int pmfd = open("/proc/self/pagemap", O_RDONLY);
    if (pmfd < 0) { perror("pagemap"); return 1; }

    void *big = mmap(NULL, (size_t)PAGES_TO_ALLOC * PAGE_SIZE,
                     PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (big == MAP_FAILED) { perror("mmap"); return 1; }

    /* Touch all pages to ensure they're allocated */
    for (int i = 0; i < PAGES_TO_ALLOC; i++)
        ((volatile char*)big)[i * PAGE_SIZE] = 0;

    /* Scan for a MIU0 page */
    void *miu0_va = NULL;
    unsigned int miu0_pa = 0;
    int miu0_count = 0, miu1_count = 0;
    for (int i = 0; i < PAGES_TO_ALLOC; i++) {
        void *va = (char*)big + i * PAGE_SIZE;
        unsigned int pa = get_pa(pmfd, va);
        if (pa >= MIU0_PA_MIN && pa <= MIU0_PA_MAX) {
            miu0_count++;
            if (!miu0_va) { miu0_va = va; miu0_pa = pa; }
        } else if (pa > MIU0_PA_MAX) {
            miu1_count++;
        }
    }
    fprintf(stderr, "Pages: MIU0=%d MIU1=%d\n", miu0_count, miu1_count);

    if (!miu0_va) {
        fprintf(stderr, "ERROR: No MIU0 page found!\n");
        munmap(big, (size_t)PAGES_TO_ALLOC * PAGE_SIZE);
        close(pmfd);
        return 1;
    }

    unsigned int ba = miu0_pa - MIU0_BUS_BASE;
    fprintf(stderr, "Selected: VA=%p PA=0x%08x BA=0x%08x\n", miu0_va, miu0_pa, ba);

    /* Lock the page so it doesn't get swapped */
    mlock(miu0_va, PAGE_SIZE);

    /* Write plaintext at offset 0, output will be at offset 256 */
    memset(miu0_va, 0, PAGE_SIZE);
    unsigned char pt[16] = "MStarHmacKey";  /* +4 zero bytes */
    memcpy(miu0_va, pt, 16);

    if (mode == 0) {
        fprintf(stderr, "Mode 0: found MIU0 page. Pass 1 for SW test, 2 for EFUSE.\n");
        munmap(big, (size_t)PAGES_TO_ALLOC * PAGE_SIZE);
        close(pmfd);
        return 0;
    }

    /* Step 2: Load libutopia and init AESDMA */
    void *lib = dlopen("/vendor/lib/libutopia.so", RTLD_LAZY);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }

    int (*MDrv_MMIO_Init)(void) = dlsym(lib, "MDrv_MMIO_Init");
    int (*MDrv_SYS_GlobalInit)(void) = dlsym(lib, "MDrv_SYS_GlobalInit");
    int (*_MDrv_AESDMA_Init)(unsigned int, unsigned int) = dlsym(lib, "_MDrv_AESDMA_Init");
    int (*_MDrv_AESDMA_SelEng)(int) = dlsym(lib, "_MDrv_AESDMA_SelEng");
    void (*AESDMA_Enable_Clk)(void) = dlsym(lib, "AESDMA_Enable_Clk");
    void (*AESDMA_Reset)(void) = dlsym(lib, "AESDMA_Reset");
    void (*AESDMA_Start)(int) = dlsym(lib, "AESDMA_Start");
    int (*AESDMA_Get_AESDMA_IsFinished)(void) = dlsym(lib, "AESDMA_Get_AESDMA_IsFinished");
    void (*AESDMA_Set_FileinDesc)(unsigned int, int, unsigned int) = dlsym(lib, "AESDMA_Set_FileinDesc");
    void (*AESDMA_Set_FileoutDesc)(unsigned int, int, unsigned int) = dlsym(lib, "AESDMA_Set_FileoutDesc");
    void (*AESDMA_HW_Patch)(void) = dlsym(lib, "AESDMA_HW_Patch");
    void (*AESDMA_Set_CipherKey)(const unsigned char*) = dlsym(lib, "AESDMA_Set_CipherKey");
    void (*AESDMA_Sel_SecureKey)(void) = dlsym(lib, "AESDMA_Sel_SecureKey");
    int (*AESDMA_IsSecretKeyInNormalBank)(void) = dlsym(lib, "AESDMA_IsSecretKeyInNormalBank");

    /* Init sequence (same as v3 that worked without crash) */
    MDrv_SYS_GlobalInit();
    fprintf(stderr, "SYS_GlobalInit OK\n");
    MDrv_MMIO_Init();
    fprintf(stderr, "MMIO_Init OK\n");
    _MDrv_AESDMA_Init(0, 0x1000);
    fprintf(stderr, "AESDMA_Init OK\n");
    AESDMA_Enable_Clk();
    fprintf(stderr, "Enable_Clk OK\n");

    /* HAL-level reset (no mutex!) */
    AESDMA_Reset();
    fprintf(stderr, "AESDMA_Reset OK\n");

    /* Select key */
    if (mode == 1) {
        unsigned char key[16] = "MStarCommonTAKey";
        AESDMA_Set_CipherKey(key);
        fprintf(stderr, "SW key set\n");
    } else {
        AESDMA_Sel_SecureKey();
        int nb = AESDMA_IsSecretKeyInNormalBank();
        fprintf(stderr, "EFUSE key selected (NormalBank=%d, 0=EFUSE)\n", nb);
    }

    /* ECB mode */
    _MDrv_AESDMA_SelEng(0);
    fprintf(stderr, "ECB mode set\n");

    /* Flush cache before DMA */
    __builtin___clear_cache(miu0_va, (char*)miu0_va + PAGE_SIZE);

    /* ARM data sync barrier */
    asm volatile("mcr p15, 0, %0, c7, c10, 4" :: "r"(0) : "memory");

    /* Set DMA descriptors — input at BA, output at BA+0x100 */
    AESDMA_Set_FileinDesc(ba, 0, 16);
    fprintf(stderr, "FileinDesc(0x%08x, 0, 16) OK\n", ba);
    AESDMA_Set_FileoutDesc(ba + 0x100, 0, 16);
    fprintf(stderr, "FileoutDesc(0x%08x, 0, 16) OK\n", ba + 0x100);

    AESDMA_HW_Patch();
    fprintf(stderr, "HW_Patch OK\n");

    /* Start DMA */
    fprintf(stderr, "Starting DMA...\n");
    AESDMA_Start(1);
    fprintf(stderr, "Start(1) OK\n");

    /* Poll for completion */
    int fin = 0;
    for (int i = 0; i < 1000; i++) {
        fin = AESDMA_Get_AESDMA_IsFinished();
        if (fin) break;
        usleep(100);
    }
    fprintf(stderr, "Finished=%d\n", fin);

    /* Invalidate cache to see DMA result */
    asm volatile("mcr p15, 0, %0, c7, c10, 4" :: "r"(0) : "memory");

    /* Read results */
    unsigned char *out = (unsigned char*)miu0_va + 0x100;
    fprintf(stderr, "In:  ");
    for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", ((unsigned char*)miu0_va)[i]);
    fprintf(stderr, "\nOut: ");
    for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", out[i]);
    fprintf(stderr, "\n");

    if (mode == 1)
        fprintf(stderr, "Exp: 598405758a27d737a2b7295706a68aea\n");

    munmap(big, (size_t)PAGES_TO_ALLOC * PAGE_SIZE);
    close(pmfd);
    dlclose(lib);
    fprintf(stderr, "=== DONE ===\n");
    return 0;
}
