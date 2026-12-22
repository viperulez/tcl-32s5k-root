/* Minimal AES DMA test — just verify DMA address works */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <setjmp.h>

#define MIU0_BUS_BASE 0x20000000U

static jmp_buf jb;
static volatile int trying = 0;
static void sh(int s) { if (trying) longjmp(jb, 1); _exit(139); }

#define S(msg, code) do { \
    fprintf(stderr, "%s", msg); \
    trying = 1; \
    if (setjmp(jb) == 0) { code; trying = 0; fprintf(stderr, " OK\n"); } \
    else { trying = 0; fprintf(stderr, " SEGFAULT\n"); } \
} while(0)

static unsigned int get_pa(void *va) {
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) return 0;
    unsigned long long info;
    off_t off = ((unsigned long)va / 4096) * 8;
    unsigned int pa = 0;
    if (pread(fd, &info, 8, off) == 8 && (info & (1ULL << 63)))
        pa = (unsigned int)((info & ((1ULL << 55) - 1)) * 4096 + ((unsigned long)va & 4095));
    close(fd);
    return pa;
}

int main() {
    signal(SIGSEGV, sh); signal(SIGBUS, sh);

    fprintf(stderr, "=== DMA TEST ===\n");

    void *lib = dlopen("/vendor/lib/libutopia.so", RTLD_LAZY);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }

    int (*MDrv_MMIO_Init)(void) = dlsym(lib, "MDrv_MMIO_Init");
    int (*MDrv_SYS_GlobalInit)(void) = dlsym(lib, "MDrv_SYS_GlobalInit");
    int (*_MDrv_AESDMA_Init)(unsigned int, unsigned int) = dlsym(lib, "_MDrv_AESDMA_Init");
    int (*_MDrv_AESDMA_NormalReset)(void) = dlsym(lib, "_MDrv_AESDMA_NormalReset");
    int (*_MDrv_AESDMA_SelEng)(int) = dlsym(lib, "_MDrv_AESDMA_SelEng");
    void (*AESDMA_Enable_Clk)(void) = dlsym(lib, "AESDMA_Enable_Clk");
    void (*AESDMA_Start)(void) = dlsym(lib, "AESDMA_Start");
    int (*AESDMA_Get_AESDMA_IsFinished)(void) = dlsym(lib, "AESDMA_Get_AESDMA_IsFinished");
    void (*AESDMA_Set_FileinDesc)(unsigned int, int, unsigned int) = dlsym(lib, "AESDMA_Set_FileinDesc");
    void (*AESDMA_Set_FileoutDesc)(unsigned int, int, unsigned int) = dlsym(lib, "AESDMA_Set_FileoutDesc");
    void (*AESDMA_HW_Patch)(void) = dlsym(lib, "AESDMA_HW_Patch");
    void (*AESDMA_Set_CipherKey)(const unsigned char*) = dlsym(lib, "AESDMA_Set_CipherKey");

    S("SYS_GlobalInit", MDrv_SYS_GlobalInit());
    S("MMIO_Init", MDrv_MMIO_Init());
    S("AESDMA_Init", _MDrv_AESDMA_Init(0, 0x1000));
    S("Enable_Clk", AESDMA_Enable_Clk());
    S("NormalReset", _MDrv_AESDMA_NormalReset());

    /* Allocate buffer — simple malloc, touch it */
    unsigned char *buf = (unsigned char*)malloc(8192);
    if (!buf) { fprintf(stderr, "malloc fail\n"); return 1; }
    memset(buf, 0, 8192);

    /* Write plaintext at offset 0 */
    unsigned char pt[16] = "MStarHmacKey";
    memcpy(buf, pt, 16);

    /* Get PA */
    unsigned int pa = get_pa(buf);
    fprintf(stderr, "VA=%p PA=0x%08x BA=0x%08x\n", buf, pa, pa ? pa - MIU0_BUS_BASE : 0);

    if (!pa) { fprintf(stderr, "pagemap failed\n"); free(buf); return 1; }

    unsigned int ba = pa - MIU0_BUS_BASE;

    /* Set SW key */
    unsigned char key[16] = "MStarCommonTAKey";
    S("Set_CipherKey", AESDMA_Set_CipherKey(key));
    S("SelEng(0)", _MDrv_AESDMA_SelEng(0));

    /* Use same page, output at +256 */
    fprintf(stderr, "DMA IN=0x%08x OUT=0x%08x SIZE=16\n", ba, ba + 256);
    S("FileinDesc", AESDMA_Set_FileinDesc(ba, 0, 16));
    S("FileoutDesc", AESDMA_Set_FileoutDesc(ba + 256, 0, 16));
    S("HW_Patch", AESDMA_HW_Patch());

    fprintf(stderr, "Starting AES...\n");
    S("Start", AESDMA_Start());

    /* Poll with short timeout */
    int fin = 0;
    for (int i = 0; i < 100; i++) {
        trying = 1;
        if (setjmp(jb) == 0) { fin = AESDMA_Get_AESDMA_IsFinished(); trying = 0; }
        else { trying = 0; break; }
        if (fin) break;
        usleep(1000);
    }
    fprintf(stderr, "Finished=%d\n", fin);

    /* Check output */
    fprintf(stderr, "Input:  ");
    for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", buf[i]);
    fprintf(stderr, "\nOutput: ");
    for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", buf[256+i]);
    fprintf(stderr, "\nExpect: 598405758a27d737a2b7295706a68aea\n");

    free(buf);
    dlclose(lib);
    return 0;
}
