/* Ultra-safe AES DMA test: HAL-only, no mutex functions, no NormalReset */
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

int main(int argc, char **argv) {
    signal(SIGSEGV, sh); signal(SIGBUS, sh);
    int mode = argc > 1 ? atoi(argv[1]) : 0;

    fprintf(stderr, "=== AES SAFE TEST mode=%d ===\n", mode);

    void *lib = dlopen("/vendor/lib/libutopia.so", RTLD_LAZY);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }

    int (*MDrv_MMIO_Init)(void) = dlsym(lib, "MDrv_MMIO_Init");
    int (*MDrv_SYS_GlobalInit)(void) = dlsym(lib, "MDrv_SYS_GlobalInit");
    int (*_MDrv_AESDMA_Init)(unsigned int, unsigned int) = dlsym(lib, "_MDrv_AESDMA_Init");
    int (*_MDrv_AESDMA_SelEng)(int) = dlsym(lib, "_MDrv_AESDMA_SelEng");
    void (*AESDMA_Enable_Clk)(void) = dlsym(lib, "AESDMA_Enable_Clk");
    void (*AESDMA_Start)(void) = dlsym(lib, "AESDMA_Start");
    int (*AESDMA_Get_AESDMA_IsFinished)(void) = dlsym(lib, "AESDMA_Get_AESDMA_IsFinished");
    void (*AESDMA_Set_FileinDesc)(unsigned int, int, unsigned int) = dlsym(lib, "AESDMA_Set_FileinDesc");
    void (*AESDMA_Set_FileoutDesc)(unsigned int, int, unsigned int) = dlsym(lib, "AESDMA_Set_FileoutDesc");
    void (*AESDMA_HW_Patch)(void) = dlsym(lib, "AESDMA_HW_Patch");
    void (*AESDMA_Set_CipherKey)(const unsigned char*) = dlsym(lib, "AESDMA_Set_CipherKey");
    void (*AESDMA_Sel_SecureKey)(void) = dlsym(lib, "AESDMA_Sel_SecureKey");
    int (*AESDMA_IsSecretKeyInNormalBank)(void) = dlsym(lib, "AESDMA_IsSecretKeyInNormalBank");
    /* HAL-level reset (direct register write, no mutex) */
    void (*AESDMA_Reset)(void) = dlsym(lib, "AESDMA_Reset");
    int (*AESDMA_Get_AESDMA_Status)(void) = dlsym(lib, "AESDMA_Get_AESDMA_Status");

    fprintf(stderr, "AESDMA_Reset=%p AESDMA_Start=%p\n", AESDMA_Reset, AESDMA_Start);

    /* Phase 1: Init (same as v3 that worked) */
    trying = 1; if (setjmp(jb)==0) { MDrv_SYS_GlobalInit(); trying=0; fprintf(stderr,"SYS_GlobalInit OK\n"); }
    else { trying=0; fprintf(stderr,"SYS_GlobalInit SEGFAULT\n"); }

    trying = 1; if (setjmp(jb)==0) { MDrv_MMIO_Init(); trying=0; fprintf(stderr,"MMIO_Init OK\n"); }
    else { trying=0; fprintf(stderr,"MMIO_Init SEGFAULT\n"); }

    trying = 1; if (setjmp(jb)==0) { _MDrv_AESDMA_Init(0, 0x1000); trying=0; fprintf(stderr,"AESDMA_Init OK\n"); }
    else { trying=0; fprintf(stderr,"AESDMA_Init SEGFAULT\n"); }

    trying = 1; if (setjmp(jb)==0) { AESDMA_Enable_Clk(); trying=0; fprintf(stderr,"Enable_Clk OK\n"); }
    else { trying=0; fprintf(stderr,"Enable_Clk SEGFAULT\n"); }

    if (mode == 0) {
        fprintf(stderr, "Mode 0: init only. Pass 1 for SW key test, 2 for EFUSE.\n");
        dlclose(lib); return 0;
    }

    /* Phase 2: HAL-level reset (no mutex!) */
    if (AESDMA_Reset) {
        trying = 1; if (setjmp(jb)==0) { AESDMA_Reset(); trying=0; fprintf(stderr,"AESDMA_Reset OK\n"); }
        else { trying=0; fprintf(stderr,"AESDMA_Reset SEGFAULT\n"); }
    }

    /* Phase 3: Set key and engine */
    if (mode == 1) {
        unsigned char key[16] = "MStarCommonTAKey";
        trying = 1; if (setjmp(jb)==0) { AESDMA_Set_CipherKey(key); trying=0; fprintf(stderr,"Set_CipherKey OK\n"); }
        else { trying=0; fprintf(stderr,"Set_CipherKey SEGFAULT\n"); }
    } else {
        trying = 1; if (setjmp(jb)==0) { AESDMA_Sel_SecureKey(); trying=0; fprintf(stderr,"Sel_SecureKey OK\n"); }
        else { trying=0; fprintf(stderr,"Sel_SecureKey SEGFAULT\n"); }

        int nb = -1;
        trying = 1; if (setjmp(jb)==0) { nb = AESDMA_IsSecretKeyInNormalBank(); trying=0; fprintf(stderr,"IsNormalBank=%d (0=EFUSE)\n", nb); }
        else { trying=0; fprintf(stderr,"IsNormalBank SEGFAULT\n"); }
    }

    trying = 1; if (setjmp(jb)==0) { _MDrv_AESDMA_SelEng(0); trying=0; fprintf(stderr,"SelEng(0) OK\n"); }
    else { trying=0; fprintf(stderr,"SelEng SEGFAULT\n"); }

    /* Phase 4: Buffer */
    unsigned char *buf = (unsigned char*)malloc(4096);
    memset(buf, 0, 4096);
    unsigned char pt[16] = "MStarHmacKey";
    memcpy(buf, pt, 16);

    unsigned int pa = get_pa(buf);
    if (!pa) { fprintf(stderr, "pagemap failed\n"); free(buf); dlclose(lib); return 1; }

    unsigned int ba = pa - MIU0_BUS_BASE;
    fprintf(stderr, "VA=%p PA=0x%08x BA=0x%08x\n", buf, pa, ba);
    fprintf(stderr, "DMA: in=0x%08x out=0x%08x size=16\n", ba, ba+256);

    /* Phase 5: Set DMA descriptors */
    trying = 1; if (setjmp(jb)==0) { AESDMA_Set_FileinDesc(ba, 0, 16); trying=0; fprintf(stderr,"FileinDesc OK\n"); }
    else { trying=0; fprintf(stderr,"FileinDesc SEGFAULT\n"); }

    trying = 1; if (setjmp(jb)==0) { AESDMA_Set_FileoutDesc(ba+256, 0, 16); trying=0; fprintf(stderr,"FileoutDesc OK\n"); }
    else { trying=0; fprintf(stderr,"FileoutDesc SEGFAULT\n"); }

    if (AESDMA_HW_Patch) {
        trying = 1; if (setjmp(jb)==0) { AESDMA_HW_Patch(); trying=0; fprintf(stderr,"HW_Patch OK\n"); }
        else { trying=0; fprintf(stderr,"HW_Patch SEGFAULT\n"); }
    }

    /* Phase 6: Start */
    fprintf(stderr, "Starting DMA AES...\n");
    trying = 1; if (setjmp(jb)==0) { AESDMA_Start(); trying=0; fprintf(stderr,"Start OK\n"); }
    else { trying=0; fprintf(stderr,"Start SEGFAULT\n"); free(buf); dlclose(lib); return 1; }

    /* Phase 7: Poll — very short timeout */
    int fin = 0;
    for (int i = 0; i < 50; i++) {
        trying = 1;
        if (setjmp(jb)==0) { fin = AESDMA_Get_AESDMA_IsFinished(); trying=0; }
        else { trying=0; fprintf(stderr,"IsFinished SEGFAULT\n"); break; }
        if (fin) break;
        usleep(1000);
    }
    fprintf(stderr, "Finished=%d\n", fin);

    if (AESDMA_Get_AESDMA_Status) {
        int st = 0;
        trying = 1; if (setjmp(jb)==0) { st = AESDMA_Get_AESDMA_Status(); trying=0; fprintf(stderr,"Status=0x%x\n", st); }
        else { trying=0; }
    }

    fprintf(stderr, "In:  ");
    for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", buf[i]);
    fprintf(stderr, "\nOut: ");
    for (int i = 0; i < 16; i++) fprintf(stderr, "%02x", buf[256+i]);
    fprintf(stderr, "\n");
    if (mode == 1) fprintf(stderr, "Exp: 598405758a27d737a2b7295706a68aea\n");

    free(buf);
    dlclose(lib);
    fprintf(stderr, "=== DONE ===\n");
    return 0;
}
