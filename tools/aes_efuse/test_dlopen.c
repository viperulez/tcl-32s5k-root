#include <stdio.h>
#include <dlfcn.h>

int main() {
    printf("test_dlopen: starting\n");
    fflush(stdout);

    printf("Trying dlopen libutopia.so...\n");
    fflush(stdout);

    void *lib = dlopen("/vendor/lib/libutopia.so", RTLD_LAZY);
    if (!lib) {
        printf("dlopen FAILED: %s\n", dlerror());
        fflush(stdout);
        return 1;
    }

    printf("dlopen OK: %p\n", lib);
    fflush(stdout);

    void *sym = dlsym(lib, "UtopiaOpen");
    printf("UtopiaOpen: %p\n", sym);

    sym = dlsym(lib, "HAL_AESDMA_SetBank");
    printf("HAL_AESDMA_SetBank: %p\n", sym);

    sym = dlsym(lib, "_MDrv_AESDMA_SetKeySel");
    printf("_MDrv_AESDMA_SetKeySel: %p\n", sym);

    fflush(stdout);
    dlclose(lib);
    printf("dlclose OK\n");
    return 0;
}
