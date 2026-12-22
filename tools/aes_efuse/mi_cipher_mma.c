/* MI_CIPHER with MMA allocation via libutopia.so */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <errno.h>

#define LOG(fmt, ...) do { \
    fprintf(stderr, "[%s] " fmt "\n", __func__, ##__VA_ARGS__); \
    fflush(stderr); \
} while(0)

static void hexdump(const char* label, const uint8_t* p, int n) {
    fprintf(stderr, "[DBG] %s: ", label);
    for (int i = 0; i < n; i++) fprintf(stderr, "%02x", p[i]);
    fprintf(stderr, "\n");
    fflush(stderr);
}

int main(int argc, char** argv) {
    int use_efuse = (argc > 1 && strcmp(argv[1], "--efuse") == 0);
    LOG("MI_CIPHER+MMA test — efuse=%d", use_efuse);

    /* Load libutopia.so for MMA functions */
    void* utopia = dlopen("libutopia.so", RTLD_NOW);
    if (!utopia) { LOG("dlopen libutopia: %s", dlerror()); return 1; }
    LOG("libutopia loaded");

    /* MMA functions */
    typedef int (*fn_void)(void);
    typedef int (*fn_alloc)(const char* tag, uint32_t size, uint64_t* out_pa);
    typedef int (*fn_map)(uint64_t pa, uint32_t size, int cached, void** out_va, int flag);
    typedef int (*fn_free)(uint64_t pa);
    typedef int (*fn_unmap)(void* va, uint32_t size);

    fn_void mma_init = (fn_void)dlsym(utopia, "MsOS_MMA_Init");
    fn_alloc mma_alloc = NULL;

    /* Try different function pointer signatures */
    void* alloc_sym = dlsym(utopia, "MsOS_MMA_Alloc");
    void* map_sym = dlsym(utopia, "MsOS_MMA_map");
    void* free_sym = dlsym(utopia, "MsOS_MMA_free");
    void* unmap_sym = dlsym(utopia, "MsOS_MMA_unmap");
    void* mapping_sym = dlsym(utopia, "MsOS_MPool_Mapping_v2");
    void* va2pa_sym = dlsym(utopia, "MsOS_VA2PA");

    LOG("MsOS_MMA_Init=%p", mma_init);
    LOG("MsOS_MMA_Alloc=%p", alloc_sym);
    LOG("MsOS_MMA_map=%p", map_sym);
    LOG("MsOS_MMA_free=%p", free_sym);
    LOG("MsOS_MPool_Mapping_v2=%p", mapping_sym);
    LOG("MsOS_VA2PA=%p", va2pa_sym);

    if (!mma_init || !alloc_sym) {
        LOG("Missing MMA symbols!");
        return 1;
    }

    /* Step 1: MMA Init */
    LOG("Calling MsOS_MMA_Init...");
    int ret = mma_init();
    LOG("MsOS_MMA_Init=%d", ret);

    /* Step 2: MMA Alloc - try different calling conventions */
    /* From disassembly: r0=tag, r1=size, r2=out_pa_ptr(?), r3=0(flags) */
    /* The function at 0x7e0000 sets r3=0 and falls through to actual impl */

    uint64_t mma_pa = 0;
    uint32_t mma_size = 8192;

    /* Try multiple output formats */
    uint8_t out_buf[64];
    memset(out_buf, 0xDD, sizeof(out_buf));

    /* Convention: MsOS_MMA_Alloc(tag, size, out_buf_ptr) */
    typedef int (*alloc_fn)(const char*, uint32_t, void*);
    LOG("Trying MsOS_MMA_Alloc(\"aes_test\", %u, out_buf)...", mma_size);
    ret = ((alloc_fn)alloc_sym)("aes_test", mma_size, out_buf);
    LOG("MsOS_MMA_Alloc ret=%d", ret);

    /* Dump output buffer to see what was written */
    hexdump("out[0:16]", out_buf, 16);
    hexdump("out[16:32]", out_buf+16, 16);
    hexdump("out[32:48]", out_buf+32, 16);

    /* Check possible PA locations in the output */
    uint32_t* u32 = (uint32_t*)out_buf;
    for (int i = 0; i < 8; i++) {
        if (u32[i] != 0 && u32[i] != 0xDDDDDDDD) {
            LOG("  out[%d*4] = 0x%08x", i, u32[i]);
        }
    }

    uint64_t* u64 = (uint64_t*)out_buf;
    for (int i = 0; i < 4; i++) {
        if (u64[i] != 0 && u64[i] != 0xDDDDDDDDDDDDDDDDULL) {
            LOG("  out64[%d] = 0x%llx", i, (unsigned long long)u64[i]);
            if (u64[i] >= 0x20000000ULL && u64[i] < 0x40000000ULL) {
                mma_pa = u64[i];
                LOG("  → looks like MMA PA!");
            }
        }
    }

    if (mma_pa == 0) {
        LOG("MMA allocation failed!");
        dlclose(utopia);
        return 1;
    }

    LOG("MMA PA = 0x%llx", (unsigned long long)mma_pa);

    /* Step 3: Map MMA PA to VA */
    void* mma_va = NULL;

    if (map_sym) {
        /* MsOS_MMA_map(pa_lo, pa_hi, size, flags, &va) — 5 args */
        typedef int (*map_a)(uint32_t pa_lo, uint32_t pa_hi, uint32_t size,
                             uint32_t flags, void** out_va);
        uint32_t pa_lo = (uint32_t)(mma_pa & 0xFFFFFFFF);
        uint32_t pa_hi = (uint32_t)(mma_pa >> 32);
        LOG("Trying MsOS_MMA_map(0x%x, 0x%x, %u, 0, &va)...", pa_lo, pa_hi, mma_size);
        ret = ((map_a)map_sym)(pa_lo, pa_hi, mma_size, 0, &mma_va);
        LOG("MsOS_MMA_map ret=%d va=%p", ret, mma_va);
    }

    if (!mma_va && mapping_sym) {
        /* MsOS_MPool_Mapping_v2: from error msg format: size, addr, miusel */
        typedef void* (*mapping_a)(uint32_t flag, uint64_t pa, uint32_t size, int cached);
        LOG("Trying MsOS_MPool_Mapping_v2(0, 0x%llx, %u, 0)...",
            (unsigned long long)mma_pa, mma_size);
        mma_va = ((mapping_a)mapping_sym)(0, mma_pa, mma_size, 0);
        LOG("MsOS_MPool_Mapping_v2 va=%p", mma_va);
    }

    if (!mma_va) {
        LOG("MMA mapping failed!");
        /* Try to free */
        if (free_sym) {
            typedef int (*free_a)(uint64_t);
            ((free_a)free_sym)(mma_pa);
        }
        dlclose(utopia);
        return 1;
    }

    LOG("MMA VA = %p, PA = 0x%llx", mma_va, (unsigned long long)mma_pa);

    uint8_t* src = (uint8_t*)mma_va;
    uint8_t* dst = (uint8_t*)mma_va + 4096;

    /* Step 4: MI_CIPHER setup */
    void* lib = dlopen("libmi3.so", RTLD_NOW);
    if (!lib) { LOG("dlopen: %s", dlerror()); return 1; }

    typedef int (*fn_v)(void);
    typedef int (*fn_vp_up)(void*, uint32_t*);
    typedef int (*fn_u_vp)(uint32_t, void*);
    typedef void (*fn_u)(uint32_t);

    fn_v mi_init = (fn_v)dlsym(lib, "MI_CIPHER_Init");
    fn_vp_up mi_open = (fn_vp_up)dlsym(lib, "MI_CIPHER_Open");
    fn_u_vp mi_config = (fn_u_vp)dlsym(lib, "MI_CIPHER_ConfigEngine");
    fn_u_vp mi_encrypt = (fn_u_vp)dlsym(lib, "MI_CIPHER_Encrypt");
    fn_u mi_close = (fn_u)dlsym(lib, "MI_CIPHER_Close");

    int r = mi_init();
    LOG("Init=%d", r);
    if (r) return 1;

    uint8_t openp[12] = {0};
    uint32_t h = 0;
    r = mi_open(openp, &h);
    LOG("Open=%d h=0x%x", r, h);
    if (r) return 1;

    uint8_t cfg[76]; memset(cfg, 0, 76);
    *(uint32_t*)(cfg+0x0C) = 16;
    if (!use_efuse) {
        memcpy(cfg+0x10, "MStarCommonTAKey", 16);
    } else {
        *(uint32_t*)(cfg+0x3C) = 1;
    }
    r = mi_config(h, cfg);
    LOG("Config=%d", r);
    if (r) { mi_close(h); return 1; }

    /* Step 5: Prepare buffers and encrypt */
    memset(src, 0, 4096);
    memcpy(src, "MStarHmacKey", 12);
    memset(dst, 0xCC, 4096);

    hexdump("src", src, 16);
    hexdump("dst before", dst, 16);

    uint8_t params[12] = {0};
    *(uint32_t*)(params+0) = 16;
    *(void**)(params+4) = src;
    *(void**)(params+8) = dst;

    LOG("Calling MI_CIPHER_Encrypt...");
    r = mi_encrypt(h, params);
    LOG("Encrypt=%d", r);

    hexdump("dst after", dst, 16);

    if (!use_efuse) {
        LOG("Expected (std AES):  598405758a27d737a2b7295706a68aea");
        LOG("Expected (rev key):  b555004658dff2bea69a9f678b3f978a");
    } else {
        LOG(">>> RPMB HMAC key is in the result <<<");
    }

    mi_close(h);

    /* Cleanup */
    if (unmap_sym && mma_va) {
        typedef int (*unmap_a)(void*, uint32_t);
        ((unmap_a)unmap_sym)(mma_va, mma_size);
    }
    if (free_sym && mma_pa) {
        typedef int (*free_a)(uint64_t);
        ((free_a)free_sym)(mma_pa);
    }

    dlclose(lib);
    dlclose(utopia);
    LOG("DONE");
    return 0;
}
