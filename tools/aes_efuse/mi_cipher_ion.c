/* MI_CIPHER with ION CMA allocation for DMA-safe buffers */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <errno.h>
/* ION header not available in NDK, define structures manually */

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

/* ION ioctl structures for kernel 4.19+ (new API) */
struct ion_new_alloc_data {
    uint64_t len;
    uint32_t heap_id_mask;
    uint32_t flags;
    uint32_t fd;
    uint32_t unused;
};

struct ion_heap_data {
    char name[32];
    uint32_t type;
    uint32_t heap_id;
    uint32_t reserved0;
    uint32_t reserved1;
    uint32_t reserved2;
};

struct ion_heap_query {
    uint32_t cnt;
    uint32_t reserved0;
    uint64_t heaps;
    uint32_t reserved1;
    uint32_t reserved2;
};

/* Old ION API (pre-4.12) */
struct ion_alloc_data_old {
    uint32_t len;
    uint32_t align;
    uint32_t heap_id_mask;
    uint32_t flags;
    int32_t  handle;  /* ion_user_handle_t */
};

struct ion_fd_data {
    int32_t  handle;
    int32_t  fd;
};

#define ION_IOC_ALLOC_OLD   _IOWR('I', 0, struct ion_alloc_data_old)
#define ION_IOC_FREE_OLD    _IOWR('I', 1, struct ion_fd_data)
#define ION_IOC_MAP         _IOWR('I', 2, struct ion_fd_data)
#define ION_IOC_SHARE       _IOWR('I', 4, struct ion_fd_data)
#define ION_IOC_ALLOC_NEW   _IOWR('I', 0, struct ion_new_alloc_data)
#define ION_IOC_HEAP_QUERY  _IOWR('I', 8, struct ion_heap_query)

static uint64_t get_pa(void* va) {
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) return 0;
    uint64_t entry = 0;
    uint64_t pg = sysconf(_SC_PAGESIZE);
    pread(fd, &entry, 8, ((uint64_t)(uintptr_t)va / pg) * 8);
    close(fd);
    if (!(entry & (1ULL << 63))) return 0;
    uint64_t pfn = entry & ((1ULL << 55) - 1);
    return pfn * pg + ((uintptr_t)va % pg);
}

int main(int argc, char** argv) {
    int use_efuse = (argc > 1 && strcmp(argv[1], "--efuse") == 0);
    LOG("MI_CIPHER+ION test — efuse=%d", use_efuse);

    /* Step 1: Open ION */
    int ion_fd = open("/dev/ion", O_RDWR);
    if (ion_fd < 0) { LOG("open /dev/ion: %s", strerror(errno)); return 1; }
    LOG("ION fd=%d", ion_fd);

    /* Step 2: Query heaps */
    struct ion_heap_query query;
    memset(&query, 0, sizeof(query));
    query.cnt = 0;
    int ret = ioctl(ion_fd, ION_IOC_HEAP_QUERY, &query);
    LOG("heap query (count): ret=%d cnt=%u errno=%d", ret, query.cnt, errno);

    if (ret == 0 && query.cnt > 0) {
        struct ion_heap_data heaps[16];
        memset(heaps, 0, sizeof(heaps));
        query.heaps = (uint64_t)(uintptr_t)heaps;
        query.cnt = query.cnt > 16 ? 16 : query.cnt;
        ret = ioctl(ion_fd, ION_IOC_HEAP_QUERY, &query);
        LOG("heap query (data): ret=%d cnt=%u", ret, query.cnt);
        for (uint32_t i = 0; i < query.cnt; i++) {
            LOG("  heap[%u]: name=%s type=%u id=%u", i,
                heaps[i].name, heaps[i].type, heaps[i].heap_id);
        }
    }

    /* Step 3: Try each heap individually */
    /* Heap IDs found: 30(FAKEMEM), 23(OTHERS_RETURN), 22(RETURN), 0(system), 1(contig) */
    /* Try CMA/contig heaps first */
    uint32_t try_ids[] = { 1, 22, 23, 30, 0 };
    int buf_fd = -1;
    uint32_t good_mask = 0;

    for (int i = 0; i < 5 && buf_fd < 0; i++) {
        struct ion_new_alloc_data alloc;
        memset(&alloc, 0, sizeof(alloc));
        alloc.len = 8192;
        alloc.heap_id_mask = (1u << try_ids[i]);
        alloc.flags = 0;
        ret = ioctl(ion_fd, ION_IOC_ALLOC_NEW, &alloc);
        if (ret == 0 && alloc.fd > 0) {
            buf_fd = alloc.fd;
            good_mask = alloc.heap_id_mask;
            LOG("ION alloc: heap_id=%u mask=0x%x → fd=%d", try_ids[i], alloc.heap_id_mask, buf_fd);
        } else {
            LOG("ION alloc heap_id=%u mask=0x%x failed: %s", try_ids[i], alloc.heap_id_mask, strerror(errno));
        }
    }

    /* Old API fallback not needed — new API works */

    if (buf_fd < 0) {
        LOG("All ION allocations failed!");
        close(ion_fd);
        return 1;
    }

    /* Step 4: mmap the ION buffer */
    uint8_t* buf = mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_SHARED, buf_fd, 0);
    if (buf == MAP_FAILED) {
        LOG("mmap ION: %s", strerror(errno));
        close(buf_fd);
        close(ion_fd);
        return 1;
    }
    LOG("ION mmap: VA=%p", buf);

    uint8_t* src = buf;
    uint8_t* dst = buf + 4096;

    /* Get PAs */
    uint64_t src_pa = get_pa(src);
    uint64_t dst_pa = get_pa(dst);
    LOG("src PA=0x%llx dst PA=0x%llx", (unsigned long long)src_pa, (unsigned long long)dst_pa);

    if (src_pa == 0 || dst_pa == 0) {
        LOG("PA lookup failed! Trying mlock first...");
        mlock(buf, 8192);
        memset(buf, 0, 8192);  /* fault pages in */
        src_pa = get_pa(src);
        dst_pa = get_pa(dst);
        LOG("After mlock: src PA=0x%llx dst PA=0x%llx",
            (unsigned long long)src_pa, (unsigned long long)dst_pa);
    }

    /* Step 5: MI_CIPHER setup */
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

    /* Step 6: Write plaintext and fill dst */
    memset(src, 0, 4096);
    memcpy(src, "MStarHmacKey", 12);
    memset(dst, 0xCC, 4096);

    hexdump("src", src, 16);
    hexdump("dst before", dst, 16);

    /* Step 7: Try MI_CIPHER_Encrypt with ION VAs
       The library will call MI_OS_Va2Pa which calls MsOS_VA2PA.
       MsOS_VA2PA will still fail because the ION mapping isn't in its table.
       But let's try — maybe ION CMA memory has a special mapping */
    uint8_t params[12] = {0};
    *(uint32_t*)(params+0) = 16;
    *(void**)(params+4) = src;
    *(void**)(params+8) = dst;

    LOG("Calling MI_CIPHER_Encrypt...");
    r = mi_encrypt(h, params);
    LOG("Encrypt=%d", r);

    hexdump("dst after", dst, 16);

    /* Step 8: If VA approach fails (ret!=0), try direct ioctl with PAs */
    if (r != 0 && src_pa != 0 && dst_pa != 0) {
        LOG("=== Trying direct ioctl with ION PAs ===");

        /* Find the cipher fd from /proc/self/fd */
        int cipher_fd = -1;
        char link[256];
        for (int fd = 3; fd < 20; fd++) {
            char path[64];
            snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
            ssize_t len = readlink(path, link, sizeof(link)-1);
            if (len > 0) {
                link[len] = 0;
                if (strstr(link, "mik!cipher")) {
                    cipher_fd = fd;
                    break;
                }
            }
        }
        LOG("cipher fd=%d", cipher_fd);

        if (cipher_fd >= 0) {
            /* MIU bus offset: PA - PHYS_OFFSET(0x20200000) + MIU_BASE(0x20000000) = PA - 0x200000 */
            /* Actually on MT5867: MIU offset = PA - 0x20000000 */
            uint64_t src_miu = src_pa - 0x20000000ULL;
            uint64_t dst_miu = dst_pa - 0x20000000ULL;
            LOG("MIU src=0x%llx dst=0x%llx", (unsigned long long)src_miu, (unsigned long long)dst_miu);

            /* Try with CPU PA first */
            uint8_t enc_buf[32]; memset(enc_buf, 0, 32);
            *(uint32_t*)(enc_buf + 0x00) = h;         /* handle */
            *(uint32_t*)(enc_buf + 0x04) = 16;        /* size */
            *(uint64_t*)(enc_buf + 0x08) = dst_pa;    /* dst PA */
            *(uint64_t*)(enc_buf + 0x10) = src_pa;    /* src PA */

            LOG("ioctl encrypt (CPU PA)...");
            ret = ioctl(cipher_fd, 0xC0202005, enc_buf);
            LOG("ioctl ret=%d errno=%d (%s)", ret, errno, strerror(errno));
            hexdump("dst after ioctl(CPU)", dst, 16);

            /* Try with MIU PA */
            memset(dst, 0xCC, 4096);
            memset(src, 0, 4096);
            memcpy(src, "MStarHmacKey", 12);

            memset(enc_buf, 0, 32);
            *(uint32_t*)(enc_buf + 0x00) = h;
            *(uint32_t*)(enc_buf + 0x04) = 16;
            *(uint64_t*)(enc_buf + 0x08) = dst_miu;
            *(uint64_t*)(enc_buf + 0x10) = src_miu;

            LOG("ioctl encrypt (MIU PA)...");
            ret = ioctl(cipher_fd, 0xC0202005, enc_buf);
            LOG("ioctl ret=%d errno=%d (%s)", ret, errno, strerror(errno));
            hexdump("dst after ioctl(MIU)", dst, 16);
        }
    }

    if (!use_efuse) {
        LOG("Expected (std AES):  598405758a27d737a2b7295706a68aea");
        LOG("Expected (rev key):  b555004658dff2bea69a9f678b3f978a");
    } else {
        LOG(">>> RPMB HMAC key is in the result <<<");
    }

    mi_close(h);
    munmap(buf, 8192);
    close(buf_fd);
    close(ion_fd);
    dlclose(lib);
    LOG("DONE");
    return 0;
}
