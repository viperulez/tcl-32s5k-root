/*
 * MI_CIPHER with direct MMA allocation via /dev/mma ioctl
 * Uses "mali_gop_dma" buftag (confirmed working)
 *
 * Usage: ./ct_direct [--efuse]
 *   Default: AES-128-ECB with SW key "MStarCommonTAKey"
 *   --efuse: AES-128-ECB with hardware EFUSE key (key ladder)
 */
#define _FILE_OFFSET_BITS 64
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <errno.h>

#define MMA_IOC_ALLOC  0xc0304d03

struct mma_alloc_ioctl {
    char     buftag[16];   /* 0x00 */
    uint8_t  reserved[8];  /* 0x10 */
    uint64_t pa;           /* 0x18: MIU bus address output */
    uint32_t size;         /* 0x20 */
    uint32_t globalname;   /* 0x24: handle output */
    uint32_t flags;        /* 0x28 */
    uint32_t padding;      /* 0x2C */
};

typedef uint32_t MI_HANDLE;
typedef int (*fn_init)(void);
typedef int (*fn_open)(const void*, MI_HANDLE*);
typedef int (*fn_config)(MI_HANDLE, const void*);
typedef int (*fn_close)(MI_HANDLE);

#define CIPHER_IOCTL_ENCRYPT 0xC0202005

struct cipher_encrypt_ioctl {
    uint32_t handle;
    uint32_t data_size;
    uint64_t dst_pa;
    uint64_t src_pa;
    uint32_t key2_buf;
    uint32_t reserved;
};

struct cipher_config {
    uint32_t eAlgFamily;      /* 0x00: 0=AES */
    uint32_t eMode;           /* 0x04: 0=ECB */
    uint32_t reserved08;      /* 0x08 */
    uint32_t u32KeySize;      /* 0x0C: 16=AES-128 */
    uint8_t  key[16];         /* 0x10 */
    uint8_t  iv[16];          /* 0x20 */
    uint32_t u32CtrLo;        /* 0x30 */
    uint32_t u32CtrHi;        /* 0x34 */
    uint32_t u32Extra;        /* 0x38 */
    uint32_t eKeySrc;         /* 0x3C: 0=MEM, 1=KL (EFUSE) */
    uint32_t u32KLParam0;     /* 0x40 */
    uint32_t u32KLParam1;     /* 0x44 */
    uint32_t u32KLParam2;     /* 0x48 */
};

static int mma_fd = -1;

static int mma_alloc_buf(const char *tag, uint32_t size, uint64_t *pa_out,
                         uint32_t *name_out) {
    struct mma_alloc_ioctl req;
    memset(&req, 0, sizeof(req));
    strncpy(req.buftag, tag, 15);
    req.size = size;
    req.flags = 0;

    if (ioctl(mma_fd, MMA_IOC_ALLOC, &req) < 0) {
        fprintf(stderr, "MMA alloc '%s' failed: %s\n", tag, strerror(errno));
        return -1;
    }
    *pa_out = req.pa;
    *name_out = req.globalname;
    printf("MMA alloc '%s': MIU_PA=0x%llx name=%u\n",
           tag, (unsigned long long)req.pa, req.globalname);
    return 0;
}

static void *try_mmap_mma(int fd, uint64_t miu_pa, uint32_t size) {
    void *va;
    /* MIU PA like 0x2003ac000: strip the MIU prefix to get CPU-relative offset.
     * MStar MIU0: bit 33 = MIU selector. Offset within MIU0 = pa & 0x1FFFFFFFF.
     * CPU PA = MIU_offset + 0x20000000 (MIU0 base).
     * mmap offset for /dev/mma should be the offset the kernel expects. */

    /* Method 1: use full MIU PA as offset */
    va = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)miu_pa);
    if (va != MAP_FAILED) {
        printf("  mmap OK via MIU PA 0x%llx -> VA=%p\n", (unsigned long long)miu_pa, va);
        return va;
    }
    printf("  mmap MIU PA: %s\n", strerror(errno));

    /* Method 2: strip MIU prefix, use as CPU PA offset */
    uint64_t miu_offset = miu_pa & 0x1FFFFFFFFULL;
    uint64_t cpu_pa = miu_offset + 0x20000000ULL;
    va = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)cpu_pa);
    if (va != MAP_FAILED) {
        printf("  mmap OK via CPU PA 0x%llx -> VA=%p\n", (unsigned long long)cpu_pa, va);
        return va;
    }
    printf("  mmap CPU PA: %s\n", strerror(errno));

    /* Method 3: use just the MIU offset */
    va = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)miu_offset);
    if (va != MAP_FAILED) {
        printf("  mmap OK via MIU offset 0x%llx -> VA=%p\n", (unsigned long long)miu_offset, va);
        return va;
    }
    printf("  mmap MIU offset: %s\n", strerror(errno));

    return NULL;
}

int main(int argc, char *argv[]) {
    int use_efuse = 0;
    int cipher_fd = -1;
    int ret;

    if (argc > 1 && strcmp(argv[1], "--efuse") == 0)
        use_efuse = 1;

    printf("=== MI_CIPHER Direct MMA Test ===\n");
    printf("Mode: %s key\n", use_efuse ? "EFUSE (hardware)" : "SW (MStarCommonTAKey)");
    printf("sizeof(off_t)=%zu\n\n", sizeof(off_t));

    mma_fd = open("/dev/mma", O_RDWR);
    if (mma_fd < 0) { perror("open /dev/mma"); return 1; }

    uint64_t src_pa = 0, dst_pa = 0;
    uint32_t src_name = 0, dst_name = 0;

    if (mma_alloc_buf("mali_gop_dma", 4096, &src_pa, &src_name) < 0) return 1;
    if (mma_alloc_buf("mali_gop_dma", 4096, &dst_pa, &dst_name) < 0) return 1;

    printf("\nTrying to mmap src buffer:\n");
    void *src_va = try_mmap_mma(mma_fd, src_pa, 4096);

    printf("Trying to mmap dst buffer:\n");
    void *dst_va = try_mmap_mma(mma_fd, dst_pa, 4096);

    if (src_va) {
        uint8_t plaintext[16];
        memset(plaintext, 0, 16);
        memcpy(plaintext, "MStarHmacKey", 12);
        memcpy(src_va, plaintext, 16);
        printf("\nPlaintext written to src:\n  ");
        for (int i = 0; i < 16; i++) printf("%02x", plaintext[i]);
        printf("\n");
    } else {
        printf("\nWARNING: Cannot mmap src buffer — plaintext NOT written!\n");
        printf("Proceeding anyway to test if DMA works with MMA PAs...\n");
    }

    if (dst_va) {
        memset(dst_va, 0xCC, 4096);
    }

    /* Initialize MI_CIPHER */
    void *libmi3 = dlopen("/vendor/lib/libmi3.so", RTLD_NOW);
    if (!libmi3) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }

    fn_init MI_CIPHER_Init = (fn_init)dlsym(libmi3, "MI_CIPHER_Init");
    fn_open MI_CIPHER_Open = (fn_open)dlsym(libmi3, "MI_CIPHER_Open");
    fn_config MI_CIPHER_ConfigEngine = (fn_config)dlsym(libmi3, "MI_CIPHER_ConfigEngine");
    fn_close MI_CIPHER_Close = (fn_close)dlsym(libmi3, "MI_CIPHER_Close");

    if (!MI_CIPHER_Init || !MI_CIPHER_Open || !MI_CIPHER_ConfigEngine || !MI_CIPHER_Close) {
        fprintf(stderr, "Missing symbols\n"); return 1;
    }

    ret = MI_CIPHER_Init();
    printf("\nMI_CIPHER_Init: %d\n", ret);

    MI_HANDLE h = 0;
    uint32_t open_params[3] = {0};
    ret = MI_CIPHER_Open(open_params, &h);
    printf("MI_CIPHER_Open: %d, handle=0x%x\n", ret, h);
    if (ret != 0) { fprintf(stderr, "Open failed\n"); return 1; }

    struct cipher_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.eAlgFamily = 0;    /* AES */
    cfg.eMode = 0;         /* ECB */
    cfg.u32KeySize = 16;
    if (use_efuse) {
        cfg.eKeySrc = 1;   /* EFUSE key ladder */
    } else {
        cfg.eKeySrc = 0;
        memcpy(cfg.key, "MStarCommonTAKey", 16);
    }

    ret = MI_CIPHER_ConfigEngine(h, &cfg);
    printf("ConfigEngine: %d\n", ret);
    if (ret != 0) { fprintf(stderr, "Config failed\n"); goto cleanup; }

    /* Open cipher device directly for encrypt ioctl */
    cipher_fd = open("/dev/mik!cipher", O_RDWR);
    if (cipher_fd < 0) cipher_fd = open("/proc/MIK_cipher", O_RDWR);
    if (cipher_fd < 0) {
        fprintf(stderr, "Cannot open cipher device\n");
        goto cleanup;
    }

    struct cipher_encrypt_ioctl enc;
    memset(&enc, 0, sizeof(enc));
    enc.handle = h;
    enc.data_size = 16;
    enc.src_pa = src_pa;
    enc.dst_pa = dst_pa;

    printf("\nEncrypt ioctl:\n");
    printf("  handle=0x%x size=%u\n", enc.handle, enc.data_size);
    printf("  src_pa=0x%llx dst_pa=0x%llx\n",
           (unsigned long long)enc.src_pa, (unsigned long long)enc.dst_pa);

    ret = ioctl(cipher_fd, CIPHER_IOCTL_ENCRYPT, &enc);
    printf("  ret=%d errno=%d(%s)\n", ret, errno, ret < 0 ? strerror(errno) : "ok");

    if (dst_va) {
        uint8_t *r = (uint8_t *)dst_va;
        printf("\nResult: ");
        for (int i = 0; i < 16; i++) printf("%02x", r[i]);
        printf("\n");

        int changed = 0;
        for (int i = 0; i < 16; i++) if (r[i] != 0xCC) { changed = 1; break; }
        printf("DMA %s the buffer\n", changed ? "MODIFIED" : "did NOT modify");

        if (!use_efuse) {
            const uint8_t exp[] = {0x59,0x84,0x05,0x75,0x8a,0x27,0xd7,0x37,
                                   0xa2,0xb7,0x29,0x57,0x06,0xa6,0x8a,0xea};
            printf("Expected: ");
            for (int i = 0; i < 16; i++) printf("%02x", exp[i]);
            printf("\nMatch: %s\n", memcmp(r, exp, 16) == 0 ? "YES" : "NO");
        }
    }

cleanup:
    if (cipher_fd >= 0) close(cipher_fd);
    MI_CIPHER_Close(h);
    dlclose(libmi3);
    if (src_va) munmap(src_va, 4096);
    if (dst_va) munmap(dst_va, 4096);
    close(mma_fd);
    return 0;
}
