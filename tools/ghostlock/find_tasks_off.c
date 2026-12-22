#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

#define INIT_TASK_VA   0xc1229700
#define INIT_CRED_VA   0xc1234930
#define COMM_OFF       0x630
#define REAL_CRED_OFF  0x628
#define PAGE_SIZE      4096

static uint32_t read_kernel_word(int fd, uint32_t va) {
    uint32_t page = va & ~(PAGE_SIZE - 1);
    uint32_t off  = va & (PAGE_SIZE - 1);
    void *m = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, page);
    if (m == MAP_FAILED) return 0;
    uint32_t val = *(volatile uint32_t *)((char *)m + off);
    munmap(m, PAGE_SIZE);
    return val;
}

int main(void) {
    int fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) {
        fd = open("/dev/kmem", O_RDONLY);
        if (fd < 0) {
            perror("open /dev/mem and /dev/kmem");
            return 1;
        }
        printf("Using /dev/kmem\n");
    } else {
        printf("Using /dev/mem\n");
    }

    printf("init_task @ 0x%08x\n", INIT_TASK_VA);

    /* Verify by reading comm */
    char comm[17] = {0};
    for (int i = 0; i < 16; i += 4) {
        uint32_t w = read_kernel_word(fd, INIT_TASK_VA + COMM_OFF + i);
        memcpy(comm + i, &w, 4);
    }
    printf("comm @ +0x%x = \"%s\" (expect \"swapper\")\n", COMM_OFF, comm);
    if (strcmp(comm, "swapper") != 0) {
        printf("ERROR: comm mismatch! init_task address or offset wrong.\n");
        close(fd);
        return 1;
    }

    /* Verify real_cred */
    uint32_t rc = read_kernel_word(fd, INIT_TASK_VA + REAL_CRED_OFF);
    printf("real_cred @ +0x%x = 0x%08x (expect 0x%08x)\n",
           REAL_CRED_OFF, rc, INIT_CRED_VA);

    /* Search for tasks list_head: find offset where next->comm-tasks_off == some task */
    printf("\n=== Searching for tasks list_head ===\n");
    printf("Looking for self-referencing list_head in init_task...\n");

    for (uint32_t off = 0x100; off < COMM_OFF; off += 4) {
        uint32_t next = read_kernel_word(fd, INIT_TASK_VA + off);
        uint32_t prev = read_kernel_word(fd, INIT_TASK_VA + off + 4);
        uint32_t self = INIT_TASK_VA + off;

        /* Self-referencing: empty list */
        if (next == self && prev == self) {
            printf("  SELF @ +0x%04x\n", off);
        }
        /* Linked to another task: next-off should have comm at COMM_OFF */
        if (next > 0xc0000000 && next < 0xf0000000 && next != self) {
            uint32_t other_task = next - off;
            char other_comm[17] = {0};
            for (int i = 0; i < 16; i += 4) {
                uint32_t w = read_kernel_word(fd, other_task + COMM_OFF + i);
                memcpy(other_comm + i, &w, 4);
            }
            /* Check if it looks like a valid comm (printable) */
            int valid = 1;
            for (int i = 0; other_comm[i] && i < 16; i++) {
                if (other_comm[i] < 0x20 || other_comm[i] > 0x7e) {
                    valid = 0;
                    break;
                }
            }
            if (valid && other_comm[0]) {
                printf("  CANDIDATE @ +0x%04x: next=0x%08x → task comm=\"%s\"\n",
                       off, next, other_comm);
            }
        }
    }

    /* Dump all non-zero words in key areas */
    printf("\n=== Prio area (expect 120 for normal task) ===\n");
    for (uint32_t off = 0x40; off < 0x60; off += 4) {
        uint32_t v = read_kernel_word(fd, INIT_TASK_VA + off);
        printf("  +0x%04x = 0x%08x (%d)\n", off, v, (int)v);
    }

    printf("\n=== PI area ===\n");
    for (uint32_t off = 0x590; off < 0x5c0; off += 4) {
        uint32_t v = read_kernel_word(fd, INIT_TASK_VA + off);
        printf("  +0x%04x = 0x%08x\n", off, v);
    }

    printf("\n=== Flags area ===\n");
    uint32_t flags = read_kernel_word(fd, INIT_TASK_VA + 0x0c);
    printf("  +0x000c = 0x%08x (flags, expect PF_KTHREAD=0x200000)\n", flags);

    close(fd);
    return 0;
}
