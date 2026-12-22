#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <errno.h>
#include <signal.h>

/*
 * Mini ptrace tool to intercept RPMB ioctl calls from tee-supplicant.
 * Attaches to a running process and monitors ioctl syscalls on the RPMB fd.
 * READ-ONLY: does not modify the target process, only reads syscall params.
 *
 * Usage: ptrace_rpmb <pid> <rpmb_fd>
 * Example: ptrace_rpmb 226 6
 */

#define SYS_ioctl 54  /* ARM32 ioctl syscall number */

/* MStar RPMB ioctl numbers */
#define MSTAR_RPMB_CLAIM      0xB340
#define MSTAR_RPMB_RELEASE    0xB341
#define MSTAR_RPMB_WRITE_REQ  0x4000B342
#define MSTAR_RPMB_WRITE_DATA 0x4000B343
#define MSTAR_RPMB_READ_RESP  0x8000B344

static volatile int running = 1;

static void sighandler(int sig) {
    (void)sig;
    running = 0;
}

static void dump_hex(const char *label, const unsigned char *buf, int len) {
    printf("%s (%d bytes):\n", label, len);
    for (int i = 0; i < len; i++) {
        if (i > 0 && (i % 16) == 0) printf("\n");
        printf("%02x ", buf[i]);
    }
    printf("\n");
}

static int read_mem(pid_t pid, unsigned long addr, void *buf, int len) {
    long *dst = (long *)buf;
    int i;
    for (i = 0; i < len / sizeof(long); i++) {
        errno = 0;
        dst[i] = ptrace(PTRACE_PEEKDATA, pid, addr + i * sizeof(long), NULL);
        if (errno) return -1;
    }
    /* Handle remaining bytes */
    int rem = len % sizeof(long);
    if (rem) {
        long val;
        errno = 0;
        val = ptrace(PTRACE_PEEKDATA, pid, addr + i * sizeof(long), NULL);
        if (errno) return -1;
        memcpy((char *)buf + i * sizeof(long), &val, rem);
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <pid> <rpmb_fd>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    int target_fd = atoi(argv[2]);

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);

    printf("Attaching to PID %d, monitoring RPMB fd %d\n", pid, target_fd);

    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) {
        perror("PTRACE_ATTACH");
        return 1;
    }

    int status;
    waitpid(pid, &status, 0);
    printf("Attached. Waiting for ioctl syscalls...\n");
    printf("Press Ctrl+C to detach and exit.\n\n");

    /* Set syscall tracing */
    if (ptrace(PTRACE_SYSCALL, pid, NULL, NULL) < 0) {
        perror("PTRACE_SYSCALL");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }

    int in_syscall = 0;
    unsigned long saved_r0 = 0, saved_r1 = 0, saved_r2 = 0;

    while (running) {
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            printf("Process exited/signaled.\n");
            break;
        }

        if (!WIFSTOPPED(status)) continue;

        int sig = WSTOPSIG(status);
        if (sig != (SIGTRAP | 0x80) && sig != SIGTRAP) {
            /* Deliver the signal to the process */
            ptrace(PTRACE_SYSCALL, pid, NULL, (void *)(long)sig);
            continue;
        }

        /* Read registers */
        struct {
            unsigned long regs[18]; /* r0-r15, cpsr, orig_r0 */
        } uregs;

        if (ptrace(PTRACE_GETREGS, pid, NULL, &uregs) < 0) {
            ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
            continue;
        }

        unsigned long syscall_nr = uregs.regs[7]; /* r7 = syscall number on ARM */

        if (!in_syscall) {
            /* Syscall entry */
            in_syscall = 1;
            if (syscall_nr == SYS_ioctl) {
                saved_r0 = uregs.regs[0]; /* fd */
                saved_r1 = uregs.regs[1]; /* request */
                saved_r2 = uregs.regs[2]; /* arg pointer */
            }
        } else {
            /* Syscall exit */
            in_syscall = 0;

            if (syscall_nr == SYS_ioctl && (int)saved_r0 == target_fd) {
                unsigned long req = saved_r1;
                const char *name = "UNKNOWN";
                int dump_data = 0;

                switch (req) {
                case MSTAR_RPMB_CLAIM:
                    name = "CLAIM_HOST";
                    break;
                case MSTAR_RPMB_RELEASE:
                    name = "RELEASE_HOST";
                    break;
                case MSTAR_RPMB_WRITE_REQ:
                    name = "WRITE_REQ";
                    dump_data = 1;
                    break;
                case MSTAR_RPMB_WRITE_DATA:
                    name = "WRITE_DATA_BASE";
                    dump_data = 1;
                    break;
                case MSTAR_RPMB_READ_RESP:
                    name = "READ_RESP_BASE";
                    dump_data = 1;
                    break;
                default:
                    break;
                }

                printf("=== ioctl(fd=%lu, %s=0x%lx, arg=0x%lx) = %ld ===\n",
                       saved_r0, name, req, saved_r2, uregs.regs[0]);

                if (dump_data && saved_r2) {
                    unsigned char frame[512];
                    if (read_mem(pid, saved_r2, frame, 512) == 0) {
                        /* Parse RPMB frame */
                        unsigned short req_resp = (frame[510] << 8) | frame[511];
                        unsigned short result = (frame[508] << 8) | frame[509];
                        unsigned short blkcnt = (frame[506] << 8) | frame[507];
                        unsigned short addr = (frame[504] << 8) | frame[505];
                        unsigned int wcnt = (frame[500] << 24) | (frame[501] << 16) |
                                           (frame[502] << 8) | frame[503];

                        printf("  ReqResp=0x%04x Result=0x%04x BlkCnt=%d Addr=%d WCnt=%u\n",
                               req_resp, result, blkcnt, addr, wcnt);

                        /* Check if MAC field is non-zero */
                        int has_mac = 0;
                        for (int i = 196; i < 228; i++) {
                            if (frame[i]) { has_mac = 1; break; }
                        }

                        if (has_mac) {
                            dump_hex("  MAC", frame + 196, 32);
                        }

                        /* Always dump first 32 bytes of data */
                        dump_hex("  Data[0:32]", frame + 228, 32);

                        /* For WRITE requests (req_resp 0x0003 or 0x0004), dump full frame */
                        if (req_resp == 0x0003 || req_resp == 0x0300) {
                            printf("  *** AUTH WRITE REQUEST - dumping full frame ***\n");
                            dump_hex("  Full Frame", frame, 512);
                        }
                    } else {
                        printf("  (failed to read frame data)\n");
                    }
                }
                fflush(stdout);
            }
        }

        ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    }

    printf("\nDetaching from PID %d...\n", pid);
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
