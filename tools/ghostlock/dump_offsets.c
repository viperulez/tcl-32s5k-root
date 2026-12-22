#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/cred.h>
#include <linux/rtmutex.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Dump task_struct offsets for GhostLock profile");

static int __init dump_offsets_init(void)
{
    struct task_struct *t = current;
    unsigned char *p = (unsigned char *)t;
    int i;

    pr_info("GLOFF: === GhostLock offset dump ===\n");
    pr_info("GLOFF: current=%px\n", t);
    pr_info("GLOFF: sizeof(task_struct)=%zu\n", sizeof(struct task_struct));

    pr_info("GLOFF: tasks=%zu\n", offsetof(struct task_struct, tasks));
    pr_info("GLOFF: flags=%zu\n", offsetof(struct task_struct, flags));
    pr_info("GLOFF: prio=%zu\n", offsetof(struct task_struct, prio));
    pr_info("GLOFF: static_prio=%zu\n", offsetof(struct task_struct, static_prio));
    pr_info("GLOFF: normal_prio=%zu\n", offsetof(struct task_struct, normal_prio));
    pr_info("GLOFF: rt_priority=%zu\n", offsetof(struct task_struct, rt_priority));
    pr_info("GLOFF: real_cred=%zu\n", offsetof(struct task_struct, real_cred));
    pr_info("GLOFF: cred=%zu\n", offsetof(struct task_struct, cred));
    pr_info("GLOFF: comm=%zu\n", offsetof(struct task_struct, comm));
    pr_info("GLOFF: pid=%zu\n", offsetof(struct task_struct, pid));
    pr_info("GLOFF: tgid=%zu\n", offsetof(struct task_struct, tgid));

#ifdef CONFIG_RT_MUTEXES
    pr_info("GLOFF: pi_waiters=%zu\n", offsetof(struct task_struct, pi_waiters));
    pr_info("GLOFF: pi_top_task=%zu\n", offsetof(struct task_struct, pi_top_task));
    pr_info("GLOFF: pi_blocked_on=%zu\n", offsetof(struct task_struct, pi_blocked_on));
#else
    pr_info("GLOFF: RT_MUTEXES not enabled!\n");
#endif

    pr_info("GLOFF: === rt_mutex_waiter size ===\n");
    pr_info("GLOFF: sizeof(rt_mutex_waiter)=%zu\n", sizeof(struct rt_mutex_waiter));

    pr_info("GLOFF: === current values ===\n");
    pr_info("GLOFF: current->pid=%d\n", t->pid);
    pr_info("GLOFF: current->prio=%d\n", t->prio);
    pr_info("GLOFF: current->comm=%s\n", t->comm);
    pr_info("GLOFF: current->cred=%px\n", t->cred);
    pr_info("GLOFF: current->real_cred=%px\n", t->real_cred);

    pr_info("GLOFF: === hexdump first 0x700 bytes ===\n");
    for (i = 0; i < 0x700; i += 16) {
        pr_info("GLOFF: %04x: %*ph\n", i, 16, p + i);
    }

    pr_info("GLOFF: === done ===\n");
    return -EAGAIN;
}

static void __exit dump_offsets_exit(void) {}

module_init(dump_offsets_init);
module_exit(dump_offsets_exit);
