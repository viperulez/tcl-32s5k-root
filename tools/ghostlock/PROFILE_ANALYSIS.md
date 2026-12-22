# GhostLock Profile Analysis — TCL 32S5K

Generated: 2026-12-18 (Fase 3 complete)

## Status: PROFILE COMPLETE (2 items need runtime calibration)

Profile file: `ghostlock-4.14/src/gl_profile_tcl32s5k.h`

## Kernel Addresses (all verified from vmlinux.elf + kallsyms)

| Field | Value | Source |
|---|---|---|
| init_task | 0xc1229700 | kallsyms + runtime verified |
| pi_task | 0xc1229700 | = init_task (same as all kara profiles) |
| ashmem_fops | 0xc0c9c338 | kallsyms + verified from misc_device struct |
| ashmem_misc_fops | 0xc12a6f90 | Deduced: &ashmem_misc_device + 8 (fops field offset) |
| ashmem_open | 0xc083f904 | kallsyms + verified in ashmem_fops table at offset 0x34 |
| ashmem_release | 0xc083f99c | kallsyms + verified in ashmem_fops table at offset 0x3c |
| ashmem_ioctl | 0xc083efdc | kallsyms + verified in ashmem_fops table at offset 0x24 |
| ashmem_mmap | 0xc083f76c | kallsyms + verified in ashmem_fops table at offset 0x2c |
| configfs_read_file | 0xc039ca5c | kallsyms |
| configfs_write_file | 0xc039cbb0 | kallsyms |
| selinux_enforcing | 0xc1339670 | selinux_state BSS (enforcing bool at byte +1) |
| selinux_status_page | 0xc133bdec | selinux_ss(0xc133bcd4) + 0x118 |
| mem_map | 0xc13302c8 | kallsyms (BSS variable, runtime-initialized) |
| kernel_image_base | 0xc0008000 | Standard ARM32 |
| init_cred | 0xc1234930 | kallsyms (used to verify cred layout) |

## Struct Offsets

### task_struct (delta +0x10 for cred, +0x18 for prio fields vs kara 4.14)

| Field | Our Value | Kara | Delta | Verification |
|---|---|---|---|---|
| tasks | 0x350 | 0x350 | 0 | find_task_by_vpid disassembly |
| real_cred | 0x504 | 0x4f4 | +0x10 | find_task_by_vpid disassembly |
| cred | 0x508 | 0x4f8 | +0x10 | = real_cred + 4 |
| comm | 0x50c | 0x4fc | +0x10 | = cred + 4 |
| prio | 0x48 | 0x30 | +0x18 | Disassembly of set_user_nice |
| static_prio | 0x4c | 0x34 | +0x18 | = prio + 4 |
| normal_prio | 0x50 | 0x38 | +0x18 | = static_prio + 4 |
| rt_priority | 0x54 | 0x3c | +0x18 | = normal_prio + 4 |
| sched_class | 0x58 | 0x40 | +0x18 | = rt_priority + 4 |
| pi_lock | 0x59c | 0x584 | +0x18 | Disassembly of rt_mutex code |
| pi_waiters | 0x5a4 | 0x58c | +0x18 | = pi_lock + 8 |
| pi_top_task | 0x5ac | 0x594 | +0x18 | = pi_waiters + 8 |
| pi_blocked_on | 0x5b0 | 0x598 | +0x18 | = pi_top_task + 4 |

### file_operations (4.19 added mmap_supported_flags)

| Field | Our Value | Kara | Delta | Verification |
|---|---|---|---|---|
| read | 0x08 | 0x08 | 0 | Standard struct layout |
| ioctl | 0x24 | 0x24 | 0 | ashmem_fops binary at 0xc0c9c338+0x24 |
| mmap | 0x2c | 0x2c | 0 | ashmem_fops binary at 0xc0c9c338+0x2c |
| open | 0x34 | 0x30 | +4 | ashmem_fops binary at 0xc0c9c338+0x34 |
| release | 0x3c | 0x38 | +4 | ashmem_fops binary at 0xc0c9c338+0x3c |

### configfs_buffer (MUTEX_SPIN_ON_OWNER=y adds 4 bytes to mutex)

| Field | Our Value | Kara | Delta | Verification |
|---|---|---|---|---|
| page | 0x10 | 0x10 | 0 | configfs_read_file: `str r0, [r7, 0x10]` |
| mutex | 0x18 | 0x18 | 0 | configfs_read_file: `add r4, r7, 0x18; mutex_lock(r4)` |
| needs_read_fill | 0x30 | 0x2c | +4 | configfs_read_file: `ldr r0, [r7, 0x30]` check |

### struct cred capability fields (same as kara)

| Field | Our Value | Kara | Verification |
|---|---|---|---|
| cap_permitted | 0x30 | 0x30 | init_cred binary: 0xffffffff3f at offset 0x30 |
| cap_effective | 0x38 | 0x38 | init_cred binary: 0xffffffff3f at offset 0x38 |
| cap_bset | 0x40 | 0x40 | init_cred binary: 0xffffffff3f at offset 0x40 |

## Computed Values

| Field | Value | Derivation |
|---|---|---|
| pfn_offset | 0x20000 | PHYS_OFFSET(0x20000000) >> 12. Direct value, NOT an address! |
| page_struct_size | 36 | MEMCG=y adds 4 to base 32. Confirmed from page_address magic constant 0x38e39000 |
| lowmem_va_sub | 0x60000000 | PHYS_OFFSET(0x20000000) - PAGE_OFFSET(0xc0000000), unsigned |
| kernel_size | 0x138f880 | _end(0xc1397880) - kernel_image_base(0xc0008000) |
| futex_hash_len | 3 | hash_futex loads 4 u32s, constant 0xdeadbefb = JHASH_INITVAL + 12 |
| futex_hash_seed | 0xdeadbeef | Standard JHASH_INITVAL |
| futex_hash_buckets | 1024 | roundup_pow_of_two(256 * 4 CPUs) |

## Items Needing Runtime Calibration

### 1. stamp_waiter_depth / stamp_copy_depth (currently: kara values 0x1e8/0x218)

These measure kernel stack depth from thread stack base to:
- waiter: rt_mutex_waiter struct in futex_lock_pi call chain
- copy: group_source_req buffer in setsockopt MCAST_JOIN_SOURCE_GROUP call chain

Different between 4.14 and 4.19 due to compiler and config changes. The delta
(waiter - copy = -0x30 for kara) might be similar. Must be measured on TV.

### 2. futex_hash_buckets (verify at 0xc12212d8)

Should be 1024 for 4 CPUs, but verify by reading the runtime value.

## Code Changes Required

### Patch 1: pfn_offset handling

In `validate_loaded_profile()`: remove `g_profile.pfn_offset` from `addresses[]` array.

In `gl_status_page_va()`: replace the pfn_offset read with:
```c
if (kernel_ptr(g_profile.pfn_offset)) {
    if (!kernel_read_u32(fd, g_profile.pfn_offset, &pfnoff))
        return 0;
} else {
    pfnoff = g_profile.pfn_offset;
}
```

### Patch 2: (info only) selinux_enforcing

No code change needed. The 4.19 layout (bool in selinux_state) works with the
existing kernel_set_permissive code. The enforcing byte gets zeroed. The function's
`return after == 0` returns false (due to initialized byte) but the return value
is ignored by the caller.
