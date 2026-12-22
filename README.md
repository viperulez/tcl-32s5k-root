# TCL 32S5K Smart TV — Root Jailbreak

Full root (uid=0) on TCL 32S5K smart TV via **GhostLock** (CVE-2026-43499), a Linux kernel rt_mutex UAF exploit. Works on firmware V361 and V370. Screen stays functional throughout.

## Target

| Field | Value |
|---|---|
| Model | TCL 32S5K |
| SoC | MediaTek MT9221 (ARM32, armv7l) |
| OS | TV+ OS V5.2.0 (Linux + AOSP hybrid) |
| Kernel | 4.19.116+ SMP PREEMPT |
| Firmware | V8-T221T05-LF1V361 / V8-T221T05-LF1V370 |
| RAM / ROM | 1 GB / 8 GB |

## What it does

- Achieves `uid=0(root)` with all capabilities
- Disables SELinux (kernel selinux_state → Permissive)
- Installs `su` at `/system/xbin/su` (bind mount)
- Starts a root daemon on abstract socket `@ghostlock_root`
- Display stays ON, all processes alive (~5 seconds, ~97% reliable)

Root is **volatile** (lost on reboot). Persistence via bootloader unlock + Magisk is documented but not yet applied.

## Quick start

### Prerequisites

- ADB access to the TV (enable Developer Options → USB Debugging)
- Android NDK r28 for cross-compilation (ARM32 softfp)
- TV connected on LAN (default: 192.168.100.159)

### Build

```bash
NDK=$HOME/Android/Sdk/ndk/28.2.13676358
CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi28-clang

# V370 (current firmware):
$CC -O2 -Wall -march=armv7-a -mfloat-abi=softfp -mfpu=neon \
    -o build/glr_v370 src/gl_root.c src/gl_profile.c

# V361 (previous firmware):
$CC -O2 -Wall -march=armv7-a -mfloat-abi=softfp -mfpu=neon \
    -DGL_PROFILE_DEFAULT=\"tcl32s5k\" \
    -o build/glr src/gl_root.c src/gl_profile.c
```

**MUST be dynamic PIE** (~155 KB). Do NOT add `-static` — static linking (~1.8 MB) causes different runtime behavior.

Build from: `tools/ghostlock/ghostlock-4.14/`

### Push to TV

```bash
export ADB_VENDOR_KEYS=$HOME/.android
adb connect 192.168.100.159:5555

# V370:
adb push build/glr_v370 /data/local/tmp/
adb push profiles/tcl32s5k_v370.conf /data/local/tmp/glr_v370.conf
adb shell chmod 755 /data/local/tmp/glr_v370

# V361:
adb push build/glr /data/local/tmp/
adb push profiles/tcl32s5k.conf /data/local/tmp/glr.conf
adb shell chmod 755 /data/local/tmp/glr
```

### Run

```bash
# V370:
adb shell "cd /data/local/tmp && ./glr_v370 --profile glr_v370.conf --tries 5"

# V361:
adb shell "cd /data/local/tmp && ./glr --profile glr.conf --tries 5"
```

### Verify

```bash
adb shell "su -c 'id; getenforce'"
# uid=0(root) gid=0(root) groups=0(root)
# Permissive
```

## Project structure

```
.
├── tools/ghostlock/ghostlock-4.14/   # PRIMARY EXPLOIT: GhostLock (CVE-2026-43499)
│   ├── src/
│   │   ├── gl_root.c                # Main exploit logic (~70 KB)
│   │   ├── gl_reclaim.h             # AF_UNIX heap spray + reclaim page
│   │   ├── gl_profile.c             # Profile loader (file or embedded)
│   │   ├── gl_profile.h             # Profile struct definitions
│   │   ├── gl_profile_tcl32s5k.h    # V361 embedded profile
│   │   └── gl_root_tcl_patches.h    # TCL-specific kernel adaptations
│   ├── profiles/
│   │   ├── tcl32s5k.conf            # V361 firmware addresses
│   │   └── tcl32s5k_v370.conf       # V370 firmware addresses
│   ├── logs/                         # Successful run output
│   ├── Makefile
│   ├── root.sh / root.bat / root.ps1
│   └── README.md                     # Upstream GhostLock docs
│
├── tools/patch_mpool_uart.py         # MPOOL env patcher (bootdelay + UART routing)
│
├── exploit/                          # BACKUP: Mali page-cache root exploit
│   ├── root_cve22706_tcl32s5k.c     # CVE-2022-22706 adapted for MT9221
│   ├── root_v370.c                   # V370 page-cache variant
│   ├── selinux_disable.c            # Standalone SELinux disable
│   ├── jailbreak*.sh                # Automated exploit chains
│   └── Makefile
│
├── tools/
│   ├── ghostlock/kernel_analysis/    # V361 kernel static analysis
│   │   ├── kallsyms_full.txt         # 92K symbols from /proc/kallsyms
│   │   ├── config.gz                 # /proc/config.gz
│   │   └── verify_profile.c          # Profile verification tool
│   ├── rpmb_tool/                    # RPMB read/write (bootloader state)
│   ├── aes_efuse/                    # AES-EFUSE OTA decrypt research
│   └── ssh_setup.sh                  # Dropbear SSH post-root setup
│
├── v370_kernel/                      # V370 kernel analysis (text files)
├── v370_analysis/                    # V370 runtime analysis
├── analysis/                         # RPMB + AESDMA research
├── magisk_prep/                      # Magisk boot.img prep (config only)
├── mboot_analysis/                   # MBOOT bootloader analysis
│
├── docs (root level):
│   ├── RECON-SESSION1.md             # Initial TV reconnaissance
│   ├── MALI-ANALYSIS.md              # Mali GPU page-cache analysis
│   ├── NETFLIX_DRM_ANALYSIS.md       # DRM/Widevine pipeline research
│   └── PROCEDURE_BOOTLOADER_UNLOCK_MAGISK.md  # Persistence procedure
│
├── ota_checker.py                    # OTA update protocol checker
└── ota_fetch.py                      # OTA firmware downloader
```

## Exploit details: GhostLock (CVE-2026-43499)

### Vulnerability

`rt_mutex_adjust_prio_chain()` in Linux kernel `remove_waiter()` path operates on `current` instead of `waiter->task`, leaving a dangling `pi_blocked_on` pointer after the waiter's stack frame is freed. This creates a use-after-free on the kernel stack.

### Exploitation technique

1. **Heap spray**: 8192 AF_UNIX sockets reclaim freed mm_struct slab page with controlled data (fake fops, fake lock, fake waiter, fake task)
2. **Stack stamping**: Concurrent `setsockopt` thread writes controlled values to the kernel stack at the dangling waiter position
3. **Two-phase trigger**:
   - **Phase A**: `set_nice(19)` with matching prio=139 stamp — no chain walk (safe setup)
   - **Phase B**: `set_nice(0)` with prio=139 stamp — prio mismatch triggers `rb_erase` → writes `fake_fops` to `target_misc_fops` (uinput)
4. **Kernel R/W**: Opens `/dev/uinput` with hijacked fops → configfs arbitrary read/write
5. **Root**: Walks task list, patches credentials (uid/gid/caps), disables SELinux, installs su

### Key adaptations for this TV

- **selinux_state struct** (not `selinux_enforcing` global) — MediaTek backported from 5.0
- **ARM32 aligned write** — unaligned `copy_from_user` corrupts entire 4-byte word
- **6-argument `rt_mutex_adjust_prio_chain`** — MediaTek custom kernel
- **CONFIG_CPU_SW_DOMAIN_PAN=y** — kernel can't access userspace directly
- **/dev/uinput** target (SELinux blocks shell→/dev/ashmem)
- **Prime loop** (20 setsockopt) pre-stamps kernel stack before consumer
- **stamp_pause** eliminates rb_insert race during Phase B chain walk

### 10 bugs found and fixed during development

| # | Bug | Fix |
|---|-----|-----|
| 1 | stamp_copy_depth wrong (0x1D0) | 0x218 — missed sock_common frame |
| 2 | /dev/ashmem blocked by SELinux | Use /dev/uinput instead |
| 3 | Wrong uinput_misc symbol | Correct address from vmlinux |
| 4 | Freed fops page → TV reboot | Restore original fops after use |
| 5 | selinux_state.initialized zeroed | ARM32 unaligned write corruption |
| 6 | Still black screen | 4-byte aligned read-modify-write |
| 7 | V370 Phase A crash | init_task+0x5c0 = 0xc350 (timer_slack_ns), move lock to +0x5b0 |
| 8 | V370 rb_insert race (~33%) | stamp_pause before set_nice in Phase B |
| 9 | V370 re-run crash | Early SELinux=0 check (single-use per boot) |
| 10 | V370 full root crash | Prime loop + Phase A no-pause (kernel stack race) |

## Upstream references

- **GhostLock**: [R0rt1z2/GhostLock](https://github.com/R0rt1z2/GhostLock) (branch 4.14 — original Fire TV exploit)
- **Mali page-cache root**: [c4psu13/mali-pagecache-root](https://gitlab.com/c4psu13/mali-pagecache-root)
- **CVE-2022-22706**: Mali GPU page-cache write (backup root method, causes black screen)

## Persistence (in progress)

Root is volatile — lost on every reboot. The path to permanent root requires MBOOT console access via UART.

### Boot chain (fully locked)

```
SoC ROM → SBOOT (AES-encrypted in boot0) → MBOOT (RSA+SHA256 verified) → Kernel (AVB + AESBootKey)
```

Every link verifies the next. No software-only bypass exists.

### Unlock path: UART → MBOOT console → `set_device_state 0`

MBOOT has `set_device_state` with **no authentication** (verified in Ghidra). Once at the MBOOT prompt:

```
set_device_state 0    # unlock bootloader (writes to RPMB)
save                  # persist env
reset                 # factory reset + reboot
```

After unlock: re-root via GhostLock → flash Magisk boot.img → permanent root.

### UART access

MBOOT routes UART based on the `UARTOnOff` env var:
- `UARTOnOff=off` (current) → `uart2hdmi` → UART signals on HDMI connector pins
- `UARTOnOff=on` → UART on board test pads (console header)

**HDMI UART** (no TV disassembly needed):
- Tested on other TCL models (75P8K, 55C6K) via [lukasa1993/tcl-tv-toolkit](https://github.com/lukasa1993/tcl-tv-toolkit)
- Pin mapping: HDMI pin 14 (TX), pin 2 (RX), pin 11 (GND) — **unverified for 32S5K**
- Needs HDMI breakout board (standard cables short pin 2 to shield/GND)

**Board header UART** (fallback, requires opening TV):
- Standard on MStar TVs: 4-pin header near HDMI (GND, RX, TX, VCC)
- Confirmed on other TCL models via [prototux/TCL-TV-reverse-engineering](https://github.com/prototux/TCL-TV-reverse-engineering)

Both require: USB-UART adapter 3.3V TTL (CP2102 recommended), 115200 8N1.

MBOOT has `bootdelay=0` hardcoded (no time to press a key). `tools/patch_mpool_uart.py` adds `bootdelay=3` to the MPOOL env partition, giving a 3-second window to interrupt autoboot.

See `PROCEDURE_BOOTLOADER_UNLOCK_MAGISK.md` for the full Magisk procedure.

## Dead ends

Approaches that were tried and failed, with reasons. Documented so nobody wastes time on them again.

### 1. Mali page-cache root (CVE-2022-22706)

Mali GPU `MALI_IOCTL_MEM_IMPORT` → kernel page-cache write → patch selinux_state → root.

**Why it failed**: the exploit works, but writing to bionic libc pages (loaded via `mmap MAP_PRIVATE`) triggers copy-on-write faults that crash `surfaceflinger`. The TV goes black screen and becomes unusable until reboot. GhostLock solved this by operating entirely in kernel space (no userspace page writes).

Code: `exploit/root_cve22706_tcl32s5k.c`, `exploit/root_v370.c`

### 2. AESDMA/EFUSE key extraction

Goal: read the AES EFUSE key to decrypt OTA firmware offline.

**Why it failed**: MStar AESDMA DMA engine fires are blocked by ARM TrustZone (OP-TEE). The EFUSE bank has hardware read-lock set by SBOOT — only Secure World code can read it. All 11 variants (direct register, MIU address, IRQ-disabled, pre-fire diagnostic) crash with bus errors.

The key derivation is fully reversed (`AESBootKey = REVERSE(AES-ECB-ENC(EFUSE, "MStarCommonTAKey"))`), but extracting the 16-byte EFUSE key requires either UART access to MBOOT (which has Secure World privileges) or a TEE exploit.

Code: `tools/aes_efuse/`

### 3. MI_CIPHER kernel API

Goal: use the kernel's `/dev/cipher` ioctl to perform AES operations with the EFUSE key.

**Why it failed**: the MDrv_CIPHER functions in the kernel module are **no-ops** — they return success without doing anything. The real cipher operations are routed through OP-TEE TAs. The PTA UUID (`2c4e35d4-...`) was identified but requires Secure World MEMREF buffers that can't be constructed from normal world.

Code: `tools/aes_efuse/mi_cipher_direct.c`, `tools/aes_efuse/efuse_cipher.c`

### 4. Fastboot over UDP

MBOOT has fastboot support over Ethernet (UDP, not USB). `adb reboot bootloader` triggers it.

**Why it failed**: MBOOT doesn't initialize the EMAC (Ethernet) driver in fastboot mode on this firmware. The TV becomes unreachable on the network, requiring a physical power cycle. UART is the only way to interact with MBOOT.

### 5. Software-only bootloader unlock (6 approaches)

All blocked by the boot chain:
- **RPMB direct write**: requires EFUSE-derived HMAC key (hardware bound)
- **vbmeta flags patch**: SBOOT verifies MBOOT integrity (RSA+SHA256)
- **MBOOT binary patch**: same — SBOOT signature check
- **Kernel module**: no `/dev/mem`, no `/dev/kmem`, EFUSE read-locked
- **eBPF**: available but can't reach RPMB HMAC key
- **SELinux policy inject**: root is volatile, policy resets on reboot

### 6. OTA firmware decryption

The V370 OTA file (288 MB) is AES-ECB encrypted with the EFUSE-derived key. Without the key, the firmware can't be decrypted for analysis. 10 key candidates tested (default keys, common MStar keys, MBOOT string patterns) — all failed. Entropy is 7.9998/8.0 (fully encrypted, no plaintext headers).

## Files not in this repo

Large binary files are gitignored. If you have the full working copy:

| Directory | Size | Contents |
|---|---|---|
| `partitions_backup/` | 7.3 GB | Full eMMC 32-partition backup (V361) |
| `partitions_backup_v370/` | 7.3 GB | Full eMMC 32-partition backup (V370) |
| `root_extracts_v370/` | 59 MB | 124 files extracted from rooted TV (kernel config, SELinux policy, binaries, env) |
| `firmware_download/` | 2.8 GB | V092 firmware package + extracted |
| `firmware_ota/` | 275 MB | V361→V370 encrypted OTA |
| `firmware_extracts/` | 128 MB | Extracted .so/.apk from firmware |
| `apk_analysis/` | 156 MB | TTVSCore.apk, TCL_ALL_CyberUI.apk |
| `*.elf` | 18-23 MB each | vmlinux kernel images (V361 + V370) |

## References

- [R0rt1z2/GhostLock](https://github.com/R0rt1z2/GhostLock) — Original rt_mutex exploit for Fire TV (branch 4.14)
- [c4psu13/mali-pagecache-root](https://gitlab.com/c4psu13/mali-pagecache-root) — Mali GPU page-cache write exploit
- [lukasa1993/tcl-tv-toolkit](https://github.com/lukasa1993/tcl-tv-toolkit) — TCL TV rooting via HDMI UART + ESP32
- [prototux/TCL-TV-reverse-engineering](https://github.com/prototux/TCL-TV-reverse-engineering) — TCL TV board UART + eMMC dump
- [Benjamin-Dobell/kogan-tv-gpl](https://github.com/Benjamin-Dobell/kogan-tv-gpl) — MStar MBoot GPL source (UART pad mux, env handling)
- [XDA: Unbricking TCL TVs](https://xdaforums.com/t/guide-unbricking-tcl-tvs.4776759/)
- [Root shell on MStar TV](https://projects.webvoss.de/2018/04/04/root-shell-on-a-mstar-based-umc-tv-sharp-lc-24cfg6132em/)

## License

Security research on personally owned hardware. The GhostLock exploit is based on [R0rt1z2/GhostLock](https://github.com/R0rt1z2/GhostLock).
