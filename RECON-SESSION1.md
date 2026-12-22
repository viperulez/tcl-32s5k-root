# TCL 32S5K — Ricognizione Sessione 1 (2026-12-12)

## Identità del target

| Campo | Valore |
|---|---|
| Modello | TCL 32S5K |
| Variante piattaforma | C06 (C06_2K_GB) |
| SoC | MediaTek MT5867 (marketing: MT9221, internal: "Mediatek t56") |
| CPU | ARMv7l (armeabi-v7a), ARM32 |
| GPU | Mali-G31 Bifrost |
| GPU Driver (kernel) | mali_bifrost_kernel-r25p0 (jenkins build: jira_9221_MP_T05) |
| GPU Driver (userspace) | r25p1-01bet0 (build 2020-12-21) |
| `/dev/mali0` | crw-rw-rw- (world accessible!) |
| RAM | 1 GB |
| ROM | 8 GB eMMC (mmcblk0, 30 partitions) |
| Android | 11 (API 30), build AR2101 |
| Kernel | 4.19.116+ SMP PREEMPT armv7l (build 2026-03-24) |
| Security patch | 2025-03-05 |
| TV+ OS | V5.2.0 (V8-2603110-MF1V520) |
| Firmware | V8-T221T05-LF1V361.000823 |
| OTA version | V8-0003T05-LF1V361 (2026-05-01) |
| OTA platform | 0003T05 |
| Client type | TCL-EU-MT9221-01 |
| Build fingerprint | TCL/C06_2K_GB/C06:11/AR2101/AR21:user/release-keys |
| Build tag | t-apollo-mp-1901-refr-2-001-136-001-117 |
| Seriale (UI) | Z2518512180 |
| Seriale (sys) | 4c0490290db0040ae |
| Android ID | 835263c9527f9a9a |
| IP LAN | 192.168.100.159 |
| MAC WiFi | 14:ea:63:98:85:7c |
| MAC Ethernet | 4c:49:29:db:04:ae |
| MAC Bluetooth | 14:ea:63:98:85:7d |
| Netflix ESN | NFANDROID2-PRV-TCL2021FHDTVMT9221-TCL==SMART=TV-21971-... |
| ID utente | 684505051 |
| ID progetto | 2752 |

## Postura di sicurezza

| Controllo | Stato | Note |
|---|---|---|
| SELinux | **Enforcing** | SELINUX_DEVELOP=y → setenforce 0 possibile da root |
| Verified Boot | **green** (locked) | vbmeta enforcing, dm-verity su tutte le partizioni RO |
| ro.debuggable | 0 | |
| ro.secure | 1 | |
| ro.adb.secure | 1 | Richiede RSA key auth |
| CONFIG_MODULES | **y** | Caricamento moduli kernel abilitato |
| CONFIG_MODULE_SIG | **NOT SET** | **Moduli NON firmati** — critico per persistence |
| CONFIG_MODULE_FORCE_LOAD | NOT SET | Versione modulo verificata |
| CONFIG_FORTIFY_SOURCE | **NOT SET** | Protezione buffer overflow più debole |
| CONFIG_KALLSYMS_ALL | **y** | Tutti i simboli kernel disponibili |
| CONFIG_STACKPROTECTOR_STRONG | y | Stack canaries attivi |
| CONFIG_STRICT_KERNEL_RWX | y | Kernel text RO/X |
| CONFIG_STRICT_MODULE_RWX | y | Module text RO/X |
| CONFIG_DEVMEM | NOT SET | Nessun /dev/mem |
| CONFIG_KPROBES | NOT SET | No kprobes |
| File-based encryption | Attivo | |

## Porte e servizi

| Porta | Servizio | Note |
|---|---|---|
| 5555 | ADB | Accessibile, shell user uid=2000 |
| 6466-6467 | Android TV Remote Service | Cast remote |
| 8008-8009 | Google Cast/DIAL | DIAL apps disponibili |
| 8443 | Widevine DRM | Cert: "TCL TV C06 Mediatek t56 Cast ICA" |
| 44277 | Sconosciuto | |
| 32000-61000+ | ~390 porte effimere | Servizi Android interni |

## Partizioni eMMC (mmcblk0)

| # | Nome | Dimensione mount | Tipo | Note |
|---|---|---|---|---|
| p1 | MBOOT | — | Bootloader | MStar/MediaTek boot |
| p2 | MPOOL | — | Pool | Calibrazione |
| p3 | vbmeta | — | AVB | Verified boot metadata |
| p4 | tvcertificate | 3.8M | Certs | Montato su /vendor/tvcertificate |
| p10 | recovery | — | Recovery | |
| p11 | boot | — | Boot | Kernel + ramdisk |
| p12 | optee | — | OP-TEE | TrustZone Secure OS |
| p14 | metadata | 11M RW | ext4 | |
| p17 | linux_rootfs_a | — | Root FS | |
| p28 | super | — | Dynamic | system/vendor/product/system_ext |
| p29 | cache | 93M | ext4 | |
| p30 | userdata | 3.5G RW | ext4 | 70% usato |

Filesystem montato: root(dm-4) 610MB RO, vendor(dm-5) 320MB RO, product(dm-6) 1.5GB RO, system_ext(dm-7) 69MB RO, data(dm-12) 3.5GB RW.

## Moduli kernel caricati (rilevanti)

| Modulo | Size | Note |
|---|---|---|
| mali_kbase | 425984 | **GPU driver — VULNERABILE (r25p0)** |
| utpa2k | 12320768 | MediaTek UTPA (TV Platform Architecture) |
| mik | 6422528 | Main media/display driver |
| dtv_driver | 2547712 | DTV driver (permanent) |
| hdcp1x | 86016 | HDCP 1.x |
| hdcp2x | 262144 | HDCP 2.x |
| 8733bu | 3125248 | WiFi driver (Realtek 8733bu) |
| tcl_sim_kb | 16384 | TCL simulated keyboard |

## OTA Firmware — Protocollo decodificato

### Endpoint
- **EU**: `https://eu-filter-upgrade.huan.tv/service/upmp/upgradeIncrInterface` (POST XML)
- **EU**: `https://eu-filter-upgrade.huan.tv/service/platform/getUpgradeByVerID` (GET query params)
- Regioni: `eu-`, `as-`, `na-`, `filter-upgrade.huan.tv`

### Autenticazione (headers HUAN-*)
```
HUAN-AppId: upmp-eu
HUAN-RequestId: <UUID senza trattini>
HUAN-Timestamp: <unix epoch seconds>
HUAN-Sign: MD5(appKey + requestId + timestamp + httpMethod + urlPath + body)
```

**AppKey EU**: `4b93841c48eb1af1dfbe2c82384136c9`

### Stato
- Firma accettata dal server ✓
- Formato XML request errato (state 9016: "核心参数数据格式验证失败")
- Il body e XML generato da JsonToXml (Gson JSON → JSONObject → XmlPull)
- Necessario capire formato esatto o intercettare traffico reale dalla TV

### CDN Download diretto
Pattern: `http://eu-update.cedock.com/apps/resource2/V8{PLATFORM}/V8-{PLATFORM}-{REVISION}/FOTA-OTA/V8-{PLATFORM}-{REVISION}.zip`

Esempio: `http://eu-update.cedock.com/apps/resource2/V80003T05/V8-0003T05-LF1V242/FOTA-OTA/V8-0003T05-LF1V242.zip`

**Problema**: CDN irraggiungibile (IP 103.235.236.100 → timeout da questa rete)

## CVE-2022-22706 — Vettore di attacco primario

### Vulnerabilità
- **CVE**: CVE-2022-22706
- **Root cause**: `kbase_jd_user_buf_pin_pages()` — flag write derivato solo da `KBASE_REG_GPU_WR`, ignora `KBASE_REG_CPU_WR`
- **Effetto**: Pagina file read-only scritta via page-cache write dal GPU
- **Fix**: Bifrost r36p0
- **Target**: r25p0 → **11 release dietro il fix**

### Prerequisiti sul device (tutti soddisfatti ✓)
- [x] Mali Bifrost driver < r36p0 (r25p0)
- [x] `/dev/mali0` accessibile (crw-rw-rw-)
- [x] Shell user ha ioctl, read, write su GPU device
- [x] CONFIG_MODULES=y (caricamento moduli)
- [x] CONFIG_MODULE_SIG NOT SET (moduli non firmati)
- [x] CONFIG_KALLSYMS_ALL=y (simboli kernel disponibili)
- [x] SELINUX_DEVELOP=y (setenforce 0 possibile da root)

### Exploit reference: c4psu13/mali-pagecache-root
- **Repo**: https://gitlab.com/c4psu13/mali-pagecache-root
- **Target**: TCL 50C721 (Realtek RTD1319 / Mali-G31, r28p0, kernel 4.14, Android 11)
- **Architettura**: ARM32 (armeabi-v7a) ← **stessa del nostro target!**
- **Strategia**:
  1. Mali page-cache write per sovrascrivere funzione in libreria shared
  2. Trigger da processo privilegiato che esegue codice patchato
  3. Disabilitazione SELinux via device fisico memoria (/dev/rtkmem — Realtek-specifico)
  4. Modifica credenziali, escape cgroup, root persistente

### Adattamento necessario per MT5867
- **Uguale**: Mali page-cache write (stessa GPU, stessa vuln)
- **Diverso**: No `/dev/rtkmem` (Realtek) → serve alternativa MediaTek per SELinux disable
- **Diverso**: Kernel 4.19 vs 4.14 → offset diversi
- **Diverso**: Layout librerie e processi target diversi
- **Possibile alternativa SELinux**: Dato CONFIG_MODULE_SIG NOT SET, da root possiamo caricare modulo kernel custom che disabilita SELinux direttamente

## File estratti in locale

| File | Dimensione | Contenuto |
|---|---|---|
| `firmware_extracts/mali_kbase.ko` | 556 KB | Modulo kernel Mali GPU (non-stripped!) |
| `firmware_extracts/libGLES_mali.so` | 28 MB | Libreria userspace Mali OpenGL ES |
| `firmware_extracts/ttvs.apk` | 17.7 MB | APK com.tcl.ttvs (sistema TCL + OTA) |
| `firmware_extracts/tclserver.apk` | 113 KB | APK TclServerBackUp |
| `firmware_extracts/ttvs_jadx/` | — | Decompilazione JADX dell'APK TTVS |

## Exploit CVE-2022-22706 — PRONTO

### Status: VERIFICATO E COMPILATO

Binary: `exploit/bin/root_cve22706_mt5867` → pushato su `/data/local/tmp/`

### Verifica effettuata sulla TV (12 dic 2026)
```
[+] Mali 11.26 context OK
[+] Writable page-cache mapping at 0xb236c000
[+] setgid @ +0x798: OK (NR=214)
[+] setuid @ +0x7b8: OK (NR=213)
[+] setresuid @ +0x7f8: OK (NR=208)
[+] setresgid @ +0x818: OK (NR=210)
[+] setgroups @ +0x978: OK (NR=206)
[+] capset @ +0xa40: OK (NR=185)
[+] prctl @ +0x9f8: OK (NR=172)
[+] All offsets verified. No changes made.
```

### Offset target (libc.so page file offset 0x099000)
| Funzione   | Page offset | Syscall | Patch |
|------------|-------------|---------|-------|
| setgid     | 0x798       | 214     | ret0  |
| setuid     | 0x7b8       | 213     | ret0  |
| setresuid  | 0x7f8       | 208     | ret0  |
| setresgid  | 0x818       | 210     | ret0  |
| setgroups  | 0x978       | 206     | ret0  |
| capset     | 0xa40       | 185     | ret0  |
| prctl      | 0x9f8       | 172     | sel.  |

### Sequenza di esecuzione
1. `adb shell /data/local/tmp/root_cve22706_mt5867` → patch libc + restart adbd
2. Attendere ~15s (auto-accept dialog ADB)
3. `adb connect 192.168.100.159:5555` → riconnessione
4. `adb shell id` → uid=0(root) atteso
5. `setenforce 0` → SELinux Permissive
6. `/data/local/tmp/root_cve22706_mt5867 --restore` → ripristino libc

### Processi root interessanti (post-exploitation)
| PID | Processo | Note |
|-----|----------|------|
| 361 | vendor.mediatek.tv.mtktvfactory@1.0-service | HAL factory (root) |
| 374 | MtkRmInitServer | Resource Manager (root) |
| 379 | midaemon | MediaTek daemon (root) |
| 498 | sitatvservice | TV service (root) |

### Device nodes world-writable (post-root)
- `/dev/miomap` (176,0) — MStar IO memory map (label: mstar_miomap_device, SELinux blocca shell ma root OK)
- `/dev/mstar_share_resource` (193,0) — Shared resource
- 35+ device `/dev/mik!*` — MediaTek Integrated Kernel interfaces (tutti crw-rw-rw-)

## OTA Firmware — Risultato

### API funzionante ✓
Script: `ota_checker.py` — firma HUAN-Sign corretta, API risponde state=0000 (successo)

### Nessun upgrade disponibile
La TV è già alla versione più recente (V361). Anche simulando versioni precedenti (V242, V300), il server non restituisce pacchetti di aggiornamento.

### CDN cedock.com irraggiungibile
IP 103.235.236.100 timeout da questa rete. URL pattern noto ma inutilizzabile.

### Piano alternativo per firmware completo
**Priorità: ottenere root prima**, poi `dd` delle partizioni eMMC direttamente dal device.

## Prossimi passi

1. **ESEGUIRE l'exploit** (richiede conferma utente)
2. **Post-root**: setenforce 0, restore libc, dump partizioni
3. **Firmware analysis**: analisi offline delle partizioni dumpate
4. **Persistence**: modulo kernel custom (CONFIG_MODULE_SIG non attivo)
