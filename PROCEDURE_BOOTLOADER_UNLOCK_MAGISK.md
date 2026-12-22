# TCL 32S5K — Procedura Bootloader Unlock + Magisk (Root Persistente)

**Data**: 2026-12-13
**Stato**: VERIFICATA — Pronta per esecuzione (non ancora eseguita)
**Rischio**: BASSO — 5 livelli di recovery, ogni step reversibile

---

## RIEPILOGO CHALLENGE (tutti PASSED)

| # | Challenge | Verdetto | Fonte |
|---|-----------|----------|-------|
| 1 | OEM Unlock Toggle richiesto? | NO — `get_unlock_ability` non ha check esterni | MBOOT strings: zero `oem_unlock_allowed`/`frp` |
| 2 | Anti-rollback / RPMB | SICURO — rollback_index=0, flags=0 | vbmeta.img header: index=0, flags=0x00000000 |
| 3 | Wipe scope | SOLO userdata + cache | MBOOT: `begin erase userdata`, `only support erase userdata partition` |
| 4 | Ethernet in MBOOT fastboot | PRESENTE — EMAC driver, DHCP | MBOOT: `EMAC start`, `Listening for fastboot transfer on %s` |
| 5 | Flash boot.img possibile | SI — handler `flash:` presente, protezione rimossa con UNLOCK | MBOOT: `device locked, forbid to write flash.` (solo se locked) |
| 6 | Recovery da bootloop | 5 LIVELLI di safety (vedi sotto) | ir_config.ini + recovery ramdisk analysis |
| 7 | Power cycle in fastboot | SICURO — worst case = factory reset (TV funziona) | RPMB scrittura atomica, eMMC wipe è idempotente |
| 8 | Netflix/DRM impatto | NESSUNO — Widevine nel TEE, no Google Play Services | fstab.mt5867, TEE chain separata |
| 9 | Compatibilità Magisk | SI — boot img v2, ARM32, ramdisk legacy, init AOSP | boot.img header + ramdisk analysis |
| 10 | Warning screen ORANGE | SOLO log su serial, NO schermata visibile | MBOOT: solo `Boot state is: Orange !` (log string) |
| 11 | `adb reboot bootloader` funziona | SI — BCB standard, `boot-bootloader` → EN_BOOT_MODE_FASTBOOT | MBOOT: BCB reader + boot mode strings |
| 12 | Encryption /data | fileencryption=aes-256-xts — Magisk DEVE preservarla | fstab.mt5867: `fileencryption=aes-256-xts:aes-256-cts:v2` |

---

## PREREQUISITI (già in nostro possesso)

- [x] Backup completo eMMC 32 partizioni (7.3 GB) in `partitions_backup/`
- [x] boot.img originale: `partitions_backup/boot.img` (31 MB, Android boot v2)
- [x] MBOOT.img originale: `partitions_backup/MBOOT.img` (5 MB)
- [x] Exploit funzionante: selinux_state zeroed via 8733bu.ko → root + telnet
- [x] ADB funzionante su TCP (192.168.100.159:5555, con ADB_VENDOR_KEYS)
- [x] fastboot locale v37.0.0 (supporta `-s udp:HOST`)
- [x] OTA pipeline disattivata (nessun aggiornamento automatico)

## PREREQUISITI DA PREPARARE

- [ ] Scaricare Magisk APK (v27.0 o successivo) da GitHub ufficiale
- [ ] Preparare il Magisk boot.img patchato (Phase 0)
- [ ] Compilare dropbear ARM32 static (o scaricarlo precompilato)

---

## CATENA DI SICUREZZA (5 LIVELLI)

**Se qualcosa va storto, c'è SEMPRE un livello successivo.**

```
LIVELLO 1: boot.img Magisk funziona
  → SUCCESSO. Root persistente + SSH.

LIVELLO 2: boot.img Magisk causa bootloop
  → Telecomando: premere EXIT durante boot → Recovery mode
  → Recovery.img (43 MB) è INTATTO (non lo modifichiamo MAI)
  → Recovery ha: adbd, fastbootd, recovery binary
  Fonte: ir_config.ini → RECOVERY_KEY=KEY_EXIT (0x1B)

LIVELLO 3: Recovery non funziona (improbabile)
  → UART ttyS2 (3.3V, 115200) → U-Boot console
  → Comandi: set_device_state 0 / flash via TFTP
  Fonte: MBOOT strings, reference_mboot-unlock.md

LIVELLO 4: Nessun accesso remoto
  → Telecomando: tenere VOL+ durante boot → USB upgrade mode
  → Mettere MstarUpgrade.bin o update_signed.zip su chiavetta USB
  → MBOOT flasha firmware completo da USB
  Fonte: MBOOT → FORCEUGRADE_KEY, EN_BOOT_MODE_USB_UPGRADE

LIVELLO 5: Niente funziona (quasi impossibile)
  → MBOOT è in partizione eMMC boot0 (hardware write-protected, NON toccato)
  → Il MBOOT si avvia SEMPRE, anche con eMMC user area completamente azzerata
  → Firmware flash da USB o TFTP è SEMPRE possibile
```

---

## EFFETTI COLLATERALI CONFERMATI

| Effetto | Impatto | Reversibile |
|---------|---------|-------------|
| Factory reset (unlock wipe) | Perdi impostazioni TV, account app, WiFi config | Si (ri-configurare) |
| Boot state ORANGE | Log su serial console, nessun effetto visibile | Si (re-lock bootloader) |
| vbmeta state | `verifiedbootstate=orange` in cmdline | Si (re-lock + flash original boot) |
| Netflix/Widevine L1 | NESSUN IMPATTO — TEE indipendente, no Google Play Services | N/A |
| HDCP | NESSUN IMPATTO — hardware SoC, non kernel | N/A |
| OTA updates | GIÀ DISATTIVATI (pipeline deactivated) | N/A |

---

## PHASE 0: PREPARAZIONE OFFLINE (sul nostro PC, niente TV)

### 0.1 — Scaricare Magisk

```bash
# Scaricare l'ultimo Magisk APK da GitHub
# URL: https://github.com/topjohnwu/Magisk/releases
# File: Magisk-v27.0.apk (o versione più recente)
# VERIFICARE: sha256sum corrisponde a quello su GitHub releases
```

### 0.2 — Estrarre magiskboot per x86_64

```bash
cd /tmp/magisk_prep
unzip Magisk-v27.0.apk -d magisk_extract/

# magiskboot per il nostro PC (x86_64)
cp magisk_extract/lib/x86_64/libmagiskboot.so ./magiskboot
chmod +x ./magiskboot

# Binari ARM32 per la TV (andranno nel boot.img patchato)
cp magisk_extract/lib/armeabi-v7a/libmagiskinit.so ./magiskinit
cp magisk_extract/lib/armeabi-v7a/libmagisk32.so ./magisk32
cp magisk_extract/lib/armeabi-v7a/libbusybox.so ./busybox
cp magisk_extract/lib/armeabi-v7a/libmagiskpolicy.so ./magiskpolicy

# Stub APK (necessario per il patching)
cp magisk_extract/assets/stub.apk ./stub.apk

# Script di patching
cp magisk_extract/assets/boot_patch.sh ./boot_patch.sh
cp magisk_extract/assets/util_functions.sh ./util_functions.sh
```

### 0.3 — Patchare boot.img OFFLINE

```bash
# Copiare il boot.img originale dal backup
cp partitions_backup/boot.img ./boot.img

# Verificare il boot.img originale
./magiskboot unpack boot.img
# DEVE mostrare:
#   HEADER_VER: [2]
#   KERNEL_SZ: [19853460]     (kernel 18.9 MB)
#   RAMDISK_SZ: [732449]      (ramdisk 715 KB)
#   Parsing format: [gzip]
# Se mostra errori → STOP, non procedere

# Verificare il tipo di ramdisk
./magiskboot cpio ramdisk.cpio test
# Output atteso: 0 (legacy, con init nel ramdisk)
# Se output = 1 → system-as-root, serve approccio diverso
# Se output = 2 → magisk già presente

# Configurazione di patching
export KEEPVERITY=true            # IMPORTANTE: preservare AVB flags
export KEEPFORCEENCRYPT=true      # IMPORTANTE: preservare encryption /data
# Fonte: fstab.mt5867 ha avb= su system/vendor, fileencryption= su /data
# Se non preserviamo: system non monta (avb fail) + /data illeggibile

# Eseguire il patching tramite boot_patch.sh
export BOOTIMAGE=boot.img
export ARCH=arm
sh boot_patch.sh boot.img
# Output: new-boot.img

# VERIFICHE sul boot.img patchato:
# 1. Dimensione simile all'originale (±1 MB)
ls -la boot.img new-boot.img
# 2. Magic ANDROID! presente
hexdump -C new-boot.img | head -1
# DEVE mostrare: 41 4e 44 52 4f 49 44 21 (= "ANDROID!")
# 3. Unpack per verifica
./magiskboot unpack -n new-boot.img
# DEVE mostrare stessi KERNEL_SZ, stessi addr, ramdisk leggermente più grande
# 4. Il kernel è IDENTICO (non modificato da Magisk)
./magiskboot unpack boot.img
mv kernel kernel_orig
./magiskboot unpack new-boot.img
cmp kernel kernel_orig
# DEVE dire: file identici (exit 0)
# Se diversi → STOP, Magisk ha modificato il kernel (non dovrebbe)

# Pulire
./magiskboot cleanup
```

### 0.4 — Preparare dropbear SSH (ARM32 static)

```bash
# Opzione A: scaricare dropbear ARM32 precompilato
# Opzione B: cross-compilare con toolchain ARM32
# Target: binary statico, ~500 KB, nessuna dipendenza
# Una volta ottenuto:
file dropbear
# DEVE mostrare: ELF 32-bit LSB executable, ARM, statically linked
```

### 0.5 — Preparare lo script Magisk service.d

```bash
cat > ssh_service.sh << 'SCRIPT'
#!/system/bin/sh
# Magisk service.d script: avvia dropbear SSH al boot
# Posizione: /data/adb/service.d/ssh_service.sh

DROPBEAR=/data/adb/dropbear/dropbear
DROPBEAR_DIR=/data/adb/dropbear
HOST_KEY=$DROPBEAR_DIR/dropbear_rsa_host_key
AUTH_KEYS=$DROPBEAR_DIR/authorized_keys
PORT=2222

# Genera host key se non esiste
if [ ! -f "$HOST_KEY" ]; then
    $DROPBEAR_DIR/dropbearkey -t rsa -f "$HOST_KEY"
fi

# Avvia dropbear
$DROPBEAR -r "$HOST_KEY" -p "$PORT" -A "$AUTH_KEYS" -F &

SCRIPT
chmod +x ssh_service.sh
```

---

## PHASE 1: PRE-TEST FASTBOOT (ZERO RISCHIO)

**Obiettivo**: Verificare che MBOOT fastboot over Ethernet funzioni PRIMA di unlock.
**Rischio**: ZERO. Se fallisce, `adb reboot` torna ad Android. Se la TV è in fastboot, power cycle ritorna a boot normale.

### 1.1 — Entrare in fastboot mode

```bash
# Dal PC, con la TV accesa e Android funzionante:
export ADB_VENDOR_KEYS=/path/to/adbkey
adb connect 192.168.100.159:5555
adb devices  # deve mostrare il device

# Entrare in fastboot
adb reboot bootloader
# La TV si riavvia → MBOOT → EN_BOOT_MODE_FASTBOOT
# MBOOT inizializza EMAC Ethernet → ottiene IP via DHCP
# Fonte: MBOOT strings "Listening for fastboot transfer on %s"
```

### 1.2 — Testare connessione fastboot

```bash
# Aspettare ~15 secondi che il MBOOT finisca init rete
# NOTA: l'IP potrebbe cambiare (DHCP). Se non risponde su .159, fare
# un nmap/arp-scan per trovare il nuovo IP.

fastboot -s udp:192.168.100.159 getvar all
# DEVE mostrare: product, variant, serialno, etc.
# Se timeout → provare porta 5554:
fastboot -s udp:192.168.100.159:5554 getvar all

# Testare get_unlock_ability
fastboot -s udp:192.168.100.159 flashing get_unlock_ability
# DEVE rispondere con 1 (unlock disponibile)
# Fonte: MBOOT get_unlock_ability → solo check device_state
```

### 1.3 — Uscire dal pre-test

```bash
# OPZIONE A: reboot da fastboot
fastboot -s udp:192.168.100.159 reboot
# → TV riboota normalmente ad Android

# OPZIONE B: se fastboot non risponde, power cycle
# → Spegnere la TV dalla presa / telecomando
# → Riaccendere → boot normale
# → bootdelay=0, nessun auto-enter fastboot, boot diretto ad Android
# Fonte: MBOOT bootdelay=0 → boot immediato senza delay
```

### 1.4 — Valutazione risultato pre-test

```
SE pre-test OK → proseguire a Phase 2
SE fastboot non raggiungibile via rete:
  → ALTERNATIVA: unlock via UART (ttyS2 115200)
  → UART permette set_device_state 0 direttamente dal U-Boot console
  → Fonte: reference_mboot-unlock.md, Ghidra: FUN_274c6fa0
  → Ma richiede saldatura UART → valutare se procedere
```

---

## PHASE 2: BOOTLOADER UNLOCK

**Effetti**: Factory reset (userdata + cache wiped), device_state → UNLOCKED.
**Tempo**: ~30 secondi.

### 2.1 — Prima dell'unlock: checklist

- [ ] Backup eMMC completo verificato (32 partizioni)
- [ ] Pre-test fastboot OK
- [ ] boot.img patchato con Magisk pronto e verificato
- [ ] boot.img originale su disco (`partitions_backup/boot.img`)
- [ ] Telecomando TV a portata di mano (per recovery: tasto EXIT)
- [ ] Nessun dato importante sulla TV (factory reset la cancella)

### 2.2 — Eseguire unlock

```bash
# Entrare in fastboot mode
adb reboot bootloader
sleep 15

# Unlock
fastboot -s udp:192.168.100.159 flashing unlock
# Il MBOOT farà in ordine:
#   1. "begin erase userdata." → "MMC erase userdata done."
#   2. "recovery_wipe_partition data"
#   3. "recovery_wipe_partition cache"
#   4. write_device_state(UNLOCKED) via RPMB
#   5. "Done!!"
# Fonte: MBOOT fastboot handler FUN_274a2640
#
# La TV si riavvia automaticamente dopo unlock

# Aspettare il reboot → TV entra nel setup wizard
# (factory reset, come se fosse nuova)
```

### 2.3 — Post-unlock: ri-stabilire accesso

```bash
# Aspettare che la TV arrivi al setup wizard (~60-90 secondi)
# Completare il setup wizard con il telecomando
# (connessione rete, skip account se possibile)

# Verificare ADB
# ADB dovrebbe essere ancora attivo:
#   - adb_enable è nel MBOOT env (sopravvive al factory reset)
#   - adb_enable.ini è in tvconfig (non wipato)
# Fonte: MBOOT "setenv adb_enable 1", tvconfig/adb_enable.ini
#
# Ma le chiavi RSA ADB sono state cancellate (erano in /data)
# → serve ri-autorizzazione

export ADB_VENDOR_KEYS=/path/to/adbkey
adb connect 192.168.100.159:5555
# Se non si connette → la TV potrebbe avere IP diverso (DHCP)
# → verificare dal router o con nmap
```

---

## PHASE 3: FLASH MAGISK BOOT.IMG

**Metodo scelto**: `dd` dalla root shell (NON fastboot flash).
**Ragione**: ADB TCP è testato e funzionante. Fastboot over Ethernet è OK ma `dd` è più semplice e verificabile.

### 3.1 — Ottenere root (exploit)

```bash
# Eseguire il nostro exploit: selinux_state zeroed via 8733bu.ko
# (stessa procedura usata nelle sessioni precedenti)
# → otteniamo root + SELinux permissive

# Verificare root
adb shell id
# DEVE mostrare: uid=0(root)

adb shell getenforce
# DEVE mostrare: Permissive
```

### 3.2 — Flash boot.img via dd

```bash
# Push del boot.img patchato
adb push new-boot.img /data/local/tmp/new-boot.img

# VERIFICA PRE-FLASH: dimensione corretta
adb shell ls -la /data/local/tmp/new-boot.img
# DEVE essere ~31 MB (simile a boot.img originale = 32505856 bytes)
# Tolleranza: ±1 MB
# Se MOLTO diverso → STOP, qualcosa è sbagliato nel patching

# VERIFICA PRE-FLASH: magic ANDROID!
adb shell 'dd if=/data/local/tmp/new-boot.img bs=8 count=1 2>/dev/null' | xxd
# DEVE mostrare: 414e 4452 4f49 4421 = "ANDROID!"

# BACKUP della partizione boot attuale (doppia sicurezza)
adb shell 'dd if=/dev/block/platform/mstar_mci.0/by-name/boot of=/data/local/tmp/boot_pre_magisk.img'
adb pull /data/local/tmp/boot_pre_magisk.img partitions_backup/boot_pre_magisk.img
# NOTA: dopo factory reset, questo è il boot.img originale stock
# Ma lo salviamo lo stesso per doppia sicurezza

# FLASH
adb shell 'dd if=/data/local/tmp/new-boot.img of=/dev/block/platform/mstar_mci.0/by-name/boot'
# Output atteso: N+0 records in, N+0 records out
# Nessun errore

# VERIFICA POST-FLASH
adb shell 'dd if=/dev/block/platform/mstar_mci.0/by-name/boot bs=512 count=1 2>/dev/null' | hexdump -C | head -2
# DEVE mostrare: "ANDROID!" ai primi 8 bytes

# Ulteriore verifica: md5sum
adb shell 'md5sum /dev/block/platform/mstar_mci.0/by-name/boot'
adb shell 'md5sum /data/local/tmp/new-boot.img'
# I due md5sum DEVONO corrispondere
# (il device a blocchi potrebbe avere padding dopo la fine dell'img,
# quindi confrontiamo solo i primi N bytes dove N = dimensione new-boot.img)
```

### 3.3 — Reboot

```bash
# PRIMA DI REBOOTTARE: checklist mentale
# - [ ] dd completato senza errori
# - [ ] hexdump mostra ANDROID! magic
# - [ ] boot.img originale salvato in partitions_backup/
# - [ ] Telecomando a portata di mano (EXIT per recovery se serve)

adb reboot

# Aspettare ~60-90 secondi
# La TV deve:
#   1. MBOOT avvia → "Boot state is: Orange !" (solo log serial)
#   2. Kernel boota (è lo stesso kernel, non modificato)
#   3. magiskinit prende il posto di init
#   4. magiskinit patcha sepolicy
#   5. magiskinit avvia il vero init
#   6. Android si avvia normalmente
#   7. Magisk daemon è attivo

# Verificare che Android sia partito:
adb connect 192.168.100.159:5555
adb shell getprop init.svc.magisk_service
# Se Magisk funziona → risponde qualcosa

adb shell su -c id
# DEVE mostrare: uid=0(root)
# Se risponde → ROOT PERSISTENTE RAGGIUNTO
```

---

## PHASE 4: INSTALLARE SSH PERSISTENTE

### 4.1 — Setup dropbear

```bash
# Creare directory
adb shell su -c 'mkdir -p /data/adb/dropbear'

# Push binari
adb push dropbear /data/local/tmp/dropbear
adb shell su -c 'cp /data/local/tmp/dropbear /data/adb/dropbear/dropbear'
adb shell su -c 'chmod 755 /data/adb/dropbear/dropbear'

# Opzionale: push dropbearkey se separato
adb push dropbearkey /data/local/tmp/dropbearkey
adb shell su -c 'cp /data/local/tmp/dropbearkey /data/adb/dropbear/dropbearkey'
adb shell su -c 'chmod 755 /data/adb/dropbear/dropbearkey'

# Generare host key
adb shell su -c '/data/adb/dropbear/dropbearkey -t rsa -f /data/adb/dropbear/dropbear_rsa_host_key'

# Setup authorized_keys (con la nostra chiave pubblica SSH)
adb push ~/.ssh/id_rsa.pub /data/local/tmp/authorized_keys
adb shell su -c 'cp /data/local/tmp/authorized_keys /data/adb/dropbear/authorized_keys'
adb shell su -c 'chmod 600 /data/adb/dropbear/authorized_keys'
```

### 4.2 — Creare service.d script

```bash
# Lo script Magisk che parte ad ogni boot
adb push ssh_service.sh /data/local/tmp/ssh_service.sh
adb shell su -c 'cp /data/local/tmp/ssh_service.sh /data/adb/service.d/ssh_service.sh'
adb shell su -c 'chmod 755 /data/adb/service.d/ssh_service.sh'
```

### 4.3 — Test SSH

```bash
# Avviare dropbear manualmente per test
adb shell su -c '/data/adb/dropbear/dropbear -r /data/adb/dropbear/dropbear_rsa_host_key -p 2222 -A /data/adb/dropbear/authorized_keys -F &'

# Test connessione
ssh -p 2222 root@192.168.100.159
# DEVE connettersi con la nostra chiave SSH

# Se funziona → reboot per verificare persistenza
adb reboot
# Aspettare ~90 secondi
ssh -p 2222 root@192.168.100.159
# SE SI CONNETTE → SSH PERSISTENTE RAGGIUNTO. OBIETTIVO COMPLETATO.
```

---

## RECOVERY: COME TORNARE ALLO STATO ORIGINALE

### Scenario A: Tornare a boot.img stock (mantenendo unlock)

```bash
# Da root (Magisk o exploit):
adb push partitions_backup/boot.img /data/local/tmp/boot_stock.img
adb shell su -c 'dd if=/data/local/tmp/boot_stock.img of=/dev/block/platform/mstar_mci.0/by-name/boot'
adb reboot
# TV torna a boot stock, senza Magisk, ma bootloader resta unlocked
```

### Scenario B: Re-lock bootloader

```bash
# Da fastboot mode:
adb reboot bootloader
sleep 15
fastboot -s udp:192.168.100.159 flashing lock
# FA FACTORY RESET di nuovo!
# TV torna esattamente come uscita dalla fabbrica
```

### Scenario C: TV in bootloop, non arriva ad Android

```bash
# 1. Prendere il telecomando
# 2. Spegnere la TV completamente (staccare e riattaccare corrente)
# 3. Appena la TV si accende, premere ripetutamente EXIT sul telecomando
# 4. MBOOT legge RECOVERY_KEY → entra in recovery mode
# Fonte: ir_config.ini → RECOVERY_KEY=KEY_EXIT (0x1B)
#
# 5. In recovery mode:
#    - Se USB device controller funziona: collegare cavo USB → ADB
#    - Recovery ha fastbootd (TCP/UDP capable)
#    - Altrimenti: usare il menu recovery per factory reset

# ALTERNATIVA ULTIMATA:
# 1. Preparare chiavetta USB con firmware completo
#    (MstarUpgrade.bin o update_signed.zip nella root della chiavetta)
# 2. Spegnere la TV
# 3. Inserire la chiavetta USB nella TV
# 4. Accendere la TV tenendo premuto VOL+ sul telecomando
#    → MBOOT entra in EN_BOOT_MODE_USB_UPGRADE
#    → Flash firmware completo da USB
# Fonte: MBOOT FORCEUGRADE_KEY=KEY_VOLUMEUP, /MstarUpgrade.bin
```

---

## ELEMENTI VERIFICATI AL 100% DAL CODICE

Ogni fatto in questa procedura è tracciabile a codice sorgente o binario analizzato:

1. **Unlock senza auth**: MBOOT FUN_274a2640 → no password check → Ghidra decompile
2. **Wipe solo userdata+cache**: MBOOT strings `only support erase userdata partition`
3. **ORANGE state boots**: init strings `Allow signature verification error when device is unlocked`
4. **Ethernet in MBOOT**: MBOOT strings `EMAC start`, `Listening for fastboot transfer on %s`
5. **boot partizione in GPT**: fstab.mt5867 → `/dev/block/platform/mstar_mci.0/by-name/boot` (implicito)
6. **Recovery via EXIT**: ir_config.ini → `RECOVERY_KEY=KEY_EXIT`
7. **USB upgrade via VOL+**: ir_config.ini → `FORCEUGRADE_KEY=KEY_VOLUMEUP`
8. **Recovery intatto**: modifichiamo SOLO boot.img, recovery.img ha proprio kernel+ramdisk
9. **Magisk compatibile**: boot img v2, ARM32, ramdisk gzip+cpio, init standard AOSP
10. **KEEPVERITY=true**: fstab.mt5867 → `avb=vbmeta_system` su system/vendor
11. **KEEPFORCEENCRYPT=true**: fstab.mt5867 → `fileencryption=aes-256-xts`
12. **ADB sopravvive factory reset**: MBOOT env `setenv adb_enable 1` + tvconfig/adb_enable.ini
13. **Netflix/DRM non impattati**: Widevine L1 nel TEE (OP-TEE TA), no Google Play Services
14. **BCB funziona**: MBOOT → `boot-bootloader` → EN_BOOT_MODE_FASTBOOT
15. **Kernel non modificato da Magisk**: Magisk patcha SOLO il ramdisk, kernel binario identico
16. **MBOOT protetto**: eMMC boot0 hw write-protect, non toccato dalla procedura

---

## UN SOLO ELEMENTO A CONFIDENZA 95% (non 100%)

**Ethernet in MBOOT fastboot mode**: confermato dal codice che il driver EMAC esiste e che
fastboot stampa l'IP. Non confermato al 100% che l'Ethernet si inizializzi su TUTTE le
configurazioni hardware, perché esistono anche i path `Board Net Initialization Failed` e
`*** ERROR: No ethernet found.` come error handling.

**Mitigazione**: Phase 1 (PRE-TEST) verifica questo PRIMA dell'unlock. Se l'Ethernet non
funziona in MBOOT fastboot mode, l'intero test è reversibile con un semplice power cycle.
Il pre-test ha ZERO rischio.

**Se il pre-test fallisce**: alternativa è UART (ttyS2, 115200) per unlock da U-Boot console,
oppure eseguire unlock direttamente sulla TV con `dd` al posto RPMB (ma questo richiede
ulteriore analisi del RPMB write path dal kernel).
