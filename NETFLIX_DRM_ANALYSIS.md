# Netflix DRM Decryption Pipeline — TCL 32S5K (MT5867)

## Executive Summary

La TV TCL 32S5K implementa **Widevine L1** (TEE-backed) con il CDM v16 di Google,
abbinato a un **DRM HAL proprietario Netflix** che gestisce l'autenticazione MSL e le
chiavi device-bound tramite OP-TEE. Il flusso di decryption è completamente hardware-
protected: dal TEE al display, i content keys e i frame video non transitano mai
nella normal world RAM.

---

## 1. Componenti del DRM Stack

### 1.1 Servizi HIDL HAL (init-managed, pid permanenti)

| Servizio | PID | Binary | Libreria principale |
|---|---|---|---|
| `vendor.drm-widevine-hal-1-3` | 333 | `/vendor/bin/hw/android.hardware.drm@1.3-service.widevine` | `libwvhidl.so` (2.0 MB) |
| `vendor.drm-netflixdrm-hal-1-3` | 331 | `/vendor/bin/hw/android.hardware.drm@1.3-service.netflixdrm` | `libnetflixdrmhidl.so` (74 KB) |
| `vendor.drm-playready-hal-1-3` | 332 | `/vendor/bin/hw/android.hardware.drm@1.3-service.playready` | `libplayreadyhidl.so` (149 KB) |
| `vendor.drm-clearkey-hal-1-3` | 330 | `/vendor/bin/hw/android.hardware.drm@1.3-service.clearkey` | built-in (109 KB) |
| `drm` (DrmManagerService) | 468 | `/system/bin/drmserver` | `libdrmframework.so` |

### 1.2 Librerie DRM Critiche

| Libreria | Dimensione | Funzione | Link TEE |
|---|---|---|---|
| `libwvhidl.so` | 2.0 MB | Widevine CDM v16 — HIDL wrapper per IDrmFactory/ICryptoFactory | No (delega a libwvdrmengine) |
| `libwvdrmengine.so` | 1.9 MB | Widevine CDM engine — MediaDrm plugin, gestisce sessioni, license, decrypt | Indiretto via liboemcrypto |
| `liboemcrypto.so` | 334 KB | OEMCrypto L1 — interfaccia verso il Widevine TA nel TEE | **Sì** → `libteec.so.1.0` |
| `libnetflixdrmhidl.so` | 74 KB | Netflix DRM HAL — MSL key exchange, ESN binding, bound keys | **Sì** → `libteec.so` (mtkTz) |
| `libnetflixmediadrmplugin.so` | 63 KB | Netflix MediaDrm plugin (UUID scheme) | No (wrapper) |
| `libplayready4.x.so` | 2.2 MB | PlayReady 4.x client | Indiretto |
| `libplayready4.x_tee.so` | 2.4 MB | PlayReady TEE-backed (tvservice/glibc) | Sì |
| `libdrmportingoptee.so` | 5.4 KB | Porting layer: mappa DRM type → OP-TEE TA UUID | Sì |
| `libdrmportingtee.so` | 5.6 KB | Generic TEE porting (alternativa) | Sì |

### 1.3 OP-TEE Trusted Applications (Secure World)

42 TA nel path `/mnt/vendor/tvservice/glibc/optee_armtz/`.

**TA identificate per funzione:**

| UUID | Funzione | Evidenza |
|---|---|---|
| `e13010e0-2ae1-11e5-896a-0002a5d5c51b` | **Widevine TA** | UUID standard Google Widevine |
| `5b9e0e40-2636-11e1-ad9e-0002a5d5c51b` | **PlayReady TA** | UUID standard Microsoft |
| `d17f73a0-36ef-11e1-984a-0002a5d5c51b` | **Keymaster TA** | UUID standard Android Keymaster |
| `cb3e5ba0-adf1-11e0-998b-0002a5d5c51b` | **Common Crypto TA** | Shared crypto primitives |
| `fc5196b1-555b-4288-8f46-e78472e1f05e` | **DRM Key TA** | Anche in `/vendor/tvconfig/config/drm/` (145 KB) |
| `0987be40-05fb-11e6-9893-0002a5d5c51b` | **Netflix/MStar TEE** (candidate) | Usato da `MStarNfxTEECa_*` |
| `edff8ba9-79d6-4ace-a3c8-27dcd51d21ed` | **DRM porting layer** | Referenziato in `getDrmPortingOpteeData()` |
| `79f0049a-4098-8642-ab92-e65be0885f95` | **DRM porting layer** | Referenziato in `getDrmPortingOpteeData()` |
| `aa11967f-cc01-4a4a-8e99-c5d3dddfea2d` | **DRM porting layer** | Referenziato in `getDrmPortingOpteeData()` |
| Altre 33 TA | Varie (ChinaDRM, HDCP, secure storage, etc.) | |

### 1.4 Device Nodes TEE

| Device | Permessi | Funzione |
|---|---|---|
| `/dev/tee0` | `crw-rw-rw-` media:system 252,0 | OP-TEE driver (normal world → secure world) |
| `/dev/teepriv0` | `crw-rw-rw-` media:system 252,16 | OP-TEE privileged (supplicant) |
| `/dev/opteearmtz00` | `crw-rw-rw-` media:system 10,58 | OP-TEE ARM TrustZone interface |
| `/dev/ion` | `crw-rw-rw-` system:graphics 10,63 | ION allocator (inc. secure heaps) |
| `/dev/mik!svp` | `crw-rw-rw-` system:system 245,37 | MediaTek SVP (Secure Video Path) |

### 1.5 Secure Video Decoders

| Codec | MediaCodec Name | Features |
|---|---|---|
| H.264/AVC | `OMX.MS.AVC.Decoder.secure` | secure-playback, tunneled-playback, low-latency |
| H.265/HEVC | `OMX.MS.HEVC.Decoder.secure` | secure-playback, tunneled-playback, low-latency |
| VP9 | `OMX.MS.VP9.Decoder.secure` | secure-playback, adaptive-playback, low-latency |
| AV1 | `OMX.MS.AV1.Decoder.secure` | secure-playback, adaptive-playback, low-latency |

Tutti a max 1920x1088 @ 60fps. `supports-multiple-secure-codecs=false`.

---

## 2. Widevine: L1 Confermato

### Prove concrete

1. **`liboemcrypto.so` linka `libteec.so.1.0`** — OP-TEE Client library. Se fosse L3 (software), non avrebbe alcuna dipendenza TEE.

2. **Build tag nel binario**: `WV_TAG=WV-16.04.17.fusion.optee3.20210422` — Widevine CDM v16.04.17, compilato per OP-TEE 3.x, build 2022-04-22.

3. **Path dati = L1**: I license file sono in `/data/vendor/mediadrm/IDM1013/L1/` (451 file totali, sia L1 che L3 directory).

4. **Fallback L3 integrato nel CDM**: `"Bad Level 1 Root of Trust. Falling Back to L3."` — il CDM supporta fallback a L3 se la keybox L1 non è valida.

5. **Keybox non su filesystem**: `drmkey.ini` punta a `WVCLASSIC/KeyBox.bin` e `WVCENC/KeyBox.bin`, ma nessuno dei due esiste sul filesystem montato. La keybox L1 è nel **TEE secure storage** (RPMB o efuse), non accessibile dal normal world.

6. **OEMCrypto functions obfuscate**: Esportate come `_oecc01`..`_oecc105` + `_oeccMTK001` anziché con nomi standard — offuscamento tipico dell'OEMCrypto L1 di Google.

### Funzioni OEMCrypto chiave (mappatura parziale da stringhe di log)

| Obfuscated | Probabile funzione | Evidenza |
|---|---|---|
| (varie _oeccXX) | `OEMCrypto_Initialize` | Apertura sessione TEE |
| (varie _oeccXX) | `OEMCrypto_Terminate` | |
| `_oeccMTK001` | MTK-specific extension | MediaTek custom |
| `OEMCrypto_AllocateSecureBuffer` | Alloca buffer in secure memory | Non obfuscata |
| `OEMCrypto_FreeSecureBuffer` | Libera secure buffer | Non obfuscata |
| `OEMCrypto_RetrieveSessionByKeyID` | Lookup sessione per key ID | Non obfuscata |
| (from strings) | `OEMCrypto_InstallKeyboxOrOEMCert` | Log success |
| (from strings) | `OEMCrypto_IsKeyboxOrOEMCertValid` | Log success |
| (from strings) | `OEMCrypto_LoadTestKeybox` | Log success |
| (from strings) | `OEMCrypto_WrapKeyboxOrOEMCert` | Log success |
| (from strings) | `OEMCrypto_SecurityLevel` | Log success |

---

## 3. Netflix DRM Pipeline Completo

### 3.1 Flusso: Dal Server Netflix al Display

```
┌─────────────────────────────────────────────────────────────────────┐
│                        NORMAL WORLD (Linux/Android)                 │
│                                                                     │
│  ┌──────────────────┐    ┌────────────────────┐                     │
│  │  Netflix App      │    │  Netflix Backend    │                     │
│  │  (com.netflix.    │◄──►│  (CDN + License     │                     │
│  │   ninja, 79 MB)   │    │   Server)           │                     │
│  └────────┬──────────┘    └────────────────────┘                     │
│           │                                                          │
│           │ 1. MSL Authentication (ESN + device keys)                │
│           ▼                                                          │
│  ┌──────────────────────────────────┐                                │
│  │  Netflix DRM HAL                  │                                │
│  │  (libnetflixdrmhidl.so)          │                                │
│  │                                   │                                │
│  │  mtkTz::loadBoundKeys()          │───────────────────┐            │
│  │  mtkTz::encrypt/decrypt/sign     │                   │            │
│  │  MStarNfxTEECa_ImportKey()       │                   │            │
│  │  TEE_GetHDCP_1X/2X_Restriction() │                   │            │
│  └────────┬──────────────────────────┘                   │            │
│           │                                              │            │
│           │ 2. License Request                           │            │
│           ▼                                              │            │
│  ┌──────────────────────────────────┐                    │            │
│  │  Android MediaDrm Framework       │                   │            │
│  │  (libmediadrm.so → libdrmframe   │                   │            │
│  │   work.so → MediaDrmService)      │                   │            │
│  └────────┬──────────────────────────┘                   │            │
│           │                                              │            │
│           │ 3. Widevine CDM (via HIDL Binder IPC)        │            │
│           ▼                                              │            │
│  ┌──────────────────────────────────┐                    │            │
│  │  Widevine HIDL HAL (pid 333)      │                   │            │
│  │  libwvhidl.so → libwvdrmengine.so │                   │            │
│  │                                    │                   │            │
│  │  CDM v16: generateKeyRequest(),    │                   │            │
│  │  provideKeyResponse(),             │                   │            │
│  │  decrypt()                         │                   │            │
│  └────────┬───────────────────────────┘                   │            │
│           │                                               │            │
│           │ 4. OEMCrypto L1 (TEE crypto operations)       │            │
│           ▼                                               ▼            │
│  ┌──────────────────────────────────────────────────────────┐         │
│  │  liboemcrypto.so                                          │         │
│  │  _oecc01.._oecc105 (obfuscated OEMCrypto API)           │         │
│  │  Links: libteec.so.1.0 → TEEC_OpenSession/InvokeCommand  │         │
│  └────────┬──────────────────────────────────────────────────┘         │
│           │                                                            │
│           │ /dev/tee0 + /dev/opteearmtz00                              │
│           │ ioctl() calls                                              │
├───────────┼────────────────────────────────────────────────────────────┤
│           ▼            SECURE WORLD (ARM TrustZone / OP-TEE)           │
│                                                                        │
│  ┌────────────────────────┐  ┌──────────────────────────────┐          │
│  │  Widevine TA            │  │  Netflix TA                   │          │
│  │  e13010e0-2ae1-11e5-   │  │  (MStarNfxTEECa functions)   │          │
│  │  896a-0002a5d5c51b     │  │  Bound key import/export      │          │
│  │                         │  │  ESN-bound crypto ops         │          │
│  │  • License parsing      │  └──────────────────────────────┘          │
│  │  • Content key decrypt  │                                            │
│  │  • Keybox validation    │  ┌──────────────────────────────┐          │
│  │  • Secure buffer alloc  │  │  Keymaster TA                 │          │
│  │                         │  │  d17f73a0-36ef-11e1-...      │          │
│  └────────┬────────────────┘  │  Hardware key attestation     │          │
│           │                   └──────────────────────────────┘          │
│           │                                                            │
│           │ Content Key (AES-128-CTR) stays in TEE                      │
│           │ Decrypted samples go to secure memory                       │
│           ▼                                                            │
│  ┌──────────────────────────────────────────────────────────┐          │
│  │  Secure Memory (SVP)                                      │          │
│  │  /dev/mik!svp — MediaTek Secure Video Path               │          │
│  │  MI_SVP kernel interface                                  │          │
│  │                                                           │          │
│  │  Encrypted video → decrypted in TEE → written to          │          │
│  │  secure memory region (non-accessible from normal world)  │          │
│  └────────┬──────────────────────────────────────────────────┘          │
│           │                                                            │
│           ▼                                                            │
│  ┌──────────────────────────────────────────────────────────┐          │
│  │  Secure Decoder (OMX.MS.*.Decoder.secure)                 │          │
│  │  Hardware video decoder in secure mode                    │          │
│  │  Tunneled playback: decoder → display (no copy to NW)     │          │
│  │                                                           │          │
│  │  Supported: AVC, HEVC, VP9, AV1 @ 1080p60                │          │
│  └────────┬──────────────────────────────────────────────────┘          │
│           │                                                            │
│           ▼                                                            │
│  ┌──────────────────────────────────────────────────────────┐          │
│  │  HDCP 2.x (hdcp2x.ko kernel module)                      │          │
│  │  Encrypts output to HDMI                                  │          │
│  │  Keys: /vendor/tvcertificate/HDCP2/hdcp2_key_22.bin       │          │
│  │  DRM key TA: fc5196b1-555b-4288-8f46-e78472e1f05e         │          │
│  └────────┬──────────────────────────────────────────────────┘          │
│           ▼                                                            │
│        DISPLAY                                                         │
└────────────────────────────────────────────────────────────────────────┘
```

### 3.2 Protocollo MSL (Message Security Layer)

Netflix usa **MSL** (open source: https://github.com/Netflix/msl) per:
1. **Device Authentication**: ESN (`NFANDROID2-PRV-TCL2021FHDTVMT9221-MGK...`) + certificato device
2. **Key Exchange**: Diffie-Hellman key exchange wrappato in MSL messages
3. **License Delivery**: Le license Widevine sono trasportate dentro MSL messages

Il Netflix DRM HAL gestisce le chiavi bound al device:
- **MGK** (Master Generation Key) — ID: `nflx_MgkId`
- **KDE** (Key Derivation Encryption) — handle: `nflx_KdeId`
- **KDH** (Key Derivation HMAC) — handle: `nflx_KdhId`
- **KdSet** — set ID: `nflx_KdSetId`

Queste chiavi sono **in-TEE**: caricate da TA via `mtkTz::loadBoundKeys()`,
mai esposte al normal world.

### 3.3 Flusso Dettagliato di Decryption

```
1. STARTUP
   Netflix App → MediaDrm.openSession("widevine") 
   → Widevine HAL → CDM::OpenSession(L1)
   → OEMCrypto::_oecc04 → TEEC_OpenSession(Widevine TA UUID)
   
2. LICENSE REQUEST
   App → CDM::GenerateKeyRequest(PSSH data from DASH manifest)
   → OEMCrypto genera challenge crittografato nel TEE
   → App invia challenge a Netflix license server via MSL
   
3. LICENSE RESPONSE  
   Netflix server risponde con license (content keys criptati)
   → App → CDM::ProvideKeyResponse(license_blob)
   → OEMCrypto::_oeccXX → Widevine TA decripta content keys nel TEE
   → Keys restano nel TEE come handles, mai esportate
   
4. PLAYBACK
   Per ogni sample video criptato (AES-128-CTR, pattern CENC):
   → App → MediaCodec(OMX.MS.HEVC.Decoder.secure)
   → ICryptoPlugin::decrypt(key_id, iv, encrypted_sample, secure_dest)
   → libwvdrmengine → liboemcrypto → TEEC_InvokeCommand
   → Widevine TA: AES-CTR decrypt → scrive in secure memory (SVP)
   → Secure decoder legge da SVP, decodifica hardware
   → Tunneled output → display (HDCP 2.x su HDMI)
   
5. I FRAME DECODIFICATI NON PASSANO MAI DALLA NORMAL WORLD RAM
```

---

## 4. DRM Key Storage

| Tipo | Path Configurato | Stato | Storage Reale |
|---|---|---|---|
| Widevine Keybox | `/vendor/tvcertificate/WVCLASSIC/KeyBox.bin` | **Non esiste su FS** | TEE secure storage (RPMB) |
| Widevine Keybox | `/vendor/tvcertificate/WVCENC/KeyBox.bin` | **Non esiste su FS** | TEE secure storage (RPMB) |
| Netflix KpeKph | `/vendor/tvcertificate/netflix50/KpeKph` | **Non esiste su FS** | TEE secure storage |
| Netflix ESNID | `/vendor/tvcertificate/netflix50/ESNID` | 64 bytes | Filesystem (non secret) |
| PlayReady Priv | `/vendor/tvcertificate/PLAYREADY30/zgpriv_protected.dat` | Da verificare | Probabilmente encrypted on disk |
| HDCP 2.2 | `/vendor/tvcertificate/HDCP2/hdcp2_key_22.bin` | Da verificare | |
| Keymaster | `/vendor/tvcertificate/keymaster/attestkey.bin` | Da verificare | |
| Widevine Licenses | `/data/vendor/mediadrm/IDM1013/L1/*.lic` | **451 file** | Filesystem (encrypted blobs) |

---

## 5. Sicurezza della Pipeline

### Barriere Hardware

1. **ARM TrustZone**: Il SoC MT5867 ha un Cortex-A55 con TrustZone. Il secure world è isolato hardware.

2. **RPMB (Replay Protected Memory Block)**: Le chiavi DRM root sono in RPMB, non accessibili anche con root Linux.

3. **Secure Memory (SVP)**: Regioni di memoria fisica marcate secure dal TrustZone TZASC. Il kernel Linux non può leggerle.

4. **Tunneled Playback**: Il video decodificato va direttamente dal decoder hardware al display engine. Non c'è mai un framebuffer accessibile.

5. **HDCP 2.x**: L'output HDMI è crittografato. Il modulo kernel `hdcp2x.ko` gestisce il link.

### Cosa può fare il root

Con root + SELinux permissive (stato attuale):

- **Leggere i license blob** (.lic) — ma sono crittografati, inutili senza la keybox nel TEE
- **Intercettare il traffico MSL** — crittografato, decifrabile solo con le chiavi TEE-bound
- **Hoocare liboemcrypto** con Frida — vedere chiamate/parametri, ma non le chiavi (restano nel TEE)
- **Sostituire liboemcrypto** con una L3 — il CDM fallback a L3 è hardcoded, ma:
  - Senza la keybox L1 non si può fare provisioning L3
  - Netflix verificherebbe il security level e downgrade-erebbe la qualità
  - Il server Netflix potrebbe rifiutare completamente se il device report non matcha

### Cosa NON può fare il root

- **Estrarre la Widevine keybox** — in RPMB/secure storage, inaccessibile dal normal world
- **Leggere i content keys** — esistono solo nel TEE
- **Catturare i frame video decodificati** — SVP + tunneled playback, memoria secure
- **Bypassare l'HDCP** senza hardware aggiuntivo

---

## 6. Confronto con L3 (Software)

| Aspetto | L1 (questa TV) | L3 (browser/software) |
|---|---|---|
| Key storage | RPMB/TEE | File su disco |
| Decrypt | Nel TEE (ARM TrustZone) | In user space |
| Video path | SVP (secure memory) | Normal RAM |
| Risoluzione max | 1080p (FHD TV) | Tipicamente 720p-540p |
| Keybox extraction | Richiede TEE exploit | Dump da memoria |
| Content capture | Richiede HDMI splitter | Screen capture |

---

## 7. ESN (Equipment Serial Number)

```
NFANDROID2-PRV-TCL2021FHDTVMT9221-MGK000000000000000000021814774
```

Decodifica:
- `NFANDROID2`: Platform = Android TV (Netflix seconda generazione)
- `PRV`: Provisioning type = PRV (Provisioned)
- `TCL2021FHDTVMT9221`: Modello = TCL 2021 FHD TV con SoC MT9221
- `MGK000000000000000000021814774`: Master Generation Key ID

L'ESN è legato alle chiavi nel TEE. Usarlo da un altro device richiederebbe le stesse chiavi TEE-bound → impossibile senza compromettere il TrustZone.

---

## 8. Moduli Kernel Coinvolti

| Modulo | Funzione |
|---|---|
| `optee` | OP-TEE driver (/dev/tee0, /dev/teepriv0) |
| `optee_armtz` | ARM TrustZone interface (/dev/opteearmtz00) |
| `hdcp2x` | HDCP 2.x link protection (262 KB, live) |
| `mi_svp` (integrato) | MediaTek Secure Video Path |
| `ion` (integrato) | ION memory allocator (secure heaps per DRM) |

---

## 9. Riepilogo File Scaricati per Analisi Locale

```
netflix_binaries/   # extracted from TV /vendor + /system
├── libs/
│   ├── libwvhidl.so              (2.0 MB) — Widevine HIDL HAL
│   ├── libwvdrmengine.so         (1.9 MB) — Widevine CDM engine
│   ├── liboemcrypto.so           (334 KB) — OEMCrypto L1
│   ├── libnetflixdrmhidl.so      (74 KB)  — Netflix DRM HAL
│   ├── libnetflixmediadrmplugin.so (63 KB) — Netflix MediaDrm plugin
│   ├── libplayreadyhidl.so       (149 KB) — PlayReady HIDL HAL
│   ├── libplayready4.x.so        (2.2 MB) — PlayReady 4.x client
│   ├── libdrmportingoptee.so     (5.4 KB) — OP-TEE porting layer
│   ├── libdrmportingtee.so       (5.6 KB) — Generic TEE porting
│   ├── android.hardware.drm@1.3-service.widevine    (8.2 KB)
│   ├── android.hardware.drm@1.3-service.netflixdrm  (10 KB)
│   ├── android.hardware.drm@1.3-service.playready   (10 KB)
│   ├── android.hardware.drm@1.3-service.clearkey     (109 KB)
│   ├── netflixdrmtest            (288 KB) — Netflix DRM test binary
│   ├── oemcrypto_test            (1.7 MB) — OEMCrypto test binary
│   └── tvservice/
│       ├── libplayready4.x_tee.so  (2.4 MB)
│       ├── libdrm_agent.so         (25 KB)
│       ├── libdrm_playready.so     (6.0 MB)
│       └── libplayready4.x.so      (2.2 MB)
├── init/                         — HIDL HAL init scripts (.rc)
└── vintf/                        — VINTF manifest XMLs
```
