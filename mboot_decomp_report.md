# MBOOT AES Key Derivation — Full Decompilation Report

**Date**: 2026-12-20
**Tool**: Ghidra 12.2 headless, ARM:LE:32:v7, BinaryLoader, base=0x0
**Binary**: MBOOT.img (5,242,880 bytes) from TCL 32S5K eMMC backup

## Executive Summary

The AES key used to protect firmware is derived from a fixed plaintext string
using the hardware EFUSE key. The complete formula:

```
AESBootKey = BYTE_REVERSE(AES-128-ECB-ENCRYPT(EFUSE_KEY, "MStarCommonTAKey"))
```

This means:
1. The plaintext `"MStarCommonTAKey"` (16 bytes ASCII) is encrypted using the
   SoC's hardware EFUSE key via the AESDMA engine
2. The resulting 16-byte ciphertext is byte-reversed (front↔back swap)
3. The result is the AESBootKey used for firmware decryption

The EFUSE key is NOT extractable from software — it requires the AESDMA
hardware engine with KEY_SEL=0b01 to perform the operation.

## Key Functions Decompiled

### FUN_000499d0 — GetAESBootKey

```c
void GetAESBootKey(char *key) {
    if (check_efuse_available(0x200) == 1) {
        memcpy(key, "MStarCommonTAKey", 16);  // offset 0x254f66
        Secure_AES_ECB_Encrypt_HW(key, 16, 0); // FUN_000498d4 → FUN_0004962c
        byte_reverse(key, 16);                  // FUN_0002d914
    } else {
        memcpy(key, "\xe0\x10\x01\xff\x0f\xaa\x55\xfc"
                     "\x92\x4d\x53\x54\x41\xff\x07\x00", 16); // offset 0x2859e8
    }
}
```

### FUN_0004962c — Secure_AES_ECB_Encrypt

```c
int Secure_AES_ECB_Encrypt(void *data, uint size, void *key_or_null) {
    if ((size & 0xf) != 0) return -1;  // must be 16-byte aligned
    
    struct aes_params params;
    params.src = data;
    params.dst = data;        // in-place
    params.key = key_or_null; // NULL = EFUSE key
    params.size = size;
    params.padding = 0;
    params.encrypt = 0;       // 0 = ENCRYPT (vs 1 = decrypt)
    params.key_size = 0x20;   // 256-bit? or enum for ECB
    
    return CommonAES(&params); // FUN_00048f2c
}
```

### FUN_0004933c — Secure_AES_ECB_Decrypt

Same as Encrypt but `params.encrypt = 1` (decrypt mode).

### FUN_000498d4 — Secure_AES_ECB_Decrypt_HW (wrapper)

Thin wrapper: calls FUN_0004962c (ENCRYPT, not decrypt despite the name in strings).

### FUN_0002d914 — byte_reverse

```c
void byte_reverse(char *buf, int len) {
    char *end = buf + len;
    for (int i = 0; i < len / 2; i++) {
        char tmp = end[-1];
        end--;
        *end = buf[i];
        buf[i] = tmp;
    }
}
```

### FUN_00048f2c — CommonAES (core AESDMA engine)

Main function that drives the AESDMA hardware:
1. Calls FUN_001ed358(0, 0x20000000, 2) — reset/init AESDMA
2. Calls FUN_001ee850() — enable AESDMA
3. Calls FUN_001ee780(key_type, cipher_mode) — set key type and cipher mode
4. Calls FUN_001ee7c4(src_pa, size, dst_pa, end_pa) — set file I/O
5. If key != NULL: copies key to DMA buffer via FUN_001ee63c or FUN_001ee604
6. Calls FUN_001ee810(1) — start operation
7. Polls FUN_001ee888() until done
8. Copies result back

### FUN_0004b5b8 — GetAESKey (32-byte key retrieval)

```c
int GetAESKey(int type, void *output) {
    if (type == 3) {
        // Forward copy of 32-byte key from fixed offset
        memcpy(output, key_data_forward, 32);
    } else if (type == 4) {
        // Reverse byte copy of 32-byte key
        for (int i = 0x1f; i >= 0; i--)
            output[i] = *src++;
    }
}
```
Source addresses are out of range (0x783B13) — likely in RAM, populated at runtime.

### FUN_0004cce4 — is_ckbk_valid (checks CKBK decryption status)

```c
int is_ckbk_valid(void) {
    int status = get_ckbk_status(); // FUN_0004c5f0
    if (status == 0) {
        // Read first bytes of CKBK identify field
        read_from_ckbk(buf, offset, 1);
        if (memcmp(buf, "Mstar.Ke", 8) != 0) {
            // "Customer KeyBank is cipher text"
            return 0;  // encrypted
        }
        // "Customer key bank is not encrypted"
        return 1;  // decrypted
    } else if (status == 2) {
        return 1;  // already decrypted in memory
    }
    return 0;
}
```

### FUN_0004d670 — get_rsa_key (RSA key extraction from CKBK)

```c
int get_rsa_key(char *name, int key_index, void *output, uint output_size) {
    if (output_size < 0x100) return -1;  // need 256 bytes for RSA key
    
    void *ckbk = is_ckbk_valid();  // FUN_0004cce4
    void *key_base = find_key_in_ckbk(name, ckbk); // FUN_0004ca0c
    
    if (key_base != NULL) {
        if (!check_encrypted(name)) {
            key_base += key_index * 0x110;  // each key slot is 272 bytes
        }
        memcpy(output, key_base + 0x10, 0x100);  // skip 16-byte header, copy 256 bytes
    }
}
```

## Key Material Locations in MBOOT.img

| Item | File Offset | Size | Content |
|---|---|---|---|
| "MStarCommonTAKey" | 0x254f66 | 16 | ASCII plaintext, EFUSE encrypt input |
| Reversed default key | 0x2859e8 | 16 | `E01001FF0FAA55FC924D535441FF0700` |
| CKBK primary | 0x000400 | 1216 | Encrypted (all high-entropy) |
| CKBK backup | 0x001400 | 1216 | Identical to primary |
| Self-test vector | 0x2854fc | 32 | Known ciphertext for boot self-test |

## CKBK Structure (from mstar-bin-tool, when decrypted)

```
Offset  Size  Field
0x000   8     SecIdentify ("Mstar.Ke" or "Mstar.Key.Bank" padded)
0x008   4     image_info_size
0x00C   4     image_info_offset
0x010   256   Signature
0x110   260   RSA_boot_public_key (N[256] + E[4])
0x214   260   RSA_upgrade_public_key
0x318   260   RSA_image_public_key
0x41C   16    u8AESBootKey
0x42C   16    u8AESUpgradeKey
0x43C   16    MagicID ("Mstar.Key.Bank\0\0")
0x44C   4     CRC32
Total:  0x450 (1104 bytes, padded to 0x4C0 = 1216)
```

## Plan: Extract Keys on TV

1. Load AESDMA kernel module on TV (fix PA addresses from MIU)
2. `AES-128-ECB-ENCRYPT(EFUSE_KEY, "MStarCommonTAKey")` via AESDMA with KEY_SEL=0b01
3. Byte-reverse the 16-byte result → AESBootKey
4. Decrypt CKBK (1216 bytes from offset 0x400) with EFUSE key
5. Parse decrypted CKBK → extract AESUpgradeKey at offset 0x42C
6. Try both keys on OTA firmware on PC
