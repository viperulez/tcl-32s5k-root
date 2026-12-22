#!/usr/bin/env python3
"""Validate AESBootKey extracted from TV against MBOOT self-test vector.

Usage: python3 validate_aesbootkey.py <AESBootKey_hex>

The self-test in MBOOT (FUN_00023968) verifies:
  AES-ECB-DECRYPT(AESBootKey, ciphertext) == "abcdefghijklmnopqrstuvwxyzaaaaaa"

If validation passes, also tries decrypting the OTA firmware header.
"""
import sys
from Crypto.Cipher import AES

SELFTEST_CT = bytes.fromhex("671aacc1c6cdd3aed9a5e8c8d551d8a0"
                             "e004fa370f1b603d980ddda3f428264b")
SELFTEST_PT = b"abcdefghijklmnopqrstuvwxyzaaaaaa"

DEFAULT_KEY = bytes.fromhex("0007ff4154534d92fc55aa0fff0110e0")

def validate(key_hex):
    key = bytes.fromhex(key_hex)
    if len(key) != 16:
        print(f"ERROR: key must be 16 bytes, got {len(key)}")
        return False

    cipher = AES.new(key, AES.MODE_ECB)
    result = cipher.decrypt(SELFTEST_CT)

    print(f"Key:      {key.hex()}")
    print(f"Decrypt:  {result.hex()}")
    print(f"Expected: {SELFTEST_PT.hex()}")
    print(f"ASCII:    {result!r}")

    if result == SELFTEST_PT:
        print("VALIDATION: PASS — AESBootKey is correct!")
        if key == DEFAULT_KEY:
            print("NOTE: This is the default key (EFUSE unprogrammed)")
        return True
    else:
        print("VALIDATION: FAIL — key does not match self-test vector")
        return False

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <AESBootKey_hex_32chars>")
        print(f"Example: {sys.argv[0]} 0007ff4154534d92fc55aa0fff0110e0")
        sys.exit(1)

    ok = validate(sys.argv[1].strip())
    sys.exit(0 if ok else 1)
