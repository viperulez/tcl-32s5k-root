#!/usr/bin/env python3
"""
Patch MPOOL partition to enable UART console access on TCL 32S5K.

Modes:
  --hdmi   (default) Add bootdelay=3 only. Keep UARTOnOff=off so UART
           stays on HDMI DDC pins (service port). No need to open TV.
  --console  Set UARTOnOff=on + bootdelay=3. Routes UART to dedicated
           console test pads on the board (need to open TV).

Both env copies (0x2E0000 and 0x2F0000) are patched identically.
No CRC to update (verified: MStar MPOOL env has no CRC header).

Usage:
  python3 patch_mpool_uart.py [--hdmi|--console] <input.img> <output.img>
  python3 patch_mpool_uart.py --verify <patched.img>
"""

import sys
import os

ENV_COPY1_OFFSET = 0x2E0000
ENV_COPY2_OFFSET = 0x2F0000
ENV_SIZE = 0x10000  # 64 KB per copy


def parse_env(data: bytes) -> list[str]:
    """Parse null-separated env strings from raw bytes."""
    env_vars = []
    pos = 0
    while pos < len(data):
        null_pos = data.find(b'\x00', pos)
        if null_pos == -1 or null_pos == pos:
            break
        var = data[pos:null_pos].decode('ascii', errors='replace')
        env_vars.append(var)
        pos = null_pos + 1
    return env_vars


def build_env(env_vars: list[str], size: int) -> bytes:
    """Build env area from list of KEY=VALUE strings."""
    raw = b'\x00'.join(v.encode('ascii') for v in env_vars) + b'\x00\x00'
    if len(raw) > size:
        raise ValueError(f"Env data ({len(raw)} bytes) exceeds area size ({size} bytes)")
    return raw.ljust(size, b'\x00')


def patch(input_path: str, output_path: str, mode: str = 'hdmi'):
    with open(input_path, 'rb') as f:
        data = bytearray(f.read())

    print(f"Input: {input_path} ({len(data)} bytes)")
    print(f"Mode: {mode}")

    for copy_idx, offset in enumerate([ENV_COPY1_OFFSET, ENV_COPY2_OFFSET], 1):
        env_data = bytes(data[offset:offset + ENV_SIZE])
        env_vars = parse_env(env_data)
        print(f"\nCopy {copy_idx} at 0x{offset:X}: {len(env_vars)} vars")

        if mode == 'console':
            uart_found = False
            for i, v in enumerate(env_vars):
                if v.startswith('UARTOnOff='):
                    old_val = v.split('=', 1)[1]
                    env_vars[i] = 'UARTOnOff=on'
                    print(f"  UARTOnOff: '{old_val}' → 'on'")
                    uart_found = True
                    break
            if not uart_found:
                env_vars.append('UARTOnOff=on')
                print("  UARTOnOff: (added) = 'on'")
        else:
            for v in env_vars:
                if v.startswith('UARTOnOff='):
                    print(f"  UARTOnOff: kept as '{v.split('=',1)[1]}' (HDMI mode)")
                    break

        bootdelay_found = False
        for i, v in enumerate(env_vars):
            if v.startswith('bootdelay='):
                old_val = v.split('=', 1)[1]
                env_vars[i] = 'bootdelay=3'
                print(f"  bootdelay: '{old_val}' → '3'")
                bootdelay_found = True
                break
        if not bootdelay_found:
            env_vars.append('bootdelay=3')
            print("  bootdelay: (added) = '3'")

        new_env = build_env(env_vars, ENV_SIZE)
        data[offset:offset + ENV_SIZE] = new_env

    with open(output_path, 'wb') as f:
        f.write(data)

    print(f"\nOutput: {output_path} ({len(data)} bytes)")
    print("DONE. Verify with: python3 patch_mpool_uart.py --verify " + output_path)


def verify(path: str):
    with open(path, 'rb') as f:
        data = f.read()

    print(f"Verifying: {path} ({len(data)} bytes)\n")

    all_ok = True
    for copy_idx, offset in enumerate([ENV_COPY1_OFFSET, ENV_COPY2_OFFSET], 1):
        env_data = data[offset:offset + ENV_SIZE]
        env_vars = parse_env(env_data)
        print(f"Copy {copy_idx} at 0x{offset:X}: {len(env_vars)} vars")

        uart_val = None
        bootdelay_val = None
        for v in env_vars:
            if v.startswith('UARTOnOff='):
                uart_val = v.split('=', 1)[1]
            if v.startswith('bootdelay='):
                bootdelay_val = v.split('=', 1)[1]

        if uart_val in ('on', 'off'):
            print(f"  ✓ UARTOnOff={uart_val} ({'console pads' if uart_val == 'on' else 'HDMI DDC'})")
        else:
            print(f"  ✗ UARTOnOff={uart_val} (unexpected)")
            all_ok = False

        if bootdelay_val and int(bootdelay_val) > 0:
            print(f"  ✓ bootdelay={bootdelay_val}")
        else:
            print(f"  ✗ bootdelay={bootdelay_val} (expected >0)")
            all_ok = False

    # Verify both copies are identical
    copy1 = data[ENV_COPY1_OFFSET:ENV_COPY1_OFFSET + ENV_SIZE]
    copy2 = data[ENV_COPY2_OFFSET:ENV_COPY2_OFFSET + ENV_SIZE]
    if copy1 == copy2:
        print("\n✓ Both copies identical")
    else:
        print("\n✗ Copies differ!")
        all_ok = False

    print(f"\n{'ALL CHECKS PASSED' if all_ok else 'SOME CHECKS FAILED'}")
    return all_ok


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    if sys.argv[1] == '--verify':
        if len(sys.argv) < 3:
            print("Usage: --verify <patched.img>")
            sys.exit(1)
        ok = verify(sys.argv[2])
        sys.exit(0 if ok else 1)

    mode = 'hdmi'
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    for a in sys.argv[1:]:
        if a == '--console':
            mode = 'console'
        elif a == '--hdmi':
            mode = 'hdmi'

    if len(args) < 2:
        print("Usage: patch_mpool_uart.py [--hdmi|--console] <input.img> <output.img>")
        sys.exit(1)

    input_path = args[0]
    output_path = args[1]

    if not os.path.exists(input_path):
        print(f"Error: {input_path} not found")
        sys.exit(1)

    if os.path.abspath(input_path) == os.path.abspath(output_path):
        print("Error: input and output must be different files")
        sys.exit(1)

    patch(input_path, output_path, mode)


if __name__ == '__main__':
    main()
