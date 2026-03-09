#!/usr/bin/env python3
"""
TwinCAT 2 / CoDeSys 2.3 .PRO Password Extractor
Finds .pro files in the same directory as this script and extracts
user group passwords from them.
"""

import os
import sys
import struct
import glob

CODESYS_MAGIC = b'CoDeSys+'

# CoDeSys 2.3 stores passwords XOR'd with this key
DECODE_KEY = 0xA5

# Marker that precedes the user group password section.
# Followed by 2 bytes that vary by CoDeSys minor version (e.g. 00 00 or 01 00),
# so we search for just the 4-byte marker and skip 2 bytes before parsing entries.
ACCESS_CONTROL_MARKER = b'\xff\xff\xff\xff'


def decode_password(encoded_bytes):
    return bytes([b ^ DECODE_KEY for b in encoded_bytes]).decode('ascii', errors='?')


def is_printable(s):
    return len(s) > 0 and all(32 <= ord(c) <= 126 for c in s)


def extract_user_group_passwords(data):
    """
    Finds the user group password section in a CoDeSys 2.3 .pro file.

    Structure: ACCESS_CONTROL_MARKER (ff ff ff ff) + 2 version-dependent bytes,
    followed by password entries:
        [length: 4B LE] [flag: 1B = 0x01] [encoded_password: length-1 bytes]
        ... (repeated for each user group that has a password)
        [00 00 00 00]  <- end marker (length = 0)

    The 2 bytes after the marker vary by CoDeSys minor version:
        2.3.9.47  ->  01 00
        2.3.9.50  ->  00 00

    Passwords are XOR'd with 0xA5.

    Returns list of decoded password strings.
    """
    # Only scan the last portion of the file — the directory/settings
    # section is always near the end in CoDeSys 2.3 files
    scan_from = max(0, len(data) - 200_000)
    search_area = data[scan_from:]

    candidates = []
    pos = 0

    while True:
        idx = search_area.find(ACCESS_CONTROL_MARKER, pos)
        if idx == -1:
            break

        entry_offset = scan_from + idx + len(ACCESS_CONTROL_MARKER) + 2  # skip 2 version-dependent bytes
        cursor = entry_offset
        entries = []
        parse_ok = True

        for _ in range(8):  # max 8 user groups (0-7)
            if cursor + 4 > len(data):
                break

            length = struct.unpack_from('<I', data, cursor)[0]

            if length == 0:
                break  # end of entries

            if not (2 <= length <= 64):
                parse_ok = False
                break

            if cursor + 4 + length > len(data):
                parse_ok = False
                break

            flag = data[cursor + 4]
            if flag != 0x01:
                parse_ok = False
                break

            encoded = data[cursor + 5: cursor + 4 + length]
            decoded = decode_password(encoded)

            if not is_printable(decoded):
                parse_ok = False
                break

            entries.append(decoded)
            cursor += 4 + length

        if parse_ok and len(entries) > 0:
            candidates.append((scan_from + idx, entries))

        pos = idx + 1

    if not candidates:
        return []

    # Return the candidate with the most valid entries
    best = max(candidates, key=lambda x: len(x[1]))
    return best[1]


def check_protection_flag(data):
    """
    Byte at offset 8 (right after 'CoDeSys+') is the project protection flag.
    0x00 = no access control, 0x01 = user group access control enabled.
    """
    if len(data) > 8:
        return data[8]
    return 0


def process_file(filepath):
    filename = os.path.basename(filepath)
    print(f"\n  File : {filename}")
    print(f"  Path : {filepath}")

    try:
        with open(filepath, 'rb') as f:
            data = f.read()
    except OSError as e:
        print(f"  ERROR: Could not read file — {e}")
        return

    if not data.startswith(CODESYS_MAGIC):
        print("  ERROR: Not a valid CoDeSys .pro file (missing 'CoDeSys+' header)")
        return

    # Read CoDeSys version string from offset 0x3c
    version = "unknown"
    try:
        ver_bytes = data[0x3c:0x44]
        ver_str = ver_bytes.split(b'\x00')[0].decode('ascii', errors='ignore')
        if ver_str:
            version = ver_str
    except Exception:
        pass

    print(f"  CoDeSys version : {version}")

    protection_flag = check_protection_flag(data)

    if protection_flag == 0x00:
        print("  Protection : None (file opens without a password)")
        return

    print(f"  Protection flag : 0x{protection_flag:02X} — user group access control enabled")

    passwords = extract_user_group_passwords(data)

    if not passwords:
        print("  Result  : Access control is set but no password entries could be decoded.")
        print("            The file may use a different protection method or CoDeSys version.")
        return

    print(f"\n  Found {len(passwords)} user group password(s):\n")
    print(f"  {'User Group':<15} {'Password'}")
    print(f"  {'-'*14} {'-'*30}")

    for i, pwd in enumerate(passwords):
        print(f"  {i:<15} {pwd}")

    print()
    print("  How to use in TwinCAT PLC Control:")
    print("    1. Open the .pro file — the 'Password for user group' dialog appears")
    print("    2. Select the user group number from the dropdown")
    print("    3. Type the matching password and click OK")
    print()
    print("  If group numbers above don't match, try each password with")
    print("  different group levels (0-7) until the file opens.")


def main():
    script_dir = os.path.dirname(os.path.abspath(sys.argv[0]))

    print("=" * 62)
    print("  TwinCAT 2 / CoDeSys 2.3 .PRO Password Extractor")
    print("=" * 62)
    print(f"\n  Looking for .pro files in:\n  {script_dir}\n")

    pro_files = glob.glob(os.path.join(script_dir, '*.pro'))
    pro_files += glob.glob(os.path.join(script_dir, '*.PRO'))

    # Deduplicate (case-insensitive filesystems may return duplicates)
    seen = set()
    unique_files = []
    for f in pro_files:
        key = f.lower()
        if key not in seen:
            seen.add(key)
            unique_files.append(f)

    if not unique_files:
        print("  No .pro files found.")
        print("  Place this script in the same folder as your .pro file(s).")
        print()
        try:
            input("  Press Enter to exit...")
        except (EOFError, KeyboardInterrupt):
            pass
        return

    print(f"  Found {len(unique_files)} .pro file(s)")
    print("-" * 62)

    for filepath in sorted(unique_files):
        process_file(filepath)
        print("-" * 62)

    print()
    try:
        input("  Press Enter to exit...")
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == '__main__':
    main()
