#!/usr/bin/env python3
"""
TP-Link (guohang/国行) dms config.bin decrypt / encrypt tool.

Reversed from decompiled `dms` binary functions:
  decryptConfig / encryptConfig   -> DES-ECB core, key at DAT_00ccb288 (8B)
  httpReadConfigFile              -> outer container (MD5 wrapper + flash dump + 2 blobs)
  ctrlReadModuleConfig            -> "main" blob, OldFileHead layout
  ctrlReadExtendModuleConfig      -> "ext" blob, ExtFileHead layout (behave_manage etc.)
  md5_make_digest                 -> outer MD5, key = md5Key(00ccb2e0) || DAT_00ccb2e8

File layout (all multi-byte integers big-endian / network order unless noted):

  config.bin
  0x00  16B   MD5(KEY16 || flash_region || main_blob || ext_blob)
  0x10  0xD0  "flash_region" -- raw dump of flash partition #5, WITH 3 fields
              overwritten inside it (still counted as part of flash_region
              for hashing purposes):
                +0x40 (abs 0x50) 4B BE  blob_base   (constant 0xE0)
                +0x44 (abs 0x54) 4B BE  total_len   (len(main_blob)+len(ext_blob))
                +0x54 (abs 0x64) 4B BE  0xD0 constant
  0xE0  ...   main_blob  = b"SDMP-CONFIG" + pad(16) + 4B BE ciphertext_len + DES-ECB ciphertext
              -> decrypt -> OldFileHead:
                 0x00 16B  MD5(entries region)
                 0x10 64B  model string, NUL padded
                 0x50 2B BE module count
                 0x52 2B BE entries region length
                 0x54 ...  entries: [32B name][2B BE len][json]  x count
  ...   ext_blob   = same SDMP-CONFIG wrapper, DES-ECB ciphertext
              -> decrypt -> ExtFileHead:
                 0x00 16B  MD5(entries region)
                 0x10 6B   zero
                 0x16 64B  model string, NUL padded
                 0x56 2B BE module count
                 0x58 4B BE entries region length
                 0x5c ...  entries: [32B name][4B BE len][4B zero pad][json]  x count  (40B header stride)

DES key and MD5 key are hardcoded constants pulled from the binary's .rodata
(Ghidra: DAT_00ccb288 for DES, md5Key(00ccb2e0)+DAT_00ccb2e8 for the MD5 key).
Update DES_KEY / MD5_KEY16 below if you're targeting a different firmware
build -- these are per-binary constants, not universal.
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from Crypto.Cipher import DES

# ---- constants pulled from the dms binary's .rodata -----------------------
DES_KEY = bytes.fromhex("478da50bf9e3d2cf")                       # DAT_00ccb288
MD5_KEY16 = bytes.fromhex("cc9628ee8dfb21bb3def6cb59f774c7c")     # md5Key || DAT_00ccb2e8

SDMP_MAGIC = b"SDMP-CONFIG"
FLASH_REGION_LEN = 0xD0          # 208
BLOB_BASE = 0xE0                 # 224, constant in observed firmware
MODEL_FIELD_LEN = 0x40           # 64

MAIN_HDR_LEN = 0x54              # OldFileHead header size (before entries)
EXT_HDR_LEN = 0x5C               # ExtFileHead header size (before entries)


# ---- DES-ECB core (matches des_min_do) -------------------------------------

def des_ecb_decrypt_exact(ciphertext: bytes, plain_len: int) -> bytes:
    """Mirrors des_min_do(mode=0): ciphertext must be a multiple of 8 in
    practice (that's what encryptConfig always produces); reads full 8-byte
    blocks and returns exactly plain_len decrypted bytes."""
    cipher = DES.new(DES_KEY, DES.MODE_ECB)
    out = bytearray()
    off = 0
    remaining = plain_len
    while remaining > 0:
        block = ciphertext[off:off + 8]
        if len(block) < 8:
            block = block.ljust(8, b"\x00")
        pt = cipher.decrypt(block)
        out += pt[:min(8, remaining)]
        off += 8
        remaining -= 8
    return bytes(out)


def des_ecb_encrypt_padded(plaintext: bytes) -> bytes:
    """Mirrors des_min_do(mode=1): plaintext is zero-padded up to a multiple
    of 8 (missing tail bytes treated as 0, matching the switch-case in the
    decompile) and encrypted block by block. Returns ciphertext whose length
    is always a multiple of 8."""
    cipher = DES.new(DES_KEY, DES.MODE_ECB)
    pad_len = (-len(plaintext)) % 8
    padded = plaintext + b"\x00" * pad_len
    return cipher.encrypt(padded)


# ---- SDMP-CONFIG blob wrapper ----------------------------------------------

def unwrap_sdmp_blob(blob: bytes) -> bytes:
    assert blob[:len(SDMP_MAGIC)] == SDMP_MAGIC, f"bad magic: {blob[:16]!r}"
    plen = struct.unpack(">I", blob[0x10:0x14])[0]
    return des_ecb_decrypt_exact(blob[0x14:], plen)


def wrap_sdmp_blob(plaintext: bytes) -> bytes:
    ciphertext = des_ecb_encrypt_padded(plaintext)
    header = SDMP_MAGIC.ljust(0x10, b"\x00")
    header += struct.pack(">I", len(ciphertext))
    return header + ciphertext


# ---- OldFileHead (main blob) -----------------------------------------------

def parse_main_plain(main_plain: bytes) -> dict:
    digest = main_plain[0x00:0x10]
    model = main_plain[0x10:0x10 + MODEL_FIELD_LEN].rstrip(b"\x00").decode(errors="replace")
    count = struct.unpack(">H", main_plain[0x50:0x52])[0]
    content_len = struct.unpack(">H", main_plain[0x52:0x54])[0]
    entries_region = main_plain[MAIN_HDR_LEN:MAIN_HDR_LEN + content_len]

    computed = hashlib.md5(entries_region).digest()
    if computed != digest:
        print(f"WARNING: main blob MD5 mismatch (file={digest.hex()} computed={computed.hex()})",
              file=sys.stderr)

    modules = {}
    order = []
    off = 0
    for _ in range(count):
        name = main_plain[MAIN_HDR_LEN + off:MAIN_HDR_LEN + off + 32].rstrip(b"\x00").decode()
        length = struct.unpack(">H", main_plain[MAIN_HDR_LEN + off + 32:MAIN_HDR_LEN + off + 34])[0]
        js_start = MAIN_HDR_LEN + off + 34
        js = main_plain[js_start:js_start + length]
        modules[name] = json.loads(js)
        order.append(name)
        off += 34 + length

    if off != content_len:
        print(f"WARNING: main entries parsed {off}B, header says {content_len}B", file=sys.stderr)

    return {"model": model, "order": order, "modules": modules}


def build_main_plain(model: str, order: list, modules: dict) -> bytes:
    entries = bytearray()
    for name in order:
        js = json.dumps(modules[name], separators=(",", ":")).encode()
        if len(js) > 0xFFFF:
            raise ValueError(f"main module '{name}' JSON too large for 16-bit length field "
                              f"({len(js)}B) -- move it to the ext blob instead")
        entries += name.encode().ljust(32, b"\x00")[:32]
        entries += struct.pack(">H", len(js))
        entries += js
    entries = bytes(entries)

    if len(entries) > 0xFFFF:
        raise ValueError(f"main entries region too large for 16-bit length field ({len(entries)}B)")

    header = bytearray(MAIN_HDR_LEN)
    header[0x10:0x10 + MODEL_FIELD_LEN] = model.encode().ljust(MODEL_FIELD_LEN, b"\x00")[:MODEL_FIELD_LEN]
    struct.pack_into(">H", header, 0x50, len(order))
    struct.pack_into(">H", header, 0x52, len(entries))
    header[0x00:0x10] = hashlib.md5(entries).digest()

    return bytes(header) + entries


# ---- ExtFileHead (ext blob) ------------------------------------------------

def parse_ext_plain(ext_plain: bytes) -> dict:
    if len(ext_plain) == 0:
        return {"model": "", "order": [], "modules": {}}

    digest = ext_plain[0x00:0x10]
    model = ext_plain[0x16:0x16 + MODEL_FIELD_LEN].rstrip(b"\x00").decode(errors="replace")
    count = struct.unpack(">H", ext_plain[0x56:0x58])[0]
    content_len = struct.unpack(">I", ext_plain[0x58:0x5c])[0]
    entries_region = ext_plain[EXT_HDR_LEN:EXT_HDR_LEN + content_len]

    computed = hashlib.md5(entries_region).digest()
    if computed != digest:
        print(f"WARNING: ext blob MD5 mismatch (file={digest.hex()} computed={computed.hex()})",
              file=sys.stderr)

    modules = {}
    order = []
    off = 0
    for _ in range(count):
        name = ext_plain[EXT_HDR_LEN + off:EXT_HDR_LEN + off + 32].rstrip(b"\x00").decode()
        length = struct.unpack(">I", ext_plain[EXT_HDR_LEN + off + 32:EXT_HDR_LEN + off + 36])[0]
        js_start = EXT_HDR_LEN + off + 40
        js = ext_plain[js_start:js_start + length]
        modules[name] = json.loads(js)
        order.append(name)
        off += 40 + length

    if off != content_len:
        print(f"WARNING: ext entries parsed {off}B, header says {content_len}B", file=sys.stderr)

    return {"model": model, "order": order, "modules": modules}


def build_ext_plain(model: str, order: list, modules: dict) -> bytes:
    if not order:
        return b""

    entries = bytearray()
    for name in order:
        js = json.dumps(modules[name], separators=(",", ":")).encode()
        entries += name.encode().ljust(32, b"\x00")[:32]
        entries += struct.pack(">I", len(js))
        entries += b"\x00\x00\x00\x00"  # 4B reserved/pad -> 40B header stride total
        entries += js
    entries = bytes(entries)

    header = bytearray(EXT_HDR_LEN)
    header[0x16:0x16 + MODEL_FIELD_LEN] = model.encode().ljust(MODEL_FIELD_LEN, b"\x00")[:MODEL_FIELD_LEN]
    struct.pack_into(">H", header, 0x56, len(order))
    struct.pack_into(">I", header, 0x58, len(entries))
    header[0x00:0x10] = hashlib.md5(entries).digest()

    return bytes(header) + entries


# ---- outer container --------------------------------------------------------

def decrypt_config(data: bytes) -> dict:
    file_digest = data[0x00:0x10]
    flash_region = data[0x10:0x10 + FLASH_REGION_LEN]
    blob_base = struct.unpack(">I", data[0x50:0x54])[0]
    total_len = struct.unpack(">I", data[0x54:0x58])[0]

    hashed_region = flash_region + data[blob_base:blob_base + total_len]
    computed_digest = hashlib.md5(MD5_KEY16 + hashed_region).digest()
    if computed_digest != file_digest:
        print(f"WARNING: outer MD5 mismatch (file={file_digest.hex()} "
              f"computed={computed_digest.hex()})", file=sys.stderr)

    main_plen = struct.unpack(">I", data[blob_base + 0x10:blob_base + 0x14])[0]
    main_blob_len = 0x14 + main_plen
    main_blob = data[blob_base:blob_base + main_blob_len]
    ext_blob = data[blob_base + main_blob_len:blob_base + total_len]

    main_plain = unwrap_sdmp_blob(main_blob)
    ext_plain = unwrap_sdmp_blob(ext_blob) if len(ext_blob) > 0x14 else b""

    return {
        "flash_region": flash_region,          # keep raw for rebuild (contains device cert/serial)
        "blob_base": blob_base,
        "main": parse_main_plain(main_plain),
        "ext": parse_ext_plain(ext_plain) if ext_plain else {"model": "", "order": [], "modules": {}},
    }


def encrypt_config(decoded: dict) -> bytes:
    main_plain = build_main_plain(decoded["main"]["model"], decoded["main"]["order"], decoded["main"]["modules"])
    ext_order = decoded["ext"]["order"]
    ext_plain = build_ext_plain(decoded["ext"]["model"], ext_order, decoded["ext"]["modules"]) if ext_order else b""

    main_blob = wrap_sdmp_blob(main_plain)
    ext_blob = wrap_sdmp_blob(ext_plain) if ext_plain else b""

    total_len = len(main_blob) + len(ext_blob)

    flash_region = bytearray(decoded["flash_region"])
    assert len(flash_region) == FLASH_REGION_LEN
    struct.pack_into(">I", flash_region, 0x50 - 0x10, BLOB_BASE)
    struct.pack_into(">I", flash_region, 0x54 - 0x10, total_len)
    struct.pack_into(">I", flash_region, 0x64 - 0x10, FLASH_REGION_LEN)
    flash_region = bytes(flash_region)

    hashed_region = flash_region + main_blob + ext_blob
    outer_digest = hashlib.md5(MD5_KEY16 + hashed_region).digest()

    return outer_digest + flash_region + main_blob + ext_blob


# ---- CLI --------------------------------------------------------------------

def cmd_decrypt(args):
    data = Path(args.input).read_bytes()
    decoded = decrypt_config(data)

    out = {
        "main_model": decoded["main"]["model"],
        "main_order": decoded["main"]["order"],
        "main_modules": decoded["main"]["modules"],
        "ext_model": decoded["ext"]["model"],
        "ext_order": decoded["ext"]["order"],
        "ext_modules": decoded["ext"]["modules"],
        "_flash_region_hex": decoded["flash_region"].hex(),  # opaque, needed for rebuild
    }
    Path(args.output).write_text(json.dumps(out, indent=2, ensure_ascii=False),encoding="utf-8")
    print(f"Wrote {args.output}: {len(decoded['main']['order'])} main modules, "
          f"{len(decoded['ext']['order'])} ext modules")


def cmd_encrypt(args):
    out = json.loads(Path(args.input).read_text(encoding="utf-8"))
    decoded = {
        "flash_region": bytes.fromhex(out["_flash_region_hex"]),
        "main": {"model": out["main_model"], "order": out["main_order"], "modules": out["main_modules"]},
        "ext": {"model": out["ext_model"], "order": out["ext_order"], "modules": out["ext_modules"]},
    }
    data = encrypt_config(decoded)
    Path(args.output).write_bytes(data)
    print(f"Wrote {args.output}: {len(data)} bytes")


def cmd_verify(args):
    data = Path(args.input).read_bytes()
    decode_ok = True
    try:
        decrypt_config(data)  # prints WARNINGs to stderr on mismatch
    except Exception as e:
        print(f"decrypt failed: {e}", file=sys.stderr)
        decode_ok = False
    sys.exit(0 if decode_ok else 1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    pd = sub.add_parser("decrypt", help="config.bin -> json")
    pd.add_argument("input")
    pd.add_argument("output")
    pd.set_defaults(func=cmd_decrypt)

    pe = sub.add_parser("encrypt", help="json -> config.bin")
    pe.add_argument("input")
    pe.add_argument("output")
    pe.set_defaults(func=cmd_encrypt)

    pv = sub.add_parser("verify", help="check MD5 chain of a config.bin")
    pv.add_argument("input")
    pv.set_defaults(func=cmd_verify)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
