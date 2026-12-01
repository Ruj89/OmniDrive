#!/usr/bin/env python3
# Purpose: Extract Sony PS3 Blu-ray drive firmware update images from PUP files.
"""Extract BD-drive firmware images from a PS3 PUP (needs pycryptodome).

Pipeline: PUP -> update_files.tar (plaintext) -> BD*_FIRMWARE_PACKAGE*.pkg
(SCE package, type 3) -> unpkg (fail0verflow algorithm, retail PKG keys)
-> content = the drive firmware update image sent to the drive via
WRITE BUFFER mode 7 by the console's Update Manager.

The resulting image has a plaintext header ("Copyright(C) 200X... Sony
Computer Entertainment Inc." + per-package fields) followed by an
encrypted body. The body is encrypted per package version (verified:
same-drive packages from different PUPs XOR to random data), and none
of the public drive-side constants decrypt it (emboot AES key, Sony
emboot XorStream, eeprom XorStream). Decryption requires keys held in
the drive's emboot (flash boot area, 0x10000 bytes, itself AES-CTR
scrambled with the published 0x10000-byte XorStream), whose plaintext
was only released in oct0xor's 36C3 "all dumps" archive.

Usage:
  python3 tools/ps3/extract_bd_firmware.py PS3UPDAT.PUP [outdir]

Verification: BDPT_306R content from a 3.55 PUP is 786432 bytes and
info0 carries h_id 7, matching glevand's bd_update_fw logs; the 301R
content matches the head/tail hexdumps on the PSDevWiki Bluray Firmware
page byte-for-byte; BDIT content is identical in the 1.11 and 3.55
PUPs (never updated).
"""
import argparse
import os
import re
import sys
import zlib

from Crypto.Cipher import AES

# ps3keys "pkg-key-retail" / "pkg-iv-retail" (public since 2011)
PKG_KEY = bytes.fromhex("a97818bd193a67a16fe83a855e1be9fb"
                        "5640938d4dbcb2cb52c5a2f8b02b1031")
PKG_IV = bytes.fromhex("4acef01224fbeedf8245f8ff10211e6e")

BD_PKG_RE = re.compile(rb"(BD[IP]T?_FIRMWARE_PACKAGE[0-9A-Z_]*|BLUETOOTH_FIRMWARE)\.pkg")


class ToolError(RuntimeError):
    pass


def be64inc(b):
    return (int.from_bytes(b, "big") + 1).to_bytes(8, "big")


def aes128ctr(key, iv, data):
    """fail0verflow aes128ctr: IV used as a BE counter over the last 8 bytes."""
    out, ctr = bytearray(), bytearray(iv)
    ecb = AES.new(key, AES.MODE_ECB)
    for i in range(0, len(data), 16):
        ks = ecb.encrypt(bytes(ctr))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        ctr[8:16] = be64inc(ctr[8:16])
    return bytes(out)


def find_bd_packages(pup):
    """Locate the firmware PKGs inside update_files.tar (plaintext in the PUP)."""
    found = []
    for m in BD_PKG_RE.finditer(pup):
        hdr = m.start()
        try:
            size = int(pup[hdr + 124:hdr + 136].split(b"\0")[0] or b"0", 8)
        except ValueError:
            continue
        if pup[hdr + 257:hdr + 262] != b"ustar" or size < 10000:
            continue
        name = pup[hdr:hdr + 64].split(b"\0")[0].decode("ascii", "replace")
        found.append((name, hdr, size))
    return found


def unpkg(pkg):
    """fail0verflow unpkg: header AES-256-CBC, then one continuous
    AES-128-CTR stream over the metadata, then per-section CTR."""
    pkg = bytearray(pkg)
    if pkg[0:4] != b"SCE\x00":
        raise ToolError("not an SCE package")
    if int.from_bytes(pkg[0x0a:0x0c], "big") != 3:
        raise ToolError("unexpected package type (want 3)")
    mo = int.from_bytes(pkg[0x0c:0x10], "big")
    hlen = int.from_bytes(pkg[0x10:0x18], "big")
    dsize = int.from_bytes(pkg[0x18:0x20], "big")

    blob = AES.new(PKG_KEY, AES.MODE_CBC, PKG_IV).decrypt(bytes(pkg[mo + 0x20:mo + 0x60]))
    if blob[0x10:0x20] != bytes(16) or blob[0x30:0x40] != bytes(16):
        raise ToolError("retail PKG key check failed")
    pkg[mo + 0x20:mo + 0x60] = blob
    dkey, div = blob[0:16], blob[0x20:0x30]

    meta_len = hlen - mo
    pkg[mo + 0x60:mo + meta_len] = aes128ctr(dkey, div, bytes(pkg[mo + 0x60:mo + meta_len]))

    n = int.from_bytes(pkg[mo + 0x6c:mo + 0x70], "big")
    if n < 1 or n > 8:
        raise ToolError("implausible section count %d" % n)
    base = mo + 0x80 + 0x30 * n
    sections = []
    for i in range(n):
        t = pkg[mo + 0x80 + 0x30 * i: mo + 0x80 + 0x30 * (i + 1)]
        off, size = int.from_bytes(t[0:8], "big"), int.from_bytes(t[8:16], "big")
        keyid = int.from_bytes(t[0x24:0x28], "big")
        ivid = int.from_bytes(t[0x28:0x2c], "big")
        comp = int.from_bytes(t[0x2c:0x30], "big")
        if keyid != 0xFFFFFFFF:
            k = bytes(pkg[base + keyid * 0x10: base + keyid * 0x10 + 0x10])
            v = bytes(pkg[base + ivid * 0x10: base + ivid * 0x10 + 0x10])
            pkg[off:off + size] = aes128ctr(k, v, bytes(pkg[off:off + size]))
        sections.append((off, size, comp))
    if len(sections) < 3:
        raise ToolError("missing content section")

    off, size, comp = sections[2]
    content = bytes(pkg[off:off + size])
    if comp == 2:
        content = zlib.decompress(content)
    expected = dsize - 0x80
    if expected and len(content) != expected:
        print("  warning: content %d bytes, header says %d" % (len(content), expected))
    return content, pkg[0x280:0x2c0], pkg[0x2c0:0x300]  # content, info0, info1


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("pup", help="PS3UPDAT.PUP file")
    ap.add_argument("outdir", nargs="?", default="bd_fw")
    args = ap.parse_args()

    pup = open(args.pup, "rb").read()
    os.makedirs(args.outdir, exist_ok=True)
    packages = find_bd_packages(pup)
    if not packages:
        sys.exit("error: no BD firmware packages found in the PUP")
    for name, hdr, size in packages:
        print("%s (%d bytes)" % (name, size))
        content, info0, info1 = unpkg(pup[hdr + 512: hdr + 512 + size])
        h_id = int.from_bytes(info0[0x08:0x10], "big")
        out = os.path.join(args.outdir, name.replace(".pkg", ".content"))
        with open(out, "wb") as f:
            f.write(content)
        print("  -> %s (%d bytes), h_id=0x%x, header %r"
              % (out, len(content), h_id, content[0:40].split(b"\x1a")[0]))
        with open(os.path.join(args.outdir, name.replace(".pkg", ".info0")), "wb") as f:
            f.write(info0)


if __name__ == "__main__":
    try:
        main()
    except (ToolError, OSError) as e:
        sys.exit("error: %s" % e)
