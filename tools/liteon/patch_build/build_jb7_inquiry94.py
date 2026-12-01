#!/usr/bin/env python3
"""Build an experimental JB7 INQUIRY-94 image offline. Never accesses a drive."""

import argparse
import ast
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
STOCK_SHA256 = '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'
STOCK_NAME = 'ASUS_BW-16D1HT_1.01.bin'
RECORDS = (
    (0x10400, 0x11000, 0x15fff),
    (0x1041c, 0x17000, 0xfffff),
    (0x10438, 0x100000, 0x1cffff),
    (0x10454, 0x10400, 0x1045f),
)
LIMIT_OFFSETS = (0x9fc50, 0x9fc54)


def reference_key():
    # Do not import update_cmac.py: it is a CLI that modifies its input.
    tree = ast.parse((ROOT / 'scripts/update_cmac.py').read_text(encoding='utf-8'))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == 'MT1959_CMAC_KEY' for t in node.targets
        ):
            return ast.literal_eval(node.value.args[0])
    raise ValueError('Project AES-CMAC reference is missing')


def aes_cmac(key_hex, data):
    run = subprocess.run(
        ['openssl', 'mac', '-macopt', 'cipher:AES-128-CBC',
         '-macopt', 'hexkey:' + key_hex, 'CMAC'],
        input=data, capture_output=True, check=True, timeout=15,
    )
    return bytes.fromhex(run.stdout.decode('ascii'))


def build(stock, cmac, assembled=None):
    if hashlib.sha256(stock).hexdigest() != STOCK_SHA256:
        raise ValueError('Expected the exact reviewed ASUS BW-16D1HT 1.01 JB7 stock dump')
    if stock[0x9fc50:0x9fc56] != bytes.fromhex('60 29 01 d9 60 21'):
        raise ValueError('Unexpected INQUIRY compare/branch/write instructions')

    def tag(image, record):
        offset, start, end = record
        if struct.unpack_from('<III', image, offset) != (1, start, end):
            raise ValueError(f'Unexpected integrity record at {offset:#x}')
        message = b''.join(image[i:i + 16][::-1] for i in range(start, end + 1, 16))
        result = cmac(message)
        if len(result) != 16:
            raise ValueError('Expected a 16-byte AES-CMAC tag')
        return result[::-1]

    def verify(image):
        for row in RECORDS:
            field = row[0] + 12
            if image[field:field + 16] != tag(image, row):
                raise ValueError(f'Tag mismatch at {field:#x}')

    verify(stock)
    candidate = bytearray(stock)
    for offset in LIMIT_OFFSETS:
        candidate[offset] = 94
    if assembled is not None:
        if assembled != candidate:
            raise ValueError('ASM output differs from the two reviewed instruction changes')
        candidate = bytearray(assembled)
    # The saved payload tag is itself inside the range covered by the header tag.
    for row in (RECORDS[1], RECORDS[3]):
        field = row[0] + 12
        candidate[field:field + 16] = tag(candidate, row)
    verify(candidate)
    changes = {i for i, (before, after) in enumerate(zip(stock, candidate)) if before != after}
    allowed = {*LIMIT_OFFSETS, *range(0x10428, 0x10438), *range(0x10460, 0x10470)}
    if len(candidate) != len(stock) or not set(LIMIT_OFFSETS) <= changes <= allowed:
        raise ValueError('Unexpected candidate byte changes')
    return bytes(candidate)


def read_image(path):
    if not path.is_file():
        raise ValueError(f'Expected a regular dump file: {path}')
    with path.open('rb') as source:
        data = source.read(0x200001)
    if len(data) != 0x200000:
        raise ValueError(f'Expected exactly 2 MiB: {path}')
    return data


def read_source(path, second):
    stock = read_image(path)
    if second is not None:
        if path.samefile(second):
            raise ValueError('The second acquisition must be a separate file')
        if read_image(second) != stock:
            raise ValueError('The two acquisitions differ; no candidate will be written')
    if read_image(path) != stock or hashlib.sha256(stock).hexdigest() != STOCK_SHA256:
        raise ValueError('Stock reread or reviewed SHA-256 mismatch')
    return stock


def publish_verified(candidate, path):
    if path.exists():
        if read_image(path) != candidate:
            raise ValueError(f'Refusing to overwrite a different output: {path}')
        return
    # Publish only after closing and reading back the entire temporary file.
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / 'verified.bin'
        with staged.open('xb') as output:
            output.write(candidate)
            output.flush()
            os.fsync(output.fileno())
        if read_image(staged) != candidate:
            raise ValueError('Temporary file readback mismatch')
        os.link(staged, path)  # Atomic, does not replace any existing file.
    if read_image(path) != candidate:
        raise ValueError('Published image readback mismatch')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, default=ROOT / 'firmware' / STOCK_NAME)
    parser.add_argument('--second-read', type=Path, help='Compare a separate acquisition before building')
    parser.add_argument('--armips', help='Assemble the JB7 profile and require exact reference agreement')
    parser.add_argument('--output', type=Path, required=True, help='Experimental binary path')
    args = parser.parse_args(argv)
    try:
        stock = read_source(args.stock, args.second_read)
        assembled = None
        if args.armips:
            with tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                (work / 'input.bin').write_bytes(stock)
                subprocess.run([args.armips, str(ROOT / 'asm/liteon/jb7_inquiry94.asm'),
                                '-strequ', 'InputImage', 'input.bin',
                                '-strequ', 'OutputImage', 'assembled.bin'],
                               cwd=work, check=True, timeout=30)
                assembled = read_image(work / 'assembled.bin')
        key = reference_key()
        candidate = build(stock, lambda block: aes_cmac(key, block), assembled)
        publish_verified(candidate, args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f'{parser.prog}: {exc}\n')
    print(f'SHA-256 {hashlib.sha256(candidate).hexdigest()}  {args.output}')
    print('Experimental offline candidate only; no drive validation. Do not flash.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
