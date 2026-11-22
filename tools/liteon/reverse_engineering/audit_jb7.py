#!/usr/bin/env python3
"""Read-only comparison of the JB7 specimen and two stock references."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zlib


SIZE = 0x200000
ROOT = Path(__file__).resolve().parents[3]
STOCK = {
    'jb7': ('ASUS_BW-16D1HT_1.01.bin',
            '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'),
    'plds': ('ASUS_BW-12B1LT_1.03.bin',
             'c0a5d073ccfce917712a459b73bff51bcf42bf41ee0703575c0408a59828f84d'),
    'jb8': ('ASUS_BW-16D1HT_3.02.bin',
            '784e017fbacd2250fc37ee442869db82ccc8d637d78126b570ba33c0256d1715'),
}
MARKERS = (b'MT1939 Boot Code', b'MT1959 Boot JB8 ', b'MTEKMT1939',
           b'@1939@', b'HLDS-JB7', b'HLDS-JB8', b'PLDS')
INQUIRY_PREFIX = bytes.fromhex('05 80 00 32 5b 00 00 00')
VECTOR_PREFIX = bytes.fromhex(
    '18f09fe5 18f09fe5 18f09fe5 18f09fe5 18f09fe5 0000a0e1 14f09fe5 14f09fe5')
REGIONS = (
    (0, SIZE), (0, 0x10000), (0x10000, 0x10400), (0x10400, 0x105c0),
    (0x11000, 0x17000), (0x17000, 0x19000), (0x19000, 0x1d0000),
    (0x1d0000, 0x1e0000), (0x1e0000, 0x1f0000), (0x1f0000, SIZE),
)
# Reviewed reference offsets, not presumed JB7 addresses.
SITES = {
    'plds': {'dispatcher': 0x1b14e, 'inquiry_handler': 0x9cab0, 'inquiry_guard': 0x9cb76,
             'ChangeDiscRWMode': 0x45b8a, 'SetErrorMode': 0x46918,
             'MSFtoLBA': 0xe8ba0, 'SetCDType': 0x1bd8d8,
             'BDReadCmd': 0xace90, 'DVDReadCmd': 0xc8404},
    'jb8': {'inquiry_handler': 0x9993a, 'ChangeDiscRWMode': 0x415fc, 'SetErrorMode': 0x4230c,
            'MSFtoLBA': 0xc995e, 'SetCDType': 0x14637c,
            'BDReadCmd': 0xae574, 'DVDReadCmd': 0x11a61c},
}
HLDS_DESCRIPTORS = (0x703, 0x712, 0x228, 0x2a8, 0x2be, 0x2d5, 0x2b9, 0x225)
# Reviewed against the pinned JB7 and JB8 handler and its data-in helper.
# handler, data-in helper, CDB, length, invalid flag, ready flag, buffer base
INQUIRY_LAYOUTS = {
    'jb7': (0x9fc1a, 0x9e0e4, 0x2000ee0, 0x2000dec, 0x2000dde, 0x2000de6, 0x2000df4),
    'jb8': (0x9993a, 0x9826c, 0x2000cfc, 0x2000c2e, 0x2000c22, 0x2000c29, 0x2000c38),
}


def offsets(data, needle, alignment=1):
    """Return exact file-offset hits, including overlapping hits."""
    if not needle:
        raise ValueError('empty search pattern')
    hits = []
    pos = data.find(needle)
    while pos != -1:
        if pos % alignment == 0:
            hits.append(pos)
        pos = data.find(needle, pos + 1)
    return hits


def read_dump(path):
    if not path.is_file():
        raise ValueError(f'{path}: expected a regular firmware file')
    with path.open('rb') as source:
        data = source.read(SIZE + 1)
    if len(data) != SIZE:
        raise ValueError(f'{path}: expected exactly {SIZE} bytes (2 MiB)')
    if data.count(data[:1]) == SIZE:
        raise ValueError(f'{path}: uniform data is not a firmware image')
    return data


def inquiry_candidates(data):
    rows = []
    for offset in offsets(data, INQUIRY_PREFIX + b'ASUS    '):
        row = data[offset:offset + 96]
        if len(row) != 96:
            continue
        model, revision = row[16:32], row[32:36]
        if not re.fullmatch(rb'BW-[A-Z0-9]+ +', model):
            continue
        if not re.fullmatch(rb'[0-9]\.[0-9]{2}', revision):
            continue
        rows.append({
            'template_offset': offset,
            'vendor_offset': offset + 8,
            'model': model.decode('ascii').rstrip(),
            'revision': revision.decode('ascii'),
            'declared_total_bytes': row[4] + 5,
            'byte_74': row[74],
            'template_hex': row.hex(),
        })
    return rows


def hlds_inquiry_tables(data):
    """Find the known descriptor sequence independent of the reference offsets."""
    rows = []
    for start in offsets(data, struct.pack('<I', HLDS_DESCRIPTORS[0]), alignment=4):
        if start + len(HLDS_DESCRIPTORS) * 8 > len(data):
            continue
        entries = [struct.unpack_from('<II', data, start + i * 8)
                   for i in range(len(HLDS_DESCRIPTORS))]
        if tuple(flag for flag, _ in entries) != HLDS_DESCRIPTORS:
            continue
        ptr = entries[1][1]
        if not ptr & 1 or not 0x10000 <= ptr - 1 < len(data):
            continue
        rows.append({
            'table_offset': start, 'inquiry_entry_offset': start + 8,
            'inquiry_handler_thumb_pointer': ptr, 'inquiry_handler_offset': ptr - 1,
            'table_link_offsets': offsets(data, struct.pack('<II', 0x400, start), alignment=4),
        })
    return rows


def prior_inquiry_evidence(reports):
    """Summarize development runs only for byte-identical stock images."""
    evidence = {}
    for role, layout in INQUIRY_LAYOUTS.items():
        if not reports[role]['stock_hash_match']:
            continue
        handler, helper, cdb, length, invalid, ready, base = layout
        evidence[role] = {
            'stock_sha256': reports[role]['sha256'],
            'handler_offset': handler, 'data_in_helper_offset': helper, 'cdb_ram': cdb,
            'length_ram': length, 'invalid_flag_ram': invalid, 'ready_flag_ram': ready,
            'buffer_base_ram': base, 'pointer_mmio': 0x040300e8, 'length_mmio': 0x04042154,
            'passed': 120, 'total': 120,
            'observations': [
                'Nonzero accepted lengths round up to an even number and cap at 96 bytes.',
                'EVPD or a nonzero page sets the invalid-field flag.',
                'Allocation 0xffff wraps to zero before the cap and still sets ready.',
            ],
        }
    initializer = None
    if 'jb7' in evidence:
        initializer = {
            'stock_sha256': evidence['jb7']['stock_sha256'],
            'entry_offset': 0xa6e38, 'stop_offset': 0xa6f2c,
            'template_offset': 0x1a694c, 'length': 96, 'buffer_relative_offset': 0x87b0,
            'native_byte_writes': {'38': 0x30, '39': 0x30},
            'tested_synthetic_bases': 3, 'tested_lengths_per_base': 8,
        }
    return {'executed_by_this_script': False, 'stock_results': evidence,
            'jb7_initializer': initializer}


def integrity_records(data):
    rows = []
    for offset in range(0x10400, 0x105c0, 28):
        flag, start, end, tag = struct.unpack_from('<III16s', data, offset)
        if (flag, start, end, tag) == (0xffffffff, 0xffffffff, 0xffffffff, b'\xff' * 16):
            continue
        rows.append({'offset': offset, 'flag': flag, 'start': start,
                     'end_inclusive': end, 'range_in_image': start <= end < len(data),
                     'tag_erased': tag == b'\xff' * 16})
    return rows


def plds_sum_probe(data):
    rows = []
    for name, start, end, field in (
        ('main', 0x10000, 0x1cfdf8, 0x1cfff8),
        ('profile', 0x1d0000, 0x1dfff8, 0x1dfff8),
    ):
        calculated = sum(word for word, in struct.iter_unpack('<I', data[start:end])) & 0xffffffff
        stored, = struct.unpack_from('<I', data, field)
        rows.append({'region': name, 'start': start, 'end_exclusive': end,
                     'field_offset': field, 'stored': stored, 'calculated': calculated,
                     'match': stored == calculated})
    return rows


def describe(data, expected_sha256):
    sha256 = hashlib.sha256(data).hexdigest()
    vectors_present = data[0x10000:0x10020] == VECTOR_PREFIX
    reset, = struct.unpack_from('<I', data, 0x10020)
    return {
        'size': len(data), 'sha256': sha256, 'stock_hash_match': sha256 == expected_sha256,
        'crc32': f'{zlib.crc32(data):08x}',
        'markers': {m.decode('ascii').rstrip(): offsets(data, m) for m in MARKERS},
        'arm_vectors_at_0x10000': vectors_present,
        'reset_vector_literal': reset if vectors_present else None,
        'inquiry_template_candidates': inquiry_candidates(data),
        'hlds_inquiry_tables': hlds_inquiry_tables(data),
        'integrity_header_records': integrity_records(data),
        'plds_word_sum_probe': plds_sum_probe(data),
        'region_non_ff_bytes': [
            {'start': start, 'end_exclusive': end,
             'non_ff_bytes': end - start - data.count(b'\xff', start, end)}
            for start, end in REGIONS
        ],
        'blocks_64k': [
            {'offset': start, 'sha256': hashlib.sha256(block).hexdigest(),
             'zero_bytes': block.count(b'\0'), 'ff_bytes': block.count(b'\xff')}
            for start in range(0, len(data), 0x10000)
            for block in (data[start:start + 0x10000],)
        ],
    }


def compare(target, reference, sites, trusted_reference):
    regions = []
    for start, end in REGIONS:
        common = informative = 0
        for a, b in zip(target[start:end], reference[start:end]):
            if a == b:
                common += 1
                informative += a not in (0, 255)
        regions.append({'start': start, 'end_exclusive': end, 'equal_bytes': common,
                        'equal_non_padding_bytes': informative, 'identical': common == end - start})
    signatures = {}
    if trusted_reference:
        for name, start in sites.items():
            signatures[name] = {
                'reference_offset': start,
                'exact_jb7_hits': {str(n): offsets(target, reference[start:start + n], alignment=2)
                                   for n in (8, 12, 24)},
            }
    record_offsets = [row['offset'] for row in integrity_records(reference)]
    target_templates = inquiry_candidates(target)
    reference_templates = inquiry_candidates(reference)
    template_diff = None
    if len(target_templates) == len(reference_templates) == 1:
        left, right = target_templates[0], reference_templates[0]
        template_diff = {
            'jb7_offset': left['template_offset'], 'reference_offset': right['template_offset'],
            'differing_byte_indexes': [i for i, (a, b) in enumerate(zip(
                bytes.fromhex(left['template_hex']), bytes.fromhex(right['template_hex']))) if a != b],
        }
    return {
        'regions': regions,
        'inquiry_template_diff': template_diff,
        'identical_nonempty_header_records': [
            offset for offset in record_offsets
            if target[offset:offset + 28] == reference[offset:offset + 28]
        ],
        'reference_signatures_checked': trusted_reference,
        'reference_signatures': signatures,
    }


def audit(images):
    reports = {role: describe(images[role], sha256)
               for role, (_, sha256) in STOCK.items()}
    return {
        'schema_version': 4,
        'offsets': 'decimal byte offsets unless otherwise noted',
        'images': reports,
        'jb7_vs': {role: compare(images['jb7'], images[role], sites,
                                 reports[role]['stock_hash_match'])
                   for role, sites in SITES.items()},
        'prior_inquiry_emulation': prior_inquiry_evidence(reports),
        'not_validated': [
            'Full boot, actual host-visible SCSI response and physical transfer',
            'JB7 loader integrity algorithm and acceptance',
            'Hardware behavior and flash compatibility',
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for role, (filename, _) in STOCK.items():
        parser.add_argument(f'--{role}', type=Path, default=ROOT / 'firmware' / filename)
    parser.add_argument('--output', type=Path, help='New JSON file; default: stdout')
    args = parser.parse_args(argv)
    try:
        report = audit({role: read_dump(getattr(args, role)) for role in STOCK})
        text = json.dumps(report, indent=2) + '\n'
        if args.output is None:
            sys.stdout.write(text)
        else:
            with args.output.open('x', encoding='utf-8', newline='\n') as out:
                out.write(text)
    except (OSError, ValueError) as exc:
        parser.exit(2, f'{parser.prog}: {exc}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
