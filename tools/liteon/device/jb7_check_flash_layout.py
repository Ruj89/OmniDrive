#!/usr/bin/env python3
"""Check JB7 INQUIRY-94 image placement offline. This script never opens a drive.

Optional --plan: JSON array of [image_offset, flash_offset, length] triples
(decimal bytes), in programming order, from an independently obtained trace
or documented dry run for this exact drive, tool and input format. The model
assumes direct copies and no other erases/writes. Do not invent a plan from
the diff itself. --readback must be a full decoded post-update cold dump.
"""

import argparse
import hashlib
import json
from pathlib import Path


STOCK = '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'
CANDIDATE = 'c3f7966a5ffdd87cc29d5499596fbec9b27f03f0c211e2fa7a006a4b88d9e221'
SIZE = 2 * 1024 * 1024


def image(path, expected=None):
    with path.open('rb') as stream:
        data = stream.read(SIZE + 1)
    if len(data) != SIZE:
        raise ValueError(f'{path}: expected a full decoded 2 MiB image')
    if expected and hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f'{path}: unexpected SHA-256 for this JB7 experiment')
    return data


def diff(a, b):
    offsets = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    spans = []
    for i in offsets:
        if not spans or i != spans[-1][1]:
            spans.append([i, i + 1])
        else:
            spans[-1][1] += 1
    return {'different_bytes': len(offsets), 'first_32_ranges_start_end_exclusive': spans[:32]}


def replay(stock, candidate, plan):
    if not isinstance(plan, list) or not plan:
        raise ValueError('Expected a nonempty array of copy operations')
    result = bytearray(stock)
    for row in plan:
        if not isinstance(row, list) or len(row) != 3 or any(type(v) is not int for v in row):
            raise ValueError('Each operation must be [source, destination, length] in bytes')
        src, dst, n = row
        if min(src, dst) < 0 or n <= 0 or max(src, dst) + n > len(stock):
            raise ValueError('Copy operation outside image')
        result[dst:dst+n] = candidate[src:src+n]
    return diff(result, candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--plan', type=Path)
    parser.add_argument('--readback', type=Path)
    args = parser.parse_args()
    report = {'tool_accepts_input_format': 'not_verified',
              'copy_model': 'no_plan_provided', 'post_update_bytes': 'no_readback_provided'}
    code = 0
    try:
        stock = image(args.stock, STOCK)
        candidate = image(args.candidate, CANDIDATE)
        report['required_changes'] = diff(stock, candidate)
        if args.plan:
            delta = replay(stock, candidate, json.loads(args.plan.read_text(encoding='utf-8')))
            report['copy_model'] = 'mismatch' if delta['different_bytes'] else 'matches_under_supplied_plan'
            report['model_vs_candidate'] = delta
            code |= int(bool(delta['different_bytes']))
        if args.readback:
            if any(args.readback.samefile(p) for p in (args.stock, args.candidate)):
                raise ValueError('Readback must be an independently acquired file')
            delta = diff(image(args.readback), candidate)
            report['post_update_bytes'] = 'mismatch' if delta['different_bytes'] else 'supplied_dump_matches'
            report['readback_vs_candidate'] = delta
            code |= int(bool(delta['different_bytes']))
    except (OSError, ValueError) as exc:
        report['error'] = str(exc)
        code = 2
    print(json.dumps(report, indent=2))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
