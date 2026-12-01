"""Read back the JB7 from the failed flash trial. No firmware write commands."""

import ctypes
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


UNIT = 'ASUS_BW-16D1HT_1.01_211302051930_K9F21184958'
EXPECTED = '17caea78c65b76bb471a98ff852fa848eba23dbdac3962be0cea69be97a29143'
BEFORE = '526c4760bb44fdfb5f63f559e29e4907d4b217be3322a90a8db0fea937a97db4'
SIZE = 2097152


def run_sdf(exe, args, log):
    with log.open('xb') as stream:
        result = subprocess.run([exe, *args], stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=300)
    if result.returncode:
        raise RuntimeError(f'SDFtool returned {result.returncode}. See {log.name}.')


def readback(exe, drive, folder, cold):
    listing = folder / 'drives.log'
    run_sdf(exe, ['--list'], listing)
    entries = re.split(r'(?m)^\s*\d+:\s*', listing.read_text(errors='replace'))[1:]
    for entry in entries:
        addresses, _, identity = entry.partition('\n')
        if (UNIT in [line.strip() for line in identity.splitlines()]
                and re.search(rf'(?<![A-Z0-9]){re.escape(drive)}(?=$|[\s,;])', addresses.upper())):
            break
    else:
        raise ValueError(f'The original trial drive was not found at {drive}. No dump attempted.')

    hashes = []
    for number in (1, 2):
        destination = folder / f'dump-{number}'
        destination.mkdir()
        print(f'Reading full firmware dump {number} of 2...', flush=True)
        run_sdf(exe, ['-d', drive, 'dump', 'full', '-o', str(destination)],
                folder / f'dump-{number}.log')
        images = list(destination.glob('*.bin'))
        if len(images) != 1 or images[0].stat().st_size != SIZE:
            raise ValueError(f'Dump {number} did not return one full 2 MiB BIN.')
        digest = hashlib.sha256(images[0].read_bytes()).hexdigest()
        print(f'Dump {number} SHA-256: {digest}')
        hashes.append(digest)
    if hashes[0] != hashes[1]:
        verdict = 'Inconclusive: the two full dumps differ.'
    elif hashes[0] == EXPECTED:
        verdict = ('Cold verification passed: both dumps match the intended OmniDrive firmware.'
                   if cold == 'yes' else
                   'Both dumps match OmniDrive. Persistence after power loss is not confirmed.')
    elif hashes[0] == BEFORE:
        verdict = 'Both dumps match the pre-flash firmware, not the intended OmniDrive image.'
    else:
        verdict = 'Inconclusive: both dumps match each other but neither known firmware image.'
    (folder / 'result.txt').write_text(
        f'Drive power removed since the attempt: {cold}\nDump 1: {hashes[0]}\n'
        f'Dump 2: {hashes[1]}\n{verdict}\n', encoding='utf-8')
    print(verdict)
    return 0 if hashes == [EXPECTED, EXPECTED] else 1


def main():
    if sys.platform != 'win32' or not ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError('Run this script in PowerShell as administrator on Windows.')
    for key in ('ProgramFiles(x86)', 'ProgramFiles'):
        if key in os.environ:
            exe = Path(os.environ[key]) / 'MakeMKV' / 'sdftool.exe'
            if exe.is_file():
                break
    else:
        raise ValueError('MakeMKV sdftool.exe was not found in the standard installation folders.')
    print('Continue only when the drive is idle and visible in Windows. Do not power-cycle it for this test.')
    drive = (input('Drive letter [E:]: ').strip().upper() or 'E:').rstrip(':') + ':'
    if not re.fullmatch('[A-Z]:', drive):
        raise ValueError('Invalid drive letter.')
    cold = input('Has the drive already lost power since the flash attempt? [yes/no/unknown]: ').strip().lower()
    if cold not in ('yes', 'no', 'unknown'):
        raise ValueError('Please answer yes, no, or unknown.')
    results = Path(__file__).resolve().parent / 'jb7-results'
    results.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='readback-', dir=results))
    print(f'Results folder: {folder}')
    try:
        return readback(exe, drive, folder, cold)
    finally:
        print(f'Please ZIP and send this folder privately: {folder}')


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, EOFError, ValueError, RuntimeError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        sys.exit(f'Stopped: {exc or type(exc).__name__}. Do not retry the flash.')
