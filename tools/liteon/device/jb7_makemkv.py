#!/usr/bin/env python3
"""Experimental Windows MakeMKV flash and cold readback for ASUS BW-16D1HT 1.01 (JB7)."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile


IMAGE = 'ASUS_BW-16D1HT_1.01_OmniDrive-1.0.4.bin'
IMAGE_SHA256 = '1ff7e1d5616fdd734c8c02219715cb1a8db82a0d53b8a4ded31047102165a6a9'
SIZE = 0x200000
FLASH_TAIL = 0x1d0000
BASELINES = {
    'cc3e9a4b1535d6f45ac633b409dfcf80a75e61ddcdeaedef0400dcdc08bf0cce': 'stock JB7 1.01',
    '2123036bb4679835442afa4510b6dff79bd9bd0a74ded30527443eccf0cd6409': 'JB7 INQUIRY-94 trial',
}
DRIVE_ID = re.compile(r'ASUS[_ ]+BW-16D1HT[_ ]+1\.01(?:[_ ]|$)', re.IGNORECASE)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_image(path):
    with path.open('rb') as stream:
        data = stream.read(SIZE + 1)
    if len(data) != SIZE:
        raise ValueError(f'{path}: expected a full 2 MiB firmware image.')
    return data


def expected_image(first, second, candidate):
    if first != second:
        raise ValueError('The two pre-flash dumps are different.')
    baseline = BASELINES.get(sha256(first[:FLASH_TAIL]))
    if not baseline:
        if first[:FLASH_TAIL] == candidate[:FLASH_TAIL]:
            raise ValueError('This OmniDrive build is already installed; no flash is needed.')
        raise ValueError('Neither reviewed JB7 baseline matches the dump. '
                         'The drive, image format or firmware revision may differ.')
    print(f'Confirmed baseline: {baseline}; SHA-256 {sha256(first)}')
    return candidate[:FLASH_TAIL] + first[FLASH_TAIL:]


def find_makemkv(executable):
    if executable is None:
        folders = [Path(os.environ[key]) / 'MakeMKV'
                   for key in ('ProgramFiles(x86)', 'ProgramFiles', 'ProgramW6432')
                   if os.environ.get(key)]
        executable = next((folder / name
                           for name in ('sdftool.exe', 'makemkvcon64.exe', 'makemkvcon.exe')
                           for folder in folders if (folder / name).is_file()), None)
    if executable is None or not executable.is_file():
        raise ValueError('MakeMKV CLI was not found. Specify it with --makemkv PATH.')
    executable = executable.resolve()
    return [str(executable)] + ([] if executable.name.lower() == 'sdftool.exe' else ['f'])


class SdfTool:
    def __init__(self, command, drive, directory):
        self.command = command
        self.drive = drive
        self.directory = directory

    def run(self, name, *arguments, writing=False):
        command = [*self.command, *arguments]
        log_path = self.directory / f'{name}.log'
        with log_path.open('xb') as log:
            log.write((subprocess.list2cmdline(command) + '\n\n').encode('utf-8'))
            log.flush()
            if writing:
                # Keep the writer running if Ctrl+C is pressed in the parent.
                with subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL,
                                      creationflags=subprocess.CREATE_NEW_PROCESS_GROUP) as process:
                    while True:
                        try:
                            code = process.wait()
                            break
                        except KeyboardInterrupt:
                            print('Waiting for SDFtool; do not disconnect the drive.', flush=True)
            else:
                code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL, timeout=300).returncode
            log.write(f'\nExit code: {code}\n'.encode('ascii'))
        output = log_path.read_text(encoding='utf-8', errors='replace')
        if code:
            raise RuntimeError(f'SDFtool exited with code {code}. See {log_path}.')
        return output

    def identify(self, name):
        output = self.run(name, '--list')
        entries = re.split(r'(?m)^\s*[0-9]+:\s*', output)[1:]
        targets = []
        for entry in entries:
            addresses, _, body = entry.partition('\n')
            identity = next((line.strip() for line in body.splitlines()
                             if DRIVE_ID.match(line.strip())), None)
            if identity:
                targets.append((addresses, identity))
        if len(targets) == 1:
            addresses, identity = targets[0]
            if re.search(rf'(?i)(?<![A-Z0-9]){re.escape(self.drive)}(?=$|[\s,;)])', addresses):
                print(f'{self.drive} {identity}')
                return identity
        raise ValueError(f'SDFtool must list exactly one ASUS BW-16D1HT 1.01 at {self.drive}. '
                         f'See {name}.log and check the Windows drive letter.')

    def check_profile(self, writing=False):
        self.run('version', '--version')
        info = self.run('profile', '-d', self.drive, '--info')
        if not re.search(r'(?im)^Drive Tool SDF present\s*$', info):
            raise ValueError('MakeMKV did not select a Drive Tool SDF. See profile.log.')
        help_text = self.run('drive-help', '-d', self.drive, 'help')
        if not re.search(r'(?im)^\s*dump\s+full\b', help_text):
            raise ValueError('This SDF profile does not advertise dump full. See drive-help.log.')
        if writing and not (re.search(r'(?im)^\s*rawflash\b', help_text)
                            and re.search(r'(?im)^\s*(?:rawflash\s+)?main\s+-', help_text)):
            raise ValueError('This SDF profile does not advertise rawflash main. See drive-help.log.')

    def dump(self, name):
        print(f'Reading full firmware dump: {name}...', flush=True)
        folder = self.directory / name
        folder.mkdir()
        self.run(name, '-d', self.drive, '-o', str(folder), 'dump', 'full')
        data = extract_dump(folder)
        (self.directory / f'{name}.bin').write_bytes(data)
        print(f'{name}.bin: {sha256(data)}')
        return data

    def flash(self, path):
        print(f'Writing with SDFtool. Do not disconnect or power off. See {self.directory / "flash.log"}.',
              flush=True)
        output = self.run('flash', '-d', self.drive, '-i', str(path), '--all-yes',
                          'rawflash', 'main', writing=True)
        if not re.search(r'(?im)^\s*Done successfully[.!]?\s*$', output):
            raise RuntimeError('SDFtool did not report a successful write. See flash.log.')


def extract_dump(folder):
    # MakeMKV versions may return a bare BIN or put it inside a ZIP.
    images = []
    for path in folder.rglob('*'):
        if not path.is_file():
            continue
        if path.suffix.lower() == '.bin' and path.stat().st_size == SIZE:
            images.append(read_image(path))
        if path.suffix.lower() == '.zip':
            with zipfile.ZipFile(path) as archive:
                for member in archive.infolist():
                    if member.filename.lower().endswith('.bin') and member.file_size == SIZE:
                        with archive.open(member) as stream:
                            images.append(stream.read(SIZE + 1))
    if len(images) != 1 or len(images[0]) != SIZE:
        raise ValueError(f'{folder}: SDFtool did not produce exactly one full 2 MiB BIN. '
                         'The original output is saved for inspection.')
    return images[0]


def prepare(tool, candidate, writing):
    identity = tool.identify('drives')
    tool.check_profile(writing=writing)
    first = tool.dump('before-1')
    second = tool.dump('before-2')
    expected = expected_image(first, second, candidate)
    print(f'Expected cold readback SHA-256: {sha256(expected)}')
    if not writing:
        print('Backup preflight passed. No flash was attempted.')
        return
    print('This is an experimental hardware trial. A failed write can leave the drive unusable.')
    confirmation = f'FLASH JB7 {tool.drive}'
    if input(f'Type {confirmation} to proceed, or press Enter to cancel: ') != confirmation:
        raise ValueError('Canceled before flashing.')
    if identity != tool.identify('drives-before-write') or tool.dump('before-write') != first:
        raise ValueError('The selected drive or its firmware changed after the backup.')
    staged = tool.directory / 'expected.bin'
    staged.write_bytes(expected)
    intent = {'drive_id': identity, 'input_sha256': IMAGE_SHA256,
              'before_sha256': sha256(first), 'expected_sha256': sha256(expected)}
    (tool.directory / 'write-intent.json').write_text(json.dumps(intent, indent=2), encoding='utf-8')
    tool.flash(staged)
    (tool.directory / 'write-complete').write_text('SDFtool reported success.\n', encoding='utf-8')
    print('SDFtool reported success. The write is unverified until both cold dumps match.')


def verify(command, drive, directory, candidate):
    if not (directory / 'write-complete').is_file():
        raise ValueError('No completed SDFtool write was recorded in this results folder.')
    intent = json.loads((directory / 'write-intent.json').read_text(encoding='utf-8'))
    first = read_image(directory / 'before-1.bin')
    expected = expected_image(first, read_image(directory / 'before-2.bin'), candidate)
    if (intent['input_sha256'] != IMAGE_SHA256 or intent['before_sha256'] != sha256(first)
            or intent['expected_sha256'] != sha256(expected)
            or expected != read_image(directory / 'expected.bin')):
        raise ValueError('The saved firmware and backups do not match the recorded write.')
    print('Wait for drive activity to stop. Switch off or unplug the drive enclosure’s power supply.')
    print('Wait 10 seconds, restore power, and wait for the same drive to reappear in Windows.')
    reply = input(f'Type COLD if the drive is still {drive}, or COLD followed by its new letter '
                  '(for example COLD F:): ').strip().upper()
    confirmation = re.fullmatch(r'COLD(?: ([A-Z]:))?', reply)
    if not confirmation:
        raise ValueError('Cold readback canceled.')
    drive = confirmation.group(1) or drive
    folder = Path(tempfile.mkdtemp(prefix='verify-', dir=directory))
    tool = SdfTool(command, drive, folder)
    if tool.identify('drives') != intent['drive_id']:
        raise ValueError('SDFtool identifies a different drive from the one used for the write.')
    tool.check_profile()
    cold = [tool.dump(f'after-{number}') for number in (1, 2)]
    matches = cold[0] == cold[1] == expected
    checks = [{'sha256': sha256(data),
               'first_difference': next((offset for offset, (actual, wanted) in
                                         enumerate(zip(data, expected)) if actual != wanted), None)}
              for data in cold]
    report = {'verified': matches, 'dumps_equal': cold[0] == cold[1],
              'expected_sha256': sha256(expected), 'cold_dumps': checks}
    (folder / 'verification.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    if not matches:
        raise ValueError(f'Cold readback did not match. See {folder / "verification.json"}.')
    print(f'Verified: both cold dumps match all {SIZE:,} bytes, including the original flash tail.')
    print(f'Verification report: {folder / "verification.json"}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', default='run',
                        choices=('run', 'inspect', 'backup', 'flash', 'verify'))
    parser.add_argument('--drive', help='Windows drive letter, for example E:')
    parser.add_argument('--image', type=Path, default=Path(__file__).resolve().with_name(IMAGE),
                        help='Path to the pinned firmware image (default: beside the script)')
    parser.add_argument('--output', type=Path,
                        help='Results folder (default: jb7-preflight for backup; jb7-results otherwise)')
    parser.add_argument('--makemkv', type=Path, help='Path to sdftool.exe or makemkvcon.exe')
    args = parser.parse_args()
    directory = (args.output or Path('jb7-preflight' if args.action == 'backup' else 'jb7-results')).resolve()
    try:
        candidate = read_image(args.image)
        if sha256(candidate) != IMAGE_SHA256:
            raise ValueError(f'{IMAGE} does not match the pinned OmniDrive SHA-256.')
        print(f'Bundled image SHA-256: {IMAGE_SHA256}')
        if args.action == 'inspect':
            return 0
        if not args.drive or not re.fullmatch(r'[A-Za-z]:', args.drive):
            parser.error('--drive must be a Windows drive letter, for example E:')
        if sys.platform != 'win32' or not ctypes.windll.shell32.IsUserAnAdmin():
            raise ValueError('Run from PowerShell as administrator on Windows.')
        command = find_makemkv(args.makemkv)
        drive = args.drive.upper()
        if args.action == 'verify':
            verify(command, drive, directory, candidate)
        else:
            directory.mkdir()
            prepare(SdfTool(command, drive, directory), candidate, writing=args.action != 'backup')
            if args.action == 'run':
                verify(command, drive, directory, candidate)
            elif args.action == 'flash':
                print('Run verify after fully power-cycling the drive.')
    except (EOFError, KeyboardInterrupt, OSError, RuntimeError, ValueError, KeyError,
            subprocess.TimeoutExpired, zipfile.BadZipFile) as exc:
        print(f'Stopped: {exc or type(exc).__name__}', file=sys.stderr)
        if (directory / 'write-intent.json').exists() and not (directory / 'write-complete').exists():
            print('Write outcome unknown. Do not power off or retry; send the logs for review.',
                  file=sys.stderr)
        if directory.is_dir():
            print(f'Keep the results folder: {directory}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
