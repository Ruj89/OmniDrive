#!/usr/bin/env python3
"""JB7 diagnostics for Windows. Requires Python 3; no pip packages needed.

1. For the optional logical read test, insert a readable Blu-ray data disc
   and wait for Windows to recognize it.
2. Open PowerShell as administrator in the folder containing this script.
3. Run: py -3 .\\jb7_diagnostics.py
4. Send back the jb7-diagnostics-*.json file shown on screen, even if the test fails.

The optional --sdf-backup invokes an external MakeMKV tool. Its profile
discovery can issue a small data-out command even before the dump starts.
"""

import argparse
import base64
import ctypes as C
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import zlib


DRIVE_CDROM = 5
IOCTL_SCSI_PASS_THROUGH = 0x0004D004
IOCTL_SCSI_GET_ADDRESS = 0x00041018
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
TARGET = ('ASUS', 'BW-16D1HT', '1.01')
DUMP_NAME = 'ASUS_BW-16D1HT_1.01.bin'
STOCK_HASH = '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'
INQUIRY_LENGTHS = (4, 5, 8, 36, 73, 74, 75, 92, 93, 94, 95, 96, 97, 98, 128, 254, 255)
# All CDBs are built here; no arbitrary command can be provided from the CLI.
INITIAL_INQUIRY = bytes((0x12, 0, 0, 0, 36, 0))
SDF_BOOT_ID = bytes.fromhex('3c060000300000002000')
STOCK_BOOT_ID = bytes.fromhex('4d543139333920426f6f7420436f6465000000ea7e1500ea28008fe2000c90e8')
PROBES = (
    tuple((f'inquiry_{n}', bytes((0x12, 0, 0, 0, n, 0)), n)
          for n in INQUIRY_LENGTHS if n != 36)
    + (
        ('inquiry_vpd_supported', bytes.fromhex('12 01 00 00 40 00'), 64),
        ('get_configuration_current', bytes.fromhex('46 01 00 00 00 00 00 08 00 00'), 2048),
        ('get_configuration_all', bytes.fromhex('46 00 00 00 00 00 00 10 00 00'), 4096),
        ('mode_sense_capabilities', bytes.fromhex('5a 08 2a 00 00 00 00 01 00 00'), 256),
        ('mode_sense_all_current', bytes.fromhex('5a 08 3f 00 00 00 00 10 00 00'), 4096),
        # READ BUFFER mode 03h returns only a four-byte descriptor, not buffer contents.
        ('read_buffer_descriptor_0', bytes.fromhex('3c 03 00 00 00 00 00 00 04 00'), 4),
        ('inquiry_96_repeat', bytes.fromhex('12 00 00 00 60 00'), 96),
    )
)
ALLOWED_CDBS = {(INITIAL_INQUIRY, 36)} | {(cdb, length) for _, cdb, length in PROBES}
CAPACITY = bytes.fromhex('25 00 00 00 00 00 00 00 00 00')
READ_LBA16 = bytes.fromhex('28 00 00 00 00 10 00 00 01 00')
ALLOWED_CDBS.update(((CAPACITY, 8), (READ_LBA16, 2048), (SDF_BOOT_ID, 32)))


class ScsiPassThrough(C.Structure):
    _fields_ = [
        ('length', C.c_uint16), ('status', C.c_uint8),
        ('path', C.c_uint8), ('target', C.c_uint8), ('lun', C.c_uint8),
        ('cdb_length', C.c_uint8), ('sense_length', C.c_uint8), ('direction', C.c_uint8),
        ('transfer', C.c_uint32), ('timeout', C.c_uint32),
        ('data_offset', C.c_size_t), ('sense_offset', C.c_uint32),
        ('cdb', C.c_uint8 * 16),
    ]


class Packet(C.Structure):
    _fields_ = [('spt', ScsiPassThrough), ('sense', C.c_uint8 * 64),
                ('data', C.c_uint8 * 4096)]


def ascii_field(raw):
    return raw.decode('ascii', errors='replace').strip(' \x00')


def inquiry_identity(data):
    if len(data) < 36:
        return None
    vendor, model, revision = map(ascii_field, (data[8:16], data[16:32], data[32:36]))
    return {'vendor': vendor, 'model': model, 'revision': revision,
            'peripheral_type': data[0] & 0x1f, 'declared_total': data[4] + 5}


def is_jb7(identity):
    return (identity is not None and identity['peripheral_type'] == 5
            and tuple(identity[field] for field in ('vendor', 'model', 'revision')) == TARGET)


def sense_fields(data):
    if not data:
        return None
    code = data[0] & 0x7f
    if code in (0x70, 0x71) and len(data) >= 14:
        return {'key': data[2] & 0xf, 'asc': data[12], 'ascq': data[13]}
    if code in (0x72, 0x73) and len(data) >= 4:
        return {'key': data[1] & 0xf, 'asc': data[2], 'ascq': data[3]}
    return None


def read_span(offset, count, returned, capacity):
    """Never interpret untouched bytes beyond the Windows IOCTL return boundary."""
    return min(int(count), max(0, int(returned) - offset), capacity)


class Windows:
    def __init__(self):
        from ctypes import wintypes as W

        self.kernel = C.WinDLL('kernel32', use_last_error=True)
        void = C.c_void_p
        signatures = {
            'GetLogicalDrives': (W.DWORD, []),
            'GetDriveTypeW': (W.UINT, [W.LPCWSTR]),
            'CreateFileW': (W.HANDLE, [W.LPCWSTR, W.DWORD, W.DWORD, void, W.DWORD, W.DWORD, W.HANDLE]),
            'CloseHandle': (W.BOOL, [W.HANDLE]),
            'DeviceIoControl': (W.BOOL, [W.HANDLE, W.DWORD, void, W.DWORD, void,
                                        W.DWORD, C.POINTER(W.DWORD), void]),
        }
        for name, (result, args) in signatures.items():
            func = getattr(self.kernel, name)
            func.restype, func.argtypes = result, args
        self.dword = W.DWORD

    def optical_letters(self):
        mask = self.kernel.GetLogicalDrives()
        if not mask:
            raise C.WinError(C.get_last_error())
        return [chr(65 + i) for i in range(26) if mask & (1 << i)
                and self.kernel.GetDriveTypeW(chr(65 + i) + ':\\') == DRIVE_CDROM]

    def open(self, letter):
        # Windows requires both access flags for this IOCTL even for DATA_IN.
        handle = self.kernel.CreateFileW(r'\\.\%s:' % letter, 0xc0000000, 3, None, 3, 0, None)
        if handle == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        return handle

    def close(self, handle):
        self.kernel.CloseHandle(handle)

    def ioctl(self, handle, code, source, dest):
        returned = self.dword()
        success = self.kernel.DeviceIoControl(
            handle, code, C.byref(source) if source is not None else None,
            C.sizeof(source) if source is not None else 0, C.byref(dest), C.sizeof(dest),
            C.byref(returned), None)
        error = 0 if success else C.get_last_error()
        return int(returned.value), error

    def storage_metadata(self, handle):
        descriptor = C.create_string_buffer(4096)
        query = C.create_string_buffer(12)  # StorageDeviceProperty / PropertyStandardQuery.
        count, error = self.ioctl(handle, IOCTL_STORAGE_QUERY_PROPERTY, query, descriptor)
        data = descriptor.raw[:min(count, len(descriptor))]
        parsed = {'winerror': error, 'bytes_returned': count}
        if not error and len(data) >= 36:
            _, size, peripheral, modifier, removable, queueing, vendor, model, revision, _serial, bus, _ = (
                struct.unpack_from('<IIBBBBIIIIII', data))
            data = data[:size]
            parsed.update({'bus_type': bus, 'peripheral_type': peripheral, 'modifier': modifier,
                           'removable': bool(removable), 'command_queueing': bool(queueing)})
            for key, offset in (('vendor', vendor), ('model', model), ('revision', revision)):
                if 36 <= offset < len(data):
                    parsed[key] = ascii_field(data[offset:].split(b'\0', 1)[0])
        address = C.create_string_buffer(8)
        count, error = self.ioctl(handle, IOCTL_SCSI_GET_ADDRESS, None, address)
        scsi = {'winerror': error, 'bytes_returned': count}
        if not error and count >= 8:
            scsi.update(zip(('port', 'path', 'target', 'lun'), address.raw[4:8]))
        adapter_data = C.create_string_buffer(128)
        adapter_query = C.create_string_buffer(struct.pack('<III', 1, 0, 0), 12)  # StorageAdapterProperty.
        count, error = self.ioctl(handle, IOCTL_STORAGE_QUERY_PROPERTY, adapter_query, adapter_data)
        adapter = {'winerror': error, 'bytes_returned': count}
        if not error and count >= 20:
            version, size, transfer, pages, alignment = struct.unpack_from('<IIIII', adapter_data)
            if size >= 20:
                adapter.update({'descriptor_version': version, 'descriptor_size': size,
                                'maximum_transfer_bytes': transfer, 'maximum_physical_pages': pages,
                                'alignment_mask': alignment})
        return {'device_descriptor': parsed, 'scsi_address': scsi, 'adapter_descriptor': adapter}

    def read_cdb(self, handle, cdb, length):
        if (cdb, length) not in ALLOWED_CDBS:
            raise ValueError('Command outside the read-only allowlist')
        packet = Packet()
        spt = packet.spt
        spt.length, spt.cdb_length = C.sizeof(ScsiPassThrough), len(cdb)
        spt.direction, spt.transfer, spt.timeout = 1, length, 5
        spt.sense_offset, spt.data_offset = Packet.sense.offset, Packet.data.offset
        spt.sense_length = len(packet.sense)
        spt.cdb[:len(cdb)] = cdb
        started = time.monotonic()
        count, error = self.ioctl(handle, IOCTL_SCSI_PASS_THROUGH, packet, packet)
        duration_ms = round((time.monotonic() - started) * 1000, 1)
        header_returned = not error and count >= C.sizeof(ScsiPassThrough)
        sense_n = read_span(Packet.sense.offset, spt.sense_length, count, len(packet.sense))
        data_n = read_span(Packet.data.offset, spt.transfer, count, length)
        sense = bytes(packet.sense[:sense_n]) if header_returned and spt.status else b''
        data = bytes(packet.data[:data_n]) if header_returned else b''
        return {'cdb_hex': cdb.hex(), 'requested_bytes': length, 'winerror': error,
                'duration_ms': duration_ms,
                'bytes_returned_by_ioctl': count, 'scsi_status': int(spt.status) if header_returned else None,
                'reported_transfer_length': int(spt.transfer) if header_returned else None,
                'captured_data_length': len(data), 'data_hex': data.hex(),
                'sense_hex': sense.hex(), 'sense': sense_fields(sense)}


def inquiry_result(probe):
    if probe['winerror'] or probe['scsi_status'] != 0:
        return None
    return inquiry_identity(bytes.fromhex(probe['data_hex']))


def good_data(probe):
    if probe['winerror'] or probe['scsi_status'] != 0:
        return b''
    return bytes.fromhex(probe['data_hex'])


def probe_summary(probes):
    summary = {}
    first = good_data(probes['inquiry_96'])
    repeat = good_data(probes['inquiry_96_repeat'])
    if first and repeat:
        summary['inquiry_96_repeat_equal'] = first == repeat
    if len(first) == 96:
        # Early initialization snapshot, not a required physical-drive fingerprint.
        # A later native copy writes bytes 43..54 from another buffer.
        reference = (bytes.fromhex('05 80 00 32 5b 00 00 00') + b'ASUS    BW-16D1HT       '
                     + b'1.01W100600' + b' ' * 13 + bytes(40))
        differences = [i for i, (a, b) in enumerate(zip(first, reference)) if a != b]
        summary['jb7_offline_inquiry_comparison'] = {
            'revision_bytes_32_35': ascii_field(first[32:36]),
            'different_offsets_in_known_refresh_field': [i for i in differences if 43 <= i <= 54],
            'different_offsets_elsewhere': [i for i in differences if not 43 <= i <= 54],
            'proves_ram_write_support': False,
        }
    summary['standard_inquiry'] = []
    for requested in INQUIRY_LENGTHS:
        name = f'inquiry_{requested}'
        if requested == 36 and 'inquiry_36_retry' in probes:
            name = 'inquiry_36_retry'
        probe = probes[name]
        data = good_data(probe)
        summary['standard_inquiry'].append({
            'requested_bytes': requested,
            'expected_native_padded_length': min((requested + 1) & ~1, 96),
            'reported_transfer_length': probe.get('reported_transfer_length'),
            'captured_success_bytes': len(data),
            'declared_total_bytes': data[4] + 5 if len(data) >= 5 else None,
            'matches_96_prefix': (data == first[:len(data)]) if data and len(data) <= len(first) else None,
        })
    descriptor = good_data(probes['read_buffer_descriptor_0'])
    if len(descriptor) == 4:
        summary['read_buffer_descriptor_0'] = {
            'offset_boundary_code': descriptor[0],
            'reported_capacity_bytes': int.from_bytes(descriptor[1:], 'big'),
        }
    for name in ('get_configuration_current', 'get_configuration_all'):
        data = good_data(probes[name])
        if len(data) >= 8:
            declared = int.from_bytes(data[:4], 'big') + 4
            summary[name] = {'declared_total_bytes': declared,
                             'complete': len(data) >= declared >= 8,
                             'current_profile': int.from_bytes(data[6:8], 'big')}
    for name in ('mode_sense_capabilities', 'mode_sense_all_current'):
        data = good_data(probes[name])
        if len(data) >= 8:
            declared = int.from_bytes(data[:2], 'big') + 2
            summary[name] = {'declared_total_bytes': declared, 'complete': len(data) >= declared >= 8}
    return summary


def sample_bd(win, handle, probes):
    result = {'format': 'logical_read10', 'lba': 16, 'reads': [],
              'raw_2072_tested': False, 'libredrive_activation_attempted': False}
    cfg = good_data(probes['get_configuration_current'])
    if (len(cfg) < 8 or int.from_bytes(cfg[:4], 'big') < 4
            or int.from_bytes(cfg[6:8], 'big') not in (0x40, 0x41, 0x42, 0x43)):
        return dict(result, outcome='no_confirmed_bd_profile')
    capacity = win.read_cdb(handle, CAPACITY, 8)
    result['read_capacity_10'] = capacity
    data = good_data(capacity)
    if len(data) != 8:
        return dict(result, outcome='capacity_unavailable')
    last, size = struct.unpack('>II', data)
    result.update(last_lba=last, logical_block_bytes=size)
    if last < 16 or size != 2048:
        return dict(result, outcome='unexpected_capacity')
    samples = []
    for _ in range(2):
        probe = win.read_cdb(handle, READ_LBA16, size)
        sector = good_data(probe)
        result['reads'].append({k: v for k, v in probe.items() if k != 'data_hex'})
        if len(sector) != size:
            return dict(result, outcome='incomplete_read')
        result['reads'][-1]['sha256'] = hashlib.sha256(sector).hexdigest()
        samples.append(sector)
    return dict(result, outcome='repeat_equal' if samples[0] == samples[1] else 'repeat_mismatch')


def collect(win, log, boot_id_only=False):
    for letter in win.optical_letters():
        drive = {'drive_letter': letter, 'probes': {}}
        log['drives'].append(drive)
        print(f'Checking drive {letter}:', flush=True)
        try:
            handle = win.open(letter)
        except OSError as exc:
            drive['open_error'] = {'winerror': getattr(exc, 'winerror', None), 'message': str(exc)}
            continue
        try:
            drive['transport'] = win.storage_metadata(handle)
            first = win.read_cdb(handle, INITIAL_INQUIRY, 36)
            drive['probes']['inquiry_36'] = first
            identity = inquiry_result(first)
            if first.get('sense') and first['sense']['key'] == 6:
                first = win.read_cdb(handle, INITIAL_INQUIRY, 36)
                drive['probes']['inquiry_36_retry'] = first
                identity = inquiry_result(first)
            drive['identity'] = identity
            drive['matches_jb7'] = is_jb7(identity)
            if drive['matches_jb7']:
                if boot_id_only:
                    log['buffer_contents_read_attempted'] = True
                    probe = win.read_cdb(handle, SDF_BOOT_ID, 32)
                    boot_id = good_data(probe)
                    probe['matches_stock_boot_id'] = boot_id == STOCK_BOOT_ID if len(boot_id) == 32 else None
                    drive['probes']['sdf_boot_id'] = probe
                    log['buffer_contents_read_performed'] |= bool(boot_id)
                    continue
                for name, cdb, length in PROBES:
                    drive['probes'][name] = win.read_cdb(handle, cdb, length)
                drive['summary'] = probe_summary(drive['probes'])
                drive['bd_sample'] = sample_bd(win, handle, drive['probes'])
        except OSError as exc:
            drive['probe_error'] = {'winerror': getattr(exc, 'winerror', None), 'message': str(exc)}
        finally:
            win.close(handle)


def evaluate_ram_trial(drives):
    """Log the decision; read-only observations never authorize RAM activation."""
    targets = [drive for drive in drives if drive.get('matches_jb7')]
    reasons = []
    if len(targets) != 1:
        reasons.append('expected_exactly_one_jb7')
    elif targets:
        probes = targets[0]['probes']
        baseline = [good_data(probes[name]) if name in probes else b''
                    for name in ('inquiry_96', 'inquiry_96_repeat')]
        if any(len(response) != 96 for response in baseline):
            reasons.append('missing_full_baseline_inquiry')
        elif baseline[0] != baseline[1]:
            reasons.append('baseline_inquiry_not_stable')
        elif any(not is_jb7(inquiry_identity(response)) for response in baseline):
            reasons.append('baseline_identity_mismatch')
    reasons.append('jb7_volatile_activation_path_not_verified_offline')
    return {
        'decision': 'stop_and_return_json',
        'reason_codes': reasons,
        'matching_drive_letters': [drive['drive_letter'] for drive in targets],
        'activation_attempted': False,
        'optical_read_test_attempted': any(d.get('bd_sample', {}).get('reads') for d in targets),
        'flash_fallback_available': False,
    }


def local_dump(directory):
    for path in (directory / DUMP_NAME, directory / 'firmware' / DUMP_NAME):
        if not path.is_file():
            continue
        try:
            with path.open('rb') as source:
                data = source.read(0x200001)
            if len(data) != 0x200000:
                return {'filename': path.name, 'error': 'Expected exactly 2 MiB'}
            digest = hashlib.sha256(data).hexdigest()
            return {'filename': path.name, 'size': len(data), 'sha256': digest,
                    'matches_reviewed_stock': digest == STOCK_HASH}
        except OSError as exc:
            return {'filename': path.name, 'error': str(exc)}
    return None


def sdf_call(exe, args):
    try:
        proc = subprocess.run([str(exe), *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=120, check=False)
        return {'args': args, 'exit_code': proc.returncode,
                'output': proc.stdout[:65536].decode(errors='replace'),
                'output_truncated': len(proc.stdout) > 65536}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'args': args, 'error': str(exc)}


def backup_preflight(log, directory):
    report = log['backup_preflight'] = {
        'outcome': 'collecting', 'flash_compatibility': 'not_verified',
        'write_test_performed': False, 'external_tool_may_send_data_out': False,
        'calls': [], 'acquisitions': []}
    paths = [Path(os.environ[key]) / 'MakeMKV' / 'sdftool.exe'
             for key in ('ProgramFiles(x86)', 'ProgramFiles') if os.environ.get(key)]
    exe = next((path for path in paths if path.is_file()), None)
    targets = [d for d in log['drives'] if d.get('matches_jb7')]
    report['tool_path'] = str(exe) if exe else None
    if len(targets) != 1 or exe is None:
        report['outcome'] = 'target_not_unique' if len(targets) != 1 else 'sdftool_not_found'
        return
    report['tool_sha256'] = hashlib.sha256(exe.read_bytes()).hexdigest()
    device = targets[0]['drive_letter'] + ':'

    def call(*args):
        entry = sdf_call(exe, ['-d', device, *args])
        report['calls'].append(entry)
        return entry

    report['external_tool_may_send_data_out'] = True
    info, help_result = call('--info'), call('help')
    if (info.get('exit_code') != 0 or help_result.get('exit_code') != 0
            or 'drive tool sdf present' not in info['output'].lower()
            or 'dump' not in help_result['output'].lower()):
        report['outcome'] = 'full_dump_profile_not_confirmed'
        return
    root = Path(tempfile.mkdtemp(prefix='jb7-backup-', dir=directory))
    report['backup_directory'] = str(root)
    report['embedded_file_encoding'] = 'base64(zlib(file_bytes))'
    images = report['files_by_sha256'] = {}
    for number in (1, 2):
        dest = root / str(number)
        dest.mkdir()
        entry = call('dump', 'full', '-o', str(dest))
        files = []
        report['acquisitions'].append(files)
        for path in sorted(dest.rglob('*')):
            if path.is_file():
                record = {'name': str(path.relative_to(dest)), 'size': path.stat().st_size}
                files.append(record)
                # Preserve unknown formats locally; include bounded artifacts for offline review.
                if 0 < record['size'] <= 4 * 1024 * 1024 and len(images) < 8:
                    data = path.read_bytes()
                    digest = hashlib.sha256(data).hexdigest()
                    record['sha256'] = digest
                    if digest not in images:
                        images[digest] = base64.b64encode(zlib.compress(data)).decode('ascii')
        if entry.get('exit_code') != 0 or not files:
            report['outcome'] = 'full_dump_failed'
            return
    a, b = report['acquisitions']
    if len(a) == len(b) == 1 and a[0].get('sha256') and a[0]['sha256'] == b[0].get('sha256'):
        report['outcome'] = ('two_reads_match_reviewed_stock' if a[0]['sha256'] == STOCK_HASH
                             else 'two_matching_files_require_offline_review')
    else:
        report['outcome'] = 'acquisitions_require_offline_review'


def main():
    parser = argparse.ArgumentParser(description='Collect Windows diagnostics for ASUS JB7 1.01.')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--boot-id-only', action='store_true',
                      help='Identify the JB7 and issue only the SDF boot-identification read')
    mode.add_argument('--sdf-backup', action='store_true',
                      help='Also invoke MakeMKV to attempt two backups; may send data-out')
    args = parser.parse_args()
    timestamp = dt.datetime.now(dt.timezone.utc)
    directory = Path(__file__).resolve().parent
    filename = 'jb7-diagnostics-' + timestamp.strftime('%Y%m%d-%H%M%S-%f') + '.json'
    path = directory / filename
    try:
        handle = path.open('x', encoding='utf-8')
    except OSError:
        path = Path.cwd() / filename
        try:
            handle = path.open('x', encoding='utf-8')
        except OSError as exc:
            print(f'Could not create the JSON log: {exc}', file=sys.stderr)
            return 2
    log = {'schema_version': 6, 'utc_started': timestamp.isoformat(), 'system': platform.system(),
           'system_version': platform.version(), 'machine': platform.machine(),
           'python_version': platform.python_version(), 'python_pointer_bits': C.sizeof(C.c_void_p) * 8,
           'drives': [], 'diagnostic_data_out_sent': False,
           'buffer_contents_read_attempted': False, 'buffer_contents_read_performed': False}
    print(f'Log: {path}', flush=True)
    exit_code = 0
    with handle:
        try:
            if not args.boot_id_only:
                log['optional_local_dump'] = local_dump(directory)
            if sys.platform != 'win32':
                log['error'] = 'Device collection requires Windows.'
                exit_code = 2
            else:
                collect(Windows(), log, boot_id_only=args.boot_id_only)
                if args.sdf_backup:
                    print('Checking backup tool support. Please keep the drive connected.', flush=True)
                    backup_preflight(log, path.parent)
                    print('Backup result:', log['backup_preflight']['outcome'], flush=True)
                matches = [d for d in log['drives'] if d.get('matches_jb7')]
                if not matches:
                    log['result_note'] = 'No drive reported the expected model and revision.'
                    exit_code = 1
                elif args.boot_id_only:
                    if not any(len(good_data(d['probes']['sdf_boot_id'])) == 32
                               for d in matches if 'sdf_boot_id' in d['probes']):
                        log['result_note'] = 'The SDF boot-identification read did not return 32 bytes.'
                        exit_code = 1
                elif not any(inquiry_result(d['probes']['inquiry_96']) is not None
                             for d in matches if 'inquiry_96' in d['probes']):
                    log['result_note'] = 'Target identified, but no usable 96-byte INQUIRY probe.'
                    exit_code = 1
        except Exception:
            log['error'] = traceback.format_exc()
            exit_code = 2
        finally:
            log['ram_trial'] = evaluate_ram_trial(log['drives'])
            log['utc_finished'] = dt.datetime.now(dt.timezone.utc).isoformat()
            json.dump(log, handle, indent=2, ensure_ascii=True)
            handle.write('\n')
    if exit_code:
        print('Diagnostics incomplete. Please send back the JSON log anyway.', flush=True)
    else:
        print('Diagnostics complete. No RAM test was run. Please send back the JSON log.', flush=True)
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
