#!/usr/bin/env python3
"""Diagnostica JB7 per Windows: solo lettura, niente pacchetti pip.

1. Collega il lettore e, se possibile, togli il disco.
2. Apri PowerShell come amministratore nella cartella di questo file.
3. Esegui: py -3 .\\jb7_diagnostica.py
4. Invia il file jb7-diagnostica-*.json indicato a schermo, anche in caso di errore.
"""

import ctypes as C
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import sys
import time
import traceback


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


def collect(win, log):
    for letter in win.optical_letters():
        drive = {'drive_letter': letter, 'probes': {}}
        log['drives'].append(drive)
        print(f'Controllo unita {letter}:', flush=True)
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
                for name, cdb, length in PROBES:
                    drive['probes'][name] = win.read_cdb(handle, cdb, length)
                drive['summary'] = probe_summary(drive['probes'])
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
        'optical_read_test_attempted': False,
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


def main():
    timestamp = dt.datetime.now(dt.timezone.utc)
    directory = Path(__file__).resolve().parent
    filename = 'jb7-diagnostica-' + timestamp.strftime('%Y%m%d-%H%M%S-%f') + '.json'
    path = directory / filename
    try:
        handle = path.open('x', encoding='utf-8')
    except OSError:
        path = Path.cwd() / filename
        try:
            handle = path.open('x', encoding='utf-8')
        except OSError as exc:
            print(f'Impossibile creare il log: {exc}', file=sys.stderr)
            return 2
    log = {'schema_version': 3, 'utc_started': timestamp.isoformat(), 'system': platform.system(),
           'system_version': platform.version(), 'machine': platform.machine(),
           'python_version': platform.python_version(), 'python_pointer_bits': C.sizeof(C.c_void_p) * 8,
           'drives': [], 'flash_read_performed': False, 'device_write_performed': False,
           'buffer_contents_read_performed': False}
    print(f'Log: {path}', flush=True)
    exit_code = 0
    with handle:
        try:
            log['optional_local_dump'] = local_dump(directory)
            if sys.platform != 'win32':
                log['error'] = 'Device collection requires Windows.'
                exit_code = 2
            else:
                collect(Windows(), log)
                matches = [d for d in log['drives'] if d.get('matches_jb7')]
                if not matches:
                    log['result_note'] = 'No drive reported the expected model and revision.'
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
        print('Rilevazione incompleta. Invia comunque il log JSON.', flush=True)
    else:
        print('Diagnostica terminata. Prova RAM non eseguita: invia il log JSON.', flush=True)
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
