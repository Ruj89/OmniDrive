#!/usr/bin/env python3
"""Guided JB7 INQUIRY-94 trial for Windows; Python standard library only."""

import argparse
from contextlib import contextmanager
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time


ROOT = Path(__file__).resolve().parent
IMAGE_NAME = 'ASUS_BW-16D1HT_1.01_INQUIRY94.experimental.bin'
STOCK_SHA = '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'
PATCH_SHA = 'c3f7966a5ffdd87cc29d5499596fbec9b27f03f0c211e2fa7a006a4b88d9e221'
LIVE_STOCK_SHA = '839487cf6318e7817aaca27eea28fcf0424b3b7cba2a90a7572be8d0a0ce7761'
LIVE_PATCH_SHA = '526c4760bb44fdfb5f63f559e29e4907d4b217be3322a90a8db0fea937a97db4'
PRESERVED_START, PRESERVED_END = 0x1e0000, 0x1ec000
INQUIRY_PATCH_RANGES = ((0x10428, 0x10438), (0x10460, 0x10470),
                        (0x9fc50, 0x9fc51), (0x9fc54, 0x9fc55))
IMAGE_SIZE = 0x200000
READ_BLOCK = 0x1000
WRITE_BLOCK = 0x8000
BOOT_OFFSET = 0x3000
BOOT_ID = bytes.fromhex('4d543139333920426f6f7420436f6465000000ea7e1500ea28008fe2000c90e8')
IDENTITY = b'ASUS    BW-16D1HT       1.01W100600'
INQUIRY = bytes.fromhex('120000006000')
TEST_UNIT_READY = bytes(6)
SPT_BUFFERED = 0x4d004
SPT_DIRECT = 0x4d014
STORAGE_QUERY = 0x2d1400


def sha(data):
    return hashlib.sha256(data).hexdigest()


def firmware_cdb(opcode, offset, length):
    return bytes((opcode, 6, 0)) + offset.to_bytes(3, 'big') + length.to_bytes(3, 'big') + b'\0'


def checked_image(path, expected):
    with path.open('rb') as source:
        data = source.read(IMAGE_SIZE + 1)
    if len(data) != IMAGE_SIZE or sha(data) != expected:
        raise ValueError(f'Unexpected file size or SHA-256: {path}')
    return data


def target_image(stock, candidate):
    stock_hash = sha(stock)
    if stock_hash == STOCK_SHA:
        return candidate
    if stock_hash != LIVE_STOCK_SHA:
        raise RuntimeError('The full dump does not match a reviewed stock image. No write was started.')
    target = candidate[:PRESERVED_START] + stock[PRESERVED_START:PRESERVED_END] + candidate[PRESERVED_END:]
    if sha(target) != LIVE_PATCH_SHA:
        raise RuntimeError('The firmware image assembled for this drive has an unexpected SHA-256.')
    cursor = 0
    for start, end in (*INQUIRY_PATCH_RANGES, (IMAGE_SIZE, IMAGE_SIZE)):
        if stock[cursor:start] != target[cursor:start]:
            raise RuntimeError('The firmware image would change bytes outside the INQUIRY patch and tags.')
        cursor = end
    return target


def save(path, data):
    with path.open('xb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def append_event(trial, event, **fields):
    with (trial / 'events.jsonl').open('a', encoding='utf-8') as output:
        output.write(json.dumps(dict(event=event, **fields)) + '\n')
        output.flush()
        os.fsync(output.fileno())


class PassThrough(C.Structure):
    # DataOffset and DataBuffer have the same layout in the two Windows IOCTLs.
    _fields_ = [
        ('length', C.c_uint16), ('status', C.c_uint8), ('path', C.c_uint8),
        ('target', C.c_uint8), ('lun', C.c_uint8), ('cdb_length', C.c_uint8),
        ('sense_length', C.c_uint8), ('direction', C.c_uint8),
        ('transfer', C.c_uint32), ('timeout', C.c_uint32),
        ('data_ref', C.c_size_t), ('sense_offset', C.c_uint32), ('cdb', C.c_uint8 * 16),
    ]


class Packet(C.Structure):
    _fields_ = [('spt', PassThrough), ('sense', C.c_uint8 * 64)]


class ReadPacket(C.Structure):
    _fields_ = [('header', Packet), ('data', C.c_uint8 * READ_BLOCK)]


class ScsiStatus(RuntimeError):
    def __init__(self, cdb, status, sense):
        self.status, self.sense = status, sense
        super().__init__(f'CDB {cdb.hex()}: SCSI status {status:02x}, sense {sense.hex()}')

    def matches(self, key, asc):
        if self.status != 2 or not self.sense:
            return False
        code = self.sense[0] & 0x7f
        if code in (0x70, 0x71) and len(self.sense) >= 14:
            return (self.sense[2] & 15, self.sense[12]) == (key, asc)
        return (code in (0x72, 0x73) and len(self.sense) >= 4
                and (self.sense[1] & 15, self.sense[2]) == (key, asc))


class Windows:
    def __init__(self):
        from ctypes import wintypes as W

        self.kernel = C.WinDLL('kernel32', use_last_error=True)
        self.dword = W.DWORD
        void = C.c_void_p
        signatures = {
            'GetLogicalDrives': (W.DWORD, []),
            'GetDriveTypeW': (W.UINT, [W.LPCWSTR]),
            'CreateFileW': (W.HANDLE, [W.LPCWSTR, W.DWORD, W.DWORD, void,
                                       W.DWORD, W.DWORD, W.HANDLE]),
            'CloseHandle': (W.BOOL, [W.HANDLE]),
            'DeviceIoControl': (W.BOOL, [W.HANDLE, W.DWORD, void, W.DWORD,
                                         void, W.DWORD, C.POINTER(W.DWORD), void]),
        }
        for name, (result, parameters) in signatures.items():
            fn = getattr(self.kernel, name)
            fn.restype, fn.argtypes = result, parameters

    def letters(self):
        mask = self.kernel.GetLogicalDrives()
        if not mask:
            raise C.WinError(C.get_last_error())
        return [letter for bit, letter in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZ')
                if mask & (1 << bit) and self.kernel.GetDriveTypeW(letter + ':\\') == 5]

    @contextmanager
    def open(self, letter):
        handle = self.kernel.CreateFileW(r'\\.\%s:' % letter, 0xc0000000, 3, None, 3, 0, None)
        if handle == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            yield handle
        finally:
            self.kernel.CloseHandle(handle)

    def ioctl(self, handle, code, source, dest):
        returned = self.dword()
        if not self.kernel.DeviceIoControl(handle, code, C.byref(source), C.sizeof(source),
                                           C.byref(dest), C.sizeof(dest), C.byref(returned), None):
            raise C.WinError(C.get_last_error())
        return returned.value

    def adapter_alignment(self, handle):
        query = C.create_string_buffer(struct.pack('<III', 1, 0, 0), 12)
        descriptor = C.create_string_buffer(128)
        count = self.ioctl(handle, STORAGE_QUERY, query, descriptor)
        if count < 20:
            raise ValueError('Incomplete USB adapter descriptor.')
        _, size, transfer, pages, mask = struct.unpack_from('<IIIII', descriptor)
        if size < 20 or transfer < WRITE_BLOCK or pages < WRITE_BLOCK // 4096:
            raise ValueError('The USB bridge does not report support for 32 KiB transfers.')
        if mask > 4095 or mask & (mask + 1):
            raise ValueError(f'Unsupported USB bridge alignment mask: {mask:#x}.')
        return 4096

    def command(self, handle, cdb, length=0, *, payload=None, alignment=4096, timeout=15):
        direct = payload is not None
        if not direct and not 0 <= length <= READ_BLOCK:
            raise ValueError('Unsupported DATA IN length.')
        packet = Packet() if direct else ReadPacket()
        header = packet if direct else packet.header
        spt = header.spt
        spt.length, spt.cdb_length = C.sizeof(PassThrough), len(cdb)
        spt.sense_length, spt.sense_offset = len(header.sense), Packet.sense.offset
        spt.cdb[:len(cdb)] = cdb
        spt.timeout = timeout
        if direct:
            length = len(payload)
            buffer = C.create_string_buffer(length + alignment - 1)
            address = (C.addressof(buffer) + alignment - 1) & -alignment
            C.memmove(address, payload, length)
            spt.data_ref, spt.direction = address, 0  # DATA OUT
        else:
            spt.data_ref, spt.direction = (ReadPacket.data.offset, 1) if length else (0, 2)
        spt.transfer = length
        count = self.ioctl(handle, SPT_DIRECT if direct else SPT_BUFFERED, packet, packet)
        if count < C.sizeof(PassThrough):
            raise RuntimeError('IOCTL response is missing the SCSI header.')
        if spt.status:
            sense_length = min(len(header.sense), spt.sense_length, max(0, count - Packet.sense.offset))
            raise ScsiStatus(cdb, spt.status, bytes(header.sense[:sense_length]))
        if spt.transfer > length:
            raise RuntimeError(f'CDB {cdb.hex()}: invalid transfer length returned.')
        if direct:
            if spt.transfer != length:
                raise RuntimeError(f'CDB {cdb.hex()}: incomplete DATA OUT transfer.')
            return b''
        if length and spt.transfer > max(0, count - ReadPacket.data.offset):
            raise RuntimeError(f'CDB {cdb.hex()}: truncated DATA IN buffer.')
        return bytes(packet.data[:spt.transfer])


def inquiry(win, handle):
    try:
        return win.command(handle, INQUIRY, 96)
    except ScsiStatus as error:
        if not (error.matches(6, 0x28) or error.matches(6, 0x29)):
            raise
        return win.command(handle, INQUIRY, 96)


def matches_jb7(response):
    return len(response) >= 43 and response[0] & 31 == 5 and response[8:43] == IDENTITY


def unit_key(response):
    serial = response[43:55].rstrip(b' \0')
    if len(response) < 55 or not serial.strip(b' \0\xff'):
        raise ValueError('INQUIRY did not return a usable drive identifier for post-restart verification.')
    return serial.hex()


def locate(win):
    targets, inaccessible = [], []
    for letter in win.letters():
        try:
            with win.open(letter) as handle:
                response = inquiry(win, handle)
        except (OSError, ScsiStatus) as error:
            inaccessible.append(f'{letter}: {error}')
            continue
        if matches_jb7(response):
            targets.append(letter)
    if inaccessible:
        raise RuntimeError('Could not rule out other optical drives: ' + '; '.join(inaccessible))
    if len(targets) != 1:
        raise RuntimeError(f'Exactly one ASUS JB7 1.01 drive must be detected. Found: {len(targets)}.')
    return targets[0]


def identify(win, handle, expected=None):
    first = inquiry(win, handle)
    if not matches_jb7(first) or first != inquiry(win, handle):
        raise RuntimeError('JB7 identity missing or repeated INQUIRY responses differ.')
    key = unit_key(first)
    if expected is not None and key != expected:
        raise RuntimeError('The drive identifier does not match the one recorded for this trial.')
    return key, first


def require_empty(win, handle):
    try:
        win.command(handle, TEST_UNIT_READY)
    except ScsiStatus as error:
        if error.matches(2, 0x3a):
            return
        raise
    raise RuntimeError('Remove the disc. The drive must report MEDIUM NOT PRESENT.')


def read_block(win, handle, offset, length):
    data = win.command(handle, firmware_cdb(0x3c, offset, length), length)
    if len(data) != length:
        raise RuntimeError(f'Incomplete dump at {offset:#08x}: received {len(data)}/{length} bytes.')
    return data


def dump(win, handle):
    return b''.join(read_block(win, handle, offset, READ_BLOCK)
                    for offset in range(0, IMAGE_SIZE, READ_BLOCK))


def power_cycle():
    print('\nCompletely power off the USB drive.')
    print('If it uses an external power supply, switch off the enclosure or unplug its power supply.')
    print('If it is powered only by USB, unplug the USB cable from the drive.')
    print('Wait 10 seconds, then restore power and reconnect USB.')
    input('Press Enter when the drive reappears in Windows. ')


def verify_cold(win, trial, expected_unit, candidate):
    letter = locate(win)
    print(f'{letter}: reading two full firmware dumps after the power cycle.')
    stamp = time.time_ns()
    with win.open(letter) as handle:
        _, response = identify(win, handle, expected_unit)
        require_empty(win, handle)
        first = dump(win, handle)
        save(trial / f'cold-{stamp}-1.bin', first)
        second = dump(win, handle)
        save(trial / f'cold-{stamp}-2.bin', second)
    matches = first == second == candidate
    append_event(trial, 'cold_readback', letter=letter, first_sha256=sha(first),
                 second_sha256=sha(second), full_match=matches, inquiry_bytes=len(response),
                 inquiry_declared_bytes=response[4] + 5)
    if not matches:
        raise RuntimeError('Readback does not match the candidate. Keep the files and do not flash again.')
    print('Verification passed: both dumps match all 2 MiB of the candidate.')
    print(f'INQUIRY: the transport returned {len(response)} bytes. The advertised length field is unchanged.')


def wizard(win, trial, candidate):
    if trial.exists():
        raise RuntimeError(f'{trial} already exists. The script will not repeat the trial automatically.')
    print('Experimental firmware trial for the ASUS BW-16D1HT 1.01 JB7 only.')
    print('Remove the disc and close MakeMKV and any other applications using the drive.')
    print('Power-cycle the drive before starting the preflight checks.')
    power_cycle()
    letter = locate(win)
    with win.open(letter) as handle:
        unit, baseline = identify(win, handle)
        require_empty(win, handle)
        if read_block(win, handle, BOOT_OFFSET, len(BOOT_ID)) != BOOT_ID:
            raise RuntimeError('The READ BUFFER signature does not match the stock JB7 firmware.')
        alignment = win.adapter_alignment(handle)
        trial.mkdir()
        stock = None
        for index in (1, 2):
            print(f'{letter}: reading stock firmware backup {index}/2...')
            original = dump(win, handle)
            save(trial / f'stock-{index}.bin', original)
            append_event(trial, 'stock_read', index=index, sha256=sha(original))
            if index == 1:
                expected = target_image(original, candidate)
                stock = original
            elif original != stock:
                raise RuntimeError('The two stock backups differ. No write was started.')

        print(f'Two verified backups are saved in {trial}.')
        print(f'Expected firmware after the update: {sha(expected)}')
        print('This firmware is experimental. A failed write can leave the drive unusable.')
        print('The last block starts programming. Do not disconnect anything during the write.')
        confirmation = f'FLASH JB7 {letter}:'
        append_event(trial, 'awaiting_confirmation', letter=letter, target_sha256=sha(expected))
        if input(f'Type {confirmation} to proceed, or press Enter to cancel: ') != confirmation:
            append_event(trial, 'write_canceled', reason='confirmation_not_matched')
            print('Write canceled.')
            return 1

        append_event(trial, 'confirmation_accepted')
        print('Rechecking the drive and reading its firmware once more before writing...', flush=True)
        require_empty(win, handle)
        if identify(win, handle, unit)[1] != baseline:
            raise RuntimeError('The drive INQUIRY response changed after the backup.')
        fresh = dump(win, handle)
        append_event(trial, 'prewrite_stock_read', sha256=sha(fresh), matches_backup=fresh == stock)
        if fresh != stock:
            raise RuntimeError('The firmware changed after the backup.')
        intent = {'unit': unit, 'letter': letter, 'image_sha256': PATCH_SHA,
                  'stock_sha256': sha(stock), 'target_sha256': sha(expected)}
        save(trial / 'write-intent.json', (json.dumps(intent) + '\n').encode('utf-8'))
        for offset in range(0, IMAGE_SIZE, WRITE_BLOCK):
            final = offset + WRITE_BLOCK == IMAGE_SIZE
            if final:
                print('Sending the last block and waiting for programming to finish. Do not power off.', flush=True)
            append_event(trial, 'write_requested', offset=offset, final=final)
            win.command(handle, firmware_cdb(0x3b, offset, WRITE_BLOCK),
                        payload=expected[offset:offset + WRITE_BLOCK],
                        alignment=alignment, timeout=600 if final else 30)
            append_event(trial, 'write_accepted', offset=offset, final=final)
            if not final and (offset + WRITE_BLOCK) % 0x40000 == 0:
                print(f'Transferred {offset + WRITE_BLOCK} / {IMAGE_SIZE} bytes.', flush=True)
        save(trial / 'transport-accepted', b'Last WRITE BUFFER returned GOOD with full transfer.\n')

    print('The transport accepted the last block. Wait for the activity light to stop blinking.')
    print('A full readback after a power cycle is required to verify the update.')
    power_cycle()
    verify_cold(win, trial, unit, expected)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--inspect', action='store_true', help='Check the firmware file without opening a drive.')
    mode.add_argument('--verify-only', action='store_true',
                      help='Verify a previously accepted write after power cycling, without writing again.')
    parser.add_argument('--image', type=Path, default=ROOT / IMAGE_NAME,
                        help='Path to the candidate image. Its SHA-256 must match the expected value.')
    args = parser.parse_args(argv)
    trial = ROOT / 'jb7-trial'
    log_failure = False
    try:
        candidate = checked_image(args.image, PATCH_SHA)
        print(f'INQUIRY-94 candidate verified: {PATCH_SHA}')
        if args.inspect:
            return 0
        if sys.platform != 'win32':
            raise RuntimeError('Windows is required to access the drive.')
        if not C.windll.shell32.IsUserAnAdmin():
            raise RuntimeError('Open PowerShell as administrator.')
        win = Windows()
        if args.verify_only:
            if not (trial / 'transport-accepted').is_file():
                raise RuntimeError('The last block was not confirmed. Post-restart verification was not started.')
            intent = json.loads((trial / 'write-intent.json').read_text(encoding='utf-8'))
            if intent['image_sha256'] != PATCH_SHA:
                raise ValueError('The firmware recorded for the trial does not match the candidate.')
            stock_hash = intent.get('stock_sha256', STOCK_SHA)
            if stock_hash not in (STOCK_SHA, LIVE_STOCK_SHA):
                raise ValueError('The trial does not identify a reviewed stock image.')
            stock = checked_image(trial / 'stock-1.bin', stock_hash)
            if checked_image(trial / 'stock-2.bin', stock_hash) != stock:
                raise ValueError('The two stock backups differ.')
            expected = target_image(stock, candidate)
            if sha(expected) != intent.get('target_sha256', PATCH_SHA):
                raise ValueError('The recorded target SHA-256 does not match the reconstructed image.')
            log_failure = True
            power_cycle()
            verify_cold(win, trial, intent['unit'], expected)
            return 0
        log_failure = not trial.exists()
        return wizard(win, trial, candidate)
    except (OSError, ValueError, RuntimeError, KeyError, EOFError, KeyboardInterrupt) as error:
        message = str(error) or type(error).__name__
        print(f'\nStopped: {message}', file=sys.stderr)
        if log_failure and trial.is_dir():
            try:
                append_event(trial, 'stopped', error_type=type(error).__name__, error=message)
            except OSError as log_error:
                print(f'Could not save the error to the trial log: {log_error}', file=sys.stderr)
        if (trial / 'write-intent.json').exists() and not (trial / 'transport-accepted').exists():
            print('Write outcome unknown. Do not power off, disconnect, or retry.',
                  file=sys.stderr)
        if trial.exists():
            print(f'Keep the {trial} folder.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
