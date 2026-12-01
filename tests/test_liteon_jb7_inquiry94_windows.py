"""Exercise the Windows ABI and flash wizard without opening a device."""

import ctypes
import io
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/liteon'))
import liteon_paths  # noqa: F401  Puts every tool category on sys.path.
import jb7_inquiry94_windows as jb7


class Jb7WizardTests(unittest.TestCase):
    def setUp(self):
        self.stock = bytes(jb7.IMAGE_SIZE)
        self.candidate = bytes([94]) * jb7.IMAGE_SIZE
        self.inquiry = (bytes.fromhex('058000325b000000') + jb7.IDENTITY
                        + b'TEST12345678' + bytes(41))
        self.win = Mock()
        self.win.open.return_value = nullcontext('device')
        self.win.letters.side_effect = [['E'], ['F']]
        self.win.adapter_alignment.return_value = 4096
        self.writes = []

        def command(_handle, cdb, length=0, *, payload=None, **kwargs):
            if cdb == jb7.INQUIRY:
                return self.inquiry
            if cdb == jb7.TEST_UNIT_READY:
                raise jb7.ScsiStatus(cdb, 2, bytes.fromhex('72023a00'))
            if cdb[0] == 0x3c and length == len(jb7.BOOT_ID):
                return jb7.BOOT_ID
            self.assertEqual(cdb[0], 0x3b)
            self.writes.append((cdb, payload, kwargs))
            return b''

        self.win.command.side_effect = command
        self.addCleanup(patch.stopall)
        patch.object(jb7, 'STOCK_SHA', jb7.sha(self.stock)).start()
        patch.object(jb7, 'power_cycle').start()

    def test_full_trial_then_reenumeration_and_full_byte_verification(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                patch('builtins.input', return_value='FLASH JB7 E:'), \
                patch.object(jb7, 'dump', side_effect=[self.stock] * 3 + [self.candidate] * 2):
            trial = Path(tmp) / 'trial'
            self.assertEqual(jb7.wizard(self.win, trial, self.candidate), 0)
            self.assertTrue((trial / 'transport-accepted').is_file())
            self.assertIn('"full_match": true', (trial / 'events.jsonl').read_text())
            self.assertEqual(len(list(trial.glob('cold-*.bin'))), 2)
            self.assertEqual(jb7.power_cycle.call_count, 2)
        self.assertEqual(b''.join(payload for _, payload, _ in self.writes), self.candidate)
        for offset, (cdb, payload, options) in enumerate(self.writes):
            self.assertEqual(cdb, jb7.firmware_cdb(0x3b, offset * jb7.WRITE_BLOCK, jb7.WRITE_BLOCK))
            self.assertEqual(len(payload), jb7.WRITE_BLOCK)
            self.assertEqual(options['timeout'], 600 if offset == 63 else 30)

    def test_failure_never_retries_or_prompts_for_post_write_power_cycle(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                patch('builtins.input', return_value='FLASH JB7 E:'), \
                patch.object(jb7, 'dump', side_effect=[self.stock] * 3):
            trial = Path(tmp) / 'trial'
            command = self.win.command.side_effect

            def fail_last(*args, **kwargs):
                response = command(*args, **kwargs)
                if len(self.writes) == 64:
                    raise OSError('USB timed out')
                return response

            self.win.command.side_effect = fail_last
            with self.assertRaisesRegex(OSError, 'timed out'):
                jb7.wizard(self.win, trial, self.candidate)
            self.assertTrue((trial / 'write-intent.json').is_file())
            self.assertFalse((trial / 'transport-accepted').exists())
            self.assertEqual(jb7.power_cycle.call_count, 1)
            with self.assertRaisesRegex(RuntimeError, 'will not repeat'):
                jb7.wizard(self.win, trial, self.candidate)
            self.assertEqual(len(self.writes), 64)

    def test_mismatched_backup_blocks_all_writes(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                patch.object(jb7, 'dump', side_effect=[self.stock, self.candidate]):
            trial = Path(tmp) / 'trial'
            with self.assertRaisesRegex(RuntimeError, 'two stock backups differ'):
                jb7.wizard(self.win, trial, self.candidate)
            self.assertFalse((trial / 'write-intent.json').exists())
            self.assertEqual(self.writes, [])

    def test_confirmation_and_prewrite_recheck_leave_distinct_log_entries(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                patch('builtins.input', side_effect=['', 'FLASH JB7 E:']), \
                patch.object(jb7, 'dump', side_effect=[self.stock] * 4 + [self.candidate]):
            self.win.letters.side_effect = [['E'], ['E']]
            canceled = Path(tmp) / 'canceled'
            self.assertEqual(jb7.wizard(self.win, canceled, self.candidate), 1)
            log = (canceled / 'events.jsonl').read_text()
            self.assertIn('"event": "awaiting_confirmation"', log)
            self.assertIn('"event": "write_canceled"', log)
            self.assertNotIn('"event": "confirmation_accepted"', log)
            changed = Path(tmp) / 'changed'
            with self.assertRaisesRegex(RuntimeError, 'firmware changed'):
                jb7.wizard(self.win, changed, self.candidate)
            log = (changed / 'events.jsonl').read_text()
            self.assertIn('"event": "confirmation_accepted"', log)
            self.assertIn('"matches_backup": false', log)
            self.assertFalse((changed / 'write-intent.json').exists())
            self.assertEqual(self.writes, [])

    def test_reviewed_drive_variant_keeps_its_reserved_bytes(self):
        stock = bytearray(self.stock)
        stock[jb7.PRESERVED_START] = 0xaf
        candidate = bytearray(self.stock)
        for start, end in jb7.INQUIRY_PATCH_RANGES:
            candidate[start:end] = b'\x5e' * (end - start)
        expected = bytearray(candidate)
        expected[jb7.PRESERVED_START] = 0xaf
        with patch.multiple(jb7, LIVE_STOCK_SHA=jb7.sha(stock), LIVE_PATCH_SHA=jb7.sha(expected)):
            self.assertEqual(jb7.target_image(bytes(stock), bytes(candidate)), expected)
            stock[jb7.PRESERVED_START] = 0xbf
            with self.assertRaisesRegex(RuntimeError, 'No write was started'):
                jb7.target_image(bytes(stock), bytes(candidate))

class WindowsPacketTests(unittest.TestCase):
    def test_write_uses_direct_data_out_with_aligned_buffer(self):
        win = jb7.Windows.__new__(jb7.Windows)
        payload = b'\xb7' * jb7.WRITE_BLOCK

        def inspect(_handle, ioctl, source, dest):
            self.assertIs(source, dest)
            self.assertEqual(ioctl, jb7.SPT_DIRECT)
            header = source.spt
            self.assertEqual(header.direction, 0)
            self.assertEqual(header.transfer, jb7.WRITE_BLOCK)
            self.assertEqual(header.data_ref % 4096, 0)
            self.assertEqual(ctypes.string_at(header.data_ref, len(payload)), payload)
            return ctypes.sizeof(jb7.Packet)

        win.ioctl = inspect
        cdb = jb7.firmware_cdb(0x3b, 0, jb7.WRITE_BLOCK)
        self.assertEqual(win.command('handle', cdb, payload=payload), b'')

    def test_data_in_cannot_use_bytes_past_ioctl_return_boundary(self):
        win = jb7.Windows.__new__(jb7.Windows)
        win.ioctl = lambda *_: jb7.ReadPacket.data.offset + 31
        with self.assertRaisesRegex(RuntimeError, 'truncated DATA IN'):
            jb7.read_block(win, 'handle', jb7.BOOT_OFFSET, 32)
