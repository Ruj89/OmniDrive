"""Test Windows diagnostics with mocked IOCTLs; does not access devices."""

import contextlib
import ctypes
import io
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/liteon/device'))
import jb7_diagnostics as diag


RESPONSE = bytes.fromhex('05 80 00 32 5b 00 00 00') + b'ASUS    BW-16D1HT       1.01'


class DiagnosticsTests(unittest.TestCase):
    def test_backup_requires_profile_and_preserves_both_acquisitions(self):
        import tempfile
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            exe = root / 'MakeMKV' / 'sdftool.exe'
            exe.parent.mkdir()
            exe.touch()
            log = {'drives': [{'matches_jb7': True, 'drive_letter': 'D'}]}
            payload = b'test archive'

            def simulate(_, args):
                self.assertEqual(args[:2], ['-d', 'D:'])
                if args[2] == 'dump':
                    self.assertEqual(args[2:5], ['dump', 'full', '-o'])
                    (Path(args[5]) / 'backup').write_bytes(payload)
                return {'exit_code': 0, 'output': {'--info': 'Drive Tool SDF present',
                        'help': 'dump full', 'dump': 'done'}[args[2]]}

            with patch.dict(diag.os.environ, {'ProgramFiles(x86)': temp}), \
                    patch.object(diag, 'sdf_call', side_effect=simulate):
                diag.backup_preflight(log, root)
            report = log['backup_preflight']
            self.assertEqual(report['outcome'], 'two_matching_files_require_offline_review')
            self.assertEqual(report['flash_compatibility'], 'not_verified')
            self.assertEqual(len(report['acquisitions']), 2)
            blob, = report['files_by_sha256'].values()
            self.assertEqual(diag.zlib.decompress(diag.base64.b64decode(blob)), payload)
            with patch.dict(diag.os.environ, {'ProgramFiles(x86)': temp}), \
                    patch.object(diag, 'sdf_call', return_value={
                        'exit_code': 0, 'output': 'Drive Tool SDF not present'}) as calls:
                diag.backup_preflight(log, root)
                self.assertEqual(calls.call_count, 2)
                self.assertEqual(log['backup_preflight']['acquisitions'], [])

    def test_structure_layout_matches_native_windows_abi(self):
        wide = ctypes.sizeof(ctypes.c_void_p) == 8
        self.assertEqual(ctypes.sizeof(diag.ScsiPassThrough), 56 if wide else 44)
        self.assertEqual(diag.ScsiPassThrough.data_offset.offset, 24 if wide else 20)
        self.assertEqual(diag.ScsiPassThrough.cdb.offset, 36 if wide else 28)
        self.assertEqual(diag.Packet.data.offset, 120 if wide else 108)

    def test_command_is_data_in_and_short_returns_are_not_zero_padded(self):
        win = diag.Windows.__new__(diag.Windows)

        def ioctl(handle, code, source, dest):
            self.assertEqual(code, diag.IOCTL_SCSI_PASS_THROUGH)
            self.assertIs(source, dest)
            self.assertEqual(source.spt.direction, 1)
            self.assertEqual(source.spt.transfer, 36)
            self.assertEqual(bytes(source.spt.cdb[:6]), diag.INITIAL_INQUIRY)
            dest.data[:36] = RESPONSE
            return diag.Packet.data.offset + 12, 0

        win.ioctl = ioctl
        probe = win.read_cdb(1, diag.INITIAL_INQUIRY, 36)
        self.assertEqual(probe['captured_data_length'], 12)
        self.assertIsNone(diag.inquiry_result(probe))
        with self.assertRaises(ValueError):
            win.read_cdb(1, b'\x3b' + bytes(9), 256)

    def test_transport_failure_does_not_report_scsi_success(self):
        win = diag.Windows.__new__(diag.Windows)
        win.ioctl = lambda *args: (0, 5)
        probe = win.read_cdb(1, diag.INITIAL_INQUIRY, 36)
        self.assertEqual(probe['winerror'], 5)
        self.assertIsNone(probe['scsi_status'])
        self.assertEqual(probe['data_hex'], '')

    def test_fixed_and_descriptor_sense(self):
        expected = {'key': 5, 'asc': 0x24, 'ascq': 0}
        self.assertEqual(diag.sense_fields(bytes.fromhex('72 05 24 00')), expected)
        fixed = bytes.fromhex('70 00 05 00 00 00 00 06 00 00 00 00 24 00')
        self.assertEqual(diag.sense_fields(fixed), expected)
        self.assertIsNone(diag.sense_fields(fixed[:-1]))

    def test_read_buffer_allowlist_has_only_descriptor_and_exact_boot_probe(self):
        self.assertEqual({cdb[0] for cdb, _ in diag.ALLOWED_CDBS}, {0x12, 0x25, 0x28, 0x3c, 0x46, 0x5a})
        self.assertEqual({(cdb, n) for cdb, n in diag.ALLOWED_CDBS if cdb[0] == 0x3c},
                         {(bytes.fromhex('3c030000000000000400'), 4),
                          (bytes.fromhex('3c060000300000002000'), 32)})
        for _, cdb, length in diag.PROBES:
            alloc = cdb[4] if cdb[0] == 0x12 else int.from_bytes(cdb[7:9], 'big')
            self.assertEqual(alloc, length)

    def test_boot_only_mode_stops_after_the_single_targeted_read(self):
        from unittest.mock import Mock, call

        win = Mock()
        win.optical_letters.return_value = ['D']
        win.read_cdb.side_effect = [
            {'winerror': 0, 'scsi_status': 0, 'data_hex': RESPONSE.hex()},
            {'winerror': 0, 'scsi_status': 0, 'data_hex': bytes(32).hex()},
        ]
        log = {'drives': [], 'buffer_contents_read_performed': False}
        with contextlib.redirect_stdout(io.StringIO()):
            diag.collect(win, log, boot_id_only=True)
        self.assertEqual(win.read_cdb.call_args_list, [
            call(win.open.return_value, diag.INITIAL_INQUIRY, 36),
            call(win.open.return_value, diag.SDF_BOOT_ID, 32),
        ])
        self.assertTrue(log['buffer_contents_read_attempted'])
        self.assertTrue(log['buffer_contents_read_performed'])

    def test_bd_sample_reports_only_verified_logical_reads(self):
        from unittest.mock import Mock

        def ok(data):
            return {'winerror': 0, 'scsi_status': 0, 'data_hex': data.hex()}

        cfg = {'get_configuration_current': ok(bytes.fromhex('0000000400000040'))}
        for second, outcome in [(bytes(2048), 'repeat_equal'), (bytes(10), 'incomplete_read'),
                                (b'A' * 2048, 'repeat_mismatch')]:
            win = Mock()
            win.read_cdb.side_effect = [ok(bytes.fromhex('0000100000000800')),
                                        ok(bytes(2048)), ok(second)]
            sample = diag.sample_bd(win, 1, cfg)
            self.assertEqual(sample['outcome'], outcome)
            self.assertFalse(sample['raw_2072_tested'])
            self.assertNotIn('data_hex', sample['reads'][0])
        win = Mock()
        sample = diag.sample_bd(win, 1, {'get_configuration_current': ok(bytes(8))})
        self.assertEqual(sample['outcome'], 'no_confirmed_bd_profile')
        win.read_cdb.assert_not_called()

    def test_probe_summary_keeps_native_length_distinct_from_transport(self):
        def good(data):
            return {'winerror': 0, 'scsi_status': 0, 'data_hex': data.hex(),
                    'reported_transfer_length': len(data)}

        def rejected():
            return {'winerror': 0, 'scsi_status': 2, 'data_hex': 'ffffffff'}

        response = RESPONSE + bytes(60)
        probes = {f'inquiry_{n}': good(response[:n]) for n in diag.INQUIRY_LENGTHS}
        probes.update({
            'inquiry_96_repeat': good(response),
            'read_buffer_descriptor_0': good(bytes.fromhex('04 02 00 00')),
            'get_configuration_current': good(bytes.fromhex('00 00 00 04 00 00 00 40')),
            'get_configuration_all': good(bytes.fromhex('00 00 00 08 00 00 00 40')),
            'mode_sense_capabilities': rejected(),
            'mode_sense_all_current': rejected(),
        })
        report = diag.probe_summary(probes)
        self.assertTrue(report['inquiry_96_repeat_equal'])
        comparison = report['jb7_offline_inquiry_comparison']
        self.assertEqual(comparison['revision_bytes_32_35'], '1.01')
        self.assertEqual(comparison['different_offsets_in_known_refresh_field'], list(range(43, 55)))
        self.assertEqual(comparison['different_offsets_elsewhere'], [*range(36, 43), 55])
        rows = {row['requested_bytes']: row for row in report['standard_inquiry']}
        self.assertEqual(rows[95]['expected_native_padded_length'], 96)
        self.assertEqual(rows[95]['reported_transfer_length'], 95)
        self.assertTrue(rows[95]['matches_96_prefix'])
        self.assertIsNone(rows[4]['declared_total_bytes'])
        self.assertEqual(report['read_buffer_descriptor_0']['reported_capacity_bytes'], 131072)
        self.assertTrue(report['get_configuration_current']['complete'])
        self.assertFalse(report['get_configuration_all']['complete'])
        self.assertNotIn('mode_sense_capabilities', report)

    def test_perfect_diagnostics_cannot_authorize_unverified_ram_activation(self):
        response = {'winerror': 0, 'scsi_status': 0, 'data_hex': (RESPONSE + bytes(60)).hex()}
        drive = {'drive_letter': 'D', 'matches_jb7': True, 'probes': {
            'inquiry_96': response, 'inquiry_96_repeat': response,
            'read_buffer_descriptor_0': {'winerror': 0, 'scsi_status': 0, 'data_hex': '04020000'},
        }}
        decision = diag.evaluate_ram_trial([drive])
        self.assertEqual(decision['decision'], 'stop_and_return_json')
        self.assertEqual(decision['reason_codes'], ['jb7_volatile_activation_path_not_verified_offline'])
        self.assertFalse(decision['activation_attempted'])
        self.assertFalse(decision['flash_fallback_available'])

        changed = dict(response, data_hex=response['data_hex'][:-2] + '01')
        drive['probes']['inquiry_96_repeat'] = changed
        self.assertIn('baseline_inquiry_not_stable', diag.evaluate_ram_trial([drive])['reason_codes'])
        del drive['probes']['inquiry_96_repeat']
        self.assertIn('missing_full_baseline_inquiry', diag.evaluate_ram_trial([drive])['reason_codes'])
        for drives in ([], [drive, dict(drive, drive_letter='E')]):
            self.assertIn('expected_exactly_one_jb7', diag.evaluate_ram_trial(drives)['reason_codes'])

    def test_collect_retries_unit_attention_and_only_probes_exact_target(self):
        class MockWindows:
            calls = []
            closed = []

            def optical_letters(self):
                return ['D', 'E', 'F']

            def open(self, letter):
                if letter == 'F':
                    raise PermissionError('Access denied')
                return letter

            def close(self, handle):
                self.closed.append(handle)

            def storage_metadata(self, _):
                return {}

            def read_cdb(self, drive, cdb, length):
                self.calls.append((drive, cdb, length))
                if self.calls == [('D', diag.INITIAL_INQUIRY, 36)]:
                    return {'winerror': 0, 'scsi_status': 2, 'data_hex': '', 'sense': {'key': 6}}
                data = RESPONSE if drive == 'D' else RESPONSE[:-4] + b'3.02'
                return {'winerror': 0, 'scsi_status': 0, 'data_hex': data.hex()}

        win = MockWindows()
        log = {'drives': []}
        with contextlib.redirect_stdout(io.StringIO()):
            diag.collect(win, log)
        target, other, denied = log['drives']
        self.assertTrue(target['matches_jb7'])
        self.assertIn('inquiry_36_retry', target['probes'])
        self.assertEqual(len(target['probes']), 2 + len(diag.PROBES))
        self.assertFalse(other['matches_jb7'])
        self.assertEqual(list(other['probes']), ['inquiry_36'])
        self.assertIn('open_error', denied)
        self.assertEqual(win.closed, ['D', 'E'])


if __name__ == '__main__':
    unittest.main()
