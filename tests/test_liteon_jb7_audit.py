"""Portable JB7 audit tests; real-dump tests skip when specimens are absent."""

import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/liteon/reverse_engineering'))
import audit_jb7 as jb7


def image():
    return bytearray(b'\xff' * jb7.SIZE)


class AuditTests(unittest.TestCase):
    def test_search_retains_overlaps_and_filters_alignment(self):
        self.assertEqual(jb7.offsets(b'aaaaa', b'aa'), [0, 1, 2, 3])
        self.assertEqual(jb7.offsets(b'aaaaa', b'aa', alignment=2), [0, 2])
        with self.assertRaises(ValueError):
            jb7.offsets(b'abc', b'')

    def test_inquiry_offsets_and_length(self):
        row = jb7.INQUIRY_PREFIX + b'ASUS    BW-16D1HT       1.01' + bytes(60)
        self.assertEqual(jb7.inquiry_candidates(b'xxx' + row), [{
            'template_offset': 3, 'vendor_offset': 11, 'model': 'BW-16D1HT',
            'revision': '1.01', 'declared_total_bytes': 96, 'byte_74': 0,
            'template_hex': row.hex(),
        }])

    def test_inquiry_rejects_truncation_and_nonmatching_fields(self):
        row = jb7.INQUIRY_PREFIX + b'ASUS    BW-16D1HT       1.01' + bytes(60)
        for bad in (row[:-1], row.replace(b'ASUS', b'ASUx'),
                    row.replace(b'BW-16D1HT', b'XX-16D1HT'), row.replace(b'1.01', b'BOOT')):
            with self.subTest(bad=bad[:36]):
                self.assertEqual(jb7.inquiry_candidates(bad), [])

    def test_inquiry_reports_more_than_one_candidate(self):
        row = jb7.INQUIRY_PREFIX + b'ASUS    BW-16D1HT       1.01' + bytes(60)
        self.assertEqual([r['template_offset'] for r in jb7.inquiry_candidates(row * 2)], [0, 96])

    def test_table_requires_full_descriptor_sequence_and_in_image_thumb_pointer(self):
        data = image()
        start = 0x11000
        for i, descriptor in enumerate(jb7.HLDS_DESCRIPTORS):
            struct.pack_into('<II', data, start + i * 8, descriptor, 0)
        struct.pack_into('<II', data, start + 0x100, 0x400, start)
        for ptr in (0x10100, 0xfffd, jb7.SIZE + 1):
            struct.pack_into('<I', data, start + 12, ptr)
            self.assertEqual(jb7.hlds_inquiry_tables(data), [])
        struct.pack_into('<I', data, start + 12, 0x10101)
        row, = jb7.hlds_inquiry_tables(data)
        self.assertEqual(row['inquiry_handler_offset'], 0x10100)
        self.assertEqual(row['table_link_offsets'], [0x11100])
        data[start + 16] ^= 1
        self.assertEqual(jb7.hlds_inquiry_tables(data), [])

    def test_header_includes_erased_flag_with_present_range(self):
        data = image()
        struct.pack_into('<III16s', data, 0x10400, 0xffffffff, 0x11000, 0x1100f, b'z' * 16)
        self.assertEqual(jb7.integrity_records(data), [{
            'offset': 0x10400, 'flag': 0xffffffff, 'start': 0x11000,
            'end_inclusive': 0x1100f, 'range_in_image': True, 'tag_erased': False,
        }])

    def test_header_flags_reversed_and_out_of_bounds_ranges(self):
        data = image()
        struct.pack_into('<III', data, 0x10400, 1, 0x110, 0x100)
        struct.pack_into('<III', data, 0x1041c, 1, 0x100, jb7.SIZE)
        struct.pack_into('<III', data, 0x10438, 1, 0x100, jb7.SIZE - 1)
        self.assertEqual([r['range_in_image'] for r in jb7.integrity_records(data)],
                         [False, False, True])

    def test_sums_use_little_endian_wrap_and_ignore_main_gap(self):
        data = bytearray(jb7.SIZE)
        struct.pack_into('<II', data, 0x10000, 0xffffffff, 3)
        struct.pack_into('<I', data, 0x1cfdf8, 17)
        struct.pack_into('<I', data, 0x1cfff8, 2)
        struct.pack_into('<I', data, 0x1d0000, 0x80000201)
        struct.pack_into('<I', data, 0x1dfff8, 0x80000201)
        self.assertEqual([p['calculated'] for p in jb7.plds_sum_probe(data)], [2, 0x80000201])
        self.assertTrue(all(p['match'] for p in jb7.plds_sum_probe(data)))
        data[0x10000] ^= 1
        self.assertEqual([p['match'] for p in jb7.plds_sum_probe(data)], [False, True])

    def test_compare_does_not_count_padding_as_informative(self):
        left, right = image(), image()
        left[:4], right[:4] = b'\0abc', b'\0axc'
        comparison = jb7.compare(left, right, {}, False)
        overall = comparison['regions'][0]
        self.assertEqual(overall['equal_bytes'], jb7.SIZE - 1)
        self.assertEqual(overall['equal_non_padding_bytes'], 2)
        self.assertFalse(overall['identical'])
        self.assertEqual(comparison['identical_nonempty_header_records'], [])

    def test_unpinned_reference_does_not_use_reviewed_offsets(self):
        data = bytes(image())
        comparison = jb7.compare(data, data, {'known_site': 0x100}, False)
        self.assertFalse(comparison['reference_signatures_checked'])
        self.assertEqual(comparison['reference_signatures'], {})

    def test_reset_field_requires_vector_signature(self):
        data = image()
        struct.pack_into('<I', data, 0x10020, 0x196cac)
        self.assertIsNone(jb7.describe(data, '')['reset_vector_literal'])
        data[0x10000:0x10020] = jb7.VECTOR_PREFIX
        self.assertEqual(jb7.describe(data, '')['reset_vector_literal'], 0x196cac)

    def test_read_dump_rejects_size_and_uniform_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'firmware.bin'
            for data in (b'', bytes(jb7.SIZE - 1), bytes(jb7.SIZE + 1), bytes(jb7.SIZE),
                         b'\xff' * jb7.SIZE):
                with self.subTest(size=len(data)):
                    path.write_bytes(data)
                    with self.assertRaises(ValueError):
                        jb7.read_dump(path)
            with self.assertRaisesRegex(ValueError, 'regular firmware file'):
                jb7.read_dump(Path(directory))

    def test_cli_supports_spaces_preserves_inputs_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory(prefix='JB7 audit ') as directory:
            folder = Path(directory)
            source = folder / 'input file.bin'
            payload = b'\x01' + bytes(jb7.SIZE - 1)
            source.write_bytes(payload)
            output = folder / 'audit result.json'
            args = [arg for role in jb7.STOCK for arg in ('--' + role, str(source))]
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(jb7.main(args), 0)
            self.assertEqual(jb7.main(args + ['--output', str(output)]), 0)
            saved = output.read_bytes()
            self.assertEqual(json.loads(saved), json.loads(stdout.getvalue()))
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                jb7.main(args + ['--output', str(output)])
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(output.read_bytes(), saved)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                jb7.main(args + ['--output', str(source)])
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(source.read_bytes(), payload)


class StockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = {role: ROOT / 'firmware' / name for role, (name, _) in jb7.STOCK.items()}
        if not all(path.exists() for path in paths.values()):
            raise unittest.SkipTest('Local research specimens are not distributed')
        cls.images = {role: jb7.read_dump(path) for role, path in paths.items()}
        cls.report = jb7.audit(cls.images)

    def test_stock_hashes_and_reset_vectors(self):
        for role, reset in (('jb7', 0x196cac), ('plds', 0x1bb8e0), ('jb8', 0x140940)):
            with self.subTest(role=role):
                row = self.report['images'][role]
                self.assertTrue(row['stock_hash_match'])
                self.assertTrue(row['arm_vectors_at_0x10000'])
                self.assertEqual(row['reset_vector_literal'], reset)

    def test_boot_markers_disambiguate_jb7_and_jb8(self):
        jb7_markers = self.report['images']['jb7']['markers']
        jb8_markers = self.report['images']['jb8']['markers']
        self.assertIn(0x3000, jb7_markers['MT1939 Boot Code'])
        self.assertIn(0x3000, jb8_markers['MT1959 Boot JB8'])
        self.assertTrue(jb7_markers['HLDS-JB7'])
        self.assertTrue(jb8_markers['HLDS-JB8'])
        self.assertTrue(jb8_markers['MTEKMT1939'])

    def test_unique_inquiry_templates_at_distinct_offsets(self):
        for role, offset, rev in (('jb7', 0x1a694c, '1.01'), ('plds', 0x1c6f38, '1.03'),
                                  ('jb8', 0x15263c, '3.02')):
            with self.subTest(role=role):
                row, = self.report['images'][role]['inquiry_template_candidates']
                self.assertEqual(row['template_offset'], offset)
                self.assertEqual(row['revision'], rev)
                self.assertEqual(row['declared_total_bytes'], 96)

    def test_plds_sums_are_not_jb7_sums(self):
        probes = {role: row['plds_word_sum_probe'] for role, row in self.report['images'].items()}
        self.assertTrue(all(row['match'] for row in probes['plds']))
        self.assertTrue(all(not row['match'] and row['stored'] == 0xffffffff
                            for row in probes['jb7']))

    def test_shared_jb8_region_but_not_plds_region(self):
        for role, identical in (('jb8', True), ('plds', False)):
            with self.subTest(role=role):
                comparison = self.report['jb7_vs'][role]
                row, = [r for r in comparison['regions'] if r['start'] == 0x11000]
                self.assertIs(row['identical'], identical)
                self.assertEqual(row['end_exclusive'], 0x17000)
                self.assertEqual(comparison['identical_nonempty_header_records'],
                                 [0x10400] if identical else [])

    def test_exact_anchors_are_not_assumed_to_be_at_stock_offsets(self):
        for comparison in self.report['jb7_vs'].values():
            row = comparison['reference_signatures']['MSFtoLBA']
            self.assertEqual(row['exact_jb7_hits']['24'], [0xdcd18])
            self.assertNotEqual(row['reference_offset'], 0xdcd18)
        plds = self.report['jb7_vs']['plds']['reference_signatures']
        self.assertEqual(plds['SetErrorMode']['exact_jb7_hits']['12'], [0x4934c])
        self.assertEqual(plds['inquiry_guard']['exact_jb7_hits']['8'], [])

    def test_hlds_inquiry_table_resolves_to_two_distinct_handlers(self):
        images = self.report['images']
        self.assertEqual(images['plds']['hlds_inquiry_tables'], [])
        for role, table, handler in (('jb7', 0x1a6de8, 0x9fc1a), ('jb8', 0x152ad8, 0x9993a)):
            with self.subTest(role=role):
                row, = images[role]['hlds_inquiry_tables']
                self.assertEqual(row['table_offset'], table)
                self.assertEqual(row['inquiry_handler_offset'], handler)
                self.assertEqual(len(row['table_link_offsets']), 3)

    def test_prior_emulation_is_labeled_and_bound_to_stock_hash(self):
        evidence = self.report['prior_inquiry_emulation']
        self.assertFalse(evidence['executed_by_this_script'])
        self.assertEqual(set(evidence['stock_results']), {'jb7', 'jb8'})
        self.assertEqual(evidence['jb7_initializer']['template_offset'], 0x1a694c)
        for role, result in evidence['stock_results'].items():
            self.assertEqual(result['stock_sha256'], jb7.STOCK[role][1])
            self.assertEqual((result['passed'], result['total']), (120, 120))
        mutated = bytearray(self.images['jb7'])
        mutated[-1] ^= 1
        report = jb7.audit(dict(self.images, jb7=bytes(mutated)))
        self.assertFalse(report['images']['jb7']['stock_hash_match'])
        self.assertEqual(set(report['prior_inquiry_emulation']['stock_results']), {'jb8'})
        self.assertIsNone(report['prior_inquiry_emulation']['jb7_initializer'])


if __name__ == '__main__':
    unittest.main()
