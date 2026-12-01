"""Trace stock HLDS integrity selectors; the tag engine is not modeled."""

import ast
import hashlib
import importlib.util
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/liteon/patch_build'))
import build_jb7_inquiry94 as jb7_builder

CASES = {
    'jb7': ('ASUS_BW-16D1HT_1.01.bin',
            '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c',
            0x1966de, 0x1965e4, (0x17f86, 0xf6078)),
    'jb8': ('ASUS_BW-16D1HT_3.02.bin',
            '784e017fbacd2250fc37ee442869db82ccc8d637d78126b570ba33c0256d1715',
            0x14038e, 0x140294, (0x17ff6, 0xca948)),
}
HEADER = {'jb7': (0x10400, 0x1045f, 0x10460), 'jb8': (0x10400, 0x105af, 0x105b0)}
PAYLOAD = {
    'jb7': ((0x11000, 0x15fff, 0x1040c), (0x17000, 0xfffff, 0x10428),
            (0x100000, 0x1cffff, 0x10444), HEADER['jb7']),
    'jb8': ((0x11000, 0x15fff, 0x1040c), (0x17000, 0x1b801f, 0x10428),
            (0x105c0, 0x105cf, 0x10444)),
}
OPENSSL = shutil.which('openssl')


class Jb7OfflinePublicationTests(unittest.TestCase):
    def test_comparison_requires_distinct_matching_regular_files(self):
        stock = stock_image('jb7')
        with tempfile.TemporaryDirectory() as directory:
            first, second = (Path(directory) / name for name in ('first.bin', 'second.bin'))
            first.write_bytes(stock)
            second.write_bytes(stock)
            self.assertEqual(jb7_builder.read_source(first, second), stock)
            with self.assertRaisesRegex(ValueError, 'separate'):
                jb7_builder.read_source(first, first)
            second.write_bytes(stock[:-1] + bytes([stock[-1] ^ 1]))
            with self.assertRaisesRegex(ValueError, 'differ'):
                jb7_builder.read_source(first, second)
            second.write_bytes(stock[:-1])
            with self.assertRaisesRegex(ValueError, '2 MiB'):
                jb7_builder.read_source(first, second)

    def test_publication_is_repeatable_and_preserves_conflicting_file(self):
        data = bytes(0x200000)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'trial.bin'
            jb7_builder.publish_verified(data, output)
            jb7_builder.publish_verified(data, output)
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                jb7_builder.publish_verified(b'\xff' * len(data), output)
            self.assertEqual(output.read_bytes(), data)
            self.assertEqual(list(Path(directory).iterdir()), [output])


def stock_image(role):
    name, expected, *_rest = CASES[role]
    path = ROOT / 'firmware' / name
    if not path.is_file():
        raise unittest.SkipTest('Local HLDS stock dumps are not distributed')
    image = path.read_bytes()
    if hashlib.sha256(image).hexdigest() != expected:
        raise ValueError(f'{role}: dump does not match reviewed stock image')
    return image


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
class HldsIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = {role: stock_image(role) for role in CASES}

    def trace(self, role, selector, fail_call=None, staged_base=None):
        from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ
        from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                       UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP)

        _, _, entry, verifier, other_stubs = CASES[role]
        if staged_base is not None:
            self.assertEqual(role, 'jb7')
            entry = 0x1967b0
        stack, stop = 0x02000ff0, 0x02001000
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0, len(self.images[role]))
        uc.mem_write(0, self.images[role])
        uc.mem_protect(0, len(self.images[role]), UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_map(0x02000000, 0x2000)
        if staged_base is not None:
            uc.mem_map(staged_base, len(self.images[role]))
            uc.mem_write(staged_base, self.images[role])
            uc.mem_protect(staged_base, len(self.images[role]), UC_PROT_READ)
            uc.mem_write(0x02000df0, struct.pack('<I', staged_base))
        visited = []

        def intercept(machine, address, _size, _user_data):
            if address == verifier:
                visited.append(tuple(machine.reg_read(r) for r in (
                    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)))
                machine.reg_write(UC_ARM_REG_R0, int(len(visited) != fail_call))
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

        for address in (verifier, *other_stubs):
            uc.hook_add(UC_HOOK_CODE, intercept, begin=address, end=address)
        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        uc.reg_write(UC_ARM_REG_R0, selector)
        uc.emu_start(entry | 1, stop, count=2000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), stop)
        return uc.reg_read(UC_ARM_REG_R0), tuple(visited)

    def test_stock_record_selection(self):
        for role, selector, expected in (
            ('jb7', 0, (HEADER['jb7'],)),
            ('jb7', 1, (HEADER['jb7'], *PAYLOAD['jb7'])),
            ('jb7', 2, (HEADER['jb7'],)),
            ('jb7', 3, (HEADER['jb7'], *PAYLOAD['jb7'])),
            ('jb8', 0, (HEADER['jb8'],)),
            ('jb8', 1, (HEADER['jb8'], *PAYLOAD['jb8'])),
            ('jb8', 2, ()),
            ('jb8', 3, (HEADER['jb8'], *PAYLOAD['jb8'])),
        ):
            with self.subTest(role=role, selector=selector):
                self.assertEqual(self.trace(role, selector), (1, expected))

    def test_native_selector_stops_on_reported_verifier_failure(self):
        for role in CASES:
            expected = (HEADER[role], *PAYLOAD[role])
            for failed in range(1, len(expected) + 1):
                with self.subTest(role=role, failed_call=failed):
                    self.assertEqual(self.trace(role, 1, fail_call=failed),
                                     (0, expected[:failed]))
        self.assertEqual(self.trace('jb7', 2, fail_call=1), (0, (HEADER['jb7'],)))

    def test_staged_jb7_selector_rebases_payloads_and_checks_header_last(self):
        for base in (0x01000000, 0x03000000):
            expected = tuple(tuple(base + offset for offset in row) for row in PAYLOAD['jb7'])
            self.assertEqual(self.trace('jb7', 1, staged_base=base), (1, expected))
            for failed in range(1, len(expected) + 1):
                with self.subTest(base=hex(base), failed_call=failed):
                    self.assertEqual(self.trace('jb7', 1, fail_call=failed, staged_base=base),
                                     (0, expected[:failed]))

    def test_update_gate_rejects_failed_checks_before_next_stage(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

        for boot_required, boot_ok, payload_ok, accepted, calls in (
            (0, 0, 0, False, (0x1967b0,)),
            (0, 0, 1, True, (0x1967b0,)),
            (1, 0, 1, False, (0x19678c,)),
            (1, 1, 0, False, (0x19678c, 0x1967b0)),
            (1, 1, 1, True, (0x19678c, 0x1967b0)),
        ):
            with self.subTest(boot_required=boot_required, boot_ok=boot_ok, payload_ok=payload_ok):
                uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
                image = self.images['jb7']
                uc.mem_map(0, len(image))
                uc.mem_write(0, image)
                uc.mem_map(0x04000000, 0x3000)
                uc.mem_map(0x02000000, 0x1000)
                uc.mem_write(0x04002058, struct.pack('<I', boot_required))
                visited = []
                stops = []

                def intercept(machine, address, _size, _user_data):
                    if address in (0xa369c, 0xa2eac):
                        stops.append(address)
                        machine.emu_stop()
                        return
                    if address != 0xf6078:
                        visited.append(address)
                        if address == 0x1967b0:
                            self.assertEqual(machine.reg_read(UC_ARM_REG_R0), 1)
                        machine.reg_write(UC_ARM_REG_R0, boot_ok if address == 0x19678c else payload_ok)
                    machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

                for address in (*calls, 0xf6078, 0xa369c, 0xa2eac):
                    uc.hook_add(UC_HOOK_CODE, intercept, begin=address, end=address)
                uc.emu_start(0xa3661, 0, count=200)
                self.assertEqual(tuple(visited), calls)
                self.assertEqual(stops, [0xa369c if accepted else 0xa2eac])
                self.assertEqual(uc.mem_read(0x02000df8, 3),
                                 bytes(3) if accepted else b'\x02\x26\x05')

    def test_write_buffer_dispatch_is_not_interchangeable_between_hlds_models(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_SP

        layouts = {
            'jb7': (0xa2e48, 0x02000ee0,
                    (0xa3052, 0xa2e6e, 0xa2eb0, 0xa3052, 0xa2ebc, 0xa3050, 0xa304e, 0xa3052)),
            'jb8': (0x9ccb6, 0x02000cfc,
                    (0x9ce2c, 0x9ccde, 0x9cd20, 0x9ce2c, 0x9cd2c, 0x9ce5e, 0x9cec0,
                     0x9ce2c, 0x9cebe, 0x9ce2c)),
        }
        for role, (handler, cdb_addr, targets) in layouts.items():
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            image = self.images[role]
            uc.mem_map(0, len(image))
            uc.mem_write(0, image)
            uc.mem_map(0x02000000, 0x3000)
            reached = []

            def stop_at_dispatch_target(machine, address, _size, _user_data):
                reached.append(address)
                machine.emu_stop()

            for target in set(targets):
                uc.hook_add(UC_HOOK_CODE, stop_at_dispatch_target, begin=target, end=target)
            for mode in range(32):
                with self.subTest(role=role, mode=mode):
                    reached.clear()
                    uc.mem_write(cdb_addr, bytes((0x3b, mode)) + bytes(10))
                    uc.reg_write(UC_ARM_REG_SP, 0x02002ff0)
                    uc.emu_start(handler | 1, 0, count=100)
                    self.assertEqual(reached, [targets[min(mode, len(targets) - 1)]])


@unittest.skipUnless(OPENSSL, 'Read-only CMAC comparison requires OpenSSL 3')
class HldsStockCmacTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        version = subprocess.check_output([OPENSSL, 'version'], text=True)
        if not version.startswith('OpenSSL 3.'):
            raise unittest.SkipTest('Read-only CMAC comparison requires OpenSSL 3')
        cls.images = {role: stock_image(role) for role in CASES}
        # Read the project's existing reference without importing a script that writes files.
        tree = ast.parse((ROOT / 'scripts/update_cmac.py').read_text(encoding='utf-8'))
        key_assignment = next(node for node in tree.body if isinstance(node, ast.Assign)
                              and any(isinstance(t, ast.Name) and t.id == 'MT1959_CMAC_KEY'
                                      for t in node.targets))
        cls.key_hex = ast.literal_eval(key_assignment.value.args[0])

    def calculated_tag(self, data, record):
        flag, start, end = struct.unpack_from('<III', data, record)
        self.assertEqual(flag, 1)
        self.assertLess(start, end)
        self.assertLess(end, len(data))
        self.assertEqual(start % 16, 0)
        self.assertEqual((end + 1) % 16, 0)
        message = b''.join(data[i:i + 16][::-1] for i in range(start, end + 1, 16))
        result = subprocess.run(
            [OPENSSL, 'mac', '-macopt', 'cipher:AES-128-CBC',
             '-macopt', 'hexkey:' + self.key_hex, 'CMAC'],
            input=message, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return bytes.fromhex(result.stdout.decode('ascii'))[::-1]

    def matches_stored_tag(self, data, record):
        return self.calculated_tag(data, record) == data[record + 12:record + 28]

    def test_all_stock_records_match_the_existing_aes_cmac_reference(self):
        for role, records in (
            ('jb7', (0x10400, 0x1041c, 0x10438, 0x10454)),
            ('jb8', (0x10400, 0x1041c, 0x10438, 0x105a4)),
        ):
            for record in records:
                with self.subTest(role=role, record=hex(record)):
                    self.assertTrue(self.matches_stored_tag(self.images[role], record))

    def test_stock_checks_detect_template_and_header_changes_in_memory(self):
        jb7 = bytearray(self.images['jb7'])
        jb7[0x1a694c + 74] ^= 1
        self.assertFalse(self.matches_stored_tag(jb7, 0x10438))
        self.assertTrue(self.matches_stored_tag(jb7, 0x10454))
        jb7[0x10444] ^= 1  # This record's saved payload tag lies in the header range.
        self.assertFalse(self.matches_stored_tag(jb7, 0x10454))

    def test_inquiry94_in_memory_requires_payload_tag_then_header_tag(self):
        stock = self.images['jb7']
        candidate = bytearray(stock)
        self.assertEqual(stock[0x9fc50:0x9fc56], b'\x60\x29\x01\xd9\x60\x21')
        candidate[0x9fc50] = 94
        candidate[0x9fc54] = 94
        self.assertFalse(self.matches_stored_tag(candidate, 0x1041c))
        self.assertTrue(self.matches_stored_tag(candidate, 0x10454))
        candidate[0x10428:0x10438] = self.calculated_tag(candidate, 0x1041c)
        self.assertFalse(self.matches_stored_tag(candidate, 0x10454))
        candidate[0x10460:0x10470] = self.calculated_tag(candidate, 0x10454)
        for record in (0x10400, 0x1041c, 0x10438, 0x10454):
            with self.subTest(record=hex(record)):
                self.assertTrue(self.matches_stored_tag(candidate, record))
        allowed = {0x9fc50, 0x9fc54, *range(0x10428, 0x10438), *range(0x10460, 0x10470)}
        changed = {i for i, (a, b) in enumerate(zip(stock, candidate)) if a != b}
        self.assertLessEqual(changed, allowed)
        built = jb7_builder.build(stock, lambda data: jb7_builder.aes_cmac(self.key_hex, data))
        self.assertEqual(built, bytes(candidate))
        self.assertEqual(hashlib.sha256(built).hexdigest(),
                         'c3f7966a5ffdd87cc29d5499596fbec9b27f03f0c211e2fa7a006a4b88d9e221')

    def test_builder_rejects_unknown_input_before_calling_cmac(self):
        wrong = bytearray(self.images['jb7'])
        wrong[0] ^= 1
        with self.assertRaisesRegex(ValueError, 'exact reviewed'):
            jb7_builder.build(wrong, lambda _: self.fail('Unknown dump reached CMAC code'))


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
class Jb7UpdateModelTests(unittest.TestCase):
    def setUp(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
        from unicorn import arm_const

        self.arm = arm_const
        self.stock = stock_image('jb7')
        self.stage = 0x01000000
        self.stop = 0x02002f00
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for base, size in ((0, len(self.stock)), (0x00400000, 0x10000),
                           (self.stage, 0x400000), (0x01ff8000, 0xb000),
                           (0x04000000, 0x90000), (0x04200000, 0x10000)):
            self.uc.mem_map(base, size)
        self.uc.mem_write(0, self.stock)
        self.put(0x02000df0, self.stage)
        self.put(0x02000df4, 0x380000)

    def put(self, address, value):
        self.uc.mem_write(address, struct.pack('<I', value))

    def word(self, address):
        return struct.unpack('<I', self.uc.mem_read(address, 4))[0]

    def run_cdb(self, entry, cdb, limit=10000):
        self.uc.mem_write(0x02000ee0, cdb)
        self.uc.reg_write(self.arm.UC_ARM_REG_SP, 0x02002ff0)
        self.uc.reg_write(self.arm.UC_ARM_REG_LR, self.stop | 1)
        self.uc.emu_start(entry | 1, self.stop, count=limit)
        self.assertEqual(self.uc.reg_read(self.arm.UC_ARM_REG_PC), self.stop)

    def test_sdf_read_buffer_returns_stock_boot_bytes(self):
        self.run_cdb(0xa0eec, bytes.fromhex('3c060000300000002000'))
        self.assertEqual(self.word(0x040300e8), 0)
        self.assertEqual(self.word(0x04042154), 32)
        self.assertEqual(self.uc.mem_read(0x02000de6, 1), b'\x01')
        self.assertEqual(self.uc.mem_read(self.stage, 32), self.stock[0x3000:0x3020])

    @unittest.skipUnless(OPENSSL, 'Candidate build requires OpenSSL 3')
    def test_decoded_candidate_matches_after_modeled_spi_programming(self):
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

        key_hex = jb7_builder.reference_key()
        candidate = jb7_builder.build(self.stock, lambda data: jb7_builder.aes_cmac(key_hex, data))
        flash = bytearray(self.stock)
        erases, pages, cmac_calls, writer_calls = [], [], [], []
        chunk = b''

        def stub(machine, address, _size, _):
            r0, r1, r2, r3 = (machine.reg_read(reg) for reg in (
                self.arm.UC_ARM_REG_R0, self.arm.UC_ARM_REG_R1,
                self.arm.UC_ARM_REG_R2, self.arm.UC_ARM_REG_R3))
            if address == 0x42ade:  # Host DMA into staging memory.
                self.assertEqual(self.word(0x04042154), len(chunk))
                machine.mem_write(self.stage + self.word(0x040300e8), chunk)
            elif address == 0x1965e4:
                cmac_calls.append(tuple(addr - self.stage for addr in (r0, r1, r2)))
            elif address == 0x17ff70:
                # The encrypted authentication overlay and engine are not modeled.
                self.assertEqual((r0, r1), (0x14000, 0xc00))
                self.assertEqual(machine.mem_read(self.stage + r0, r1), self.stock[r0:r0 + r1])
                self.assertEqual(machine.mem_read(r2, 0x28), self.stock[0x10618:0x10640])
            elif address == 0x196986:
                writer_calls.append((r0, r1, r2, r3))
                return
            elif address == 0x1729e:  # Synthetic writer completion handshake.
                self.put(0x04002058, self.word(0x04002058) | 0x20)
                return
            if address in (0x17ff70, 0x1965e4, 0x195ba4):
                machine.reg_write(self.arm.UC_ARM_REG_R0, 1)
            machine.reg_write(self.arm.UC_ARM_REG_PC, machine.reg_read(self.arm.UC_ARM_REG_LR))

        def spi(machine, _access, _address, _size, value, _):
            if not value & 2:
                return
            packet = bytes(machine.mem_read(0x02001000, 260))
            op, address = packet[0], int.from_bytes(packet[1:4], 'big')
            if op in (0x20, 0xd8):
                length = 0x1000 if op == 0x20 else 0x10000
                self.assertEqual(address % length, 0)
                self.assertLessEqual(address + length, len(flash))
                flash[address:address + length] = b'\xff' * length
                erases.append((address, length))
            elif op == 2:
                self.assertEqual(address % 256, 0)
                self.assertEqual(flash[address:address + 256], b'\xff' * 256)
                flash[address:address + 256] = packet[4:]
                pages.append(address)
            elif op == 5:
                machine.mem_write(0x02001001, b'\0')
            elif op == 0x0b:
                machine.mem_write(0x02001005, bytes(flash[address:address + 256]))
            else:
                self.assertIn(op, (4, 6))

        for address in (0xa8622, 0xa863e, 0x46d9e, 0x42ade, 0x1968ac, 0xf6078,
                        0x17f86, 0x1965e4, 0x17ff70, 0x42ee6, 0xa6988, 0x196986,
                        0x195ba4, 0xa618a, 0xa6152, 0xa6108, 0x1729e):
            self.uc.hook_add(UC_HOOK_CODE, stub, begin=address, end=address)
        self.put(0x04011088, 1)
        self.put(0x04011010, 2)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, spi, begin=0x0401100c, end=0x0401100c)
        self.uc.hook_add(UC_HOOK_MEM_READ, lambda *_: self.put(0x04010008, 0),
                         begin=0x04010008, end=0x04010008)

        for offset in range(0, len(candidate), 0x8000):
            chunk = candidate[offset:offset + 0x8000]
            cdb = b'\x3b\x06\0' + offset.to_bytes(3, 'big') + len(chunk).to_bytes(3, 'big') + b'\0'
            self.run_cdb(0xa2e48, cdb, limit=80_000_000)
        self.assertEqual(self.uc.mem_read(self.stage, len(candidate)), candidate)
        self.assertEqual(cmac_calls, list(PAYLOAD['jb7']))
        self.assertEqual(writer_calls, [(0x10000, 0x10000, 0x1f0000, 3)])
        expected_erases = ([(a, 0x10000) for a in range(0x10000, 0x1e0000, 0x10000)]
                           + [(a, 0x1000) for a in range(0x1ec000, 0x1f0000, 0x1000)])
        self.assertEqual(erases, expected_erases)
        self.assertEqual(pages, [p for a, size in expected_erases for p in range(a, a + size, 256)])
        self.assertTrue(flash == candidate, 'All bytes in modeled flash must match the candidate')


if __name__ == '__main__':
    unittest.main()
