"""Offline regression for JB7's INQUIRY buffer construction and handoff."""

import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


ROOT = Path(__file__).resolve().parents[1]
STOCK_SHA256 = '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'
TEMPLATE = 0x1a694c
RAM = 0x02000000
BUFFER_OFFSET = 0x87b0


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
class Jb7InquiryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / 'firmware/ASUS_BW-16D1HT_1.01.bin'
        if not path.is_file():
            raise unittest.SkipTest('Local JB7 stock dump is not distributed')
        cls.image = path.read_bytes()
        if hashlib.sha256(cls.image).hexdigest() != STOCK_SHA256:
            raise ValueError('JB7 dump does not match reviewed stock image')

    def setup_machine(self, bank, relative, image=None):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        image = self.image if image is None else image
        uc.mem_map(0, len(image))
        uc.mem_write(0, image)
        uc.mem_protect(0, len(image), UC_PROT_READ | UC_PROT_EXEC)
        for start, size in ((RAM, 0x4000), (bank, 0x20000),
                            (0x04030000, 0x1000), (0x04042000, 0x1000)):
            uc.mem_map(start, size)
        uc.mem_write(0x02000df0, struct.pack('<II', bank, bank + relative))
        return uc

    def run_thumb(self, uc, start, stop, count):
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

        uc.reg_write(UC_ARM_REG_SP, RAM + 0x2ff0)
        uc.reg_write(UC_ARM_REG_LR, RAM + 0x3001)
        uc.emu_start(start | 1, stop, count=count)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), stop)

    def test_initializer_copies_template_and_handler_points_at_same_buffer(self):
        expected = bytearray(self.image[TEMPLATE:TEMPLATE + 96])
        self.assertEqual(expected[38:40], b'70')
        expected[38:40] = b'00'  # Native writes at 0xa6f18 and 0xa6f2a.
        for bank, relative in ((0x01000000, 0), (0x01000000, 0x100), (0x03000000, 0x200)):
            with self.subTest(bank=hex(bank), relative=hex(relative)):
                uc = self.setup_machine(bank, relative)
                destination = bank + relative + BUFFER_OFFSET
                uc.mem_write(destination, b'\xa5' * 96)
                # Stop after the standard template and its two fixups, before
                # continuing into the unrelated initialization that follows.
                self.run_thumb(uc, 0xa6e38, 0xa6f2c, 12000)
                self.assertEqual(uc.mem_read(destination, 96), expected)
                for allocation, padded in ((0, 0), (1, 2), (35, 36), (95, 96),
                                            (96, 96), (255, 96), (256, 96), (65535, 0)):
                    with self.subTest(allocation=allocation):
                        cdb = bytes((0x12, 0, 0, allocation >> 8, allocation & 0xff, 0))
                        uc.mem_write(0x02000ee0, cdb + bytes(6))
                        uc.mem_write(0x02000de6, bytes(1))
                        uc.mem_write(0x040300e8, bytes(4))
                        uc.mem_write(0x04042154, bytes(4))
                        self.run_thumb(uc, 0x9fc1a, RAM + 0x3000, 256)
                        self.assertEqual(uc.mem_read(0x02000de6, 1), bytes((bool(allocation),)))
                        self.assertEqual(struct.unpack('<I', uc.mem_read(0x040300e8, 4))[0],
                                         destination if allocation else 0)
                        self.assertEqual(struct.unpack('<I', uc.mem_read(0x04042154, 4))[0], padded)
                        self.assertEqual(uc.mem_read(destination, 96), expected)

    def test_ram_only_revision_marker_handoff_and_template_reload(self):
        # Model the *effect* of a RAM change, not a device-facing write command.
        uc = self.setup_machine(0x01000000, 0x100)

        def inquiry(length):
            uc.mem_write(0x02000ee0, bytes((0x12, 0, 0, 0, length, 0)) + bytes(6))
            uc.mem_write(0x040300e8, bytes(4))
            uc.mem_write(0x04042154, bytes(4))
            self.run_thumb(uc, 0x9fc1a, RAM + 0x3000, 256)
            pointer, = struct.unpack('<I', uc.mem_read(0x040300e8, 4))
            actual, = struct.unpack('<I', uc.mem_read(0x04042154, 4))
            self.assertEqual(actual, length)
            return pointer, bytes(uc.mem_read(pointer, actual))

        self.run_thumb(uc, 0xa6e38, 0xa6f2c, 12000)
        pointer, baseline = inquiry(96)
        self.assertEqual(baseline[32:36], b'1.01')
        uc.mem_write(pointer + 32, b'RMT!')  # Synthetic test fixture only.
        expected = baseline[:32] + b'RMT!' + baseline[36:]
        for length in (36, 96, 96):
            self.assertEqual(inquiry(length), (pointer, expected[:length]))
        self.run_thumb(uc, 0xa6e38, 0xa6f2c, 12000)
        self.assertEqual(inquiry(96), (pointer, baseline))
        self.assertEqual(bytes(uc.mem_read(0, len(self.image))), self.image)

    def test_native_identification_refresh_preserves_revision(self):
        """Exercise the fixed-field copy also called later by the stock initializer."""
        from unicorn import UC_HOOK_MEM_WRITE
        from unicorn.arm_const import UC_ARM_REG_R0

        for relative in (0, 0x100):
            bank = 0x01000000
            uc = self.setup_machine(bank, relative)
            uc.mem_map(0x01ff9000, 0x3000)
            self.run_thumb(uc, 0xa6e38, 0xa6f2c, 12000)
            start = bank + relative + BUFFER_OFFSET
            original = bytes(uc.mem_read(start, 96))
            for source_offset, sample in ((0, b'ABCDEFGHIJKL'), (0x800, b'1234567890ab')):
                with self.subTest(relative=relative, source=source_offset):
                    uc.mem_write(bank + source_offset + 2, sample)
                    touched = set()

                    def observe(_, __, address, size, ___, ____):
                        touched.update(range(address - start, address - start + size))

                    hook = uc.hook_add(UC_HOOK_MEM_WRITE, observe, begin=start, end=start + 95)
                    uc.reg_write(UC_ARM_REG_R0, source_offset)
                    self.run_thumb(uc, 0xa6d64, RAM + 0x3000, 2000)
                    uc.hook_del(hook)
                    after = bytes(uc.mem_read(start, 96))
                    self.assertEqual(touched, set(range(43, 55)))
                    self.assertEqual(after, original[:43] + sample + original[55:])
                    self.assertEqual(after[32:36], b'1.01')

    def test_inquiry94_changes_only_the_transfer_limit_in_emulation(self):
        modified = bytearray(self.image)
        self.assertEqual(modified[0x9fc50:0x9fc56], b'\x60\x29\x01\xd9\x60\x21')
        modified[0x9fc50] = 94
        modified[0x9fc54] = 94
        for limit, image in ((96, self.image), (94, bytes(modified))):
            for allocation in (0, 1, 35, 93, 94, 95, 96, 97, 255, 256, 0xffff):
                for flags, page in ((0, 0), (1, 0), (0, 0x83)):
                    with self.subTest(limit=limit, allocation=allocation, flags=flags, page=page):
                        uc = self.setup_machine(0x01000000, 0x100, image)
                        cdb = bytes((0x12, flags, page, allocation >> 8, allocation & 0xff, 0))
                        uc.mem_write(0x02000ee0, cdb + bytes(6))
                        self.run_thumb(uc, 0x9fc1a, RAM + 0x3000, 256)
                        invalid = bool(flags or page)
                        active = bool(allocation and not invalid)
                        padded = min(((allocation + 1) & ~1) & 0xffff, limit) if active else 0
                        self.assertEqual(uc.mem_read(0x02000dde, 1), bytes((invalid,)))
                        self.assertEqual(uc.mem_read(0x02000de6, 1), bytes((active,)))
                        self.assertEqual(uc.mem_read(0x04042154, 4), struct.pack('<I', padded))


if __name__ == '__main__':
    unittest.main()
