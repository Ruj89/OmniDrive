"""Offline checks of JB7 read-command tables and the update continuation."""

import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Jb7ReadPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / 'firmware/ASUS_BW-16D1HT_1.01.bin'
        if not path.is_file():
            raise unittest.SkipTest('Local JB7 dump is not distributed')
        cls.image = path.read_bytes()
        if hashlib.sha256(cls.image).hexdigest() != (
            '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c'
        ):
            raise ValueError('Expected the exact reviewed JB7 dump')

    def entries(self, offset, count):
        return [struct.unpack_from('<II', self.image, offset + i * 8) for i in range(count)]

    def read_prefix(self, entry, boundary, cdb, media):
        """Run stock code until parameters are prepared or the handler returns."""
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0, len(self.image))
        uc.mem_write(0, self.image)
        uc.mem_write(0x35c, self.image[0x1035c:0x10380])  # Native low ARM read-and-clear helper.
        uc.mem_map(0x01ff9000, 0x3000)
        uc.mem_map(0x02000000, 0x3000)
        uc.mem_map(0x04050000, 0x1000)
        uc.mem_write(0x04050064, bytes.fromhex('ee cc bb aa'))
        uc.mem_write(0x02000ee0, bytes(cdb))
        uc.mem_write(0x01ff9dd4, bytes([media]))
        for addr in (0x02000e1c, 0x02000e28):
            uc.mem_write(addr, bytes.fromhex('ef be ad de'))
        uc.reg_write(UC_ARM_REG_SP, 0x02002ff0)
        uc.reg_write(UC_ARM_REG_LR, 0x02000001)
        uc.emu_start(entry | 1, boundary, count=256)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), boundary)
        return uc

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
    def test_read10_and_read12_prepare_sector_counts_and_addresses(self):
        for entry, boundary, media, bias in (
            (0x19aec8, 0x19af42, 4, 150),
            (0x15489c, 0x1549c4, 0x40, 0),
            (0xb4a18, 0xb4adc, 0xc0, 0),
        ):
            for op, width, counts in ((0x28, 2, (0, 1, 0x1234)), (0xa8, 4, (0, 1, 0x12345))):
                for count in counts:
                    with self.subTest(entry=hex(entry), opcode=op, count=count):
                        lba = 0x123456
                        cdb = bytearray(12)
                        cdb[0] = op
                        cdb[2:6] = lba.to_bytes(4, 'big')
                        start = 7 if op == 0x28 else 6
                        cdb[start:start + width] = count.to_bytes(width, 'big')
                        uc = self.read_prefix(entry, boundary, cdb, media)
                        self.assertEqual(uc.mem_read(0x02000e28, 4), struct.pack('<I', count))
                        self.assertEqual(uc.mem_read(0x02000e1c, 4), struct.pack('<I', lba + bias))

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
    def test_read_cd_fields_drive_native_format_or_invalid_field_sense(self):
        for fields in (0x10, 0xf8):
            cdb = bytes.fromhex('be 00 00 00 12 34 00 01 02') + bytes((fields, 0, 0))
            uc = self.read_prefix(0x171cee, 0x171dd2, cdb, 4)
            self.assertEqual(uc.mem_read(0x04050064, 4), bytes((fields, 0xcc, 0xbb, 0xaa)))
            self.assertEqual(uc.mem_read(0x02000e28, 4), struct.pack('<I', 0x102))
            self.assertEqual(uc.mem_read(0x02000e1c, 4), struct.pack('<I', 0x1234 + 150))
            allowed = fields == 0x10
            uc = self.read_prefix(0x15489c, 0x1549c4 if allowed else 0x02000000, cdb, 0x40)
            if allowed:
                self.assertEqual(uc.mem_read(0x02000e28, 4), struct.pack('<I', 0x102))
                self.assertEqual(uc.mem_read(0x02000e1c, 4), struct.pack('<I', 0x1234))
            else:
                self.assertEqual(uc.mem_read(0x02000df8, 3), bytes.fromhex('00 24 05'))
                self.assertEqual(uc.mem_read(0x02000e28, 4), bytes.fromhex('ef be ad de'))

    def test_hlds_tables_keep_media_read_handlers_separate(self):
        self.assertEqual(self.entries(0x1a6df8, 3), [(0x228, 0), (0x2a8, 0), (0x2be, 0)])
        for base, standard, read_cd in (
            (0x1a7008, 0x19aec9, (0x2be, 0x171cef)),
            (0x1a7120, 0x15489d, (0x2be, 0x15489d)),
            (0x1a7390, 0x0b4a19, (0x8be, 0x53002)),
        ):
            with self.subTest(table=hex(base)):
                self.assertEqual(self.entries(base, 3),
                                 [(0x228, standard), (0x2a8, standard), read_cd])

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
    def test_native_media_selector_for_all_input_bytes(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0, len(self.image))
        uc.mem_write(0, self.image)
        uc.mem_map(0x01ff9000, 0x3000)
        uc.mem_map(0x02000000, 0x3000)  # Dispatch state, stack and caller return.
        installed = []
        stops = []

        def trace(machine, address, _size, _data):
            stops.append(address)
            if address == 0xaa35a:
                installed.append((machine.reg_read(UC_ARM_REG_R0), machine.reg_read(UC_ARM_REG_R1)))
            else:
                machine.emu_stop()

        for address in (0xaa35a, 0x02000000):
            uc.hook_add(UC_HOOK_CODE, trace, begin=address, end=address)

        for state in (0, 1, 0xff):
            uc.mem_write(0x01ffafc2, bytes((state,)))
            for media in range(256):
                with self.subTest(state=state, media=hex(media)):
                    installed.clear()
                    stops.clear()
                    uc.mem_write(0x01ff9dd4, bytes((media,)))
                    uc.mem_write(0x02000eec, b'\xa5' * 92)
                    uc.reg_write(UC_ARM_REG_SP, 0x02002ff0)
                    uc.reg_write(UC_ARM_REG_LR, 0x02000001)
                    uc.emu_start(0xaa3fd, 0, count=256)
                    if not state:
                        expected = 0x1a6de8
                    elif media >> 4 == 0xe:
                        expected = 0x1a74b0
                    elif media >> 6 == 3:
                        expected = 0x1a7390
                    elif media >> 4 == 5:
                        expected = 0x1a7320
                    elif media >> 4 == 4:
                        expected = 0x1a7120
                    elif media & 0xe8 == 0x68:
                        expected = 0x1a72a8
                    elif media & 0xe8 == 0x60:
                        expected = 0x1a7238
                    elif media & 0xc4 == 4:
                        expected = 0x1a7008
                    else:
                        expected = None
                    self.assertEqual(stops, ([0xaa35a] if expected is not None else []) + [0x02000000])
                    self.assertEqual(installed, [] if expected is None else [(expected, 0)])
                    if expected is None:
                        self.assertEqual(uc.mem_read(0x02000eec, 92), b'\xa5' * 92)
                    else:
                        self.assertEqual(struct.unpack('<5I', uc.mem_read(0x02000eec, 20)),
                                         (0x02000f00, expected, 0, 0, 0))
                        self.assertEqual(uc.mem_read(0x02000f00, 72), b'\x00\x03'.ljust(8, b'\0') * 9)

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Offline analysis requires Unicorn')
    def test_update_continuation_skip_writer_does_not_launch_staged_image(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1
        from unicorn.arm_const import UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_SP

        # The low ARM alias at 0x338 is MSR CPSR_c,R0; BX LR.
        self.assertEqual(self.image[0x10338:0x10340], bytes.fromhex('00f021e11eff2fe1'))
        for flag, expected in ((0, [0x196986, 0x338, 0xa2eac]),
                               (1, [0x338, 0xa2eac]),
                               (2, [0x196986, 0x338, 0xa2eac])):
            with self.subTest(flag=flag):
                uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
                uc.mem_map(0, len(self.image))
                uc.mem_write(0, self.image)
                uc.mem_write(0x338, self.image[0x10338:0x10340])
                uc.mem_map(0x02000000, 0x3000)
                uc.mem_write(0x02000dde, bytes((flag,)))
                uc.mem_write(0x02000e24, struct.pack('<II', 0x10000, 0x1f0000))
                uc.mem_write(0x02002e34, struct.pack('<I', 0x13))
                uc.reg_write(UC_ARM_REG_R4, 0x02000e24)
                uc.reg_write(UC_ARM_REG_R5, 0x02000e24)
                uc.reg_write(UC_ARM_REG_SP, 0x02002e00)
                reached = []

                def intercept(machine, address, _size, _data):
                    reached.append(address)
                    if address == 0x196986:
                        self.assertEqual(tuple(machine.reg_read(r) for r in (
                            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)),
                            (0x10000, 0x10000, 0x1f0000, 3))
                        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
                    if address == 0xa2eac:
                        machine.emu_stop()

                for target in (0x196986, 0x338, 0xa2eac):
                    uc.hook_add(UC_HOOK_CODE, intercept, begin=target, end=target)
                uc.emu_start(0xa36a9, 0, count=64)
                self.assertEqual(reached, expected)


if __name__ == '__main__':
    unittest.main()
