import argparse
import hashlib
from pathlib import Path
import struct
import sys

from Crypto.Hash import CMAC
from Crypto.Cipher import AES

MT1959_CMAC_KEY = bytes.fromhex('BD209408E35E526A36235234434FE8AB')
cmac_range_fmt = '<3L16s'
cmac_range_size = struct.calcsize(cmac_range_fmt)

parser = argparse.ArgumentParser()
parser.add_argument("firmware_file")
parser.add_argument("--jb7-stock", type=Path, help="Verify the JB7 source and preserved flash tail")
args = parser.parse_args()

if args.jb7_stock:
    stock = args.jb7_stock.read_bytes()
    candidate = Path(args.firmware_file).read_bytes()
    # The optical firmware is the same in the reference and physical readbacks.
    # The trailing flash contains per-drive state; carry it through verbatim.
    if (len(stock) != 0x200000 or len(candidate) != len(stock)
            or hashlib.sha256(stock[:0x1d0000]).hexdigest()
            != 'cc3e9a4b1535d6f45ac633b409dfcf80a75e61ddcdeaedef0400dcdc08bf0cce'
            or candidate[0x1d0000:] != stock[0x1d0000:]
            or candidate[:0x17000] != stock[:0x17000]):
        parser.error("Expected the reviewed JB7 1.01 firmware with its original boot region and flash tail")

# MT1939 uses a native word sum; preserve the historical CMAC path otherwise.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/liteon/patch_build'))
from finalize_native import finalize_if_native
if finalize_if_native(args.firmware_file):
    sys.exit(0)

def calc_cmac(cmac_struct):
    enabled, start, end, original_cmac = struct.unpack(cmac_range_fmt, cmac_struct)

    if enabled == 0xFFFFFFFF:
        return None

    firmware_file.seek(start)
    cmac_range = bytearray(firmware_file.read(end - start + 1))
    
    # Reverse
    for i in range(0, len(cmac_range), 16):
        cmac_block = cmac_range[i:i+16]
        cmac_range[i:i+16] = cmac_block[::-1]

    cmac = CMAC.new(MT1959_CMAC_KEY, cmac_range, ciphermod=AES)
    print("CMAC for block starting at 0x{:X} ending at 0x{:X}: {}".format(start, end, cmac.hexdigest()))
    return cmac.digest()


with open(args.firmware_file, 'r+b') as firmware_file:
    firmware_file.seek(0x10400)
    cmac_ranges = firmware_file.read(cmac_range_size * 16)

    for i in range(0, 16):
        cmac_struct = cmac_ranges[i*cmac_range_size:i*cmac_range_size+cmac_range_size]
        cmac = calc_cmac(cmac_struct)
        if cmac is not None:
            cmac = bytearray(cmac)
            cmac.reverse()
            firmware_file.seek(0x10400 + i*cmac_range_size + 12)
            firmware_file.write(cmac)
    

        
    firmware_file.close()
