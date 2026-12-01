"""Run SDF --info against a loopback TIPS fixture, never a physical drive."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import threading


def response(probes, cdb, limit, stock=None):
    if stock is not None and cdb == bytes.fromhex('3c060000300000002000'):
        return stock[0x3000:0x3020][:limit]
    if cdb[0] == 0x12 and cdb[1:3] == b'\0\0':
        return bytes.fromhex(probes['inquiry_96']['data_hex'])[:min(cdb[4], limit)]
    if cdb[0] == 0x46 and cdb[1] in (0, 1, 2):
        key = 'get_configuration_current' if cdb[1] == 1 else 'get_configuration_all'
        data = bytes.fromhex(probes[key]['data_hex'])
        start = int.from_bytes(cdb[2:4], 'big')
        pos, features = 8, bytearray()
        while pos < len(data):
            feat = data[pos:pos + 4 + data[pos + 3]]
            code = int.from_bytes(feat[:2], 'big')
            if (code == start if cdb[1] == 2 else code >= start):
                features.extend(feat)
            pos += len(feat)
        full = (4 + len(features)).to_bytes(4, 'big') + data[4:8] + features
        return full[:min(limit, int.from_bytes(cdb[7:9], 'big'))]
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('log', type=Path)
    ap.add_argument('sdf', type=Path)
    ap.add_argument('--stock', type=Path,
                    help='Use the pinned stock bytes for the offline-reconstructed READ BUFFER reply')
    ap.add_argument('runner', nargs='+', help='makemkvcon command prefix, including f')
    args = ap.parse_args()
    stock = args.stock.read_bytes() if args.stock else None
    if stock is not None and hashlib.sha256(stock).hexdigest() != '144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c':
        ap.error('Expected the reviewed JB7 stock dump')
    if hashlib.sha256(args.sdf.read_bytes()).hexdigest() != '3103c447dfde75730918092ca60917958f83734fb66fb1b3038c59619356c1ce':
        ap.error('Expected the reviewed A6 database')
    drive, = [d for d in json.loads(args.log.read_text())['drives'] if d.get('matches_jb7')]
    requests = []
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        def serve():
            conn, _ = server.accept()
            with conn, conn.makefile('rb') as stream:
                while header := stream.read(3):
                    flag, size = struct.unpack('>BH', header)
                    n = flag & 31
                    if not 1 <= n <= 16 or size != 11 + n:
                        raise ValueError('Expected TIPS v1 query without a payload')
                    cdb = stream.read(n)
                    incoming, limit = struct.unpack('>II', stream.read(8))
                    if incoming:
                        raise ValueError('Unexpected data-out request')
                    data = response(drive['probes'], cdb, limit, stock)
                    requests.append((cdb.hex(), None if data is None else len(data)))
                    sense = bytes.fromhex('700005000000000a00000000200000000000') if data is None else b''
                    data = data or b''
                    conn.sendall(struct.pack('>HIBB', 8+len(data)+len(sense), len(data),
                                             2 if sense else 0, len(sense)) + sense + data)
        threading.Thread(target=serve, daemon=True).start()
        command = [*args.runner, '-v', '-d', f'tips:127.0.0.1:{server.getsockname()[1]}',
                   '-f', str(args.sdf.resolve()), '--info']
        rc = subprocess.run(command, timeout=25).returncode
    print('Replay requests (CDB, reply length; null = unsupported):', json.dumps(requests))
    return rc


if __name__ == '__main__':
    raise SystemExit(main())
