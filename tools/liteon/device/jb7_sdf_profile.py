#!/usr/bin/env python3
"""Windows: collect SDFtool's own profile information for drive E:.

Run: py -3 .\\jb7_sdf_profile.py
No firmware image, disc or pip packages are required. Send back the JSON.
This does not run rawflash or claim to trace flash programming.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def collect(report):
    if sys.platform != 'win32':
        raise ValueError('Windows is required.')
    folders = [Path(os.environ[key]) / 'MakeMKV'
               for key in ('ProgramFiles(x86)', 'ProgramFiles') if os.environ.get(key)]
    for name in ('sdftool.exe', 'makemkvcon64.exe', 'makemkvcon.exe'):
        exe = next((folder / name for folder in folders if (folder / name).is_file()), None)
        if exe:
            break
    else:
        raise FileNotFoundError('MakeMKV was not found in its standard installation folders.')
    report.update(executable=str(exe), executable_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
    prefix = [str(exe)] + ([] if name == 'sdftool.exe' else ['f'])
    for args in (['-l'], ['-v', '-d', 'E:', '--info'], ['-v', '-d', 'E:', 'help', 'all']):
        call = {'arguments': prefix[1:] + args}
        report['calls'].append(call)
        try:
            p = subprocess.run(prefix + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=90)
            call.update(exit_code=p.returncode, output=p.stdout.decode(errors='replace'))
        except subprocess.TimeoutExpired as exc:
            call.update(error='timeout', output=(exc.stdout or b'').decode(errors='replace'))


def main():
    report = {'drive': 'E:', 'calls': [], 'effective_flash_plan': None,
              'note': 'Profile/help output is not a trace of programming operations.'}
    try:
        collect(report)
    except (ValueError, OSError) as exc:
        report['error'] = str(exc)
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    path = Path(__file__).resolve().with_name(f'jb7-sdf-profile-{stamp}.json')
    path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(f'Send back this file: {path}')


if __name__ == '__main__':
    main()
