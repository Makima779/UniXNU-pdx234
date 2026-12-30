#!/usr/bin/env python3
"""Application logs via hot.py. Pass the existing 32-byte credential through stdin."""
import argparse
import contextlib
from pathlib import Path
import os
import secrets
import subprocess
import sys

import hot

DEFAULT = r"ShengAudio|VirtualAudio|audiomxd|mediaserverd|HALS_|AudioSession|AVAudio|route|Route|CoreAudio"
ROOT = Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def fixture(binary, burst=False):
    if sys.platform != 'linux':
        raise ValueError('run the synthetic fixture in the isolated Linux workspace')
    key = secrets.token_bytes(32)
    env = dict(os.environ, PDX_PATTERN='burst' if burst else 'steady')
    with subprocess.Popen([binary, '--enable'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=env, start_new_session=True) as proc:
        try:
            proc.stdin.write(key)
            proc.stdin.close()
            address = proc.stdout.readline().strip()
            if not address.isdigit() or not 32768 <= int(address) <= 65535:
                raise ValueError('fixture failed to start or was disabled')
            yield proc, key, '127.0.0.1:' + address.decode('ascii')
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                status = proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if status != 0:
                raise RuntimeError(f'fixture exited with {status}')


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('secs', type=int)
    p.add_argument('out', type=Path)
    p.add_argument('regex', nargs='?', default=DEFAULT)
    p.add_argument('--proc')
    p.add_argument('--substr')
    p.add_argument('--level', choices=['default', 'info', 'debug'], default='default')
    p.add_argument('--burst', action='store_true', help='generate 50,000 records and stop')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--tcp-direct',metavar='127.0.0.1:PORT')
    mode.add_argument('--fixture',action='store_true',help='standalone Linux demo')
    a = p.parse_args()
    if a.burst and a.tcp_direct:
        p.error('--burst only applies to the Linux demo')
    if a.fixture or a.burst:
        a.usbmux, a.timeout, a.show_limit, a.flags, a.fixture = False, 12, 60, '0', True
        with fixture(ROOT / 'build' / 'opt', a.burst) as (_, a.key, a.tcp_direct):
            hot.syslog_stream(a)
        return
    argv = ['--tcp-direct', a.tcp_direct] if a.tcp_direct else ['--usbmux']
    argv += ['syslog','--secs',str(a.secs),'--out',str(a.out),'--regex='+a.regex,
             '--level',a.level,'--show-limit','60']
    for key in ('proc','substr'):
        if getattr(a,key) is not None:
            argv.append('--'+key+'='+getattr(a,key))
    hot.main(argv)


if __name__ == '__main__':
    try:
        main()
    except (EOFError, OSError, RuntimeError, ValueError) as exc:
        sys.exit(str(exc))
