
import argparse
import hashlib
import os
import random
import socket
import string
import sys
import platform
import shutil
from typing import List, Iterable

def passgen(length: int, use_symbols: bool, no_digits: bool, no_upper: bool):
    chars = list(string.ascii_lowercase)
    if not no_upper:
        chars += list(string.ascii_uppercase)
    if not no_digits:
        chars += list(string.digits)
    if use_symbols:
        chars += list("!@#$%^&*()-_=+[]{};:,.?/")
    rng = random.SystemRandom()
    return ''.join(rng.choice(chars) for _ in range(length))

def file_hash(path: str, algo: str):
    h = hashlib.new(algo)
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()

def port_scan(host: str, ports: Iterable[int]):
    results = []
    for p in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            try:
                s.connect((host, p))
                results.append((p, True))
            except (socket.timeout, ConnectionRefusedError, OSError):
                results.append((p, False))
    return results

def top_ports(n: int) -> List[int]:
    # rough top ports list
    common = [22, 80, 443, 21, 25, 110, 143, 53, 3306, 8080, 6379, 5432, 3389, 5900]
    return common[:n]

def sysinfo():
    info = {
        "kernel": platform.release(),
        "os": platform.system(),
        "distro": " ".join(platform.uname()),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "mem_total_mb": get_mem_total_mb(),
    }
    return info

def get_mem_total_mb():
    try:
        with open('/proc/meminfo') as f:
            for line in f:
                if line.startswith('MemTotal:'):
                    kb = int(line.split()[1])
                    return kb // 1024
    except FileNotFoundError:
        pass
    return None

def main(argv=None):
    parser = argparse.ArgumentParser(prog='linsec', description='Linux Security Toolbox')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_pass = sub.add_parser('passgen', help='Generate a strong password')
    p_pass.add_argument('-l', '--length', type=int, default=16)
    p_pass.add_argument('--symbols', dest='symbols', action='store_true')
    p_pass.add_argument('--no-digits', action='store_true')
    p_pass.add_argument('--no-upper', action='store_true')

    p_hash = sub.add_parser('hash', help='Compute file hash')
    p_hash.add_argument('path')
    p_hash.add_argument('--algo', choices=['sha256', 'sha1', 'md5'], default='sha256')

    p_scan = sub.add_parser('scan', help='Quick TCP port scanner')
    p_scan.add_argument('host')
    p_scan.add_argument('-p', '--ports', help='Comma-separated ports, e.g. 22,80,443')
    p_scan.add_argument('--top', type=int, help='Scan top N common ports')

    p_sys = sub.add_parser('sysinfo', help='Show minimal system info')

    args = parser.parse_args(argv)

    if args.cmd == 'passgen':
        print(passgen(args.length, args.symbols, args.no_digits, args.no_upper))
    elif args.cmd == 'hash':
        if not os.path.exists(args.path):
            print(f'File not found: {args.path}', file=sys.stderr)
            sys.exit(1)
        digest = file_hash(args.path, args.algo)
        print(f'{args.algo.upper()}({args.path})= {digest}')
    elif args.cmd == 'scan':
        if args.top:
            ports = top_ports(args.top)
        elif args.ports:
            ports = [int(p.strip()) for p in args.ports.split(',') if p.strip()]
        else:
            ports = top_ports(10)
        results = port_scan(args.host, ports)
        print('PORT   STATE')
        for p, open_ in results:
            print(f'{str(p).ljust(6)} {"open" if open_ else "closed"}')
    elif args.cmd == 'sysinfo':
        info = sysinfo()
        for k, v in info.items():
            print(f'{k}: {v}')
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
