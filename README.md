
# linsec-toolbox

A tiny, practical CLI toolbox for Linux users who love security 🐧🔐

Features:
- `passgen`: Generate strong passwords with adjustable length and character sets
- `hash`: Compute file hashes (SHA256, SHA1, MD5) for integrity checks
- `scan`: Quick TCP port scanner for a host or local IP
- `sysinfo`: Minimal system info (kernel, distro, CPU, memory)

> Educational use only. Do not scan hosts without permission.

## Install & Run
```bash
# 1) Clone
git clone https://github.com/L1A404/linsec-toolbox.git
cd linsec-toolbox

# (Optional) Create venv
python3 -m venv .venv && source .venv/bin/activate

# 2) Install (editable)
pip install -e .

# 3) Use
linsec passgen -l 20
linsec hash /etc/hosts --algo sha256
linsec scan 127.0.0.1 -p 22,80,443
linsec sysinfo
```

## Examples
```bash
$ linsec passgen -l 16 --no-symbols
Qf3kL0a9tR2yW8vH

$ linsec hash /bin/bash --algo sha256
SHA256(/bin/bash)= 7e2b...

$ linsec scan localhost --top 10
PORT   STATE
22     open
80     closed
443    open
```

## Development
```bash
pip install -r requirements-dev.txt
pytest -q
```

## License
MIT
