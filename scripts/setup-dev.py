#!/usr/bin/env python3
"""Generate local development credentials once; never overwrite existing secrets."""
import os
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / '.env'
try:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
except FileExistsError:
    print('.env already exists; unchanged.')
else:
    with os.fdopen(fd, 'w', encoding='ascii', newline='\n') as f:
        for name in ('BOOTSTRAP', 'MIGRATOR', 'RUNTIME'):
            f.write(f'PLATFORM_{name}_PASSWORD={secrets.token_hex(32)}\n')
    print('Local .env created. Keep it private.')
