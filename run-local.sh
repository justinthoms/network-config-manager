#!/usr/bin/env bash
# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
if [ ! -f backend/.env ]; then
  # First run: make the settings file with its own keys and first admin password
  python - <<'PY'
import os, secrets
from cryptography.fernet import Fernet
text = open("backend/.env.example", encoding="utf-8").read()
password = "Ncm-" + secrets.token_urlsafe(9) + "7"
for old, new in (("CHANGE_THIS_TO_A_LONG_RANDOM_SECRET", secrets.token_urlsafe(48)),
                 ("GENERATE_A_FERNET_KEY", Fernet.generate_key().decode()), ("CHANGE_THIS_PASSWORD", password),
                 ("sqlite:///./ncm.db", "sqlite:///" + os.path.abspath("ncm.db")), ("=./backups", "=" + os.path.abspath("backups"))):
    text = text.replace(old, new)
fd = os.open("backend/.env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(text)
print(f"\n  Created backend/.env. First sign-in: admin / {password}\n  Keep a copy of backend/.env: without its key the saved device passwords cannot be read.\n")
PY
fi
uvicorn app.main:app --app-dir backend --reload --host 0.0.0.0 --port 8000
