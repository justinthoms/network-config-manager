# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Turn two-step sign-in off for a user who lost the phone and the recovery codes.

Run on the NCM server, in the backend folder:  python3 -m app.reset_2fa <username>
"""
import sys


def main(argv) -> int:
    if len(argv) != 1:
        print("Usage: python3 -m app.reset_2fa <username>")
        return 2
    from pathlib import Path

    import app.models  # noqa: F401
    from app.core.config import settings
    if settings.database_url.startswith("sqlite:///"):
        db_file = Path(settings.database_url.replace("sqlite:///", "", 1)).resolve()
        if not db_file.is_file() or not db_file.stat().st_size:
            print(f"No NCM database at {db_file}. DATABASE_URL in backend/.env is a relative path: run this in the "
                  "folder NCM is started from, with PYTHONPATH=backend if that is not 'backend'.")
            return 1
    from app.core.database import SessionLocal
    from app.models.user import User
    from app.services import twofactor
    from app.services.audit import record_audit
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.username == argv[0]).first()
        if not u:
            print(f"No user '{argv[0]}'")
            return 1
        twofactor.clear(u)
        u.token_version = (u.token_version or 0) + 1
        db.commit()
        record_audit(db, u, "2FA_RESET", "user", u.id, details="from the server command line")
        print(f"Two-step sign-in is off for {u.username}. They can sign in with the password and set it up again.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
