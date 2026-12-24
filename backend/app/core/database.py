# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.core.config import settings

connect_args = {"check_same_thread": False, "timeout": 30} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args)

if settings.database_url.startswith("sqlite"):
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        # WAL lets readers and one writer work at the same time; busy_timeout makes
        # parallel backups wait for the write lock instead of failing.
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@contextmanager
def startup_lock():
    """Worker processes starting at the same time run first-start setup one after another."""
    from app.core.config import BASE_DIR
    try:
        import fcntl
    except ImportError:          # no flock (Windows): a single process is assumed
        yield
        return
    with open(BASE_DIR / ".startup.lock", "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def migrate():
    """Bring the database schema up to date with Alembic (backend/migrations)."""
    from alembic import command
    from alembic.config import Config
    from app.core.config import BASE_DIR

    cfg = Config()
    cfg.set_main_option("script_location", str(BASE_DIR / "migrations"))
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")


def init_db():
    from app.models import User

    migrate()

    db = SessionLocal()
    try:
        from app.core.security import hash_password
        admin = db.query(User).filter(User.username == settings.default_admin_username).first()
        # Only for a new install, or one that has no usable Super Admin left. Otherwise a deleted
        # default account would come back with the default password at every restart.
        has_super = db.query(User).filter(User.role == "super_admin", User.is_active.is_(True)).first() is not None
        if has_super:
            pass
        elif not admin:
            db.add(User(
                username=settings.default_admin_username,
                display_name="Administrator",
                password_hash=hash_password(settings.default_admin_password),
                role="super_admin",
                is_active=True,
            ))
            db.commit()
        elif admin.role == "admin" and admin.username == settings.default_admin_username:
            admin.role = "super_admin"
            db.commit()
    finally:
        db.close()
