"""Offline SQLite maintenance for the development workspace. Never follows capture paths."""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import time
from argparse import ArgumentParser
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

PROJECT = Path(__file__).resolve().parents[1]
SCHEMA = PROJECT / "src-tauri" / "migrations" / "0001_ledger.sql"
MIGRATIONS = [SCHEMA, SCHEMA.with_name("0002_offline.sql")]
FILE_PATTERN = r"iotguard-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\.sqlite"


def checked(parent, name):
    if not name or Path(name).name != name or name in (".", ".."):
        raise ValueError("Invalid filename")
    path = parent / name
    if path.is_symlink() or path.is_junction() or path.resolve() != path:
        raise ValueError("Linked paths are not supported")
    if path.exists() and path.is_file() and path.stat().st_nlink != 1:
        raise ValueError("Hard-linked files are not supported")
    return path


def data_path(root):
    root = Path(root).resolve()
    if not root.is_relative_to(PROJECT):
        raise ValueError("Workspace only")
    path = checked(root, ".data")
    if not path.is_dir():
        raise FileNotFoundError("No workspace data directory")
    return path


@contextmanager
def workspace_lock(base):
    with checked(base, "workspace.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError(
                "Stop IoTGuard and other maintenance jobs before proceeding"
            ) from exc
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_UN)


def layout(db):
    return {
        name: sql.replace("\r\n", "\n")
        for name, sql in db.execute("""SELECT name, sql FROM sqlite_master
        WHERE name NOT GLOB 'sqlite_*' AND name != '_sqlx_migrations' AND sql IS NOT NULL""")
    }


def validate(db):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA foreign_keys=ON")
    with closing(sqlite3.connect(":memory:")) as reference:
        for script in MIGRATIONS:
            reference.executescript(script.read_text(encoding="utf-8-sig"))
        if layout(db) != layout(reference):
            raise ValueError("Unsupported database layout")
    ledger = db.execute(
        "SELECT type FROM sqlite_master WHERE name='_sqlx_migrations'"
    ).fetchone()
    if ledger != ("table",):
        raise ValueError("Missing SQLx ledger")
    if db.execute(
        "SELECT version,success,checksum FROM _sqlx_migrations ORDER BY version"
    ).fetchall() != [(i, 1, hashlib.sha384(script.read_bytes()).digest()) for i, script in enumerate(MIGRATIONS, 1)]:
        raise ValueError("SQLx migration mismatch")
    if db.execute(
        "SELECT version FROM schema_migrations ORDER BY version"
    ).fetchall() != [(i,) for i in range(1,len(MIGRATIONS)+1)]:
        raise ValueError("Unsupported schema version")
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("Foreign key violation")
    return db.execute("SELECT count(*) FROM monitoring_sessions").fetchone()[0]


def checksum(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def live_path(base):
    for suffix in ("-wal", "-shm", "-journal"):
        checked(base, "iotguard.sqlite" + suffix)
    return checked(base, "iotguard.sqlite")


def connect(path, mode):
    db = sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True, timeout=2)
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    return db


def backup(base, db):
    count = validate(db)
    dest = checked(base, "backups")
    dest.mkdir(mode=0o700, exist_ok=True)
    size = (
        db.execute("PRAGMA page_count").fetchone()[0]
        * db.execute("PRAGMA page_size").fetchone()[0]
    )
    if shutil.disk_usage(dest).free < size * 2 + 16 * 1024**2:
        raise OSError("Insufficient backup space")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    snap = checked(dest, f"iotguard-{stamp}-{uuid4().hex[:12]}.sqlite")
    snap.touch(mode=0o600, exist_ok=False)
    with closing(connect(snap, "rw")) as output:
        db.backup(output)
        output.execute("PRAGMA journal_mode=DELETE")
        if validate(output) != count:
            raise ValueError("Snapshot row count mismatch")
    manifest = {
        "file": snap.name,
        "schema": len(MIGRATIONS),
        "bytes": snap.stat().st_size,
        "sha256": checksum(snap),
        "sessions": count,
    }
    meta = checked(dest, snap.name + ".json")
    with meta.open("x", encoding="utf8") as f:
        json.dump(manifest, f, indent=2)
    return snap.name


@contextmanager
def verified_snapshot(base, name):
    if not re.fullmatch(FILE_PATTERN, name):
        raise ValueError("Use a generated backup basename")
    directory = checked(base, "backups")
    snap = checked(directory, name)
    meta = checked(directory, name + ".json")
    for suffix in ("-wal", "-shm", "-journal"):
        if checked(directory, name + suffix).exists():
            raise ValueError("Backup must be self-contained")
    if meta.stat().st_size > 4096:
        raise ValueError("Invalid manifest")
    info = json.loads(meta.read_text(encoding="utf8"))
    if (
        info.get("file") != name
        or info.get("schema") != len(MIGRATIONS)
        or info.get("bytes") != snap.stat().st_size
        or info.get("sha256") != checksum(snap)
    ):
        raise ValueError("Snapshot checksum or metadata mismatch")
    with closing(connect(snap, "ro")) as source:
        if validate(source) != info.get("sessions"):
            raise ValueError("Snapshot session count mismatch")
        yield source


def audit(db, message):
    db.execute("INSERT INTO audit_logs(action) VALUES(?)", (message,))


def restore(base, name, confirm=None):
    path = live_path(base)
    with verified_snapshot(base, name) as source:
        count = validate(source)
        if confirm != name:
            return {"dry_run": True, "restore": name, "sessions": count}
        previous = None
        if path.exists():
            with closing(connect(path, "rw")) as current:
                previous = backup(base, current)
        else:
            if any(
                (base / (path.name + suffix)).exists()
                for suffix in ("-shm", "-wal", "-journal")
            ):
                raise ValueError("Orphan SQLite files, recovery required")
            path.touch(mode=0o600, exist_ok=False)
        with closing(connect(path, "rw")) as db:
            source.backup(db)
            if validate(db) != count:
                raise ValueError("Restored database failed validation")
            with db:
                audit(db, "restore " + name)
        return {"restored": name, "sessions": count, "safety_backup": previous}


def purge(base, db, days, confirm=None):
    if not 1 <= days <= 36500:
        raise ValueError("Retention must be 1 to 36500 days")
    # Retention starts on ingestion. Old timestamps in newly imported traces do not cause deletion.
    now_ms = time.time_ns() // 1_000_000
    cutoff = now_ms - days * 86_400_000
    count = db.execute(
        "SELECT count(*) FROM monitoring_sessions WHERE created < ?", (cutoff,)
    ).fetchone()[0]
    result = {"dry_run": confirm != "PURGE", "cutoff_ms": cutoff, "sessions": count}
    if result["dry_run"] or count == 0:
        return result
    result["safety_backup"] = backup(base, db)
    with db:
        db.execute("BEGIN IMMEDIATE")
        changed = db.execute(
            "DELETE FROM monitoring_sessions WHERE created < ?", (cutoff,)
        ).rowcount
        if changed != count:
            raise ValueError("Workspace changed during maintenance")
        audit(db, f"retention purge {changed} sessions older than {days} days")
        validate(db)
    return result


def run(args, root=PROJECT):
    base = data_path(root)
    with workspace_lock(base):
        if args.operation == "restore":
            return restore(base, args.name, args.confirm)
        mode = "ro" if args.operation == "purge" and args.confirm != "PURGE" else "rw"
        with closing(connect(live_path(base), mode)) as db:
            validate(db)
            if args.operation == "backup":
                name = backup(base, db)
                with db:
                    audit(db, "backup " + name)
                return {"backup": name}
            return purge(base, db, args.days, args.confirm)


def parser():
    p = ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="operation", required=True)
    sub.add_parser("backup")
    restore_cli = sub.add_parser("restore")
    restore_cli.add_argument("name")
    restore_cli.add_argument("--confirm", metavar="BACKUP_BASENAME")
    purge_cli = sub.add_parser("purge")
    purge_cli.add_argument("--days", type=int, required=True)
    purge_cli.add_argument("--confirm", choices=["PURGE"])
    return p


if __name__ == "__main__":
    try:
        print(json.dumps(run(parser().parse_args()), indent=2))
    except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        raise SystemExit(str(exc))
