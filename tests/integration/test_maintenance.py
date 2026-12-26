"""Only use a throwaway workspace below tests/integration, never the developer database."""

import hashlib
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts import maintenance as m


class Maintenance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / ".data"
        self.data.mkdir()
        self.db = self.data / "iotguard.sqlite"
        self.capture = self.root / "original.pcap"
        self.capture.write_bytes(b"test fixture remains untouched")
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            for script in m.MIGRATIONS:
                db.executescript(script.read_bytes().decode("utf-8-sig"))
            db.execute(
                "CREATE TABLE _sqlx_migrations(version INTEGER PRIMARY KEY, success INTEGER, checksum BLOB)"
            )
            db.executemany(
                "INSERT INTO _sqlx_migrations VALUES(?,1,?)",
                [(i,hashlib.sha384(script.read_bytes()).digest()) for i,script in enumerate(m.MIGRATIONS,1)],
            )
            db.execute(
                "INSERT INTO monitoring_sessions(id,name,source,start,end,size,created) VALUES('old','A','Imported',0,1,100,1)"
            )
            db.execute(
                "INSERT INTO monitoring_sessions(id,name,source,start,end,size) VALUES('new','B','Imported',1,2,100)"
            )
            db.execute(
                "INSERT INTO capture_files VALUES('old',?,100)", (str(self.capture),)
            )
            db.execute(
                """INSERT INTO network_flows VALUES('old',0,'{"ts":1,"src":"s","dst":"d"}')"""
            )
            db.execute("INSERT INTO dns_queries VALUES('old',0,'unit.test')")
            db.execute("INSERT INTO devices VALUES('old','dev','{}')")
            db.execute("INSERT INTO feature_windows VALUES('old','dev',1,60,'{}')")
            db.execute("INSERT INTO alerts VALUES('old','a','dev',NULL,'{}')")
            db.execute("INSERT INTO alert_notes VALUES('old','a','New','review')")
            db.execute("INSERT INTO alert_evidence VALUES('old','a',0,'evidence')")

    def cmd(self, *args):
        return m.run(m.parser().parse_args(args), root=self.root)

    def count(self, table):
        with closing(sqlite3.connect(self.db)) as db:
            return db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]

    def test_backup_and_restore_with_confirmation(self):
        name = self.cmd("backup")["backup"]
        self.assertTrue((self.data / "backups" / name).is_file())
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM monitoring_sessions WHERE id='new'")
        self.assertTrue(self.cmd("restore", name)["dry_run"])
        self.assertTrue(self.cmd("restore", name, "--confirm", "wrong")["dry_run"])
        self.assertEqual(self.count("monitoring_sessions"), 1)
        result = self.cmd("restore", name, "--confirm", name)
        self.assertEqual(result["sessions"], 2)
        self.assertEqual(self.count("monitoring_sessions"), 2)
        self.assertEqual(self.count("alert_evidence"), 1)
        self.assertTrue((self.data / "backups" / result["safety_backup"]).is_file())

    def test_purge_is_dry_by_default_and_cascades(self):
        self.assertEqual(self.cmd("purge", "--days", "14")["sessions"], 1)
        self.assertEqual(self.count("monitoring_sessions"), 2)
        self.assertFalse((self.data / "backups").exists())
        result = self.cmd("purge", "--days", "14", "--confirm", "PURGE")
        self.assertEqual(result["sessions"], 1)
        self.assertEqual(self.count("monitoring_sessions"), 1)
        for table in [
            "devices",
            "feature_windows",
            "alerts",
            "network_flows",
            "dns_queries",
            "alert_evidence",
            "alert_notes",
            "capture_files",
        ]:
            self.assertEqual(self.count(table), 0, table)
        self.assertEqual(self.capture.read_bytes(), b"test fixture remains untouched")
        self.assertEqual(self.count("audit_logs"), 1)
        self.assertTrue((self.data / "backups" / result["safety_backup"]).is_file())

    def test_refuse_invalid_input_and_links(self):
        for name in ["..", "../app.sqlite", "x.sqlite", str(self.db)]:
            with self.assertRaises(ValueError):
                self.cmd("restore", name)
        for days in ["-1", "0", "36501"]:
            with self.assertRaises(ValueError):
                self.cmd("purge", "--days", days)
        os.link(self.db, self.root / "linked")
        with self.assertRaises(ValueError):
            self.cmd("backup")

    def test_lock_prevents_maintenance(self):
        with m.workspace_lock(self.data), self.assertRaises(RuntimeError):
            self.cmd("backup")

    def test_reject_corrupted_backup(self):
        name = self.cmd("backup")["backup"]
        (self.data / "backups" / name).write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            self.cmd("restore", name, "--confirm", name)
        self.assertEqual(self.count("monitoring_sessions"), 2)

    def test_reject_incompatible_schema_and_foreign_keys(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO dns_queries VALUES('missing',0,'unit.test')")
        with self.assertRaisesRegex(ValueError, "Foreign key"):
            self.cmd("backup")
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE malformed(id INTEGER)")
        with self.assertRaisesRegex(ValueError, "layout"):
            self.cmd("backup")

    def test_missing_database_recovery(self):
        name = self.cmd("backup")["backup"]
        self.db.rename(self.root / "simulate-missing.sqlite")
        self.assertIsNone(self.cmd("restore", name, "--confirm", name)["safety_backup"])
        self.assertEqual(self.count("monitoring_sessions"), 2)


if __name__ == "__main__":
    unittest.main()
