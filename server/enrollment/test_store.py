"""Exercise the compiled SQLite receiver in separate processes and temporary databases."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
IDS = ["1", "2", "3", "local-test-account"]


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "account.db"
        self.token_file = self.db.with_suffix(".token")
        self.admin("init")
        self.issue()
        self.token = self.token_file.read_text().strip()

    def admin(self, *args, check=True):
        return subprocess.run([sys.executable, HERE / "enrollment.py", "--database", self.db, *args],
                              check=check, capture_output=True, text=True)

    def issue(self, path=None, check=True):
        return self.admin("issue", "--node", IDS[0], "--fabric", IDS[1], "--service", IDS[2],
                          "--account", IDS[3], "--token-file", path or self.token_file, check=check)

    def bind(self, ids=IDS, token=None, db=None):
        return subprocess.run([os.environ["GUARD_STORE_TEST_DRIVER"], str(db or self.db), *ids],
                              input=self.token if token is None else token, text=True, timeout=5).returncode

    def record(self):
        return json.loads(self.admin("status").stdout)[0]

    def test_issued_intent_is_pending_and_token_digest_is_private(self):
        self.assertIsNone(self.record()["bound_at"])
        self.assertEqual(self.token_file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.token.encode(), self.db.read_bytes())

    def test_commit_survives_restart_and_duplicate_delivery(self):
        self.assertEqual(self.bind(), 1)
        bound = self.record()
        self.assertIsInstance(bound["bound_at"], int)
        self.assertEqual(self.bind(), 1)
        self.assertEqual(self.record(), bound)

    def test_wrong_node_fabric_service_account_or_token_is_denied(self):
        for index in range(4):
            ids = IDS.copy()
            ids[index] = "89"
            self.assertEqual(self.bind(ids), 0)
        self.assertEqual(self.bind(token="0" * 64), 0)
        self.assertEqual(self.bind(token="short"), 0)
        self.assertIsNone(self.record()["bound_at"])

    def test_expired_intent_is_denied(self):
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE enrollment SET expires_at=0")
        self.assertEqual(self.bind(), 0)
        self.assertIsNone(self.record()["bound_at"])

    def test_nonexistent_database_is_a_failure_and_is_not_created(self):
        missing = self.db.with_suffix(".missing")
        self.assertEqual(self.bind(db=missing), 2)
        self.assertFalse(missing.exists())

    def test_concurrent_retries_commit_one_binding(self):
        with ThreadPoolExecutor(4) as workers:
            attempts = list(workers.map(lambda _: self.bind(), range(4)))
        self.assertEqual(attempts, [1] * 4)
        self.assertEqual(len(json.loads(self.admin("status").stdout)), 1)

    def test_existing_record_cannot_be_reassigned(self):
        self.assertEqual(self.bind(), 1)
        second = self.db.with_suffix(".another-token")
        self.assertNotEqual(self.issue(second, check=False).returncode, 0)
        self.assertFalse(second.exists())
        self.assertIsNotNone(self.record()["bound_at"])


if __name__ == "__main__":
    unittest.main()
