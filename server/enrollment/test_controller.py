from pathlib import Path
import tempfile
import unittest

from guard_status import controller_record, NODE


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "controller.sqlite"
        self.snapshot = {"node": f"{NODE:016x}", "fabric": "fixture-fabric", "verified_at": "2026-11-25T19:00:00+00:00"}

    def test_read_does_not_establish_a_binding(self):
        self.assertIsNone(controller_record(self.db, "owner", self.snapshot))
        self.assertFalse(self.db.exists())

    def test_link_persists_and_fresh_reads_keep_initial_timestamp(self):
        bound = controller_record(self.db, "owner", self.snapshot, link=True)
        newer = dict(self.snapshot, verified_at="2026-11-25T19:01:00+00:00")
        controller_record(self.db, "owner", newer)
        saved = controller_record(self.db, "owner")
        self.assertEqual(saved["linked_at"], bound["linked_at"])
        self.assertEqual(saved["last_verified_at"], newer["verified_at"])

    def test_different_node_owner_or_fabric_does_not_replace_a_binding(self):
        original = controller_record(self.db, "owner", self.snapshot, link=True)
        for owner, changes in [("other", {}), ("owner", {"node": "different"}), ("owner", {"fabric": "different"})]:
            with self.subTest(owner=owner, changes=changes), self.assertRaises(ValueError):
                controller_record(self.db, owner, dict(self.snapshot, **changes), link=True)
        self.assertEqual(controller_record(self.db, "owner"), original)


if __name__ == "__main__":
    unittest.main()
