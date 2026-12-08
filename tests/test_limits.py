# 1.2 limits and alerts: daily budget per honeypot, blocklist growth, disk, login attempts per IPv6 /64. Made-up data.
import json, time, unittest
from unittest.mock import patch

from tests.helpers import app
from tests.test_v0491 import Mem, event

DAY = 86400
NOON = 1796731200 + 43200          # a fixed day, so midnight cannot pass during a test


class Budget(Mem):
    def rows(self, n, tag="r", ts=None):
        return [event("%s%d" % (tag, i), (ts or time.time()) - i, ip="45.11.%d.%d" % (i // 250, i % 250 + 1)) for i in range(n)]

    def go(self, rows, now):
        keep, held, st = app.sync_budget(self.con, rows, now)
        app.set_meta(self.con, "sync_day", json.dumps(st))
        return keep, held

    def test_codex_120(self):
        app.set_meta(self.con, "last_success", "1")
        a, b, c = self.rows(3)
        with patch.object(app, "NEW_IPS_DAY", 2), patch.object(app, "EVENTS_DAY", 0):
            app.sync_budget(self.con, [a, b], NOON)                                     # never stored: costs nothing
            self.assertEqual(len(self.go([a, a, b, c, c], NOON)[1]), 1)
            self.assertTrue(app.sync_budget_problem(self.con, NOON))
            self.go([], NOON)                                                           # the export is empty again
            self.assertFalse(app.sync_budget_problem(self.con, NOON))
            app.set_meta(self.con, "sync_day", json.dumps({"day": app.utc_day(NOON), "held": 3}))
            self.assertFalse(app.sync_budget_problem(self.con, NOON))
            self.assertEqual(len(app.sync_budget(self.con, [a, b], NOON)[0]), 2)
            with patch.object(app, "RETENTION_DAYS", 7):
                old = self.rows(5, "old", time.time() - 9 * DAY)
                self.assertFalse(app.sync_budget(self.con, old + [a, b], NOON + DAY)[1])

    def test_new_addresses_wait_and_come_back(self):
        rows = self.rows(30)
        with patch.object(app, "NEW_IPS_DAY", 10), patch.object(app, "EVENTS_DAY", 0):
            self.assertEqual(app.sync_budget(self.con, rows)[:2], (rows, set()))        # first sync: the history is free
            app.set_meta(self.con, "last_success", "1")
            keep, held = self.go(rows, NOON)
            self.assertEqual((len(keep), len(held)), (10, 20))
            app.store(self.con, keep)
            self.assertIn("20 log lines wait", app.sync_budget_problem(self.con, NOON))
            keep, held = self.go(rows, NOON)                          # sent again: known lines are free
            self.assertEqual((len(keep), len(held)), (10, 20))
            same = [event("more", time.time(), ip=rows[0][2])]
            self.assertEqual(app.sync_budget(self.con, same, NOON)[0], same)            # a known attacker still gets in
            keep, held = self.go(rows, NOON + DAY)
            self.assertEqual((len(keep), len(held)), (20, 10))

    def test_old_counted_lines_are_not_counted_again(self):
        # First counted while fresh, then the same lines come back after a restart when capped_seen has let go of them.
        old = time.time() - 17 * DAY
        rows = [event("o%d" % i, old + i / 100) for i in range(10)]
        with patch.object(app, "DECOY_CAP", 3), patch.object(app, "RETENTION_DAYS", 0):
            with patch.object(app.time, "time", lambda: old + 60):
                app.store(self.con, rows)
            for _ in range(3):
                app.retention(self.con)
                self.assertEqual(self.con.execute("SELECT COUNT(*) FROM capped_seen").fetchone()[0], 0)
                app.store(self.con, rows)
            self.assertEqual(tuple(self.con.execute("SELECT kept, dropped FROM capped").fetchone()), (3, 7))

    def test_events(self):
        app.set_meta(self.con, "last_success", "1")
        with patch.object(app, "NEW_IPS_DAY", 0), patch.object(app, "EVENTS_DAY", 5):
            keep, held = self.go(self.rows(8), NOON)
        self.assertEqual((len(keep), len(held)), (5, 3))


class Blocklist(Mem):
    def run_days(self, sizes, t=NOON):
        out = []
        for i, n in enumerate(sizes):
            with patch.object(app, "blocklist_ips", lambda *a, **k: ["x"] * n):
                out.append(app.blocklist_problem(self.con, t + i * DAY))
        return out

    def test_steady_growth_is_fine_and_a_jump_is_not(self):
        got = self.run_days([1000, 1300, 1650, 1900, 2200, 2500, 6000])
        self.assertEqual(got[:-1], [""] * 6)
        self.assertIn("grew by", got[-1])

    def test_new_install_and_full_list(self):
        self.assertEqual(self.run_days([0, 2000, 4000]), [""] * 3)
        with patch.object(app, "BL_MAX", 100):
            self.assertIn("limit", self.run_days([100], NOON + 9 * DAY)[0])

    def test_codex_120_pause_flicker_and_damage(self):
        self.run_days([1000, 1010, 1020, 1030, 1040])
        self.assertEqual(self.run_days([9000], NOON + 14 * DAY), [""])                 # nothing from yesterday to compare with
        app.set_meta(self.con, "bl_growth", json.dumps({"at": "damaged", "hist": [["x", 1], 5]}))
        self.assertEqual(self.run_days([1000, 1010, 1020, 1030, 1040]), [""] * 5)
        got = []
        for i, n in enumerate((1600, 1520, 1300)):
            with patch.object(app, "blocklist_ips", lambda *a, **k: ["x"] * n):
                got.append(bool(app.blocklist_problem(self.con, NOON + 5 * DAY + i * 3700)))
        self.assertEqual(got, [True, True, False])

    def test_other_settings_start_over(self):
        self.run_days([1000] * 6)
        with patch.object(app, "tor_bl", lambda c: "other"):
            self.assertEqual(self.run_days([9000], NOON + 6 * DAY), [""])


class Small(Mem):
    def test_ipv6_attempts_per_64(self):
        app._fails.clear()
        self.addCleanup(app._fails.clear)
        self.assertEqual([app.reserve_attempt("2001:db8:1:2::%x" % i) for i in range(1, 8)], [True] * 5 + [False] * 2)
        self.assertTrue(app.reserve_attempt("2001:db8:1:3::1"))
        self.assertEqual(app.attempt_key("::ffff:192.0.2.1"), "192.0.2.1")
        self.assertEqual(app.attempt_key("fe80::1%eth0"), "fe80::/64")
        self.assertEqual(app.attempt_key("odd"), "odd")
        app.release_attempt("2001:db8:1:2::99")
        self.assertTrue(app.reserve_attempt("2001:db8:1:2::98"))

    def test_disk_and_tables(self):
        with patch.object(app, "disk_growth", lambda c: (400 * 1048576, None, 0)):
            self.assertIn("nearly full", app.disk_problem(self.con))
        with patch.object(app, "disk_growth", lambda c: (3000 * 1048576, 1000 * 1048576, 14)):
            self.assertIn("about 3 days", app.disk_problem(self.con))
        with patch.object(app, "disk_growth", lambda c: (9000 * 1048576, -5, 14)):
            self.assertEqual(app.disk_problem(self.con), "")
        app.note_tables(self.con)
        app.set_meta(self.con, "table_sizes", json.dumps({"day": "x", "top": [["events", 300 << 20], ["odd", 5]]}))
        self.assertEqual(app.tables_note(self.con), "events 300 MB")


if __name__ == "__main__":
    unittest.main()
