# 1.3: connect and closed lines of old sessions live on in the session row, and come back exactly the same.
import json, os, subprocess, sys, time, unittest
from unittest import mock

from tests.helpers import app
from tests.test_v047 import clean

IP, OLD = "203.0.113.10", 40 * 86400


def line(eid, t, sid, **kw):
    return json.dumps(dict({"eventid": eid, "src_ip": IP, "session": sid, "timestamp":
                            app.datetime.fromtimestamp(t, app.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}, **kw))


def session(t, sid, port=2225, dur=12.847):
    return [line("cowrie.session.connect", t, sid, protocol="ssh", dst_port=port, src_port=40001),
            line("cowrie.client.version", t + .1, sid, version="SSH-2.0-Go"),
            line("cowrie.login.failed", t + 1, sid, username="root", password="x"),
            line("cowrie.session.closed", t + 12.847, sid, duration=dur)]


class Fold(unittest.TestCase):
    def setUp(self):
        self.con = app.connect()
        self.wipe()
        self.t = round(time.time() - OLD, 3)
        self.now = time.time() - 60

    def tearDown(self):
        self.wipe()

    def wipe(self):
        clean(self.con)
        with self.con:
            for t in ("events", "sessions", "ips"):
                self.con.execute("DELETE FROM " + t)

    def add(self, lines):
        rows, _ = app.parse_export("##COWRIE\n" + "\n".join(lines) + "\n", set())
        n = app.store(self.con, rows)
        app.store_sports(self.con, app.parse_export.sports)
        return n

    def newer(self, v="x"):                              # the newest event is never folded
        self.add([line("cowrie.client.version", self.now, "ffff", version=v)])

    def state(self):
        q = lambda s: [tuple(x) for x in self.con.execute(s)]
        d = app.export_ip(IP)
        d.pop("exported")
        return (q("SELECT * FROM events_all ORDER BY ts, kind"), q("SELECT * FROM ips"), d, app.export_csv(d),
                app.report_parts(self.con, IP), app.events_stored(self.con), app.first_event(self.con),
                q("SELECT session,ip,start,end,proto,port,version,duration,logins_ok,logins_fail,cmds FROM sessions ORDER BY session"))

    def raw(self):
        return self.con.execute("SELECT COUNT(*) FROM events WHERE kind IN ('connect','closed')").fetchone()[0]

    def test_everything_reads_the_same_after_folding(self):
        self.add(session(self.t, "aaaa") + session(self.t + 100, "bbbb", dur=3.5))
        self.newer()
        before = self.state()
        self.assertEqual(self.raw(), 4)
        self.assertEqual(app.fold_sessions(self.con), 2)
        self.assertEqual(self.raw(), 0)
        self.assertEqual(self.state(), before)
        self.assertIn("40001", before[3])
        self.assertEqual(app.fold_sessions(self.con), 0)

    def test_report_of_an_attacker_that_only_connected(self):
        s = session(self.t, "aaaa")
        self.add([s[0], s[3]])
        with self.con:                                   # the newest event of all, so no other address is needed
            self.con.execute("INSERT INTO events(h,ts,ip,src,kind) VALUES('zz',?,'203.0.113.11','endlessh','tarpit_open')", (time.time(),))
        before = app.report_parts(self.con, IP)
        self.assertEqual(app.fold_sessions(self.con), 1)
        self.assertIsNotNone(before)
        self.assertEqual(app.report_parts(self.con, IP), before)

    def test_recent_and_odd_sessions_are_left_alone(self):
        self.add(session(time.time() - 30 * 86400, "new1"))
        self.add(session(self.t, "open")[:3])                                       # never closed
        self.add(session(self.t, "twice") + [line("cowrie.session.closed", self.t + 14, "twice", duration=14)])
        self.add(session(self.t, "late") + [line("cowrie.client.version", self.t + 20, "late", version="y")])
        self.newer()
        n = self.raw()
        self.assertEqual(app.fold_sessions(self.con), 0)
        self.assertEqual(self.raw(), n)

    def test_the_same_lines_again_are_not_new(self):
        s = session(self.t, "aaaa")
        self.add(s)
        self.newer()
        app.fold_sessions(self.con)
        before = self.state()
        self.assertEqual(self.add(s), 0)
        self.assertEqual(self.raw(), 0)
        self.assertEqual(self.state(), before)
        rows, _ = app.parse_export("##COWRIE\n" + "\n".join(s) + "\n", set())
        app.set_meta(self.con, "last_success", "1")
        self.assertEqual(app.sync_budget(self.con, rows)[2]["events"], 0)

    def test_a_late_line_inside_the_session(self):
        s = session(self.t, "aaaa")
        cmd = line("cowrie.command.input", self.t + 5, "aaaa", input="uname -a")
        self.add(s + [cmd])
        self.newer()
        want = self.state()
        self.wipe()
        self.add(s)
        self.newer()
        app.fold_sessions(self.con)
        self.assertEqual(self.add([cmd]), 1)
        got = self.state()
        self.assertEqual(got[1:], want[1:])
        self.assertEqual(self.raw(), 0)

    def test_a_late_line_after_the_session_unfolds_it(self):
        s, late = session(self.t, "aaaa"), line("cowrie.client.version", self.t + 30, "aaaa", version="z")
        self.add(s + [late])
        self.newer()
        want = self.state()
        self.wipe()
        self.add(s)
        self.newer()
        app.fold_sessions(self.con)
        self.add([late])
        self.assertEqual(self.state(), want)
        self.assertEqual(self.raw(), 2)

    def test_a_late_second_closed_line_does_not_replace_the_first(self):
        # Codex 130 F1: compared with a database that never folded anything.
        late = line("cowrie.session.closed", self.t + 5, "aaaa", duration=5.0)
        self.add(session(self.t, "aaaa"))
        self.newer()
        self.add([late])
        want = self.state()
        self.wipe()
        self.add(session(self.t, "aaaa"))
        self.newer()
        self.assertEqual(app.fold_sessions(self.con), 1)
        self.add([late])
        self.assertEqual(self.state(), want)
        app.fold_sessions(self.con)
        self.assertEqual(self.state(), want)

    def test_the_same_lines_after_unfolding_are_not_new(self):
        # Codex 130 F2
        self.add(session(self.t, "aaaa"))
        self.newer()
        app.fold_sessions(self.con)
        self.add([line("cowrie.client.version", self.t + 60, "aaaa", version="late")])
        before = self.state()
        self.assertEqual(self.raw(), 2)
        self.assertEqual(self.add(session(self.t, "aaaa")), 0)
        self.assertEqual(self.state(), before)

    def test_retention_inside_a_folded_session(self):
        # Codex 130 F3: the limit falls between connect and closed; the same as without folding.
        def run(fold):
            self.wipe()
            self.add(session(self.t, "aaaa"))
            self.newer()
            if fold:
                self.assertEqual(app.fold_sessions(self.con), 1)
            with mock.patch.object(app, "RETENTION_DAYS", (time.time() - self.t - 5) / 86400):
                app.retention(self.con)
            return self.state()
        want = run(False)
        self.assertEqual(run(True), want)
        self.assertAlmostEqual(want[6], self.t + 12.847, 3)

    def test_unfold_gives_back_the_original_rows(self):
        # Codex 130 F7: needed before going back to a version from before 1.3.
        q = lambda: sorted(tuple(x) for x in self.con.execute("SELECT * FROM events"))
        self.add(session(self.t, "aaaa") + session(self.t + 100, "bbbb"))
        self.newer()
        before = q()
        self.assertEqual(app.fold_sessions(self.con), 2)
        with mock.patch.object(app.fcntl, "flock"), mock.patch.object(app, "need_service_user"):
            app.unfold_db()
        self.assertEqual(q(), before)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM folded_ids").fetchone()[0], 0)
        self.newer("y")
        self.assertEqual(app.fold_sessions(self.con), 2)

    def test_folded_by_130_without_ids(self):
        self.add(session(self.t, "aaaa"))
        self.newer()
        app.fold_sessions(self.con)
        with self.con:
            self.con.execute("DELETE FROM folded_ids")
        before = self.state()
        self.assertEqual(self.add(session(self.t, "aaaa")), 0)
        self.add([line("cowrie.client.version", self.t + 60, "aaaa", version="late")])
        self.assertEqual(self.raw(), 2)
        self.assertEqual(self.add(session(self.t, "aaaa")), 0)
        self.assertEqual(self.state()[0][:4], before[0][:4])

    def test_import_of_older_lines_starts_over(self):         # Codex 130 F6
        self.add(session(self.t, "aaaa"))
        self.newer()
        self.assertEqual(app.fold_sessions(self.con, secs=20), 1)
        self.add(session(self.t - 90000, "bbbb"))
        self.newer("y")
        self.assertEqual(app.fold_sessions(self.con, secs=20), 1)

    def test_goes_through_everything_again_after_a_week(self):   # Codex 130 F6: too young when the position passed it
        self.add(session(self.t, "aaaa"))
        self.newer()
        app.set_meta(self.con, "fold_pos", json.dumps([self.t + 1, "zz"]))
        app.set_meta(self.con, "fold_full", str(time.time() - 86400))
        self.assertEqual(app.fold_sessions(self.con, secs=20), 0)
        app.set_meta(self.con, "fold_full", str(time.time() - 8 * 86400))
        self.assertEqual(app.fold_sessions(self.con, secs=20), 1)

    def test_someone_writes_while_it_reads(self):             # Codex 130 F5, F9
        self.add(session(self.t, "aaaa"))
        with self.con:
            self.con.execute("UPDATE events SET sport=NULL")
        self.newer()
        other, real, did = app.connect(), app.HEX40, []

        class Late(str):                                      # bound when the pairs are read: the port arrives right then
            def __conform__(s, proto):
                if not did:
                    did.append(1)
                    with other:
                        other.execute("UPDATE events SET sport=40001 WHERE kind='connect'")
                return str(s)
        with mock.patch.object(app, "HEX40", Late(real)):
            app.fold_sessions(self.con)
        other.close()
        self.assertEqual([x[0] for x in self.con.execute("SELECT sport FROM events_all WHERE kind='connect'")], [40001])

    def test_retention_removes_folded_sessions(self):
        self.add(session(self.t, "aaaa"))
        self.newer()
        app.fold_sessions(self.con)
        with mock.patch.object(app, "RETENTION_DAYS", 38):
            app.retention(self.con)
        self.assertIsNone(self.con.execute("SELECT 1 FROM events_all WHERE session='aaaa'").fetchone())
        self.assertIsNone(self.con.execute("SELECT 1 FROM sessions WHERE session='aaaa'").fetchone())

    def test_goes_on_where_it_stopped(self):
        for i in range(6):
            self.add(session(self.t + i * 100, "s%03d" % i))
        self.newer()
        app.set_meta(self.con, "fold_pos", "")
        before = self.state()
        clock = iter(range(0, 1000, 15))                 # every look at the clock is 15 s later: one step fits in 20 s
        with mock.patch.object(app.time, "monotonic", lambda: next(clock)), mock.patch.object(app.time, "sleep"):
            self.assertEqual(app.fold_sessions(self.con, secs=20, step=2), 2)
            self.assertEqual(app.fold_sessions(self.con, secs=20, step=2), 2)
            self.assertEqual(self.state(), before)
            self.assertEqual(app.fold_sessions(self.con, secs=20, step=2), 2)
            self.assertEqual(app.fold_sessions(self.con, secs=20, step=2), 0)
        self.assertEqual(self.raw(), 0)
        self.assertEqual(self.state(), before)

    def test_the_newest_event_stays(self):
        self.add(session(self.t, "aaaa"))
        self.assertEqual(app.fold_sessions(self.con), 0)

    def test_compact_refuses_while_running(self):
        import fcntl
        with mock.patch.object(app, "need_service_user"), open(os.path.join(app.DATA, ".running"), "a") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            with self.assertRaises(SystemExit) as e:
                app.compact_db()
            self.assertIn("running", str(e.exception))
