# 1.4: Inside, tripwire ports for the LAN. Real sockets on loopback, with the "this machine itself" filter opened for the test.
import json, os, socket, threading, time, unittest
from unittest import mock

from tests.helpers import app

A, B, PUB = "192.168.7.20", "192.168.7.21", "203.0.113.77"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self.con = app.connect()
        self.wipe()
        self.now = time.time()
        self.sent = []
        self.down = False
        for p in (mock.patch.object(app, "NTFY_URL", "http://ntfy.example/x"), mock.patch.object(app, "ntfy_post", self.post),
                  mock.patch.object(app, "inside_macs", lambda: self.macs)):
            p.start()
            self.addCleanup(p.stop)
        self.macs = {}

    def tearDown(self):
        self.wipe()
        self.con.close()

    def wipe(self):
        with self.con:
            self.con.execute("DELETE FROM inside_hits")
            self.con.execute("DELETE FROM inside_dev")
            self.con.execute("DELETE FROM meta WHERE k LIKE 'inside%'")

    def post(self, body, title, prio=3):
        if self.down:
            raise OSError("down")
        self.sent.append((body, title, prio))

    def hit(self, ip, *ports, at=0):
        t = self.now + at
        app.inside_store(self.con, {(ip, app.utc_day(t), p): [1, t, t] for p in ports})

    def alert(self, at):
        n = len(self.sent)
        app.inside_alert(self.con, self.now + at)
        return self.sent[n:]


class Alerts(Base):
    def test_first_touch_then_quiet_then_a_summary(self):
        self.hit(A, 445)
        (body, title, prio), = self.alert(1)
        self.assertIn(A + ": 445 (smb)", body)
        self.assertEqual(prio, 4)
        self.assertEqual(self.alert(2), [])
        self.hit(A, 445, at=600)
        self.assertEqual(self.alert(601), [])                 # within the hour
        self.assertEqual(len(self.alert(3700)), 1)            # but not forgotten
        self.assertEqual(self.alert(9000), [])

    def test_a_scan_is_told_at_once_and_once(self):
        self.hit(A, 21)
        self.alert(1)
        self.hit(A, 23, at=5)
        self.assertEqual(self.alert(6), [])
        self.hit(A, 445, at=7)
        (body, title, prio), = self.alert(8)
        self.assertEqual(prio, 5)
        self.assertIn("scanning", title)
        self.assertIn("21", body)
        self.hit(A, 3389, at=9)
        self.assertEqual(self.alert(10), [])

    def test_failed_alert_is_kept(self):
        self.hit(A, 445)
        self.down = True
        self.assertFalse(app.inside_alert(self.con, self.now + 1))
        self.down = False
        self.assertEqual(len(self.alert(60)), 1)

    def test_a_hit_stored_while_the_alert_goes_out_is_not_lost(self):
        self.hit(A, 21)
        self.alert(5)
        self.hit(A, 23, at=4)                                 # connected before the alert, written after it
        self.assertEqual(len(self.alert(3700)), 1)

    def test_clock_set_back(self):                           # Codex 130 I1
        self.hit(A, 445)
        self.alert(1)
        self.hit(A, 3389, at=-120)
        self.assertEqual(len(self.alert(-119)), 1)

    def test_scan_is_seen_after_a_delayed_first_alert(self):  # Codex 130 I2
        self.hit(A, 21, 23)
        self.down = True
        self.alert(1)
        self.down = False
        self.assertEqual(self.alert(180)[0][2], 4)
        self.hit(A, 445, at=181)
        self.assertEqual(self.alert(182)[0][2], 5)

    def test_sent_once_when_the_note_of_it_fails_at_first(self):  # Codex 130 I9
        self.hit(A, 445)
        real, n = app.ports_text, []

        def shaky(p):
            n.append(1)
            if len(n) == 1:
                raise app.sqlite3.OperationalError("database is locked")
            return real(p)
        with mock.patch.object(app, "ports_text", shaky):
            self.assertEqual(len(self.alert(1)), 1)
        self.assertEqual(self.alert(2), [])

    def test_known_and_back(self):
        self.hit(A, 445)
        app.inside_device({"ip": A, "do": "known", "name": "Pi <b>"})
        self.assertEqual(self.alert(1), [])
        app.inside_device({"ip": A, "do": "alert"})
        self.assertEqual(self.alert(2), [])                   # what it did while known is not news
        self.hit(A, 445, at=30)
        self.assertIn("Pi <b>", self.alert(31)[0][0])

    def test_another_machine_on_a_known_address(self):
        self.macs = {A: "aa:aa:aa:aa:aa:aa"}
        self.hit(A, 445)
        app.inside_device({"ip": A, "do": "known", "name": "Pi"})
        self.hit(A, 445, at=5)
        self.assertEqual(self.alert(6), [])
        self.macs = {A: "bb:bb:bb:bb:bb:bb"}
        self.hit(A, 445, at=10)
        (body, _t, _p), = self.alert(11)
        self.assertNotIn("Pi", body)

    def test_new_machine_does_not_inherit_the_ports(self):   # Codex 130 I3
        self.macs = {A: "aa:aa:aa:aa:aa:aa"}
        self.hit(A, 21, 23, 445)
        app.inside_device({"ip": A, "do": "known", "name": "Pi"})
        self.macs = {A: "bb:bb:bb:bb:bb:bb"}
        self.hit(A, 3389, at=10)
        (body, _t, prio), = self.alert(11)
        self.assertEqual(prio, 4)
        self.assertNotIn("445", body)

    def test_without_ntfy_old_news_is_not_sent_later(self):
        self.hit(A, 445)
        with mock.patch.object(app, "NTFY_URL", ""):
            app.inside_alert(self.con, self.now + 1)
        self.assertEqual(self.alert(2), [])

    def test_many_devices_one_message(self):
        for i in range(30):
            self.hit("192.168.7.%d" % (100 + i), 445)
        (body, _t, _p), = self.alert(1)
        self.assertIn("+10 more", body)

    def test_internet_address_is_pointed_out(self):
        self.hit("8.8.4.4", 445)
        self.assertIn("port forward", self.alert(1)[0][0])


class Store(Base):
    def test_kept_apart_from_attackers(self):
        self.hit("8.8.4.4", 445)
        self.hit(A, 445)
        for t in ("ips", "events", "fw", "enrich"):
            self.assertIsNone(self.con.execute("SELECT 1 FROM %s WHERE ip IN ('8.8.4.4', ?)" % t, (A,)).fetchone(), t)
        self.assertNotIn("8.8.4.4", app.blocklist_ips(self.con, 0, 30, True, True))

    def test_retention_and_limit(self):
        self.hit(A, 445, at=-100 * 86400)
        self.hit(B, 445, at=-100 * 86400)
        app.inside_device({"ip": B, "do": "known", "name": "nas"})
        self.alert(1)
        app.inside_retention(self.con)
        self.assertEqual([x[0] for x in self.con.execute("SELECT ip FROM inside_dev")], [B])      # known stays known
        self.assertIn("<b>nas</b>", app.v_inside())
        with mock.patch.object(app, "INSIDE_MAX_DEV", 2):
            self.hit("192.168.7.50", 445)
            self.hit("192.168.7.51", 445)                     # nobody was told about .50 yet, so it stays
            ips = lambda: {x[0] for x in self.con.execute("SELECT ip FROM inside_dev")}
            self.assertEqual(ips(), {B, "192.168.7.50"})
            app.inside_save({"on": "1", "ports": "21"})
            app.inside_set_state(self.con, [21], {})
            self.assertIn("no room", app.inside_problem(self.con, time.time() + 1000))
            self.alert(2)
            self.hit("192.168.7.51", 445)                     # now it makes room, the known one does not
            self.assertEqual(ips(), {B, "192.168.7.51"})

    def test_addresses(self):
        self.assertEqual(app.inside_addr("::ffff:192.168.7.20"), A)
        self.assertEqual(app.inside_addr("fe80::1%eth0"), "fe80::1")
        for x in ("127.0.0.1", "::1", "0.0.0.0", "nonsense"):
            self.assertIsNone(app.inside_addr(x))


class Form(Base):
    def test_save_and_errors(self):
        for bad in ("", "a", "0", "70000", "21;x", ",".join(map(str, range(1, 40))), str(app.PORT)):
            self.assertTrue(app.inside_save({"on": "1", "ports": bad}), bad)
        self.assertEqual(app.inside_settings(self.con)["on"], False)
        self.assertEqual(app.inside_save({"on": "1", "ports": "445, 21 21"}), "")
        c = app.inside_settings(self.con)
        self.assertEqual((c["on"], c["ports"]), (True, [21, 445]))
        self.assertEqual(app.inside_save({"on": "1", "ports": "21,445"}), "")
        self.assertEqual(app.inside_settings(self.con)["since"], c["since"])

    def test_damaged_settings(self):
        for v in ("null", "[]", "{", '{"on":1,"ports":"x","since":"y"}', '{"on":true,"ports":{"a":1}}'):
            app.set_meta(self.con, "inside", v)
            self.assertEqual(app.inside_settings(self.con)["ports"], list(app.INSIDE_PORTS))
        app.set_meta(self.con, "inside_state", '{"started":1,"ok":[21]}')
        self.assertEqual(app.inside_state(self.con), ([], {}))

    def test_pages(self):
        self.assertIn("Off", app.v_inside())
        self.assertNotIn('href="/inside"', app.page("x", ""))
        app.inside_save({"on": "1", "ports": "21,5900"})
        self.assertIn('href="/inside"', app.page("x", ""))
        app.inside_set_state(self.con, [5900], {21: "denied"})
        self.hit(A, 21, 5900)
        app.inside_device({"ip": A, "do": "known", "name": "<script>x"})
        h = app.v_inside()
        self.assertIn("&lt;script&gt;x", h)
        self.assertNotIn("<script>x", h)
        self.assertIn("CAP_NET_BIND_SERVICE", h)
        self.assertIn("tripwire ports", app.v_settings().lower())

    def test_known_devices_keep_their_buttons_behind_many_others(self):   # Codex 130 I8
        self.hit(B, 445)
        app.inside_device({"ip": B, "do": "known", "name": "nas"})
        app.inside_store(self.con, {("10.1.%d.%d" % (i // 200, i % 200), "2026-12-27", 445): [1, self.now + i, self.now + i] for i in range(210)})
        h = app.v_inside()
        self.assertIn("<b>nas</b>", h)
        self.assertIn("10 more not shown", h)

    def test_a_restart_is_not_a_recovery(self):              # Codex 130 H1
        app.inside_save({"on": "1", "ports": "21"})
        app.inside_set_state(self.con, [], {21: "in use"})
        app.set_meta(self.con, "health_alerted", '{"inside": 1}')
        self.addCleanup(app.set_meta, app.db(), "health_alerted", "{}")
        self.assertIn("21", app.inside_problem(self.con))
        app.inside_set_state(self.con, [21], {})
        self.assertEqual(app.inside_problem(self.con), "")

    def test_health_only_after_a_while(self):
        app.inside_save({"on": "1", "ports": "21"})
        app.inside_set_state(self.con, [], {21: "denied"})
        self.assertEqual(app.inside_problem(self.con), "")
        self.assertIn("21 (denied)", app.inside_problem(self.con, time.time() + 1000))
        app.inside_set_state(self.con, [21], {})
        self.assertEqual(app.inside_problem(self.con, time.time() + 1000), "")


class Listener(Base):
    def wait(self, fn, secs=15):
        end = time.time() + secs
        while time.time() < end:
            v = fn()
            if v:
                return v
            time.sleep(.05)
        self.gave_up("timed out")

    def gave_up(self, m):
        raise AssertionError(m)

    def test_end_to_end(self):
        p1, p2, busy = free_port(), free_port(), socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        p3 = busy.getsockname()[1]
        threads = []
        with mock.patch.dict(os.environ, {"HUGINN_INSIDE_BIND": "127.0.0.1"}), mock.patch.object(app, "inside_addr", lambda a: A), \
                mock.patch.object(app, "INSIDE_SETTLE", .5), mock.patch.object(app, "INSIDE_RETRY", 1):
            try:
                app.inside_save({"on": "1", "ports": "%d,%d,%d" % (p1, p2, p3)})
                threads = [threading.Thread(target=f, daemon=True) for f in (app.inside_loop, app.inside_alert_loop)]
                for t in threads:
                    t.start()
                self.wait(lambda: app.inside_state(self.con)[0] == sorted([p1, p2]))
                self.assertEqual(app.inside_state(self.con)[1], {p3: "in use"})
                c = socket.create_connection(("127.0.0.1", p1), 5)
                c.settimeout(5)
                self.assertEqual(c.recv(10), b"")                  # closed at once, nothing said
                c.close()
                body = self.wait(lambda: self.sent)[0][0]
                self.assertIn("%s: %d" % (A, p1), body)
                busy.close()                                       # a port that comes free is picked up
                self.wait(lambda: len(app.inside_state(self.con)[0]) == 3)
                app.inside_save({"ports": str(p1)})
                self.wait(lambda: app.inside_state(self.con) == ([], {}))
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", p1), 2)
            finally:
                busy.close()
                app.INSIDE_STOP.set()
                app._inside_wake.set()
                for t in threads:
                    t.join(20)
                app.INSIDE_STOP.clear()
                app._inside_wake.clear()
                self.assertFalse(any(t.is_alive() for t in threads))


if __name__ == "__main__":
    unittest.main()
