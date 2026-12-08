# 1.1.1: the firewall log faults found in the 1.1.0 debug review (Codex + Claude, 2026-12-06). One test per finding,
# each failed on 1.1.0.
import errno, json, threading, time, unittest
from contextlib import closing
from unittest import mock

from tests.helpers import app
from tests.test_firewall import (CEF, ICMP_ERR, MIKROTIK, NFT, PF4, PF6, PF_PASS, UNIFI11_IN, UNIFI_DROP, UNIFI_DNAT, fresh)

SENDER = "192.168.1.1"
DATAGRAM = (UNIFI_DROP.encode(), (SENDER, 514))
PORT = 5514


class Parse(unittest.TestCase):
    def test_t01_outgoing(self):
        self.assertEqual(app.fw_parse(NFT.replace("drop wan in: IN=wan OUT=", "drop wan out: IN= OUT=wan")), ("allowed",))
        self.assertEqual(app.fw_parse(MIKROTIK.replace("input: in:ether1 out:(unknown 0)", "output: in:(unknown 0) out:ether1")), ("allowed",))

    def test_t02_routeros_port_forward(self):
        line = MIKROTIK.replace("input: in:ether1 out:(unknown 0), connection-state:new", "forward: in:ether1 out:bridge, connection-state:new") \
                       .replace(", len 44", ", NAT 203.0.113.12:40123->(198.51.100.1:8291->192.168.1.20:22), len 44")
        self.assertEqual(app.fw_parse(line), ("allowed",))
        self.assertEqual(app.fw_parse(line.replace("MikroTik forward", "MikroTik drop-fwd forward"))[0], "knock")

    def test_t03_rule_code_beats_descr(self):
        for d in ("Block traffic that is not DNAT", "Block traffic outside allowed schedule", "allow nothing"):
            self.assertEqual(app.fw_parse(UNIFI_DROP.replace(" IN=eth8", ' DESCR="%s" IN=eth8' % d)), ("knock", "203.0.113.7", "TCP", 3389), d)
        self.assertEqual(app.fw_parse(UNIFI_DNAT), ("allowed",))

    def test_t04_cef_needs_a_block(self):
        line = CEF.replace("Blocked by Firewall", "Connection Closed").replace("act=blocked", "act=close")
        self.assertEqual(app.fw_parse(line), ("other",))
        self.assertEqual(app.fw_parse(CEF.replace(" act=blocked", ""))[0], "knock")       # the name says blocked

    def test_t05_cef_escaped_pipe(self):
        line = r"CEF:0|Vendor|Firewall|1|400|Blocked by Firewall \| WAN|4|src=203.0.113.15 proto=TCP dpt=23 act=blocked"
        self.assertEqual(app.fw_parse(line), ("knock", "203.0.113.15", "TCP", 23))

    def test_t06_unifi_zone(self):
        line = UNIFI11_IN.replace("203.0.113.17", "2001:db8::17").replace("UNIFIsrcZone=External", "UNIFIsrcZone=Internal")
        self.assertEqual(app.fw_parse(line), ("private",))
        self.assertEqual(app.fw_parse(UNIFI11_IN.replace("203.0.113.17", "2001:db8::17"))[0], "knock")

    def test_t07_group_destinations(self):
        for line in (NFT.replace("DST=198.51.100.1", "DST=255.255.255.255"), NFT.replace("DST=198.51.100.1", "DST=239.255.255.250"),
                     PF6.replace("2001:db8:1::1", "ff02::1"), PF4.replace(",198.51.100.1,", ",224.0.0.251,"),
                     MIKROTIK.replace("198.51.100.1:8291", "255.255.255.255:8291"), CEF.replace("dst=198.51.100.1", "dst=239.1.1.1")):
            self.assertEqual(app.fw_parse(line), ("other",), line[:50])
        self.assertEqual(app.fw_parse(MIKROTIK), ("knock", "203.0.113.12", "TCP", 8291))

    def test_t08_icmpv6_one_name(self):
        prefix = PF6.split(",tcp,6,40,", 1)[0]
        for alias in ("ipv6-icmp", "icmp6", "58", "ICMPv6"):
            self.assertEqual(app.fw_parse(prefix + ",%s,58,64,2001:db8::5,2001:db8:1::1,echo request" % alias),
                             ("knock", "2001:db8::5", "ICMPV6", 0), alias)


class Clock:
    # Wall clock and monotonic clock apart, so a wall clock set back can be tested.
    def __init__(self):
        self.now, self.mono, self.on_sleep = 1764547600.0, 1000.0, None

    def time(self):
        return self.now

    def monotonic(self):
        return self.mono

    def step(self, s):
        self.now += s
        self.mono += s

    def sleep(self, s):
        self.step(s)
        if self.on_sleep:
            self.on_sleep()

    def gmtime(self, ts=None):
        return time.gmtime(ts)

    def strftime(self, fmt, value=None):
        return time.strftime(fmt, value) if value is not None else time.strftime(fmt)


class Base(unittest.TestCase):
    def setUp(self):
        self.con = app.connect()
        self.addCleanup(self.con.close)
        fresh(self.con)
        self.addCleanup(fresh, self.con)
        self.nets = app.fw_sender_nets([SENDER])

    def save(self, port=PORT, senders=SENDER, on=True, **kw):
        f = {"on": "1" if on else "", "port": str(port), "senders": senders}
        f.update(kw)
        self.assertEqual(app.fw_save(f), "")

    def buffer(self, *rows):
        buf = app.FwBuffer()
        for line, ts in rows:
            buf.add(line, SENDER, self.nets, ts)
        return buf

    def stats(self):
        return json.loads(app.get_meta(self.con, "fw_stats", "{}"))

    def run_listener(self, clock, opener):
        with mock.patch.object(app, "time", clock), mock.patch.object(app, "fw_open", opener), mock.patch.object(app, "log") as log:
            with self.assertRaises(StopIteration):
                app.fw_listen()
        return log


class Receiver(Base):
    def test_b01_locked_database_keeps_the_counts(self):
        self.save()
        clock, sock = Clock(), mock.Mock()
        with closing(app.connect()) as receiver, closing(app.connect()) as writer:
            receiver.execute("PRAGMA busy_timeout=1")

            def datagrams():
                writer.execute("BEGIN IMMEDIATE")
                writer.execute("INSERT INTO meta(k,v) VALUES('test_writer','x')")
                clock.step(app.FW_FLUSH + 1)
                yield DATAGRAM
                writer.rollback()
                clock.step(app.FW_FLUSH + 1)
                yield DATAGRAM
                clock.step(app.FW_FLUSH + 1)
                raise socket_timeout()

            sock.recvfrom.side_effect = datagrams()
            with mock.patch.object(app, "connect", return_value=receiver):
                log = self.run_listener(clock, mock.Mock(return_value=sock))
        self.assertEqual(self.con.execute("SELECT n FROM fw").fetchone()[0], 2)
        self.assertTrue(any("fw_store" in str(c) for c in log.call_args_list))

    def test_b02_stats_per_utc_day(self):
        midnight = 1764547200
        app.fw_store(self.con, self.buffer((UNIFI_DROP, midnight - 1), (UNIFI_DROP, midnight + 1), (PF_PASS, midnight - 1)), midnight + 2)
        st = self.stats()
        self.assertEqual((st["day"], st["kept"], st.get("allowed", 0)), ("2025-12-01", 1, 0))

    def test_b03_read_error_reopens(self):
        self.save()
        clock, a, b = Clock(), mock.Mock(), mock.Mock()
        a.recvfrom.side_effect = OSError(errno.EBADF, "Bad file descriptor")
        seen = []

        def from_b(*_):
            seen.append(app.get_meta(self.con, "fw_error"))
            raise StopIteration

        b.recvfrom.side_effect = from_b
        opener = mock.Mock(side_effect=[a, b])
        self.run_listener(clock, opener)
        self.assertEqual(opener.call_count, 2)
        a.close.assert_called()
        self.assertEqual(seen, [""])                                   # opened again: the error is cleared

    def test_b03_error_shows_until_reopened(self):
        self.save()
        clock, a = Clock(), mock.Mock()
        a.recvfrom.side_effect = OSError(errno.EBADF, "Bad file descriptor")
        errs = []

        def opener(*_):
            if errs or app.get_meta(self.con, "fw_error"):
                errs.append(app.get_meta(self.con, "fw_error"))
                raise StopIteration
            return a

        self.run_listener(clock, opener)
        self.assertIn("Bad file descriptor", errs[0])
        self.assertIn("cannot listen", app.fw_problem(self.con, clock.now))

    def test_b04_any_line_means_not_quiet(self):
        self.save()
        now = time.time() + app.FW_QUIET + 60
        app.fw_store(self.con, self.buffer((PF_PASS, now - 1), ("router: daemon running", now)), now)
        self.assertEqual(app.fw_problem(self.con, now), "")
        self.assertIn("quiet", app.fw_problem(self.con, now + app.FW_QUIET + 10))

    def test_b05_wall_clock_set_back(self):
        self.save()
        clock, sock = Clock(), mock.Mock()

        def datagrams():
            clock.now -= 120                                           # only the wall clock goes back
            yield DATAGRAM
            clock.step(app.FW_FLUSH + 1)
            yield DATAGRAM

        sock.recvfrom.side_effect = datagrams()
        self.run_listener(clock, mock.Mock(return_value=sock))
        self.assertEqual(self.con.execute("SELECT SUM(n) FROM fw").fetchone()[0], 2)

    def test_b06_history_by_last_knock(self):
        now = time.time()
        app.fw_store(self.con, self.buffer((UNIFI_DROP, now - 90 * 86400 - 60), (PF4, now - 89 * 86400)), now)
        with mock.patch.object(app, "RETENTION_DAYS", 0):
            app.fw_retention(self.con)
        self.assertEqual([r[0] for r in self.con.execute("SELECT ip FROM fw")], ["203.0.113.10"])
        with mock.patch.object(app, "RETENTION_DAYS", 30):
            app.fw_retention(self.con)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM fw").fetchone()[0], 0)


def socket_timeout():
    import socket
    return socket.timeout()


class Pages(Base):
    def campaign(self):
        return app.v_campaigns().split('<section id="c-firewall"', 1)[1]

    def card(self):
        return app.fw_card(lambda _s: "")

    def test_v01_whole_utc_days(self):
        now = 1764590400.0                                             # noon UTC
        since = now - 7 * 86400
        app.fw_store(self.con, self.buffer(*([(UNIFI_DROP, since - 1)] * 19 + [(UNIFI_DROP, since + 1), (PF4, since + 86400 * 2)])), now)
        self.save(bl="1", bl_min="5")
        with mock.patch.object(app.time, "time", return_value=now):
            html = self.campaign()
            self.assertIn("knocked 1 time on 1 closed port", html)
            self.assertNotIn("203.0.113.7", app.blocklist_ips(self.con, 1, 7, False, True, False))

    def test_v02_badge_follows_the_listener(self):
        self.save()
        html = self.card()
        self.assertIn(">Starting<", html)
        self.assertNotIn("Listening on UDP port", html)
        app.fw_set_bound(self.con, PORT)
        self.assertIn(">Listening<", self.card())
        app.fw_set_bound(self.con, 5515)
        self.assertIn(">Starting<", self.card())
        fresh(self.con)
        with mock.patch.dict(app.os.environ, {"HUGINN_FWLOG_PORT": "514", "HUGINN_FWLOG_SENDERS": SENDER}):
            html = self.card()
            self.assertIn(">Invalid port<", html)
            self.assertNotIn(">Listening<", html)

    def test_v03_sender_added_since(self):
        self.save()
        buf = app.FwBuffer()
        buf.add(UNIFI_DROP, "192.168.1.2", self.nets, time.time())
        app.fw_store(self.con, buf)
        self.assertIn("which is not an allowed sender", self.card())
        self.save(senders="192.168.1.1, 192.168.1.2")
        self.assertNotIn("which is not an allowed sender", self.card())

    def test_v04_more_than_one_batch_of_tags(self):
        now = time.time()
        ips = ["203.0.113.%d" % i for i in range(1, 6)]
        with self.con:
            for i, ip in enumerate(ips):
                self.con.execute("INSERT INTO events(h,ts,ip,src,kind,session,a,b) VALUES(?, ?, ?, 'canary', 'canary', NULL, 'test', NULL)", ("t111-%d" % i, now, ip))
                app.recompute_ip(self.con, ip)
        buf = self.buffer(*[(UNIFI_DROP.replace("203.0.113.7", ip), now) for ip in ips])
        with mock.patch.object(app, "FW_TAG_BATCH", 2):
            self.assertEqual(app.fw_store(self.con, buf, now), 2)
            nxt = app.FwBuffer(buf.left)
            self.assertFalse(nxt.empty())
            self.assertEqual(app.fw_store(self.con, nxt, now), 2)
            last = app.FwBuffer(nxt.left)
            self.assertEqual(app.fw_store(self.con, last, now), 1)
        untagged = self.con.execute("SELECT COUNT(*) FROM ips WHERE ','||COALESCE(tags,'')||',' NOT LIKE '%,firewall,%'").fetchone()[0]
        self.assertEqual(untagged, 0)

    def test_v05_ports_by_knocks(self):
        now = time.time()
        app.fw_store(self.con, self.buffer(*([(UNIFI_DROP, now)] * 100 + [(PF4, now), (PF4.replace("203.0.113.10", "203.0.113.11"), now)])), now)
        html = self.campaign().split("Most knocks</h3>", 1)[0]
        self.assertLess(html.index(">tcp/3389<"), html.index(">tcp/22<"))

    def test_v06_icmp_is_not_a_port(self):
        now = time.time()
        app.fw_store(self.con, self.buffer((ICMP_ERR, now)), now)
        self.assertIn("knocked 1 time in the last 7 days", self.campaign())
        self.assertIn("1 knock</span>", app.fw_ip_card(self.con, "203.0.113.9"))
        app.fw_store(self.con, self.buffer((ICMP_ERR.replace("203.0.113.9", "203.0.113.10", 1), now), (PF4, now)), now)
        self.assertIn("2 knocks on 1 port", app.fw_ip_card(self.con, "203.0.113.10"))

    def test_v07_one_snapshot(self):
        now = time.time()
        app.fw_store(self.con, self.buffer((PF4, now)), now)
        with closing(app.connect()) as reader, mock.patch.object(app, "db", return_value=reader):
            def write_between(sql):
                if sql.startswith("SELECT COUNT(DISTINCT f.ip) FROM fw"):
                    app.fw_store(self.con, self.buffer((UNIFI_DROP, now)), now)
            reader.set_trace_callback(write_between)
            html = self.campaign()
        self.assertIn("1 address knocked 1 time", html)
        self.assertNotIn("203.0.113.7", html)


class SuricataRules(Base):
    def test_old_rules_are_a_problem(self):
        now = time.time()
        try:
            for rules, on, want in ((now - 3 * 86400, True, ""), (now - 21 * 86400, True, "21 days"), (now - 21 * 86400, False, ""), (None, True, "")):
                app.set_meta(self.con, "hp_ids", json.dumps({"on": on, "rules": rules, "at": now}))
                got = app.ids_rules_problem(self.con, now)
                self.assertIn(want, got) if want else self.assertEqual(got, "")
            app.set_meta(self.con, "hp_ids", json.dumps({"on": True, "rules": now - 21 * 86400, "at": now}))
            with mock.patch.object(app, "NTFY_URL", ""):
                self.assertIn("Suricata rules", app.health_check(self.con, now).get("ids_rules", ""))
            self.assertIn("ids_rules", json.loads(app.get_meta(self.con, "health_now")))
        finally:
            with self.con:
                self.con.execute("DELETE FROM meta WHERE k IN ('hp_ids','health_alerted','health_now')")


class Thread(Base):
    def test_u01_stop_ends_the_thread(self):
        self.save(on=False)
        worker = threading.Thread(target=app.fw_loop, daemon=True)
        worker.start()
        try:
            time.sleep(0.3)
            self.assertTrue(worker.is_alive())
        finally:
            app.FW_STOP.set()
            worker.join(10)
            app.FW_STOP.clear()
        self.assertFalse(worker.is_alive())


if __name__ == "__main__":
    unittest.main()
