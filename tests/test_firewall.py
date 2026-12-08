# 1.1: the router's firewall log over syslog. Every format the guide names, the sender check, counting, the pages,
# Settings, the blocklist option and the history limit.
import json, os, socket, time, unittest

from tests.helpers import app

UNIFI_DROP = ("<4>Nov 30 10:00:01 UDM-Pro kernel: [WAN_LOCAL-D-2147483647] IN=eth8 OUT= MAC=78:45:58:aa:bb:cc:00:11:22:33:44:55:08:00 "
              "SRC=203.0.113.7 DST=198.51.100.1 LEN=44 TOS=0x00 PREC=0x00 TTL=242 ID=54321 PROTO=TCP SPT=40123 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0")
UNIFI_ACCEPT = UNIFI_DROP.replace("[WAN_LOCAL-D-2147483647]", "[LAN_IN-2000-A]")
UNIFI_DNAT = UNIFI_DROP.replace("[WAN_LOCAL-D-2147483647]", '[PREROUTING-DNAT-26] DESCR="PortForward DNAT [HoneyPot Fake Po"')
UNIFI_DNAT_BARE = UNIFI_DROP.replace("[WAN_LOCAL-D-2147483647]", "[PREROUTING-DNAT-10]")
UNIFI_BLOCK_DESCR = UNIFI_DROP.replace("[WAN_LOCAL-D-2147483647]", '[WAN_LOCAL-D-2147483647] DESCR="[WAN_LOCAL]Block All Traffic"')
UNIFI_RET = UNIFI_DROP.replace("[WAN_LOCAL-D-2147483647]", "[WAN_IN-RET-3001]")
NFT = ("<4>Nov 30 10:00:02 openwrt kernel: [123456.789] drop wan in: IN=wan OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 "
       "SRC=203.0.113.8 DST=198.51.100.1 LEN=60 TTL=50 ID=1 DF PROTO=UDP SPT=5353 DPT=161 LEN=40")
ICMP_ERR = ("kernel: [WAN_LOCAL-D-1] IN=eth8 OUT= SRC=203.0.113.9 DST=198.51.100.1 LEN=72 PROTO=ICMP TYPE=3 CODE=3 "
            "[SRC=198.51.100.1 DST=203.0.113.9 LEN=44 PROTO=TCP SPT=22 DPT=40000 ]")
PF4 = ("<134>Nov 30 10:00:03 filterlog[1234]: 5,,,1000000103,igb0,match,block,in,4,0x0,,242,54321,0,none,6,tcp,44,"
       "203.0.113.10,198.51.100.1,40123,22,0,S,123456,,1024,,mss")
PF4_5424 = ('<134>1 2026-11-30T10:00:03+00:00 opnsense.lan filterlog 81234 - [meta sequenceId="7"] 77,,,02f4bab031b57d1e30553ce08e0ec131,'
            "vtnet0,match,block,in,4,0x0,,242,1,0,none,17,udp,40,203.0.113.11,198.51.100.1,40123,1900,20")
PF6 = ("<134>Nov 30 10:00:04 filterlog[1234]: 9,,,1000000105,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,40,"
       "2001:db8::5,2001:db8:1::1,40123,8443,0,S,1,,1024,,mss")
PF_PASS = PF4.replace(",block,in,", ",pass,in,")
PF_OUT = PF4.replace(",block,in,", ",block,out,")
MIKROTIK = ("<134>Nov 30 10:00:05 MikroTik input: in:ether1 out:(unknown 0), connection-state:new src-mac 00:11:22:33:44:55, "
            "proto TCP (SYN), 203.0.113.12:40123->198.51.100.1:8291, len 44")
MIKROTIK_ICMP = "MikroTik drop-wan input: in:ether1 out:(unknown 0), proto ICMP (type 8, code 0), 203.0.113.13->198.51.100.1, len 84"
MIKROTIK_ACCEPT = "MikroTik accept-wg input: in:ether1 out:(unknown 0), proto UDP, 203.0.113.14:51820->198.51.100.1:51820, len 148"
CEF = ("<134>Nov 30 10:00:06 UDM CEF:0|Ubiquiti|UniFi Network|9.0.114|400|Blocked by Firewall|4|proto=TCP src=203.0.113.15 spt=40123 "
       "dst=198.51.100.1 dpt=23 act=blocked")
UNIFI_CEF_OUT = ("Nov 30 08:15:29 CloudKey CEF:0|Ubiquiti|UniFi Network|11.0.99|203|Blocked by Firewall|4|UNIFIcategory=Security "
                 "UNIFIsite=Default UNIFIhost=CloudKey+ proto=TCP spt=56888 dpt=443 act=blocked app=HTTPS UNIFIrisk=low "
                 "UNIFIpolicyName=Drop Invalid Traffic UNIFIpolicyType=Firewall UNIFIdirection=outgoing src=192.168.1.50 dst=203.0.113.1")
UNIFI_CEF_IN = UNIFI_CEF_OUT.replace("UNIFIdirection=outgoing src=192.168.1.50 dst=203.0.113.1",
                                     "UNIFIdirection=incoming src=203.0.113.16 dst=198.51.100.1").replace("dpt=443", "dpt=22")
UNIFI11_IN = ("Nov 30 08:33:11 CloudKey CEF:0|Ubiquiti|UniFi Network|11.0.99|203|Blocked by Firewall|4|UNIFIcategory=Security "
              "UNIFIsite=Default UNIFIhost=CloudKey+ proto=TCP spt=16021 dpt=8443 act=blocked app=Other UNIFIrisk=low "
              "UNIFIpolicyName=Block All UNIFIpolicyType=Firewall UNIFIdirection=local deviceInboundInterface=WAN dst=198.51.100.1 "
              "UNIFIsrcClientIp=203.0.113.17 UNIFIsrcZone=External UNIFIdstZone=Gateway msg=Blocked")
UNIFI11_LAN = UNIFI11_IN.replace("UNIFIsrcClientIp=203.0.113.17", "UNIFIsrcClientIp=192.168.1.65")
CEF_ALLOW = CEF.replace("Blocked by Firewall", "Allowed by Firewall").replace("act=blocked", "act=allowed")


class Parse(unittest.TestCase):
    def test_formats(self):
        for line, want in ((UNIFI_DROP, ("knock", "203.0.113.7", "TCP", 3389)), (UNIFI_BLOCK_DESCR, ("knock", "203.0.113.7", "TCP", 3389)), (NFT, ("knock", "203.0.113.8", "UDP", 161)),
                           (ICMP_ERR, ("knock", "203.0.113.9", "ICMP", 0)), (PF4, ("knock", "203.0.113.10", "TCP", 22)),
                           (PF4_5424, ("knock", "203.0.113.11", "UDP", 1900)), (PF6, ("knock", "2001:db8::5", "TCP", 8443)),
                           (MIKROTIK, ("knock", "203.0.113.12", "TCP", 8291)), (MIKROTIK_ICMP, ("knock", "203.0.113.13", "ICMP", 0)),
                           (CEF, ("knock", "203.0.113.15", "TCP", 23)), (UNIFI_CEF_IN, ("knock", "203.0.113.16", "TCP", 22)),
                           (UNIFI11_IN, ("knock", "203.0.113.17", "TCP", 8443))):
            self.assertEqual(app.fw_parse(line), want, line[:60])

    def test_allowed_traffic_is_skipped(self):
        for line in (UNIFI_ACCEPT, UNIFI_RET, UNIFI_DNAT, UNIFI_DNAT_BARE, PF_PASS, PF_OUT, MIKROTIK_ACCEPT, CEF_ALLOW, UNIFI_CEF_OUT):
            self.assertEqual(app.fw_parse(line), ("allowed",), line[:60])

    def test_other_cef_events(self):
        audit = ("CloudKey CEF:0|Ubiquiti|UniFi Network|11.0.99|546|Config Modified|5|UNIFIcategory=Audit UNIFIsettingsChanges=logging: true "
                 "UNIFIadmin=UniFi User src=192.168.1.79 msg=UniFi User made a change")
        self.assertEqual(app.fw_parse(audit), ("other",))
        self.assertEqual(app.fw_parse(UNIFI11_LAN), ("private",))

    def test_host_name_is_not_a_rule(self):
        # A router called "gw-a" or "allowance" is not an accept rule: only the [PREFIX] and whole words count.
        self.assertEqual(app.fw_parse(UNIFI_DROP.replace("UDM-Pro", "gw-A"))[0], "knock")

    def test_lan_and_junk(self):
        self.assertEqual(app.fw_parse(UNIFI_DROP.replace("SRC=203.0.113.7", "SRC=192.168.1.20")), ("private",))
        self.assertEqual(app.fw_parse(UNIFI_DROP.replace("SRC=203.0.113.7", "SRC=127.0.0.1")), ("private",))
        self.assertEqual(app.fw_parse(UNIFI_DROP.replace("DPT=3389", "DPT=70000")), ("unparsed",))
        self.assertEqual(app.fw_parse(UNIFI_DROP.replace("SRC=203.0.113.7", "SRC=<script>")), ("private",))
        for junk in ("filterlog: 1,2,3", "IN= SRC=x PROTO=", "kernel: [WAN] blocked something odd from 203.0.113.9", "DPT=22 only"):
            self.assertEqual(app.fw_parse(junk), ("unparsed",), junk[:30])
        # The rest of a router's syslog is not a firewall line at all.
        for other in ("", "hello", "CEF:0|a|b", "\x00" * 50, "proto TCP, ->", "A" * 20000,
                      "<30>Nov 30 11:01:47 UXGPro UXGPro unifi-dynamic-ipset[3282418]: Info: [Statistic] Version=1.0.0, Uptime=348h",
                      "<14>Dec  2 14:49:01 UXGPro UXGPro ubios-udapi-server[1644]: config-migrate-helper: Migrating config .versionDetail.firewall/mangle from 7 to 8",
                      "kernel: firewall rule reloaded", "Dec  2 14:49:01 gw dropbear[12]: Password auth blocked at 14:49:01"):
            self.assertEqual(app.fw_parse(other), ("other",), other[:30])


class Senders(unittest.TestCase):
    def test_only_the_list(self):
        nets = app.fw_sender_nets(["192.168.1.1", "10.0.0.0/30", "fd00::1"])
        self.assertTrue(app.fw_sender_ok("192.168.1.1", nets))
        self.assertTrue(app.fw_sender_ok("::ffff:192.168.1.1", nets))
        self.assertTrue(app.fw_sender_ok("10.0.0.2", nets))
        self.assertTrue(app.fw_sender_ok("fd00::1", nets))
        self.assertFalse(app.fw_sender_ok("10.0.0.4", nets))
        self.assertFalse(app.fw_sender_ok("192.168.1.2", nets))
        self.assertFalse(app.fw_sender_ok("garbage", nets))
        self.assertFalse(app.fw_sender_ok("192.168.1.1", []))


def fresh(con):
    with con:
        for t in ("fw", "ips", "events", "sessions", "flags"):
            con.execute("DELETE FROM %s" % t)
        con.execute("DELETE FROM meta WHERE k IN ('fw','fw_stats','fw_last','fw_sample','fw_reject','fw_error','fw_seen','fw_bound')")


class Store(unittest.TestCase):
    def setUp(self):
        self.con = app.connect()
        fresh(self.con)
        self.nets = app.fw_sender_nets(["192.168.1.1"])

    def tearDown(self):
        fresh(self.con)
        self.con.close()

    def feed(self, lines, sender="192.168.1.1", now=None):
        buf = app.FwBuffer()
        for line in lines:
            buf.add(line, sender, self.nets, now or time.time())
        app.fw_store(self.con, buf, now)
        return buf

    def test_counts_per_ip_day_port(self):
        self.feed([UNIFI_DROP] * 5 + [PF4, PF_PASS, "kernel: blocked nonsense from 203.0.113.9"])
        rows = self.con.execute("SELECT ip, proto, port, n FROM fw ORDER BY ip").fetchall()
        self.assertEqual([tuple(r) for r in rows], [("203.0.113.10", "TCP", 22, 1), ("203.0.113.7", "TCP", 3389, 5)])
        st = json.loads(app.get_meta(self.con, "fw_stats"))
        self.assertEqual((st["kept"], st["allowed"], st["unparsed"]), (6, 1, 1))
        self.assertIn("nonsense", json.loads(app.get_meta(self.con, "fw_sample"))[1])
        self.feed([UNIFI_DROP] * 2)
        self.assertEqual(self.con.execute("SELECT n FROM fw WHERE ip='203.0.113.7'").fetchone()[0], 7)

    def test_other_senders_are_not_read(self):
        self.feed([UNIFI_DROP], sender="192.168.1.99")
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM fw").fetchone()[0], 0)
        self.assertEqual(json.loads(app.get_meta(self.con, "fw_reject"))[0], "192.168.1.99")
        self.assertIsNone(app.get_meta(self.con, "fw_sample"))       # not read at all, so no sample either

    def test_known_attacker_gets_the_tag(self):
        with self.con:
            self.con.execute("INSERT INTO events(h,ts,ip,src,kind,session,a,b) VALUES('fwt1',?, '203.0.113.7','cowrie','connect','fws1',NULL,NULL)", (time.time() - 60,))
            self.con.execute("INSERT INTO sessions(session, ip, start, end, proto, port) VALUES('fws1','203.0.113.7',?,?,'ssh',22)",
                             (time.time() - 60, time.time() - 50))
            app.recompute_ip(self.con, "203.0.113.7")
        self.assertNotIn("firewall", self.con.execute("SELECT tags FROM ips WHERE ip='203.0.113.7'").fetchone()[0] or "")
        score = self.con.execute("SELECT score FROM ips WHERE ip='203.0.113.7'").fetchone()[0]
        self.feed([UNIFI_DROP, PF4])
        r = self.con.execute("SELECT tags, score FROM ips WHERE ip='203.0.113.7'").fetchone()
        self.assertIn("firewall", r["tags"])
        self.assertEqual(r["score"], score)                          # a label only
        self.assertIsNone(self.con.execute("SELECT 1 FROM ips WHERE ip='203.0.113.10'").fetchone())   # knocking alone makes no attacker
        self.assertIn("firewall", app.TAG_HELP)

    def test_pages_and_export(self):
        with self.con:
            self.con.execute("INSERT INTO events(h,ts,ip,src,kind,session,a,b) VALUES('fwt2',?, '203.0.113.7','cowrie','connect','fws2',NULL,NULL)", (time.time() - 60,))
            self.con.execute("INSERT INTO sessions(session, ip, start, end, proto, port, duration, logins_ok, logins_fail, cmds, files, tcpip, exploits) "
                             "VALUES('fws2','203.0.113.7',?,?,'ssh',22,10,0,1,0,0,0,0)",
                             (time.time() - 60, time.time() - 50))
            app.recompute_ip(self.con, "203.0.113.7")
        self.feed([UNIFI_DROP, UNIFI_DROP.replace("DPT=3389", "DPT=<b>1"), PF4])
        ip = app.v_ip("203.0.113.7")
        self.assertIn("Firewall", ip)
        self.assertIn("tcp/3389", ip)
        self.assertEqual(app.export_ip("203.0.113.7")["firewall"][0]["port"], 3389)
        camp = app.v_campaigns()
        self.assertIn('id="c-firewall"', camp)
        self.assertIn("203.0.113.10", camp)                          # knock only: listed, no link to a page that does not exist
        self.assertNotIn('href="/ip/203.0.113.10"', camp)
        self.assertIn('href="/ip/203.0.113.7"', camp)
        self.assertNotIn("<b>1", camp + ip)

    def test_blocklist_only_when_chosen(self):
        self.feed([PF4] * 30 + [UNIFI_DROP] * 3)
        bl = lambda: app.blocklist_ips(self.con, 1, 7, False, True)
        self.assertNotIn("203.0.113.10", bl())
        with self.con:
            self.con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('fw',?)",
                             (json.dumps({"on": True, "port": 5514, "senders": ["192.168.1.1"], "bl": True, "bl_min": 20}),))
        self.assertIn("203.0.113.10", bl())
        self.assertNotIn("203.0.113.7", bl())                         # 3 knocks, under the minimum
        csv, _ = app.render_feed("csv", ["203.0.113.10"])
        self.assertIn("203.0.113.10,,,,huginn firewall", csv)
        with self.con:
            self.con.execute("INSERT INTO flags VALUES('203.0.113.10','allow','',?)", (time.time(),))
        self.assertNotIn("203.0.113.10", bl())

    def test_history_limit(self):
        old = time.time() - 100 * 86400
        self.feed([PF4], now=old)
        self.feed([UNIFI_DROP])
        app.fw_retention(self.con)                                   # default 90 days
        self.assertEqual([r[0] for r in self.con.execute("SELECT ip FROM fw")], ["203.0.113.7"])


class SettingsForm(unittest.TestCase):
    def setUp(self):
        self.con = app.connect()
        fresh(self.con)

    def tearDown(self):
        fresh(self.con)
        self.con.close()

    def test_save_and_errors(self):
        self.assertIn("1024", app.fw_save({"on": "1", "port": "514", "senders": "192.168.1.1"}))
        self.assertIn("web page", app.fw_save({"on": "1", "port": str(app.PORT), "senders": "192.168.1.1"}))
        self.assertIn("router's address", app.fw_save({"on": "1", "port": "5514", "senders": ""}))
        self.assertIn("Not an address", app.fw_save({"on": "1", "port": "5514", "senders": "192.168.1.1, router.lan"}))
        self.assertIn("too wide", app.fw_save({"on": "1", "port": "5514", "senders": "0.0.0.0/0"}))
        self.assertEqual(app.fw_save({"on": "1", "port": "5514", "senders": "192.168.1.1 10.0.0.0/30", "keep": "30", "bl": "1", "bl_min": "100"}), "")
        st = app.fw_settings(self.con)
        self.assertEqual((st["on"], st["port"], st["senders"], st["keep"]), (True, 5514, ["192.168.1.1", "10.0.0.0/30"], 30))
        self.assertEqual(app.fw_raw(self.con)["bl_min"], 100)
        self.assertEqual(app.fw_save({"port": "5514", "senders": ""}), "")      # turning off needs no sender
        self.assertFalse(app.fw_settings(self.con)["on"])

    def test_page_shows_state_escaped(self):
        app.fw_save({"on": "1", "port": "5514", "senders": "192.168.1.1"})
        with self.con:
            self.con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('fw_reject',?)", (json.dumps(["192.168.1.<i>", time.time()]),))
            self.con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('fw_sample',?)", (json.dumps([time.time(), "<script>x</script>"]),))
        html = app.v_settings()
        self.assertIn('id="firewall"', html)
        self.assertIn("not an allowed sender", html)
        self.assertNotIn("<script>x", html)
        self.assertIn('class="fw-sample"', html)
        with self.con:                                # a line from before this start is not shown: it may be read by now
            self.con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('fw_sample',?)", (json.dumps([app.FW_STARTED - 60, "old line"]),))
        self.assertNotIn("old line", app.v_settings())
        self.assertNotIn("192.168.1.<i>", html)

    def test_quiet_is_a_problem(self):
        app.fw_save({"on": "1", "port": "5514", "senders": "192.168.1.1"})
        now = time.time() + app.FW_QUIET + 60
        self.assertIn("quiet", app.fw_problem(self.con, now))
        with self.con:
            self.con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('fw_last',?)", (str(now - 10),))
        self.assertEqual(app.fw_problem(self.con, now), "")
        app.fw_save({"port": "5514", "senders": "192.168.1.1"})
        self.assertEqual(app.fw_problem(self.con, now + 10 ** 6), "")


class Listener(unittest.TestCase):
    # The real thread: on from Settings, a datagram from loopback, counted within a few seconds, then off again.
    def test_end_to_end(self):
        con = app.connect()
        fresh(con)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        os.environ["HUGINN_FWLOG_BIND"] = "127.0.0.1"
        try:
            app.fw_save({"on": "1", "port": str(port), "senders": "127.0.0.1"})
            import threading
            worker = threading.Thread(target=app.fw_loop, daemon=True)
            worker.start()
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            deadline = time.time() + 20
            while time.time() < deadline and not con.execute("SELECT 1 FROM fw").fetchone():
                c.sendto(UNIFI_DROP.encode(), ("127.0.0.1", port))
                time.sleep(0.5)
            self.assertTrue(con.execute("SELECT 1 FROM fw WHERE ip='203.0.113.7' AND port=3389").fetchone())
            app.fw_save({"port": str(port), "senders": "127.0.0.1"})
            c.close()
        finally:
            os.environ.pop("HUGINN_FWLOG_BIND", None)
            # 1.1.1: stop the thread and wait for it, so it cannot touch the shared test database after this test.
            app.FW_STOP.set()
            worker.join(15)
            app.FW_STOP.clear()
            self.assertFalse(worker.is_alive())
            fresh(con)
            con.close()


if __name__ == "__main__":
    unittest.main()
