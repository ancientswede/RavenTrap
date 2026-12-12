# 1.2.1: a netblock name the resolver does not answer waits an hour on its own; a client that hung up is not an error.
import time, unittest
from unittest import mock

from tests.helpers import app
from tests.test_v047 import IPS, clean

GONE = OSError("no answer from DNS server 9.9.9.9")


class SilentName(unittest.TestCase):
    def setUp(self):
        self.con = app.connect()
        clean(self.con)
        now = time.time()
        with self.con:
            for i, ip in enumerate(IPS):
                self.con.execute("INSERT INTO ips(ip, first, last, score) VALUES(?,?,?,1)", (ip, now - 100, now - i))
        app.set_meta(self.con, "nb_dns", "9.9.9.9")

    def tearDown(self):
        clean(self.con)

    def run_lookup(self, silent):
        asked = []

        def ask(server, name, qtype=1, *a, **k):
            asked.append(name)
            if any(name.startswith(p) for p in silent):
                raise GONE
            if name.startswith("AS"):
                return ["64501 | DE | ripencc | 2001-01-01 | EXAMPLE-NET"]
            return ["64501 | 203.0.113.0/24 | DE | ripencc | 2024-03-05"]
        with mock.patch.object(app, "dns_ask", ask), mock.patch.object(app, "sendable_ip", lambda ip: True), \
                mock.patch.object(app.time, "sleep"):
            return app.nb_lookup(self.con), asked

    def test_one_silent_name_does_not_stop_the_others(self):
        done, asked = self.run_lookup(["10.113.0.203."])                   # 203.0.113.10, the newest
        self.assertEqual(done, 3)
        self.assertEqual(app.get_meta(self.con, "nb_error"), "")          # nothing to warn about
        self.assertLessEqual(float(app.get_meta(self.con, "nb_wait_until", "0") or 0), time.time())
        self.assertEqual(app.nb_get(self.con, "203.0.113.11")["prefix"], "203.0.113.0/24")
        # The silent one is not asked on the next round, only after an hour.
        done, asked = self.run_lookup([])
        self.assertFalse(any(n.startswith("10.113.0.203.") for n in asked))
        with mock.patch.object(app.time, "time", return_value=time.time() + 3700):
            done, asked = self.run_lookup([])
        self.assertTrue(any(n.startswith("10.113.0.203.") for n in asked))
        self.assertEqual(app.nb_get(self.con, "203.0.113.10")["prefix"], "203.0.113.0/24")

    def test_recheck_keeps_the_old_answer(self):
        self.run_lookup([])
        with self.con:
            self.con.execute("UPDATE netblock SET checked=? WHERE ip='203.0.113.10'", (time.time() - app.NB_RECHECK - 10,))
        self.run_lookup(["10.113.0.203."])
        n = app.nb_get(self.con, "203.0.113.10")
        self.assertEqual(n["prefix"], "203.0.113.0/24")                   # still there while the new answer waits
        checked = self.con.execute("SELECT checked FROM netblock WHERE ip='203.0.113.10'").fetchone()[0]
        self.assertGreater(checked, time.time() - app.NB_RECHECK)

    def test_three_silent_in_a_row_pause_a_quarter_hour(self):
        done, _asked = self.run_lookup([""])                              # every name
        self.assertEqual(done, 0)
        self.assertIn("no answer", app.get_meta(self.con, "nb_error"))
        wait = float(app.get_meta(self.con, "nb_wait_until")) - time.time()
        self.assertTrue(app.DNS_TRANSIENT - 60 < wait <= app.DNS_TRANSIENT, wait)

    def test_other_errors_still_pause_an_hour(self):
        with mock.patch.object(app, "dns_ask", side_effect=OSError("truncated DNS answer from 9.9.9.9")), \
                mock.patch.object(app, "sendable_ip", lambda ip: True):
            self.assertEqual(app.nb_lookup(self.con), 0)
        wait = float(app.get_meta(self.con, "nb_wait_until")) - time.time()
        self.assertGreater(wait, 3500)


class Gone:
    def write(self, data):
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self):
        pass


def handler():
    h = object.__new__(app.Handler)
    h.path, h.command, h.request_version = "/healthz", "GET", "HTTP/1.1"
    h.headers = {}
    h.wfile = Gone()
    h.close_connection = False
    h._headers_buffer = []
    h.requestline = "GET /healthz HTTP/1.1"
    h.client_address = ("192.0.2.1", 1)
    h.finish_body = lambda: None
    return h


class ClientGone(unittest.TestCase):
    def test_hung_up_client_is_not_logged(self):
        h = handler()
        with mock.patch.object(h, "route_get", side_effect=BrokenPipeError(32, "Broken pipe")), \
                mock.patch.object(app, "log") as log:
            h.do_GET()                                                    # nothing escapes to socketserver
        log.assert_not_called()
        self.assertTrue(h.close_connection)

    def test_real_error_logged_once_when_500_cannot_be_sent(self):
        h = handler()
        with mock.patch.object(h, "route_get", side_effect=ValueError("boom")), mock.patch.object(app, "log") as log:
            h.do_GET()
        self.assertEqual(log.call_count, 1)
        self.assertEqual(log.call_args[0][:2], ("error", "http_error"))

    def test_post_too_large_to_a_gone_client(self):
        h = handler()
        h.command = "POST"
        with mock.patch.object(h, "route_post", side_effect=app.BadBody()), mock.patch.object(app, "log") as log:
            h.do_POST()
        log.assert_not_called()
        self.assertTrue(h.close_connection)


class UpdateTemp(unittest.TestCase):
    # A full copy of the database in /tmp (tmpfs on Debian 13) next to the running service ran a 1 GB container out of memory.
    def test_update_copies_on_disk(self):
        import os, re
        sh = open(os.path.join(os.path.dirname(app.__file__), "update-huginn.sh")).read()
        self.assertEqual(re.findall(r"mktemp -d\)", sh), [])
        self.assertEqual(len(re.findall(r'mktemp -d -p "\$DIR" \.(backup|restore)-XXXXXX', sh)), 2)
        self.assertIn('rm -rf -- "$DIR"/.backup-?????? "$DIR"/.restore-??????', sh)
        self.assertLess(sh.index("Not enough free disk"), sh.index('say "Backup of $OLD"'))


if __name__ == "__main__":
    unittest.main()
