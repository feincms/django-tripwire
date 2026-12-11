from io import StringIO

from django.core.cache import cache
from django.core.management import call_command
from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase, override_settings

from django_tripwire.core import client_network, signature, unban
from django_tripwire.signals import client_banned


class SignatureTests(SimpleTestCase):
    def sig(self, path, **headers):
        return signature(RequestFactory().get(path, headers=headers))

    def test_probes_are_recognized(self):
        self.assertEqual(self.sig("/wp-login.php"), "path")
        self.assertEqual(self.sig("/.env"), "path")
        self.assertEqual(self.sig("/.git/config"), "path")
        self.assertEqual(self.sig("/static/../../etc/passwd"), "path")
        self.assertEqual(self.sig("/?q=1%27%20UNION%20SELECT%20password"), "query")
        self.assertEqual(self.sig("/?q=1'+or+1=1--"), "query")
        self.assertEqual(self.sig("/?q=%3Cscript%3Ealert(1)"), "query")
        self.assertEqual(self.sig("/?x=${jndi:ldap://x}"), "query")
        self.assertEqual(self.sig("/?name={{7*7}}"), "query")
        self.assertEqual(self.sig("/", **{"User-Agent": "sqlmap/1.8"}), "user agent")

    def test_nul_bytes_are_probes(self):
        self.assertEqual(self.sig("/shell.php%00.jpg"), "nul byte")
        self.assertEqual(self.sig("/%00.env"), "nul byte")
        self.assertEqual(self.sig("/image%00.jpg"), "nul byte")
        self.assertEqual(self.sig("/?file=report%00"), "nul byte")
        self.assertEqual(self.sig("/", Referer="x\x00y"), "nul byte")

    def test_ordinary_requests_are_not(self):
        self.assertIsNone(self.sig("/"))
        self.assertIsNone(self.sig("/.well-known/acme-challenge/abc"))
        self.assertIsNone(self.sig("/search/?q=select+union+members"))
        self.assertIsNone(self.sig("/search/?q=O'Brien and 2026"))
        self.assertIsNone(self.sig("/", **{"User-Agent": "Mozilla/5.0 Firefox/140"}))

    @override_settings(TRIPWIRE_SIGNATURE=lambda request: "always")
    def test_the_signature_is_replaceable(self):
        self.assertEqual(self.sig("/"), "always")


class BanTests(SimpleTestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_three_strikes_ban_the_client(self):
        banned = []

        def receiver(**kwargs):
            banned.append((kwargs["network"], kwargs["reason"]))

        client_banned.connect(receiver)
        self.addCleanup(client_banned.disconnect, receiver)

        for _i in range(2):
            self.assertEqual(self.client.get("/.env").status_code, 404)
        self.assertEqual(self.client.get("/.env").status_code, 403)
        self.assertEqual(banned, [("127.0.0.1", "path")])

        response = self.client.get("/")
        self.assertEqual(response.status_code, 403)
        self.assertIn(b"blocked", response.content)

        # Other clients are not affected.
        self.assertEqual(self.client.get("/", REMOTE_ADDR="192.0.2.1").status_code, 200)

        out = StringIO()
        call_command("tripwire_unban", "127.0.0.1", stdout=out)
        self.assertEqual(out.getvalue().strip(), "Unbanned 127.0.0.1.")
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertFalse(unban("127.0.0.1"))

    def test_nul_bytes_in_the_path_count_end_to_end(self):
        for _i in range(3):
            self.client.get("/%00.env")
        self.assertEqual(self.client.get("/").status_code, 403)

    def test_an_ipv6_client_is_its_64(self):
        self.assertEqual(client_network("2001:db8:1:2:3::4"), "2001:db8:1:2::")
        for i in range(3):
            self.client.get("/.env", REMOTE_ADDR=f"2001:db8:1:2::{i + 1}")
        response = self.client.get("/", REMOTE_ADDR="2001:db8:1:2::99")
        self.assertEqual(response.status_code, 403)

    @override_settings(TRIPWIRE_ALLOWLIST=["127.0.0.0/8"])
    def test_allowlisted_clients_are_never_banned(self):
        for _i in range(5):
            self.client.get("/.env")
        self.assertEqual(self.client.get("/").status_code, 200)

    @override_settings(TRIPWIRE_ENABLED=False)
    def test_can_be_disabled(self):
        for _i in range(5):
            self.client.get("/.env")
        self.assertEqual(self.client.get("/").status_code, 200)

    @override_settings(
        TRIPWIRE_CLIENT_IP=lambda request: request.headers["X-Real-IP"],
        TRIPWIRE_BANNED_VIEW=lambda request: HttpResponse("Gone", status=410),
        TRIPWIRE_STRIKES=1,
    )
    def test_client_ip_and_response_are_configurable(self):
        self.client.get("/.env", headers={"X-Real-IP": "198.51.100.7"})
        response = self.client.get("/", headers={"X-Real-IP": "198.51.100.7"})
        self.assertEqual((response.status_code, response.content), (410, b"Gone"))
        response = self.client.get("/", headers={"X-Real-IP": "198.51.100.8"})
        self.assertEqual(response.status_code, 200)

    @override_settings(TRIPWIRE_STRIKES=2, TRIPWIRE_WINDOW=600)
    def test_strikes_count_within_the_window_only(self):
        self.client.get("/.env")
        cache.delete("tripwire:strikes:127.0.0.1")  # The window passes.
        self.client.get("/.env")
        self.assertEqual(self.client.get("/").status_code, 200)
