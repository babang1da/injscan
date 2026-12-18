"""P0-6: single network I/O entry point - pre-connection checks, address pinning, limits."""

import ipaddress
import os
import unittest
from unittest import mock

from injscan.errors import HttpError, ResponseTooLarge
from injscan.net import http
from injscan.net.http import parse_url, resolve, send
from tests.helpers import PUBLIC_IP, FakeNetwork, FakeReply


class ParseUrlTest(unittest.TestCase):
    def test_rejects_userinfo(self) -> None:
        with self.assertRaises(HttpError):
            parse_url("https://user:pass@example.com/")

    def test_rejects_non_http_schemes(self) -> None:
        for scheme in ("ftp", "file", "gopher", "data", "javascript", ""):
            with self.subTest(scheme=scheme), self.assertRaises(HttpError):
                parse_url(f"{scheme}://x/" if scheme else "example.com/")

    def test_rejects_missing_host(self) -> None:
        with self.assertRaises(HttpError):
            parse_url("https:///path")

    def test_rejects_http_without_flag(self) -> None:
        with self.assertRaises(HttpError):
            parse_url("http://example.com/")
        self.assertEqual(parse_url("http://example.com/", allow_http=True).scheme, "http")

    def test_rejects_invalid_port_and_hostname(self) -> None:
        for url in ("https://example.com:abc/", "https://bad host/", "https://example.com./"):
            with self.subTest(url=url), self.assertRaises(HttpError):
                parse_url(url)

    def test_default_ports_and_target(self) -> None:
        plain = parse_url("https://example.com")
        self.assertEqual((plain.port, plain.target, plain.is_tls), (443, "/", True))
        custom = parse_url("http://example.com:8080/a?b=1", allow_http=True)
        self.assertEqual((custom.port, custom.target, custom.is_tls), (8080, "/a?b=1", False))

    def test_ipv6_literal_is_normalized(self) -> None:
        # The textual form of an IPv4-mapped address differs across Python versions,
        # so parsed addresses are compared.
        url = parse_url("http://[::ffff:127.0.0.1]:8080/", allow_http=True)
        self.assertEqual(ipaddress.ip_address(url.host), ipaddress.ip_address("::ffff:127.0.0.1"))
        self.assertEqual(url.host_header, f"[{url.host}]:8080")

    def test_host_header_omits_default_port(self) -> None:
        self.assertEqual(parse_url("https://example.com/x").host_header, "example.com")
        self.assertEqual(parse_url("https://example.com:8443/x").host_header, "example.com:8443")


class ResolveTest(unittest.TestCase):
    def test_deduplicates_and_strips_zone_ids(self) -> None:
        infos = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (10, 1, 6, "", ("fe80::1%en0", 443, 0, 0)),
        ]
        with mock.patch("socket.getaddrinfo", return_value=infos):
            self.assertEqual(resolve("example.com", 443), ["93.184.216.34", "fe80::1"])

    def test_resolution_failure_is_http_error(self) -> None:
        import socket

        with (
            mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("nxdomain")),
            self.assertRaises(HttpError),
        ):
            resolve("no-such-host.invalid", 443)


class SendTest(unittest.TestCase):
    def setUp(self) -> None:
        self.net = FakeNetwork()

    def send(self, url: str = "https://example.com/path?x=1", **kwargs: object) -> object:
        return http.send("GET", url, factory=self.net.factory, **kwargs)  # type: ignore[arg-type]

    def test_returns_status_headers_and_body(self) -> None:
        self.net.queue(200, b"hello", [("Content-Type", "text/plain")])
        response = self.send()
        assert isinstance(response, http.HttpResponse)
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"hello")
        self.assertEqual(response.header("content-type"), "text/plain")
        request = self.net.sent[0]
        self.assertEqual(
            (request.connect_host, request.port, request.is_tls, request.tls_name),
            ("example.com", 443, True, "example.com"),
        )
        self.assertEqual((request.method, request.target), ("GET", "/path?x=1"))
        self.assertEqual(request.headers["User-Agent"], "injscan/0.1.0")
        self.assertEqual(request.headers["Accept-Encoding"], "identity")
        self.assertTrue(request.closed)

    def test_pinned_address_is_used_for_connection_and_host_header_keeps_name(self) -> None:
        self.net.queue(200)
        response = self.send(connect_addresses=[PUBLIC_IP])
        assert isinstance(response, http.HttpResponse)
        request = self.net.sent[0]
        self.assertEqual(request.connect_host, PUBLIC_IP)
        self.assertEqual(request.headers["Host"], "example.com")
        self.assertEqual(request.tls_name, "example.com")
        self.assertEqual(response.peer, PUBLIC_IP)

    def test_without_pinning_no_host_header_is_injected(self) -> None:
        self.net.queue(200)
        self.send()
        self.assertNotIn("Host", self.net.sent[0].headers)

    def test_http_without_allow_http_creates_no_connection(self) -> None:
        with self.assertRaises(HttpError):
            self.send("http://example.com/")
        self.assertEqual(self.net.sent, [])

    def test_invalid_urls_create_no_connection(self) -> None:
        for url in ("https://u:p@example.com/", "ftp://example.com/", "https:///x"):
            with self.subTest(url=url), self.assertRaises(HttpError):
                self.send(url)
        self.assertEqual(self.net.sent, [])

    def test_redirect_status_is_returned_without_following(self) -> None:
        self.net.queue(302, b"", [("Location", "https://other.example/")])
        response = self.send()
        assert isinstance(response, http.HttpResponse)
        self.assertEqual(response.status, 302)
        self.assertEqual(response.header("Location"), "https://other.example/")
        self.assertEqual(len(self.net.sent), 1)

    def test_body_over_limit_is_rejected(self) -> None:
        self.net.queue(200, b"x" * 1000)
        with self.assertRaises(ResponseTooLarge):
            self.send(max_bytes=100)

    def test_header_with_control_characters_is_rejected_before_connection(self) -> None:
        with self.assertRaises(HttpError):
            self.send(headers={"X-Test": "a\r\nInjected: 1"})
        self.assertEqual(self.net.sent, [])

    def test_falls_over_to_next_validated_address(self) -> None:
        self.net.refuse_hosts.add("1.1.1.1")
        self.net.queue(200, b"ok")
        response = self.send(connect_addresses=["1.1.1.1", "2.2.2.2"])
        assert isinstance(response, http.HttpResponse)
        self.assertEqual(response.peer, "2.2.2.2")

    def test_all_addresses_failing_raises_http_error(self) -> None:
        self.net.refuse_hosts.update({"1.1.1.1", "2.2.2.2"})
        with self.assertRaises(HttpError):
            self.send(connect_addresses=["1.1.1.1", "2.2.2.2"])

    def test_transport_timeout_is_reported_as_http_error(self) -> None:
        self.net.queue_error(TimeoutError("timed out"))
        with self.assertRaises(HttpError) as caught:
            self.send()
        self.assertIn("TimeoutError", str(caught.exception))

    def test_read_deadline_is_enforced(self) -> None:
        self.net.replies.append(_EndlessReply())
        with (
            mock.patch("injscan.net.http.time.monotonic", side_effect=[0.0, 100.0]),
            self.assertRaises(HttpError) as caught,
        ):
            self.send(timeout=5.0)
        self.assertIn("timed out", str(caught.exception))


class _EndlessReply(FakeReply):
    def read1(self, n: int) -> bytes:
        return b"x" * 16


class ParseGateTest(unittest.TestCase):
    def test_invalid_url_never_reaches_the_factory(self) -> None:
        # P0-6: the URL is parsed and checked before any connection - the factory is not called.
        factory = mock.Mock()
        for url in (
            "ftp://example.invalid/x",
            "https://user:pass@example.invalid/",
            "https://exa mple.invalid/",
            "https://",
        ):
            with self.subTest(url=url), self.assertRaises(HttpError):
                send("GET", url, factory=factory)
        factory.assert_not_called()


class PinnedConnectionTest(unittest.TestCase):
    def test_sni_uses_the_host_name_while_the_socket_uses_the_address(self) -> None:
        # P0-6: the socket opens to the verified address, SNI uses the host name.
        connection = http._PinnedHTTPSConnection("93.184.216.34", 443, 5.0, "example.com")
        connection._tls_context = mock.Mock()
        with mock.patch("socket.create_connection", return_value=mock.Mock()) as create:
            connection.connect()
        create.assert_called_once_with(("93.184.216.34", 443), 5.0)
        connection._tls_context.wrap_socket.assert_called_once_with(
            create.return_value, server_hostname="example.com"
        )


class DefaultFactoryTest(unittest.TestCase):
    def test_tls_connection_uses_the_host_name_for_sni(self) -> None:
        # M19: the production TLS factory must take SNI from the host name, not the address.
        connection = http.default_factory("93.184.216.34", 443, 5.0, True, "example.com")
        self.assertEqual(getattr(connection, "_tls_name", None), "example.com")

    def test_proxy_variables_are_ignored(self) -> None:
        # SEC-06: proxies are not supported - the connection goes to the verified address.
        proxies = {
            "HTTP_PROXY": "http://192.0.2.1:9",
            "HTTPS_PROXY": "http://192.0.2.1:9",
            "ALL_PROXY": "http://192.0.2.1:9",
            "http_proxy": "http://192.0.2.1:9",
        }
        with mock.patch.dict(os.environ, proxies):
            connection = http.default_factory("93.184.216.34", 8080, 5.0, False, "example.com")
        connection.close()
        self.assertEqual(getattr(connection, "host", None), "93.184.216.34")
        self.assertEqual(getattr(connection, "port", None), 8080)


if __name__ == "__main__":
    unittest.main()
