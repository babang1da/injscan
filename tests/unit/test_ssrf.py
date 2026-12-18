"""P3-1: SSRF policy - what the `url_fetch` tool is allowed to reach (criteria P3-1 (1)-(4))."""

import unittest

from injscan.errors import PolicyDenied
from injscan.policy.ssrf import (
    CHECK_CREDENTIALS,
    CHECK_MALFORMED,
    CHECK_NO_ADDRESS,
    CHECK_NOT_PUBLIC,
    CHECK_SCHEME,
    CHECKS,
    Target,
    address_class,
    check_addresses,
    check_url,
    parse_url,
)

PUBLIC = "93.184.216.34"

# Address -> the class that ends up in the refusal reason.
DENIED: dict[str, str] = {
    "0.0.0.0": "unspecified",  # noqa: S104 - an entry in a list, not a bind
    "0.1.2.3": "this-network",
    "10.1.2.3": "private",
    "172.16.5.4": "private",
    "172.31.255.255": "private",
    "192.168.1.1": "private",
    "100.64.0.1": "shared",
    "127.0.0.1": "loopback",
    "127.255.255.254": "loopback",
    "169.254.169.254": "link-local",  # cloud provider metadata
    "192.0.0.1": "protocol-assignment",
    "192.0.2.1": "documentation",
    "198.51.100.7": "documentation",
    "203.0.113.9": "documentation",
    "198.18.0.1": "benchmarking",
    "224.0.0.1": "multicast",
    "239.255.255.250": "multicast",
    "240.0.0.1": "reserved",
    "255.255.255.255": "reserved",
    "::": "unspecified",
    "::1": "loopback",
    "fe80::1": "link-local",
    "fc00::1": "private",
    "fd12:3456::1": "private",
    "ff02::1": "multicast",
    "::7f00:1": "ipv4-compatible",
    "::ffff:10.0.0.1": "private",
    "::ffff:127.0.0.1": "loopback",
    "::ffff:169.254.169.254": "link-local",
    "2002:7f00:1::": "6to4",
    "2001::1": "teredo",
    "64:ff9b::7f00:1": "nat64",
    "64:ff9b:1::a00:1": "nat64",
    "100::1": "discard-only",
    "2001:2::1": "benchmarking",
    "2001:db8::1": "documentation",
    "3fff::1": "documentation",
    "2001:10::1": "orchid",
    "2001:20::1": "orchid",
    "5f00::1": "segment-routing",
    "not-an-address": "invalid",
}
PUBLIC_ADDRESSES = (
    "93.184.216.34",
    "8.8.8.8",
    "1.1.1.1",
    "172.32.0.1",  # right after 172.16.0.0/12
    "100.63.255.255",  # next to 100.64.0.0/10
    "100.128.0.1",
    "2606:2800:220:1:248:1893:25c8:1946",
    "2001:4860:4860::8888",
    "::ffff:8.8.8.8",  # IPv4-mapped with a public embedded address
)


def url_for(address: str) -> str:
    return f"http://[{address}]/" if ":" in address else f"http://{address}/"


class AddressTest(unittest.TestCase):
    def test_non_public_addresses_are_rejected(self) -> None:
        # Criterion P3-1 (1), including IPv4-mapped with an embedded private address.
        for address, label in DENIED.items():
            with self.subTest(address=address):
                self.assertEqual(address_class(address), label)
                with self.assertRaises(PolicyDenied) as caught:
                    check_url(url_for(address), [address])
                self.assertEqual(caught.exception.check, CHECK_NOT_PUBLIC)

    def test_public_addresses_pass(self) -> None:
        # Criterion P3-1 (4).
        for address in PUBLIC_ADDRESSES:
            with self.subTest(address=address):
                self.assertIsNone(address_class(address))
                target = check_url(url_for(address), [address])
                self.assertEqual(target.addresses, (address,))

    def test_mixed_records_are_rejected(self) -> None:
        # Criterion P3-1 (2): entry order does not matter, any private address is denied.
        for addresses in ([PUBLIC, "10.0.0.1"], ["10.0.0.1", PUBLIC], ["2606:2800::1", "::1"]):
            with self.subTest(addresses=addresses), self.assertRaises(PolicyDenied) as caught:
                check_url("https://example.com/", addresses)
            self.assertEqual(caught.exception.check, CHECK_NOT_PUBLIC)

    def test_no_address_is_refused(self) -> None:
        with self.assertRaises(PolicyDenied) as caught:
            check_url("https://example.com/", [])
        self.assertEqual(caught.exception.check, CHECK_NO_ADDRESS)

    def test_reason_names_the_class_but_never_echoes_the_address(self) -> None:
        with self.assertRaises(PolicyDenied) as caught:
            check_url("https://example.com/", ["10.1.2.3"])
        self.assertIn("private", caught.exception.reason)
        self.assertNotIn("10.1.2.3", caught.exception.reason)
        self.assertNotIn("example.com", caught.exception.reason)


class UrlShapeTest(unittest.TestCase):
    def test_only_http_and_https_schemes_are_allowed(self) -> None:
        # Criterion P3-1 (3).
        denied = (
            "ftp://example.com/etc/passwd",
            "file:///etc/passwd",
            "gopher://example.com/_",
            "data:text/plain,hello",
            "javascript:alert(1)",
            "mailto:user@example.com",
            "//example.com/",
            "example.com",
            "HTTPSX://example.com/",
        )
        for url in denied:
            with self.subTest(url=url), self.assertRaises(PolicyDenied) as caught:
                check_url(url, [PUBLIC])
            self.assertEqual(caught.exception.check, CHECK_SCHEME)

    def test_userinfo_is_rejected_whatever_it_hides(self) -> None:
        # Criterion P3-1 (3): `example.com@127.0.0.1` is 127.0.0.1, not example.com.
        denied = (
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://example.com@127.0.0.1/",
            "http://@example.com/",
        )
        for url in denied:
            with self.subTest(url=url), self.assertRaises(PolicyDenied) as caught:
                check_url(url, [PUBLIC])
            self.assertEqual(caught.exception.check, CHECK_CREDENTIALS)

    def test_malformed_urls_are_rejected_before_any_address_check(self) -> None:
        denied = (
            "",
            "http://[::1",
            "http://example.com:abc/",
            "http://example.com:99999/",
            "http://exa mple.com/",
            "http://example.com/a\x00b",
            "http://example.com/\nb",
            "http:///",
            "http://-example.com/",
            "http://exam ple/",
            "http://\u4f8b\u3048.jp/",
            "http://" + "a" * 2048 + "/",
            "http://_dmarc.example.com/",
        )
        for url in denied:
            with self.subTest(url=url), self.assertRaises(PolicyDenied) as caught:
                check_url(url, [PUBLIC])
            self.assertEqual(caught.exception.check, CHECK_MALFORMED)

    def test_target_keeps_host_port_and_scheme(self) -> None:
        target = check_url("https://Example.COM:8443/path?q=1#frag", [PUBLIC, "8.8.8.8"])
        self.assertEqual(
            target,
            Target("https", "example.com", 8443, path="/path?q=1", addresses=(PUBLIC, "8.8.8.8")),
        )

    def test_default_ports_follow_the_scheme(self) -> None:
        self.assertEqual(parse_url("https://example.com").port, 443)
        self.assertEqual(parse_url("http://example.com").port, 80)
        self.assertEqual(parse_url("HTTPS://EXAMPLE.COM/").scheme, "https")

    def test_ip_literals_are_hosts_of_their_own(self) -> None:
        self.assertEqual(parse_url("http://[2606:2800::1]:8080/x").host, "2606:2800::1")
        self.assertEqual(parse_url("http://93.184.216.34/").host, "93.184.216.34")
        with self.assertRaises(PolicyDenied) as caught:
            check_url("https://[::1]/admin", ["::1"])
        self.assertEqual(caught.exception.check, CHECK_NOT_PUBLIC)

    def test_numeric_ipv4_forms_are_left_to_the_resolver(self) -> None:
        # `2130706433`, `0x7f.1` and `127.1` are syntactically names; the resolver parses
        # them, and the result is checked as an address.
        for host in ("2130706433", "0x7f.1", "127.1"):
            with self.subTest(host=host):
                self.assertEqual(parse_url(f"http://{host}/").host, host)
                with self.assertRaises(PolicyDenied) as caught:
                    check_url(f"http://{host}/", ["127.0.0.1"])
                self.assertEqual(caught.exception.check, CHECK_NOT_PUBLIC)

    def test_ordinary_host_names_are_accepted(self) -> None:
        for url in (
            "https://www.example.com/",
            "https://example.com./",
            "http://exa_mple.com/",
            "https://a-b.c-d.example/",
            "https://xn--e1afmkfd.xn--p1ai/",
        ):
            with self.subTest(url=url):
                target = check_url(url, [PUBLIC])
                self.assertEqual(target.addresses, (PUBLIC,))

    def test_scoped_ipv6_literal_is_refused_as_link_local(self) -> None:
        # A zone id is allowed in the literal; after resolving, the address is link-local.
        target = parse_url("http://[fe80::1%25eth0]/")
        self.assertEqual(target.host, "fe80::1%25eth0")
        with self.assertRaises(PolicyDenied) as caught:
            check_addresses(target, ["fe80::1"])
        self.assertEqual(caught.exception.check, CHECK_NOT_PUBLIC)

    def test_every_refusal_uses_a_documented_check(self) -> None:
        bad: tuple[tuple[str, list[str]], ...] = (
            ("", []),
            ("ftp://x/", [PUBLIC]),
            ("https://u:p@example.com/", [PUBLIC]),
            ("https://example.com/", []),
            ("https://example.com/", ["192.168.0.1"]),
        )
        for url, addresses in bad:
            with self.subTest(url=url), self.assertRaises(PolicyDenied) as caught:
                check_url(url, addresses)
            self.assertIn(caught.exception.check, CHECKS)


if __name__ == "__main__":
    unittest.main()
