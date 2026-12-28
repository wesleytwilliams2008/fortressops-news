"""Safety tests for the FortressOps News builder. Run: python3 -m unittest discover -s tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build  # noqa: E402

FEED = {"id": "t", "name": "Test", "label": "Primary", "domains": ["example.com"]}
KW = build.load_json(build.ROOT / "keywords.json", None)


class Links(unittest.TestCase):
    def test_keeps_https_on_source_domain(self):
        self.assertEqual(build.safe_link("https://www.example.com/a?b=1#x", ["example.com"]), "https://www.example.com/a?b=1")

    def test_upgrades_http(self):
        self.assertEqual(build.safe_link("http://example.com/a", ["example.com"]), "https://example.com/a")

    def test_refuses_other_sites_and_tricks(self):
        for bad in ["javascript:alert(1)", "data:text/html,hi", "https://evil.com/a", "https://example.com.evil.com/",
                    "https://user:pw@example.com/", "https://notexample.com/", "ftp://example.com/", "https://example.com:8443/"]:
            self.assertIsNone(build.safe_link(bad, ["example.com"]), bad)


class Text(unittest.TestCase):
    def test_strips_markup(self):
        self.assertEqual(build.plain_text('<b>Hi</b> <script>x()</script>&amp; there'), "Hi x() & there")

    def test_double_escaped(self):
        self.assertEqual(build.plain_text("&lt;img src=x onerror=alert(1)&gt;Patch now"), "Patch now")


class Parsing(unittest.TestCase):
    def test_rss(self):
        data = b"""<?xml version="1.0"?><rss version="2.0"><channel><item><title>Dental office hit by ransomware</title>
        <link>https://example.com/story</link><pubDate>Mon, 28 Dec 2026 10:00:00 -0500</pubDate></item></channel></rss>"""
        items = build.parse_feed(data, FEED)
        self.assertEqual(items[0]["link"], "https://example.com/story")
        self.assertEqual(build.iso(build.parse_date(items[0]["date"])), "2026-12-28T15:00:00Z")

    def test_atom(self):
        data = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>IRS warns tax preparers</title>
        <link rel="alternate" href="https://example.com/irs"/><updated>2026-12-27T09:00:00Z</updated></entry></feed>"""
        self.assertEqual(build.parse_feed(data, FEED)[0]["link"], "https://example.com/irs")

    def test_refuses_entities(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss><channel><item><title>&b;</title></item></channel></rss>'
        with self.assertRaises(ValueError):
            build.parse_feed(bomb, FEED)


class Tagging(unittest.TestCase):
    def setUp(self):
        self.tags, self.sec, self.skip = build.compile_tags(KW)

    def test_tags(self):
        self.assertIn("dental", build.tag_text("Dentrix flaw exposes patient records", self.tags))
        self.assertIn("tax", build.tag_text("IRS warns tax preparers about e-file scam", self.tags))
        self.assertIn("actnow", build.tag_text("Zero-day in VPN actively exploited", self.tags))

    def test_whole_words_only(self):
        self.assertEqual(build.tag_text("New syntax in taxonomy tools helps teams", self.tags), [])


if __name__ == "__main__":
    unittest.main()
