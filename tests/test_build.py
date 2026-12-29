"""Safety and feature tests for the FortressOps News builder. Run: python3 -m unittest discover -s tests"""
import sys
import unittest
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build  # noqa: E402

FEED = {"id": "t", "name": "Test", "label": "Primary", "domains": ["example.com"]}
KW = build.load_json(build.ROOT / "keywords.json", None)
TAGGER = build.Tagger(KW)


def item(src, title, published="2026-12-27T15:00:00Z", **kw):
    it = {"id": build.item_id(f"https://example.com/{src}/{title}"), "title": title, "link": f"https://example.com/{src}",
          "source": src, "published": published, "first_seen": published}
    it.update(TAGGER.apply(title))
    it.update(kw)
    return it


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
    def test_industry_tags(self):
        self.assertIn("dental", TAGGER.apply("Dentrix flaw exposes patient records")["tags"])
        self.assertIn("tax", TAGGER.apply("IRS warns tax preparers about e-file scam")["tags"])

    def test_wealth_and_legal(self):
        self.assertIn("wealth", TAGGER.apply("FINRA warns broker-dealers about account takeover")["tags"])
        self.assertIn("legal", TAGGER.apply("Ransomware hits Chicago law firm")["tags"])
        self.assertEqual(TAGGER.apply("Clio users hit by phishing")["watch"], ["Clio"])

    def test_no_false_legal_or_wealth(self):
        info = TAGGER.apply("State attorney general settles with company over breach disclosed in SEC filing")
        self.assertNotIn("legal", info["tags"])
        self.assertNotIn("wealth", info["tags"])

    def test_whole_words_only(self):
        info = TAGGER.apply("New syntax in taxonomy tools helps teams")
        self.assertEqual(info["tags"], [])
        self.assertEqual(info["watch"], [])

    def test_threat_types(self):
        self.assertEqual(TAGGER.apply("Ransomware gang leaks stolen data from clinic")["types"], ["ransomware", "breach"])
        self.assertIn("phishing", TAGGER.apply("Scammers impersonate the IRS in text messages")["types"])
        self.assertIn("regulation", TAGGER.apply("HHS settles HIPAA case with dental practice")["types"])

    def test_client_software(self):
        self.assertEqual(TAGGER.apply("QuickBooks and Dentrix users targeted")["watch"], ["QuickBooks", "Dentrix"])
        self.assertEqual(TAGGER.apply("sonicwall patches firewall flaw")["watch"], ["SonicWall"])


class Urgency(unittest.TestCase):
    """Act now / This month only with an official step (for example CISA's required action)."""

    def test_official_step_recent_is_act_now(self):
        t = build.now_utc() - build.timedelta(days=3)
        self.assertEqual(build.story_urgency([{"action": "Apply mitigations."}], t), "now")

    def test_official_step_older_is_this_month(self):
        t = build.now_utc() - build.timedelta(days=20)
        self.assertEqual(build.story_urgency([{"action": "Apply mitigations."}], t), "month")

    def test_no_step_is_watch_even_if_exploited(self):
        t = build.now_utc() - build.timedelta(days=1)
        self.assertEqual(build.story_urgency([{"exploited": True}], t), "watch")
        self.assertTrue(TAGGER.apply("Fortinet zero-day actively exploited")["exploited"])

    def test_official_step_quotes_first_instruction(self):
        text = ("Apply mitigations in accordance with vendor instructions, ensuring compliance with BOD 26-04. "
                "Follow applicable guidance for cloud services or discontinue use of the product.")
        self.assertEqual(build.official_step(text), "Apply mitigations in accordance with vendor instructions.")


class Grouping(unittest.TestCase):
    LABELS = {"msft": "Primary", "bleep": "Secondary", "rec": "Secondary"}

    def test_same_story_grouped_primary_first(self):
        items = [item("bleep", "Microsoft warns of Exchange Server zero-day attacks", "2026-12-26T10:00:00Z"),
                 item("rec", "Microsoft warns of Exchange Server zero-day attacks underway", "2026-12-26T12:00:00Z"),
                 item("msft", "Microsoft warns of Exchange Server zero-day attacks", "2026-12-26T14:00:00Z")]
        stories = build.group_stories(items, self.LABELS)
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["lead"]["source"], "msft")
        self.assertEqual(stories[0]["sources"], 3)

    def test_shared_cve_grouped(self):
        items = [item("bleep", "Hackers exploit CVE-2026-1234 in VPN"), item("rec", "CISA orders fix for CVE-2026-1234")]
        self.assertEqual(len(build.group_stories(items, self.LABELS)), 1)

    def test_different_stories_kept_apart(self):
        items = [item("bleep", "Dental group discloses data breach"), item("rec", "New phishing kit targets Microsoft 365 users")]
        self.assertEqual(len(build.group_stories(items, self.LABELS)), 2)

    def test_far_apart_not_grouped(self):
        items = [item("bleep", "Microsoft patches Exchange flaw", "2026-12-01T10:00:00Z"),
                 item("rec", "Microsoft patches Exchange flaw", "2026-12-20T10:00:00Z")]
        self.assertEqual(len(build.group_stories(items, self.LABELS)), 2)


class Weekly(unittest.TestCase):
    def test_weeks_are_mondays_in_the_past(self):
        weeks = build.completed_weeks()
        today = build.now_utc().astimezone(build.LOCAL_TZ).date()
        self.assertEqual(len(weeks), build.WEEKS_SHOWN)
        for m in weeks:
            self.assertEqual(m.weekday(), 0)
            self.assertLessEqual(m + timedelta(days=6), today)

    def test_week_slug(self):
        self.assertEqual(build.week_slug(date(2026, 12, 21)), "2026-W52")


if __name__ == "__main__":
    unittest.main()
