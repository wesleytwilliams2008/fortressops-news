"""Safety and feature tests for the FortressOps News builder. Run: python3 -m unittest discover -s tests"""
import json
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


class Update3(unittest.TestCase):
    def test_ports_parsed_and_cleaned(self):
        data = b"443\thttps\tHTTP protocol over TLS SSL\n16767\t---\t---\n# note\nabc\tbad\n99999\tx\ty\n22\tssh\t<b>SSH</b> login\n"
        rows = build.parse_ports(data)
        self.assertEqual([r["port"] for r in rows], [443, 16767, 22])
        self.assertEqual(rows[1]["service"], "")
        self.assertEqual(rows[2]["about"], "SSH login")

    def test_ports_empty_file_refused(self):
        with self.assertRaises(ValueError):
            build.parse_ports(b"# nothing here\n")

    def test_ransomware_counts_only_recent_and_no_names(self):
        now = build.now_utc()
        recent = build.iso(now - timedelta(days=2))
        old = build.iso(now - timedelta(days=30))
        payload = json.dumps([{"victim": "Acme Dental", "attackdate": recent}, {"victim": "Old Co", "attackdate": old}]).encode()
        cfg = {"api": "https://api.example/{sector}", "days": 7, "sectors": {"Dental & medical": "Healthcare", "Law firms": "Healthcare"}}
        calls = []
        rows = build.ransomware_counts(cfg, lambda u: calls.append(u) or payload)
        self.assertEqual(rows, [{"label": "Dental & medical", "count": 1}, {"label": "Law firms", "count": 1}])
        self.assertEqual(len(calls), 1)  # same sector asked once
        self.assertNotIn("Acme", json.dumps(rows))

    def test_reference_page_escapes_and_warns(self):
        refs = {"sections": [{"id": "t", "title": "Test", "links": [
            {"name": "Bad <script>", "url": "javascript:alert(1)", "use": "x"},
            {"name": "Lab site", "url": "https://lab.example.com/", "use": "data", "caution": "Lab VM only"}]}]}
        out = build.render_references(refs, {"https://lab.example.com/": {"state": "broken", "checked": "2026-12-28"}})
        self.assertNotIn("<script>", out)
        self.assertNotIn("javascript:", out)
        self.assertIn('href="https://lab.example.com/"', out)
        self.assertIn("Caution", out)
        self.assertIn("Broken", out)

    def test_podcasts_kept_out_of_news(self):
        import tempfile
        cfg = {"feeds": [
            {"id": "news", "name": "News", "label": "Secondary", "kind": "rss", "domains": ["example.com"], "url": "https://example.com/f"},
            {"id": "pod", "name": "Show (podcast)", "label": "Secondary", "kind": "rss", "panel": "podcasts", "domains": ["show.example"],
             "url": "https://show.example/f", "show_url": "https://show.example/"}]}
        snap = {"feeds": {"news": {"ok": True, "items": [{"t": "Phishing hits dental offices", "l": "https://example.com/a", "d": "2026-12-28T10:00:00Z"}]},
                          "pod": {"ok": True, "items": [{"t": "Episode 1", "l": "https://cdn.other.example/ep1.mp3", "d": "2026-12-28T10:00:00Z"}]}}}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(snap, f)
        fresh, results, pods = build.collect(cfg, TAGGER, KW["kev_vendors"], f.name)
        self.assertEqual([i["source"] for i in fresh], ["news"])
        self.assertEqual(pods[0]["link"], "https://show.example/")  # episode link on another site falls back to the show page

    def test_ransomware_panel_hidden_when_off(self):
        build.EXTRA["panels"] = {"ransomware": {"rows": [{"label": "Law firms", "count": 3}]}}
        build.EXTRA["pods"] = []
        cfg = build.load_json(build.PANELS_FILE, {})
        out = build.extra_panels()
        if not cfg.get("ransomware", {}).get("enabled"):
            self.assertNotIn("Ransomware claims", out)


class LinkCheck(unittest.TestCase):
    def test_classify(self):
        import check_links
        self.assertEqual(check_links.classify(200), "ok")
        self.assertEqual(check_links.classify(301), "ok")
        self.assertEqual(check_links.classify(404), "broken")
        self.assertEqual(check_links.classify(None), "broken")
        self.assertEqual(check_links.classify(403), "check")
        self.assertEqual(check_links.classify(503), "check")

    def test_alert_only_after_two_failures(self):
        import check_links
        status = {}
        check_links.update(status, "https://x.example/", "X", "feed", 404, "2026-12-21")
        self.assertEqual(status["https://x.example/"]["fails"], 1)
        check_links.update(status, "https://x.example/", "X", "feed", 404, "2026-12-28")
        self.assertEqual(status["https://x.example/"]["fails"], 2)
        self.assertEqual(status["https://x.example/"]["since"], "2026-12-21")
        check_links.update(status, "https://x.example/", "X", "feed", -1, "2027-01-04")
        self.assertEqual(status["https://x.example/"]["state"], "check")
        self.assertEqual(status["https://x.example/"]["fails"], 0)

    def test_every_reference_link_is_https(self):
        refs = build.load_json(build.REFS_FILE, {"sections": []})
        for sec in refs["sections"]:
            for ln in sec["links"]:
                if ln.get("url"):
                    self.assertTrue(ln["url"].startswith("https://"), ln["name"])


class BigFeed(unittest.TestCase):
    """Very large feeds (CyberWire Daily) are read from the start only."""
    FEED = (b'<?xml version="1.0"?><rss><channel><title>Show</title>'
            b'<item><title>Ep 3</title><link>https://thecyberwire.com/podcasts/daily-podcast/3</link></item>'
            b'<item><title>Ep 2</title><link>https://thecyberwire.com/podcasts/daily-podcast/2</link></item>'
            b'<item><title>Ep 1</title><link>https://thecyberwire.com/podcasts/daily-podcast/1</link></item>'
            b'</channel></rss>')

    def test_cut_off_feed_keeps_complete_items(self):
        cut = self.FEED[: self.FEED.index(b"Ep 1") + 2]
        items = build.parse_feed(cut, {}, cut_short=True)
        self.assertEqual([i["title"] for i in items], ["Ep 3", "Ep 2"])

    def test_whole_feed_still_parses_normally(self):
        self.assertEqual(len(build.parse_feed(self.FEED, {})), 3)

    def test_cut_off_feed_with_no_complete_item_fails(self):
        with self.assertRaises(ValueError):
            build.parse_feed(self.FEED[:60], {}, cut_short=True)

    def test_entities_still_refused_when_cut_off(self):
        bad = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x">]><rss><channel><item><title>&a;</title></item>'
        with self.assertRaises(ValueError):
            build.parse_feed(bad, {}, cut_short=True)

    def test_cyberwire_uses_head_bytes(self):
        feeds = json.loads((build.ROOT / "feeds.json").read_text())["feeds"]
        cw = next(f for f in feeds if f["id"] == "cyberwire")
        self.assertGreater(cw.get("head_bytes", 0), 0)


if __name__ == "__main__":
    unittest.main()
