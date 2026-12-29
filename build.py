#!/usr/bin/env python3
"""FortressOps News builder.

Reads the vetted feeds in feeds.json, tags each headline with keywords.json,
saves the day's headlines to archive/, and writes a plain static site to _site/.

Python standard library only. Every feed is treated as untrusted:
titles are stripped to plain text, links must be https and point at the
source's own website, downloads have size and time limits, and XML with
entity declarations is refused.

Usage:
  python3 build.py                      # normal run (fetches feeds)
  python3 build.py --snapshot FILE      # use saved headlines instead of the network (testing)
  python3 build.py --preview            # leave out the page security header (for previews only)

Features: same story from several sources shown once (primary source on top),
client-software watch, threat-type tags, urgency (Act now / This month / Watch),
and a weekly summary page for each completed Monday-to-Sunday week.
"""
import argparse
import hashlib
import html
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "_site"
ARCHIVE = ROOT / "archive"
STATUS_FILE = ROOT / "data" / "feed-status.json"
ALERTS_FILE = ROOT / "data" / "alerts.json"
LOCAL_TZ = ZoneInfo("America/Denver")
SITE_URL = "https://news.fortressops.com"
MAIN_SITE = "https://fortressops.com"
USER_AGENT = "FortressOpsNews/1.0 (+https://news.fortressops.com)"
DEFAULT_MAX_BYTES = 3_000_000
TIMEOUT = 20
WINDOW_DAYS = {"all": 7, "now": 14, "month": 30, "dental": 30, "tax": 30, "wealth": 30, "legal": 30, "software": 30, "types": 14}
MAX_ITEMS = 150
ARCHIVE_DAYS = 36          # enough for the 30-day pages and the last completed weeks
WEEKS_SHOWN = 4
GROUP_WINDOW_DAYS = 4      # stories more than 4 days apart are never grouped
ALERT_AFTER_DAYS = 3
STALE_AFTER_DAYS = 21


# ---------- helpers ----------

def now_utc():
    return datetime.now(timezone.utc)


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    if not path.exists() or path.read_text(encoding="utf-8") != text:
        path.write_text(text, encoding="utf-8")


TAG_RE = re.compile(r"<[^>]*>")
SPACE_RE = re.compile(r"\s+")


def plain_text(value, limit=None):
    """Turn feed text into plain text: unescape, drop any markup, squeeze spaces."""
    if not value:
        return ""
    text = html.unescape(value)
    text = TAG_RE.sub(" ", text)
    text = html.unescape(text)  # some feeds double-escape
    text = SPACE_RE.sub(" ", text).strip()
    text = "".join(ch for ch in text if ch.isprintable())
    if limit and len(text) > limit:
        text = text[: limit - 1].rsplit(" ", 1)[0] + "\u2026"
    return text


def safe_link(link, domains):
    """Return the link if it is https (http is upgraded) on one of the source's domains, else None."""
    if not link:
        return None
    link = link.strip()
    try:
        parts = urlsplit(link)
    except ValueError:
        return None
    if parts.scheme not in ("https", "http"):
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or parts.username or parts.password or parts.port not in (None, 443, 80):
        return None
    if not any(host == d or host.endswith("." + d) for d in domains):
        return None
    return urlunsplit(("https", host, parts.path or "/", parts.query, ""))


def parse_date(value):
    if not value:
        return None
    value = value.strip()
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        dt = None
    if dt is None:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def item_id(link):
    return hashlib.sha1(link.encode("utf-8")).hexdigest()[:16]


# ---------- fetching ----------

def fetch(url, max_bytes):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json;q=0.9, */*;q=0.5"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (https URLs from feeds.json only)
        if not resp.geturl().startswith("https://"):
            raise ValueError("redirected away from https")
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"feed larger than {max_bytes} bytes")
    return data


# ---------- parsing ----------

def local(tag):
    return tag.rsplit("}", 1)[-1].lower()


def child_text(el, *names):
    for c in el:
        if local(c.tag) in names and (c.text or "").strip():
            return c.text
    return ""


def parse_feed(data, feed):
    """Parse RSS 2.0 / RSS 1.0 / Atom bytes into item dicts."""
    if b"<!ENTITY" in data:
        raise ValueError("feed declares XML entities (refused)")
    root = ET.fromstring(data)
    items = []
    for el in root.iter():
        name = local(el.tag)
        if name not in ("item", "entry"):
            continue
        title = child_text(el, "title")
        link = ""
        for c in el:
            if local(c.tag) == "link":
                href = c.get("href")
                rel = c.get("rel", "alternate")
                if href and rel == "alternate":
                    link = href
                    break
                if (c.text or "").strip():
                    link = c.text
                    break
        if not link:
            guid = child_text(el, "guid", "id")
            if guid.startswith("http"):
                link = guid
        summary = child_text(el, "description", "summary", "content", "encoded")
        published = child_text(el, "pubdate", "published", "updated", "date")
        items.append({"title": title, "link": link, "summary": summary, "date": published})
    return items


def kev_items(data, feed, vendors):
    """Turn CISA's exploited list into grouped Act Now items for vendors small offices use."""
    doc = json.loads(data)
    vendor_re = re.compile(r"\b(" + "|".join(re.escape(v) for v in vendors) + r")\b", re.I)
    cutoff = (now_utc() - timedelta(days=WINDOW_DAYS["now"] + 2)).date().isoformat()
    groups = {}
    for v in doc.get("vulnerabilities", []):
        added = v.get("dateAdded", "")
        if added < cutoff:
            continue
        vp, prod = plain_text(v.get("vendorProject", ""), 60), plain_text(v.get("product", ""), 80)
        if not vendor_re.search(vp):
            continue
        key = (added, vp, prod)
        groups.setdefault(key, []).append(plain_text(v.get("cveID", ""), 20))
    out = []
    for (added, vp, prod), cves in groups.items():
        cves = sorted(c for c in cves if re.fullmatch(r"CVE-\d{4}-\d{4,7}", c))
        if not cves:
            continue
        name = prod if prod.lower().startswith(vp.lower()) else f"{vp} {prod}"
        if len(cves) == 1:
            art = "an" if name[:1].lower() in "aeiou" else "a"
            title = f"Attackers are using {art} {name} flaw ({cves[0]}), says CISA"
        else:
            title = f"Attackers are using {len(cves)} {name} flaws ({cves[0]} and others), says CISA"
        out.append({
            "title": title,
            "link": f"https://nvd.nist.gov/vuln/detail/{cves[0]}",
            "summary": "actively exploited",
            "date": added + "T12:00:00Z",
            "force_tags": ["basics"],
            "force_now": True,
        })
    return out


# ---------- tagging ----------

def rx(words):
    return re.compile(r"(?<![\w-])(" + "|".join(re.escape(w) for w in words) + r")(?![\w-])", re.I)


class Tagger:
    """Applies keywords.json: industry tags, threat types, client software and urgency."""

    def __init__(self, cfg):
        self.tags = {k: rx(v["words"]) for k, v in cfg["tags"].items()}
        self.types = {k: rx(v["words"]) for k, v in cfg["types"].items()}
        self.now = rx(cfg["act_now_words"])
        self.watch = cfg["software_watch"]
        self.watch_re = rx(self.watch)
        self.security = rx(cfg["security_words"])
        self.skip = rx(cfg["skip_words"])

    def software(self, text):
        found = []
        for m in self.watch_re.finditer(text):
            name = next((w for w in self.watch if w.lower() == m.group(1).lower()), m.group(1))
            if name not in found:
                found.append(name)
        return found

    def apply(self, text, force_tags=(), force_now=False):
        tags = sorted({k for k, r in self.tags.items() if r.search(text)} | set(force_tags))
        types = [k for k, r in self.types.items() if r.search(text)]
        watch = self.software(text)
        return {"tags": tags, "types": types, "watch": watch,
                "urgency": urgency(tags, types, watch, force_now or bool(self.now.search(text)))}


def urgency(tags, types, watch, act_now):
    """Act now: being exploited. This month: a fix or rule that touches small offices. Watch: everything else."""
    if act_now:
        return "now"
    if "vulnerability" in types and (watch or "basics" in tags):
        return "month"
    if "regulation" in types and any(t in tags for t in INDUSTRIES):
        return "month"
    return "watch"


URGENCY_RANK = {"now": 0, "month": 1, "watch": 2}
INDUSTRIES = ["dental", "tax", "wealth", "legal"]


# ---------- archive ----------

def archive_path(day):
    return ARCHIVE / day[:4] / f"{day}.json"


def load_recent(days):
    seen = {}
    today = now_utc().astimezone(LOCAL_TZ).date()
    for i in range(days + 1):
        day = (today - timedelta(days=i)).isoformat()
        for it in load_json(archive_path(day), {"items": []}).get("items", []):
            seen.setdefault(it["id"], it)
    return seen


def save_today(new_items):
    day = now_utc().astimezone(LOCAL_TZ).date().isoformat()
    path = archive_path(day)
    doc = load_json(path, {"day": day, "items": []})
    have = {it["id"] for it in doc["items"]}
    added = [it for it in new_items if it["id"] not in have]
    if added:
        doc["items"].extend(added)
        doc["items"].sort(key=lambda x: x["first_seen"])
        save_json(path, doc)
    return len(added)


# ---------- collecting ----------

def collect(feeds_cfg, tagger, kev_vendors, snapshot=None):
    status = load_json(STATUS_FILE, {})
    run_at = now_utc()
    results, fresh = [], []
    snap = load_json(snapshot, None) if snapshot else None
    for feed in feeds_cfg["feeds"]:
        fid = feed["id"]
        st = status.get(fid, {})
        res = {"id": fid, "name": feed["name"], "label": feed["label"], "ok": False, "count": 0, "newest": None, "error": ""}
        if feed.get("disabled"):
            res["error"] = feed.get("disabled_why", "turned off")
            res["disabled"] = True
            results.append(res)
            continue
        try:
            if snap is not None:
                if feed["kind"] == "kev" and snap.get("kev_file"):
                    raw = kev_items(Path(snap["kev_file"]).read_bytes(), feed, kev_vendors)
                else:
                    sf = snap["feeds"].get(fid)
                    if not sf or not sf.get("ok"):
                        raise ValueError("not in the saved headlines this preview uses")
                    raw = [{"title": i["t"], "link": i["l"], "summary": "", "date": i.get("d") or ""} for i in sf["items"]]
            else:
                data = fetch(feed["url"], feed.get("max_bytes", DEFAULT_MAX_BYTES))
                raw = kev_items(data, feed, kev_vendors) if feed["kind"] == "kev" else parse_feed(data, feed)
            kept = 0
            for r in raw:
                title = plain_text(r.get("title"), 220)
                link = safe_link(plain_text(r.get("link")), feed["domains"])
                if not title or not link or tagger.skip.search(title):
                    continue
                summary = plain_text(r.get("summary"), 600)
                text = f"{title} {summary}"
                info = tagger.apply(text, r.get("force_tags", ()), r.get("force_now", False))
                if feed.get("require_match") and not info["tags"] and not tagger.security.search(text):
                    continue
                published = parse_date(r.get("date"))
                if published and published > run_at + timedelta(hours=1):
                    published = run_at
                fresh.append(dict(info, id=item_id(link), title=title, link=link, source=fid,
                                  published=iso(published) if published else None, first_seen=iso(run_at)))
                kept += 1
                if published and (res["newest"] is None or iso(published) > res["newest"]):
                    res["newest"] = iso(published)
            res["ok"], res["count"] = True, kept
            st["last_ok"] = run_at.date().isoformat()
            st.pop("last_error", None)
        except Exception as exc:  # one bad feed never stops the site
            res["error"] = plain_text(f"{type(exc).__name__}: {exc}", 160)
            st["last_error"] = res["error"]
        res["last_ok"] = st.get("last_ok")
        status[fid] = st
        results.append(res)
    if snap is None:
        save_json(STATUS_FILE, status)
    return fresh, results


# ---------- grouping (corroboration) ----------

STOP = {"the", "a", "an", "of", "to", "in", "and", "for", "on", "with", "is", "are", "by", "at", "as", "from", "its",
        "new", "after", "over", "into", "says", "say", "how", "what", "why", "you", "your", "now", "more"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def sig_words(t):
    return {w for w in re.findall(r"[a-z0-9][a-z0-9.-]*[a-z0-9]|[a-z0-9]", t.lower()) if len(w) >= 3 and w not in STOP}


def when(it):
    return parse_date(it.get("published") or it["first_seen"])


def group_stories(items, labels):
    """Same story from several sources becomes one group. The lead is a primary source when one reported it."""
    groups = []
    for it in sorted(items, key=when):
        words, cves, t = sig_words(it["title"]), set(CVE_RE.findall(it["title"])), when(it)
        best = None
        for g in groups:
            if abs((t - g["_t"]).days) > GROUP_WINDOW_DAYS:
                continue
            if any(m["source"] == it["source"] for m in g["members"]):
                continue
            if cves and cves & g["_cves"]:
                best = g
                break
            if words and g["_words"]:
                overlap = len(words & g["_words"]) / len(words | g["_words"])
                if overlap >= 0.6:
                    best = g
                    break
        if best is None:
            groups.append({"members": [it], "_words": words, "_cves": cves, "_t": t})
        else:
            best["members"].append(it)
            best["_cves"] |= cves
    out = []
    for g in groups:
        ms = g["members"]
        lead = sorted(ms, key=lambda m: (labels.get(m["source"]) != "Primary", when(m)))[0]
        story = {
            "lead": lead,
            "others": [m for m in ms if m is not lead],
            "tags": sorted({t for m in ms for t in m.get("tags", [])}),
            "types": [k for k in TYPE_ORDER if any(k in m.get("types", []) for m in ms)],
            "watch": sorted({w for m in ms for w in m.get("watch", [])}),
            "urgency": min((m.get("urgency", "watch") for m in ms), key=URGENCY_RANK.get),
            "time": min(when(m) for m in ms),
            "sources": len({m["source"] for m in ms}),
        }
        out.append(story)
    out.sort(key=lambda s: s["time"], reverse=True)
    return out


def recent(stories, days, since=None):
    cutoff = since or (now_utc() - timedelta(days=days))
    return [s for s in stories if s["time"] >= cutoff]


# ---------- rendering ----------

E = html.escape
TYPE_ORDER = ["ransomware", "phishing", "vulnerability", "breach", "regulation"]
TYPE_LABELS = {"ransomware": "Ransomware", "phishing": "Phishing & scams", "vulnerability": "Vulnerability",
               "breach": "Data breach", "regulation": "Regulation"}
TAG_LABELS = {"dental": "Dental & healthcare", "tax": "Tax & accounting", "wealth": "Wealth management", "legal": "Law firms", "basics": "Small office"}
URGENCY_LABELS = {"now": "Act now", "month": "This month", "watch": "Watch"}
TABS = [("all", "index.html", "All news"), ("urgent", "act-now.html", "Act now"), ("dental", "dental.html", "Dental & healthcare"),
        ("tax", "tax.html", "Tax & accounting"), ("wealth", "wealth.html", "Wealth management"), ("legal", "law.html", "Law firms"),
        ("software", "software.html", "Client software"),
        ("types", "types.html", "Threat types"), ("weekly", "weekly.html", "Weekly"), ("status", "status.html", "Feed status")]


def fmt_local(dt, with_day=True):
    d = dt.astimezone(LOCAL_TZ)
    t = d.strftime("%I:%M %p").lstrip("0")
    return f"{d.strftime('%b')} {d.day}, {t} MT" if with_day else f"{t} MT"


def fmt_day(d):
    return f"{d.strftime('%b')} {d.day}, {d.year}"


def day_heading(dt, today):
    d = dt.astimezone(LOCAL_TZ).date()
    if d == today:
        return "Today"
    if d == today - timedelta(days=1):
        return "Yesterday"
    return f"{d.strftime('%A, %b')} {d.day}"


def head(title, desc, preview, depth=""):
    csp = "" if preview else (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'self\'; '
        'img-src \'self\' data:; base-uri \'none\'; form-action \'none\'; upgrade-insecure-requests">\n')
    search = ('<meta name="claude:search" content="Private preview of the FortressOps News site: a plain list of cybersecurity '
              'headlines from vetted sources, with tabs for act now, dental and healthcare, tax and accounting, wealth management, law firms, client software, '
              'threat types and a weekly summary. Like a filtered news reader or RSS page.">\n') if preview else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
{csp}<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title>{E(title)} | FortressOps News</title>
{search}<meta name="description" content="{E(desc)}">
<link rel="stylesheet" href="{depth}style.css">
<link rel="alternate" type="application/rss+xml" title="FortressOps News" href="{depth}feed.xml">
</head>
<body>
"""


PREVIEW_NOTE = ('<p class="lede preview">Private preview: built from saved headlines plus CISA\'s live exploited list. '
                'The live site reads every feed about every 15 minutes.</p>')


def masthead(active, built_at, preview=False, depth=""):
    cur = ' aria-current="page"'
    tabs = "".join(f'<a href="{depth}{fn}"{cur if key == active else ""}>{E(label)}</a>' for key, fn, label in TABS)
    return f"""<header class="top">
 <div class="wrap">
  <p class="brand"><a href="{MAIN_SITE}">FortressOps</a> <span>News</span></p>
  <h1>Cyber headlines for small offices</h1>
  <p class="lede">From vetted primary and secondary sources, filtered for dental and medical offices, tax and accounting firms, wealth management firms and law firms. Updated about every 15 minutes. Last updated {E(fmt_local(built_at))}.</p>{PREVIEW_NOTE if preview else ""}
 </div>
 <nav class="tabs wrap" aria-label="Sections">{tabs}</nav>
</header>
"""


def foot(depth=""):
    return f"""<footer class="foot">
 <div class="wrap">
  <p>Headlines and links only. Each story belongs to its publisher; follow the link to read it. FortressOps News is general information, not advice, and not a monitoring service.</p>
  <p>Primary means the organization that issued the advisory or did the research. Secondary means reporting on someone else's work. Act now means attackers are already using it; This month means a fix or rule that touches small offices. <a href="{depth}status.html">See every source.</a></p>
  <p><a href="{MAIN_SITE}">FortressOps Cybersecurity</a> &middot; <a href="{depth}feed.xml">RSS feed</a></p>
 </div>
</footer>
</body>
</html>
"""


def render_story(s, names, labels):
    lead = s["lead"]
    chips = ""
    if s["urgency"] != "watch":
        chips += f'<span class="chip u-{s["urgency"]}">{E(URGENCY_LABELS[s["urgency"]])}</span>'
    chips += "".join(f'<span class="chip c-{t}">{E(TAG_LABELS[t])}</span>' for t in s["tags"] if t in INDUSTRIES)
    chips += "".join(f'<span class="chip t">{E(TYPE_LABELS[t])}</span>' for t in s["types"])
    if s["watch"]:
        chips += f'<span class="chip w">Client software: {E(", ".join(s["watch"][:4]))}</span>'
    lbl = labels.get(lead["source"], "")
    extra = ""
    if s["others"]:
        links = ", ".join(f'<a href="{E(m["link"])}" rel="noopener noreferrer">{E(names.get(m["source"], m["source"]))}</a>'
                          for m in s["others"])
        extra = f'<p class="also"><strong>Reported by {s["sources"]} sources.</strong> Also: {links}</p>'
    return (f'<li><a class="hl" href="{E(lead["link"])}" rel="noopener noreferrer">{E(lead["title"])}</a>'
            f'<p class="meta"><span class="src">{E(names.get(lead["source"], lead["source"]))}</span>'
            f'<span class="lbl l-{E(lbl.lower())}">{E(lbl)}</span>'
            f'<time datetime="{E(iso(s["time"]))}">{E(fmt_local(s["time"], with_day=False))}</time>{chips}</p>{extra}</li>')


def render_by_day(stories, names, labels, empty_msg, limit=MAX_ITEMS):
    if not stories:
        return f'<p class="empty">{E(empty_msg)}</p>'
    today = now_utc().astimezone(LOCAL_TZ).date()
    out, current = [], None
    for s in stories[:limit]:
        h = day_heading(s["time"], today)
        if h != current:
            if current is not None:
                out.append("</ol>")
            out.append(f'<h2>{E(h)}</h2><ol class="news">')
            current = h
        out.append(render_story(s, names, labels))
    out.append("</ol>")
    return "\n".join(out)


def render_flat(stories, names, labels, empty_msg, limit=MAX_ITEMS, with_day=True):
    if not stories:
        return f'<p class="empty">{E(empty_msg)}</p>'
    rows = []
    for s in stories[:limit]:
        r = render_story(s, names, labels)
        if with_day:
            r = r.replace(f'>{E(fmt_local(s["time"], with_day=False))}</time>', f'>{E(fmt_local(s["time"]))}</time>', 1)
        rows.append(r)
    return '<ol class="news">' + "\n".join(rows) + "</ol>"


def render_status(results, built_at):
    rows = []
    for r in results:
        if r.get("disabled"):
            state, cls = "Off", "off"
        elif r["ok"]:
            stale = r["newest"] and parse_date(r["newest"]) < built_at - timedelta(days=STALE_AFTER_DAYS)
            state, cls = ("Working, but no new posts in 3 weeks", "warn") if stale else ("Working", "ok")
        else:
            state, cls = "Failed this run", "bad"
        newest = fmt_local(parse_date(r["newest"])) if r["newest"] else "None"
        note = r["error"] if r["error"] else f'{r["count"]} headlines read'
        rows.append(f'<tr><td class="name">{E(r["name"])}</td><td>{E(r["label"])}</td>'
                    f'<td class="s-{cls}">{E(state)}</td><td>{E(newest)}</td><td>{E(r.get("last_ok") or "Never")}</td><td>{E(note)}</td></tr>')
    ok = sum(1 for r in results if r["ok"])
    live = sum(1 for r in results if not r.get("disabled"))
    off = len(results) - live
    off_note = f" ({off} turned off)" if off else ""
    return (f'<h2>{ok} of {live} sources working{off_note}</h2>'
            '<div class="scroll"><table><thead><tr><th>Source</th><th>Type</th><th>This run</th><th>Newest headline</th><th>Last worked</th><th>Notes</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>'
            f'<p class="note">A source that fails {ALERT_AFTER_DAYS} days in a row opens an alert for FortressOps to fix.</p>')


def rss(stories, names, title, page_url):
    def rfc822(dt):
        return dt.astimezone(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    entries = []
    for s in stories[:50]:
        lead = s["lead"]
        cats = [URGENCY_LABELS[s["urgency"]]] + [TAG_LABELS[t] for t in s["tags"] if t in TAG_LABELS] + [TYPE_LABELS[t] for t in s["types"]]
        entries.append(f"<item><title>{E(lead['title'])}</title><link>{E(lead['link'])}</link>"
                       f"<guid isPermaLink=\"false\">{E(lead['id'])}</guid><pubDate>{rfc822(s['time'])}</pubDate>"
                       f"<source url=\"{E(SITE_URL)}/feed.xml\">{E(names.get(lead['source'], lead['source']))}</source>"
                       + "".join(f"<category>{E(c)}</category>" for c in cats) + "</item>")
    return ('<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0"><channel>'
            f"<title>{E(title)}</title><link>{E(page_url)}</link>"
            "<description>Cyber headlines for small offices from vetted sources. Headlines and links only.</description>"
            f"{''.join(entries)}</channel></rss>\n")


# ---------- weekly summaries ----------

def completed_weeks(n=WEEKS_SHOWN):
    """Monday dates of the last n completed Monday-to-Sunday weeks, newest first."""
    today = now_utc().astimezone(LOCAL_TZ).date()
    this_monday = today - timedelta(days=today.weekday())
    return [this_monday - timedelta(weeks=k) for k in range(1, n + 1)]


def week_range(monday):
    start = datetime.combine(monday, datetime.min.time(), LOCAL_TZ)
    return start, start + timedelta(days=7)


def week_slug(monday):
    y, w, _ = monday.isocalendar()
    return f"{y}-W{w:02d}"


def week_summary(stories, monday, archive_start=None):
    start, end = week_range(monday)
    wk = [s for s in stories if start <= s["time"].astimezone(LOCAL_TZ) < end]
    pick = lambda f: [s for s in wk if f(s)]
    return {
        "week": week_slug(monday),
        "start": monday.isoformat(),
        "end": (monday + timedelta(days=6)).isoformat(),
        "stories": wk,
        "now": pick(lambda s: s["urgency"] == "now"),
        "month": pick(lambda s: s["urgency"] == "month"),
        "dental": pick(lambda s: "dental" in s["tags"]),
        "tax": pick(lambda s: "tax" in s["tags"]),
        "wealth": pick(lambda s: "wealth" in s["tags"]),
        "legal": pick(lambda s: "legal" in s["tags"]),
        "software": pick(lambda s: s["watch"]),
        "corroborated": sorted(pick(lambda s: s["sources"] >= 2), key=lambda s: -s["sources"])[:8],
        "types": {t: len(pick(lambda s, t=t: t in s["types"])) for t in TYPE_ORDER},
        "partial": bool(archive_start and archive_start > monday),
    }


def weekly_json(sm, names):
    def slim(s):
        return {"title": s["lead"]["title"], "link": s["lead"]["link"], "source": names.get(s["lead"]["source"], s["lead"]["source"]),
                "date": iso(s["time"]), "urgency": URGENCY_LABELS[s["urgency"]], "industries": [TAG_LABELS[t] for t in s["tags"]],
                "types": [TYPE_LABELS[t] for t in s["types"]], "client_software": s["watch"], "sources": s["sources"],
                "also": [{"source": names.get(m["source"], m["source"]), "link": m["link"]} for m in s["others"]]}
    return {k: ([slim(s) for s in v] if isinstance(v, list) else v) for k, v in sm.items()}


def render_week(sm, names, labels):
    d0, d1 = datetime.fromisoformat(sm["start"]).date(), datetime.fromisoformat(sm["end"]).date()
    cards = [("Stories", len(sm["stories"])), ("Act now", len(sm["now"])), ("This month", len(sm["month"])),
             ("Dental & healthcare", len(sm["dental"])), ("Tax & accounting", len(sm["tax"])), ("Wealth management", len(sm["wealth"])),
             ("Law firms", len(sm["legal"])), ("Client software", len(sm["software"]))]
    figs = "".join(f'<div class="fig"><b>{n}</b><span>{E(label)}</span></div>' for label, n in cards)
    types = "".join(f'<li>{E(TYPE_LABELS[t])}: <b>{n}</b></li>' for t, n in sm["types"].items())
    sec = lambda title, key, empty: f'<h2>{E(title)}</h2>' + render_flat(sm[key], names, labels, empty, limit=25)
    partial = ('<p class="empty">Partial week: the archive started partway through or after this week, so it only holds stories '
               'the feeds still carried then.</p>') if sm.get("partial") else ""
    return (f'<p class="intro">Week of {E(fmt_day(d0))} to {E(fmt_day(d1))}. A starting draft for FortressOps briefs: check each item at its source before using it.</p>{partial}'
            f'<div class="figs">{figs}</div><h2>By threat type</h2><ul class="types">{types}</ul>'
            + sec("Act now", "now", "Nothing on the Act now list this week.")
            + sec("This month", "month", "Nothing for this month's list this week.")
            + sec("Dental & healthcare", "dental", "Nothing for dental offices this week.")
            + sec("Tax & accounting", "tax", "Nothing for tax and accounting firms this week.")
            + sec("Wealth management", "wealth", "Nothing for wealth management firms this week.")
            + sec("Law firms", "legal", "Nothing for law firms this week.")
            + sec("Client software", "software", "No headlines named client software this week.")
            + sec("Most-reported stories", "corroborated", "No story was reported by more than one source this week."))


# ---------- writing the site ----------

def page(path, title, desc, body, active, built_at, preview, depth=""):
    html_text = head(title, desc, preview, depth) + masthead(active, built_at, preview, depth) + f'<main class="wrap">{body}</main>' + foot(depth)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html_text, encoding="utf-8")


def write_site(stories, results, feeds_cfg, preview, archive_start=None):
    built_at = now_utc()
    names = {f["id"]: f["name"] for f in feeds_cfg["feeds"]}
    labels = {f["id"]: f["label"] for f in feeds_cfg["feeds"]}
    OUT.mkdir(exist_ok=True)
    (OUT / "style.css").write_text((ROOT / "style.css").read_text(encoding="utf-8"), encoding="utf-8")
    R = lambda ss, msg: render_by_day(ss, names, labels, msg)
    counts = {}

    all7 = recent(stories, WINDOW_DAYS["all"])
    counts["all"] = len(all7)
    page(OUT / "index.html", "All news", "Every story from the vetted sources, last 7 days.",
         '<p class="intro">Every story from the vetted sources, last 7 days. The same story from several sources shows once, led by a primary source when one reported it.</p>'
         + R(all7, "No headlines in the last 7 days. The sources may be down; see Feed status."), "all", built_at, preview)
    (OUT / "feed.xml").write_text(rss(all7, names, "FortressOps News", f"{SITE_URL}/"), encoding="utf-8")

    now = [s for s in recent(stories, WINDOW_DAYS["now"]) if s["urgency"] == "now"]
    month = [s for s in recent(stories, WINDOW_DAYS["month"]) if s["urgency"] == "month"]
    counts["now"], counts["month"] = len(now), len(month)
    page(OUT / "act-now.html", "Act now", "What to fix first.",
         '<p class="intro">What to fix first. <b>Act now:</b> attackers are already using it, last 14 days. <b>This month:</b> a fix or a rule that touches small offices, last 30 days. Everything else is <b>Watch</b> and stays on All news.</p>'
         '<h2 class="big">Act now</h2>' + render_flat(now, names, labels, "Nothing on the Act now list in the last 14 days.")
         + '<h2 class="big">This month</h2>' + render_flat(month, names, labels, "Nothing for this month's list in the last 30 days."),
         "urgent", built_at, preview)
    (OUT / "act-now.xml").write_text(rss(now + month, names, "FortressOps News: Act now", f"{SITE_URL}/act-now.html"), encoding="utf-8")

    for key, fn, label, desc, empty in [
            ("dental", "dental.html", "Dental & healthcare", "Patient data, HIPAA and dental software, last 30 days.", "Nothing new for dental offices in the last 30 days."),
            ("tax", "tax.html", "Tax & accounting", "Tax fraud, tax software and the FTC Safeguards Rule, last 30 days.", "Nothing new for tax and accounting firms in the last 30 days."),
            ("wealth", "wealth.html", "Wealth management", "Financial advisors, broker-dealers, custodians and SEC Regulation S-P, last 30 days.", "Nothing new for wealth management firms in the last 30 days."),
            ("legal", "law.html", "Law firms", "Law firms, legal practice software and client confidentiality, last 30 days.", "Nothing new for law firms in the last 30 days.")]:
        ss = [s for s in recent(stories, WINDOW_DAYS[key]) if key in s["tags"]]
        counts[key] = len(ss)
        page(OUT / fn, label, desc, f'<p class="intro">{E(desc)}</p>' + R(ss, empty), key, built_at, preview)
        (OUT / fn.replace(".html", ".xml")).write_text(rss(ss, names, f"FortressOps News: {label}", f"{SITE_URL}/{fn}"), encoding="utf-8")

    sw = [s for s in recent(stories, WINDOW_DAYS["software"]) if s["watch"]]
    counts["software"] = len(sw)
    page(OUT / "software.html", "Client software", "Headlines that name software small offices run, last 30 days.",
         '<p class="intro">Headlines and CISA exploited-list entries that name software small offices commonly run, from Microsoft 365 to dental, tax, wealth and legal practice software, last 30 days. '
         'The list of products is in keywords.json.</p>' + R(sw, "No headlines named client software in the last 30 days."), "software", built_at, preview)
    (OUT / "software.xml").write_text(rss(sw, names, "FortressOps News: Client software", f"{SITE_URL}/software.html"), encoding="utf-8")

    tw = recent(stories, WINDOW_DAYS["types"])
    jump = " ".join(f'<a href="#{t}">{E(TYPE_LABELS[t])}</a>' for t in TYPE_ORDER)
    body = f'<p class="intro">Stories by kind of threat, last 14 days. A story can appear under more than one kind.</p><p class="jump">{jump}</p>'
    for t in TYPE_ORDER:
        ss = [s for s in tw if t in s["types"]]
        counts[t] = len(ss)
        body += f'<h2 class="big" id="{t}">{E(TYPE_LABELS[t])} <span class="n">{len(ss)}</span></h2>' + render_flat(ss, names, labels, "None in the last 14 days.", limit=30)
    page(OUT / "types.html", "Threat types", "Stories by kind of threat.", body, "types", built_at, preview)

    weeks = []
    for monday in completed_weeks():
        sm = week_summary(stories, monday, archive_start)
        if not sm["stories"]:
            continue
        weeks.append(sm)
        slug = sm["week"]
        page(OUT / "weekly" / f"{slug}.html", f"Week of {fmt_day(monday)}", "Weekly summary.",
             render_week(sm, names, labels), "weekly", built_at, preview, depth="../")
        save_json(OUT / "weekly" / f"{slug}.json", weekly_json(sm, names))
    today = now_utc().astimezone(LOCAL_TZ).date()
    next_monday = today + timedelta(days=(7 - today.weekday()) % 7 or 7)
    if weeks:
        rows = "".join(f'<li><a href="weekly/{E(w["week"])}.html">Week of {E(fmt_day(datetime.fromisoformat(w["start"]).date()))}</a> '
                       f'<span class="n">{len(w["stories"])} stories, {len(w["now"])} act now{", partial week" if w["partial"] else ""}</span></li>' for w in weeks)
        wbody = f'<ol class="weeks">{rows}</ol>'
    else:
        wbody = f'<p class="empty">The first weekly summary appears on Monday, {E(fmt_day(next_monday))}, once a full Monday-to-Sunday week is saved.</p>'
    page(OUT / "weekly.html", "Weekly", "Weekly summaries.",
         '<p class="intro">A summary of each completed week (Monday to Sunday), built automatically from the archive. Each one is a starting draft for FortressOps briefs.</p>' + wbody,
         "weekly", built_at, preview)
    counts["weeks"] = len(weeks)

    page(OUT / "status.html", "Feed status", "Which sources are working.",
         '<p class="intro">Every source on the site, and whether it worked on the latest update.</p>' + render_status(results, built_at),
         "status", built_at, preview)
    (OUT / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
    return counts


def write_alerts(results):
    today = now_utc().date()
    alerts = []
    for r in results:
        if r.get("disabled") or r["ok"]:
            continue
        last = r.get("last_ok")
        days = (today - datetime.fromisoformat(last).date()).days if last else None
        if days is None or days >= ALERT_AFTER_DAYS:
            alerts.append({"source": r["name"], "last_ok": last or "never", "error": r["error"]})
    save_json(ALERTS_FILE, alerts)
    return alerts


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", help="saved headlines JSON to use instead of the network")
    ap.add_argument("--preview", action="store_true", help="leave out the page security header")
    args = ap.parse_args(argv)
    feeds_cfg = load_json(ROOT / "feeds.json", None)
    kw_cfg = load_json(ROOT / "keywords.json", None)
    tagger = Tagger(kw_cfg)
    labels = {f["id"]: f["label"] for f in feeds_cfg["feeds"]}
    fresh, results = collect(feeds_cfg, tagger, kw_cfg["kev_vendors"], args.snapshot)
    added = save_today(fresh)
    pool = load_recent(ARCHIVE_DAYS)
    for it in pool.values():  # older archive entries: re-tag with today's keyword lists
        if "urgency" not in it or "types" not in it:
            it.update(tagger.apply(it["title"], it.get("tags", []) if it.get("source") == "kev" else (), it.get("source") == "kev"))
    for it in fresh:  # keep first_seen from the archive, refresh tags
        if it["id"] in pool:
            it["first_seen"] = pool[it["id"]]["first_seen"]
        pool[it["id"]] = it
    stories = group_stories(list(pool.values()), labels)
    first = min((it["first_seen"] for it in pool.values()), default=None)
    archive_start = parse_date(first).astimezone(LOCAL_TZ).date() if first else None
    counts = write_site(stories, results, feeds_cfg, args.preview, archive_start)
    alerts = [] if args.snapshot else write_alerts(results)
    ok = sum(1 for r in results if r["ok"])
    print(f"sources ok: {ok}/{sum(1 for r in results if not r.get('disabled'))}  new headlines saved: {added}  "
          f"stories: {len(stories)}  pages: {counts}  alerts: {len(alerts)}")
    for r in results:
        if not r["ok"] and not r.get("disabled"):
            print(f"  failed: {r['name']}: {r['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
