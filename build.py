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
Update 3: Podcasts panel and page, Reference links page (references.json) with
link-check results from check_links.py, and daily data panels (panels.json):
SANS ISC DShield most attacked ports, and ransomware.live claims by industry
(off until ransomware.live approves business use).
"""
import argparse
import hashlib
import html
import json
import re
import sys
import urllib.parse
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
PANELS_FILE = ROOT / "panels.json"
REFS_FILE = ROOT / "references.json"
LINK_STATUS_FILE = ROOT / "data" / "link-status.json"
PANEL_DATA_FILE = ROOT / "data" / "panels.json"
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


def fetch_head(url, head_bytes):
    """Download only the start of a very large feed (newest items come first). Returns (bytes, cut_short)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (https URLs from feeds.json only)
        if not resp.geturl().startswith("https://"):
            raise ValueError("redirected away from https")
        data = resp.read(head_bytes + 1)
    return data[:head_bytes], len(data) > head_bytes


# ---------- parsing ----------

def local(tag):
    return tag.rsplit("}", 1)[-1].lower()


def child_text(el, *names):
    for c in el:
        if local(c.tag) in names and (c.text or "").strip():
            return c.text
    return ""


def item_from(el):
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
    return {"title": title, "link": link, "summary": summary, "date": published}


def parse_feed(data, feed, cut_short=False):
    """Parse RSS 2.0 / RSS 1.0 / Atom bytes into item dicts.
    cut_short: the data is only the start of the feed; keep the complete items and ignore the cut-off end."""
    if b"<!ENTITY" in data:
        raise ValueError("feed declares XML entities (refused)")
    if not cut_short:
        root = ET.fromstring(data)
        return [item_from(el) for el in root.iter() if local(el.tag) in ("item", "entry")]
    parser = ET.XMLPullParser(events=("end",))
    parser.feed(data)
    items = []
    try:
        for _event, el in parser.read_events():
            if local(el.tag) in ("item", "entry"):
                items.append(item_from(el))
    except ET.ParseError:
        pass  # the cut-off end of the download; the items before it are complete
    if not items:
        raise ValueError("no complete items in the first part of the feed")
    return items


def kev_items(data, feed, vendors):
    """Turn CISA's exploited list into grouped Act Now items for vendors small offices use."""
    doc = json.loads(data)
    vendor_re = re.compile(r"\b(" + "|".join(re.escape(v) for v in vendors) + r")\b", re.I)
    cutoff = (now_utc() - timedelta(days=WINDOW_DAYS["month"] + 2)).date().isoformat()
    groups = {}
    for v in doc.get("vulnerabilities", []):
        added = v.get("dateAdded", "")
        if added < cutoff:
            continue
        vp, prod = plain_text(v.get("vendorProject", ""), 60), plain_text(v.get("product", ""), 80)
        if not vendor_re.search(vp):
            continue
        key = (added, vp, prod)
        g = groups.setdefault(key, {"cves": [], "action": "", "due": "", "ransomware": False})
        g["cves"].append(plain_text(v.get("cveID", ""), 20))
        g["action"] = g["action"] or official_step(v.get("requiredAction", ""))
        due = plain_text(v.get("dueDate", ""), 10)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", due) and (not g["due"] or due < g["due"]):
            g["due"] = due
        g["ransomware"] = g["ransomware"] or plain_text(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
    out = []
    for (added, vp, prod), g in groups.items():
        cves = sorted(c for c in g["cves"] if re.fullmatch(r"CVE-\d{4}-\d{4,7}", c))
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
            "summary": "actively exploited" + (" ransomware" if g["ransomware"] else ""),
            "date": added + "T12:00:00Z",
            "force_tags": ["basics"],
            "action": g["action"] or "Apply mitigations in accordance with vendor instructions.",
            "action_by": "CISA",
            "due": g["due"],
        })
    return out


def official_step(text):
    """The first instruction in CISA's required action, quoted as written (the rest is federal-agency guidance)."""
    text = plain_text(text, 600)
    first = re.split(r"[,;.](?:\s|$)", text, maxsplit=1)[0].strip()
    if len(first) < 8:
        return ""
    return first[:200] + "."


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
        return {"tags": tags, "types": types, "watch": watch, "exploited": force_now or bool(self.now.search(text))}


def story_urgency(members, time):
    """Act now / This month only when an official source published a step to take (for example CISA's exploited list).
    Act now: step published in the last 14 days. This month: in the last 30 days. Everything else: Watch."""
    if not any(m.get("action") for m in members):
        return "watch"
    age = now_utc() - time
    if age <= timedelta(days=WINDOW_DAYS["now"]):
        return "now"
    if age <= timedelta(days=WINDOW_DAYS["month"]):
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
    """Returns (news items, per-feed results, podcast episodes)."""
    status = load_json(STATUS_FILE, {})
    run_at = now_utc()
    results, fresh, pods = [], [], []
    snap = load_json(snapshot, None) if snapshot else None
    for feed in feeds_cfg["feeds"]:
        fid = feed["id"]
        st = status.get(fid, {})
        is_pod = feed.get("panel") == "podcasts"
        res = {"id": fid, "name": feed["name"], "label": feed["label"], "ok": False, "count": 0, "newest": None, "error": "",
               "podcast": is_pod}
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
                if feed.get("head_bytes"):
                    data, cut = fetch_head(feed["url"], feed["head_bytes"])
                    raw = parse_feed(data, feed, cut_short=cut)
                else:
                    data = fetch(feed["url"], feed.get("max_bytes", DEFAULT_MAX_BYTES))
                    raw = kev_items(data, feed, kev_vendors) if feed["kind"] == "kev" else parse_feed(data, feed)
            kept = 0
            for r in raw:
                title = plain_text(r.get("title"), 220)
                link = safe_link(plain_text(r.get("link")), feed["domains"])
                if not link and is_pod and feed.get("show_url"):
                    link = safe_link(feed["show_url"], feed["domains"] + [urlsplit(feed["show_url"]).hostname or ""])
                if not title or not link or tagger.skip.search(title):
                    continue
                summary = plain_text(r.get("summary"), 600)
                text = f"{title} {summary}"
                info = tagger.apply(text, r.get("force_tags", ()), feed["kind"] == "kev")
                if feed.get("require_match") and not info["tags"] and not tagger.security.search(text):
                    continue
                published = parse_date(r.get("date"))
                if published and published > run_at + timedelta(hours=1):
                    published = run_at
                entry = dict(info, id=item_id(link), title=title, link=link, source=fid,
                             published=iso(published) if published else None, first_seen=iso(run_at))
                if r.get("action"):
                    entry.update(action=plain_text(r["action"], 240), action_by=r.get("action_by", ""), due=r.get("due", ""))
                (pods if is_pod else fresh).append(entry)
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
    return fresh, results, pods


# ---------- data panels (fetched at most once a day) ----------

def parse_ports(data, limit=10):
    """SANS ISC DShield topports.txt: one port per line, tab-separated: port, service, description."""
    rows = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if not parts[0].isdigit() or not 0 < int(parts[0]) < 65536:
            continue
        name = plain_text(parts[1], 30) if len(parts) > 1 else ""
        desc = plain_text(parts[2], 60) if len(parts) > 2 else ""
        rows.append({"port": int(parts[0]), "service": "" if name == "---" else name, "about": "" if desc == "---" else desc})
        if len(rows) >= limit:
            break
    if not rows:
        raise ValueError("no ports found in the DShield file")
    return rows


def ransomware_counts(cfg, fetcher=None):
    """Claims in the last N days for each industry, from ransomware.live's free sector lookup. Counts only, never names."""
    fetcher = fetcher or (lambda u: fetch(u, 5_000_000))
    since = now_utc() - timedelta(days=cfg.get("days", 7))
    out, cache = [], {}
    for label, sector in cfg["sectors"].items():
        if sector not in cache:
            url = cfg["api"].format(sector=urllib.parse.quote(sector))
            items = json.loads(fetcher(url))
            n = 0
            for it in items if isinstance(items, list) else []:
                d = parse_date(str(it.get("attackdate") or it.get("discovered") or ""))
                if d and d >= since:
                    n += 1
            cache[sector] = n
        out.append({"label": label, "count": cache[sector]})
    return out


def load_panels(snapshot=None):
    """Refresh each enabled panel once a day; keep the last good data if a fetch fails."""
    cfg = load_json(PANELS_FILE, {})
    if snapshot:
        return load_json(snapshot, {}).get("panels", {})
    data = load_json(PANEL_DATA_FILE, {})
    today = now_utc().date().isoformat()
    jobs = {"dshield": lambda c: parse_ports(fetch(c["url"], 200_000)), "ransomware": ransomware_counts}
    for key, job in jobs.items():
        c = cfg.get(key, {})
        if not c.get("enabled"):
            data.pop(key, None)
            continue
        cur = data.get(key, {})
        if cur.get("day") == today and cur.get("rows"):
            continue
        try:
            data[key] = {"day": today, "rows": job(c), "error": ""}
        except Exception as exc:  # a failed panel never stops the site
            cur["error"] = plain_text(f"{type(exc).__name__}: {exc}", 160)
            data[key] = cur
    save_json(PANEL_DATA_FILE, data)
    return data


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
        stepper = next((m for m in ms if m.get("action")), None)
        t0 = min(when(m) for m in ms)
        story = {
            "lead": lead,
            "others": [m for m in ms if m is not lead],
            "tags": sorted({t for m in ms for t in m.get("tags", [])}),
            "types": [k for k in TYPE_ORDER if any(k in m.get("types", []) for m in ms)],
            "watch": sorted({w for m in ms for w in m.get("watch", [])}),
            "urgency": story_urgency(ms, t0),
            "time": t0,
            "sources": len({m["source"] for m in ms}),
            "new": any(m.get("_new") for m in ms),
            "exploited": any(m.get("exploited") for m in ms),
            "action": stepper["action"] if stepper else "",
            "action_by": stepper.get("action_by", "") if stepper else "",
            "due": stepper.get("due", "") if stepper else "",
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
TAG_LABELS = {"dental": "Dental & medical", "tax": "Tax & accounting", "wealth": "Wealth management", "legal": "Law firms", "basics": "Small office"}
TAG_PAGES = {"dental": "dental.html", "tax": "tax.html", "wealth": "wealth.html", "legal": "law.html"}
URGENCY_LABELS = {"now": "Act now", "month": "This month", "watch": "Watch"}
SCHEDULE_MINUTES = (7, 22, 37, 52)
MENU = [
    ("News", [("all", "index.html", "All news"), ("urgent", "act-now.html", "Act now"), ("weekly", "weekly.html", "Weekly summary")]),
    ("Industries", [("dental", "dental.html", "Dental & medical"), ("tax", "tax.html", "Tax & accounting"),
                    ("wealth", "wealth.html", "Wealth management"), ("legal", "law.html", "Law firms")]),
    ("Filters", [("software", "software.html", "Client software"), ("types", "types.html", "Threat types")]),
    ("About", [("status", "status.html", "Sources and status"), ("about", "about.html", "How to read this")]),
]
MENU[0][1].append(("podcasts", "podcasts.html", "Podcasts"))
REFS = load_json(REFS_FILE, {"sections": []})
if REFS["sections"]:
    MENU.append(("Reference links", [("ref", f"reference.html#{sec['id']}", sec["title"]) for sec in REFS["sections"]]))
EXTRA = {"pods": [], "panels": {}}   # set by write_site before pages are drawn


def fmt_local(dt, with_day=True):
    d = dt.astimezone(LOCAL_TZ)
    t = d.strftime("%I:%M %p").lstrip("0")
    return f"{d.strftime('%b')} {d.day}, {t} MT" if with_day else f"{t} MT"


def fmt_day(d):
    return f"{d.strftime('%b')} {d.day}, {d.year}"


def next_snapshot(built_at):
    t = built_at.replace(second=0, microsecond=0)
    for _ in range(61):
        t += timedelta(minutes=1)
        if t.minute in SCHEDULE_MINUTES:
            return t
    return built_at + timedelta(minutes=15)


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
    search = ('<meta name="claude:search" content="Private preview of FortressOps News, a cybersecurity news dashboard for small '
              'offices that refreshes every 15 minutes: status counts, an Act now list with official steps, industry and threat '
              'type panels, and a full headline list. Like a newsroom dashboard or filtered RSS reader.">\n') if preview else ""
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


def topbar(built_at, preview, depth=""):
    note = '<p class="pv">Private preview built from saved headlines. The live site takes a new snapshot every 15 minutes.</p>' if preview else ""
    return f"""<header class="top">
 <div class="topin">
  <a class="brand" href="{depth}index.html"><span class="logo" aria-hidden="true">FO</span><span class="bt"><b>FortressOps News</b><small>Cyber news for small offices, checked against primary sources</small></span></a>
  <p class="snap"><span>Snapshot <b>{E(fmt_local(built_at))}</b></span><span>Next about {E(fmt_local(next_snapshot(built_at), with_day=False))}</span></p>
 </div>{note}
</header>
"""


def sidemenu(active, depth=""):
    cur = ' aria-current="page"'
    parts = []
    for group, items in MENU:
        links = "".join(f'<li><a href="{depth}{fn}"{cur if key == active and key != "ref" else ""}>{E(label)}</a></li>' for key, fn, label in items)
        parts.append(f'<div class="grp"><p>{E(group)}</p><ul>{links}</ul></div>')
    return f'<nav class="side" aria-label="Sections">{"".join(parts)}</nav>'


def foot(depth=""):
    return f"""<footer class="foot">
 <div class="footin">
  <p><b>Not advice.</b> FortressOps News lists headlines and links from public sources. Each story belongs to its publisher. It is general information, not security or legal advice, and not a monitoring service.</p>
  <p>A FortressOps Cybersecurity service &middot; <a href="{MAIN_SITE}">fortressops.com</a> &middot; <a href="{depth}about.html">How to read this</a> &middot; <a href="{depth}feed.xml">RSS feed</a></p>
 </div>
</footer>
</body>
</html>
"""


KEY = ('<p class="key"><span class="badge u-now">Act now</span> official step, last 14 days '
       '<span class="badge u-month">This month</span> official step, last 30 days '
       '<span class="badge new">New</span> since the last snapshot '
       '<span class="lbl l-primary">Primary</span> issued by the source itself '
       '<span class="rep">Reported by 3</span> sources agree</p>')


def story_html(s, names, labels, depth="", show_day=False):
    lead = s["lead"]
    lbl = labels.get(lead["source"], "")
    badges = ""
    if s["new"]:
        badges += '<span class="badge new">New</span>'
    if s["urgency"] != "watch":
        badges += f'<span class="badge u-{s["urgency"]}">{E(URGENCY_LABELS[s["urgency"]])}</span>'
    when_txt = fmt_local(s["time"]) if show_day else fmt_local(s["time"], with_day=False)
    rep = f'<span class="rep">Reported by {s["sources"]} sources</span>' if s["sources"] > 1 else ""
    chips = "".join(f'<a class="chip c-{t}" href="{depth}{TAG_PAGES[t]}">{E(TAG_LABELS[t])}</a>' for t in s["tags"] if t in TAG_PAGES)
    chips += "".join(f'<a class="chip t" href="{depth}types.html#{t}">{E(TYPE_LABELS[t])}</a>' for t in s["types"])
    if s["exploited"] and s["urgency"] == "watch":
        chips += '<span class="chip x">Reported as exploited</span>'
    if s["watch"]:
        chips += f'<a class="chip w" href="{depth}software.html">Client software: {E(", ".join(s["watch"][:4]))}</a>'
    do = ""
    if s["action"]:
        due = ""
        if s["due"]:
            dd = datetime.fromisoformat(s["due"]).date()
            due = f' <span class="due">CISA deadline for federal agencies: {E(fmt_day(dd))}</span>'
        do = (f'<p class="do"><b>Do this</b> <span class="by">(from {E(s["action_by"] or "the source")})</span> '
              f'{E(s["action"])} Vendor fix links are on the linked page.{due}</p>')
    also = ""
    if s["others"]:
        links = ", ".join(f'<a href="{E(m["link"])}" rel="noopener noreferrer">{E(names.get(m["source"], m["source"]))}</a>' for m in s["others"])
        also = f'<p class="also">Also reported by {links}</p>'
    cls = "story" + (" is-new" if s["new"] else "") + (f" u-{s['urgency']}-row" if s["urgency"] != "watch" else "")
    return (f'<li class="{cls}"><p class="hlrow">{badges}<a class="hl" href="{E(lead["link"])}" rel="noopener noreferrer">{E(lead["title"])}</a></p>'
            f'<p class="meta"><span class="src">{E(names.get(lead["source"], lead["source"]))}</span>'
            f'<span class="lbl l-{E(lbl.lower())}">{E(lbl)}</span><time datetime="{E(iso(s["time"]))}">{E(when_txt)}</time>{rep}</p>'
            f'{"<p class=chips>" + chips + "</p>" if chips else ""}{do}{also}</li>')


def by_day(stories, names, labels, empty_msg, depth="", limit=MAX_ITEMS):
    if not stories:
        return f'<p class="empty">{E(empty_msg)}</p>'
    today = now_utc().astimezone(LOCAL_TZ).date()
    out, current = [], None
    for s in stories[:limit]:
        h = day_heading(s["time"], today)
        if h != current:
            if current is not None:
                out.append("</ol>")
            out.append(f'<h3 class="day">{E(h)}</h3><ol class="news">')
            current = h
        out.append(story_html(s, names, labels, depth))
    out.append("</ol>")
    return "\n".join(out)


def flat(stories, names, labels, empty_msg, depth="", limit=MAX_ITEMS):
    if not stories:
        return f'<p class="empty">{E(empty_msg)}</p>'
    return '<ol class="news">' + "\n".join(story_html(s, names, labels, depth, show_day=True) for s in stories[:limit]) + "</ol>"


def bars(rows, depth=""):
    """rows: (label, count, href). Plain HTML bars, no scripts."""
    top = max([n for _, n, _ in rows] + [1])
    out = []
    for label, n, href in rows:
        w = 5 * round(20 * n / top) if n else 0  # width class in 5% steps; inline styles are blocked by the page's security rule
        out.append(f'<li><a href="{depth}{href}"><span class="bl">{E(label)}</span><span class="bn">{n}</span>'
                   f'<span class="bar"><span class="w{w}"></span></span></a></li>')
    return '<ul class="bars">' + "".join(out) + "</ul>"


def dashboard(scope, all_stories, results, names, labels, depth=""):
    """Top of every page: status row, action panel, side panels, all for the stories in scope."""
    act = [s for s in recent(scope, WINDOW_DAYS["now"]) if s["urgency"] == "now"]
    month = [s for s in recent(scope, WINDOW_DAYS["month"]) if s["urgency"] == "month"]
    new = [s for s in scope if s["new"]]
    live = [r for r in results if not r.get("disabled")]
    up = sum(1 for r in live if r["ok"])
    figs = [("Act now", len(act), "act-now.html", "u-now"), ("This month", len(month), "act-now.html", "u-month"),
            ("New this snapshot", len(new), "#latest", "new"), ("Sources up", f"{up} of {len(live)}", "status.html", "ok" if up == len(live) else "warn")]
    row = "".join(f'<a class="fig f-{c}" href="{depth if h != "#latest" else ""}{h}"><b>{n}</b><span>{E(label)}</span></a>' for label, n, h, c in figs)
    action = ('<h2>What to do</h2>'
              + ('<h3 class="sub">Act now</h3>' + flat(act, names, labels, "Nothing needs action right now.", depth, limit=5))
              + ('<h3 class="sub">This month</h3>' + flat(month, names, labels, "Nothing for this month.", depth, limit=4))
              + f'<p class="more"><a href="{depth}act-now.html">See every item with an official step</a></p>')
    week = recent(scope, 7)
    ind = bars([(TAG_LABELS[t], sum(1 for s in week if t in s["tags"]), TAG_PAGES[t]) for t in INDUSTRIES], depth)
    typ = bars([(TYPE_LABELS[t], sum(1 for s in week if t in s["types"]), f"types.html#{t}") for t in TYPE_ORDER], depth)
    sw = {}
    for s in week:
        for w in s["watch"]:
            sw[w] = sw.get(w, 0) + 1
    swl = bars([(w, n, "software.html") for w, n in sorted(sw.items(), key=lambda x: (-x[1], x[0]))[:6]], depth) if sw else '<p class="empty sm">No client software named this week.</p>'
    side = (f'<section class="panel"><h2>By industry <small>last 7 days</small></h2>{ind}</section>'
            f'<section class="panel"><h2>By threat type <small>last 7 days</small></h2>{typ}</section>'
            f'<section class="panel"><h2>Client software <small>last 7 days</small></h2>{swl}</section>'
            + extra_panels(depth))
    return (f'<div class="figs">{row}</div>{KEY}'
            f'<div class="dash"><section class="panel act">{action}</section><div class="sidepanels">{side}</div></div>')


def plain_bars(rows):
    top = max([n for _, n in rows] + [1])
    return '<ul class="bars">' + "".join(
        f'<li><span class="brow"><span class="bl">{E(label)}</span><span class="bn">{n}</span>'
        f'<span class="bar"><span class="w{5 * round(20 * n / top) if n else 0}"></span></span></span></li>' for label, n in rows) + "</ul>"


def extra_panels(depth=""):
    cfg = load_json(PANELS_FILE, {})
    out = ""
    rw = EXTRA["panels"].get("ransomware", {})
    if cfg.get("ransomware", {}).get("enabled") and rw.get("rows"):
        c = cfg["ransomware"]
        out += (f'<section class="panel"><h2>Ransomware claims by industry <small>last {c.get("days", 7)} days, US</small></h2>'
                + plain_bars([(r["label"], r["count"]) for r in rw["rows"]])
                + f'<p class="note sm">Gang claims, not confirmed breaches. Counts only. Source: <a href="{E(c["page"])}" rel="noopener noreferrer">Ransomware.live</a></p></section>')
    ds = EXTRA["panels"].get("dshield", {})
    if cfg.get("dshield", {}).get("enabled") and ds.get("rows"):
        c = cfg["dshield"]
        items = "".join(f'<li><b>{r["port"]}</b> {E(r["service"])}{(" <small>" + E(r["about"]) + "</small>") if r["about"] else ""}</li>' for r in ds["rows"])
        out += (f'<section class="panel"><h2>Most attacked ports <small>SANS ISC, {E(ds.get("day", ""))}</small></h2><ol class="ports">{items}</ol>'
                f'<p class="note sm">Most reported first, from volunteer sensors. Data: {E(c["credit"])} (<a href="{E(c["page"])}" rel="noopener noreferrer">DShield feeds</a>).</p></section>')
    pods = latest_per_show(EXTRA["pods"])
    if pods:
        li = "".join(f'<li><b>{E(show)}</b><br><a href="{E(p["link"])}" rel="noopener noreferrer">{E(p["title"])}</a></li>' for show, p in pods)
        out += (f'<section class="panel"><h2>Podcasts <small>newest episodes</small></h2><ul class="pods">{li}</ul>'
                f'<p class="note sm">Listen in the car: follow these shows in a podcast app such as Apple Podcasts or Pocket Casts. '
                f'<a href="{depth}podcasts.html">All episodes</a></p></section>')
    return out


def latest_per_show(pods):
    names = EXTRA.get("names", {})
    best = {}
    for p in pods:
        cur = best.get(p["source"])
        if cur is None or (p.get("published") or "") > (cur.get("published") or ""):
            best[p["source"]] = p
    return [(names.get(k, k).replace(" (podcast)", ""), v) for k, v in best.items()]


def render_podcasts(pods, names):
    if not pods:
        return '<h2>Podcasts</h2><p class="empty">No episodes this snapshot.</p>'
    rows = []
    for p in sorted(pods, key=lambda x: x.get("published") or "", reverse=True)[:30]:
        when_txt = fmt_local(parse_date(p["published"])) if p.get("published") else ""
        rows.append(f'<li class="story"><p class="hlrow"><a class="hl" href="{E(p["link"])}" rel="noopener noreferrer">{E(p["title"])}</a></p>'
                    f'<p class="meta"><span class="src">{E(names.get(p["source"], p["source"]).replace(" (podcast)", ""))}</span><time>{E(when_txt)}</time></p></li>')
    return ('<h2>Podcasts <small>newest episodes</small></h2><p class="intro">Episode titles and links only. To listen in the car, follow '
            'Risky Business, Security Now and CyberWire Daily in a phone podcast app such as Apple Podcasts (iPhone) or Pocket Casts.</p>'
            f'<ol class="news">{"".join(rows)}</ol>')


def render_references(refs, link_status):
    out = ['<h2>Reference links</h2><p class="intro">Sources with no feed, as plain links. Once a week the link check tests every link '
           'here and every feed, and opens an alert for FortressOps when one stops working.</p>']
    for sec in refs.get("sections", []):
        rows = []
        for ln in sec["links"]:
            url = ln.get("url", "")
            safe = safe_link(url, [urlsplit(url).hostname or "-"]) if url else None
            name = f'<a href="{E(safe)}" rel="noopener noreferrer">{E(ln["name"])}</a>' if safe else E(ln["name"])
            st = link_status.get(url, {}) if url else {}
            state = {"ok": "Working", "broken": "Broken", "check": "Check by hand"}.get(st.get("state"), "Not checked yet")
            cls = {"ok": "ok", "broken": "bad", "check": "warn"}.get(st.get("state"), "off")
            when_txt = f' <small>{E(st["checked"])}</small>' if st.get("checked") else ""
            caution = ln.get("caution", "")
            rows.append(f'<tr><td class="name">{name}{"<span class=cw>Caution</span>" if caution else ""}</td>'
                        f'<td>{E(ln.get("use", ""))}{("<p class=wn>" + E(caution) + "</p>") if caution else ""}</td>'
                        f'<td class="s-{cls}">{E(state)}{when_txt}</td></tr>')
        out.append(f'<h3 class="sub" id="{E(sec["id"])}">{E(sec["title"])}</h3><div class="scroll"><table><thead><tr><th>Link</th>'
                   f'<th>Use</th><th>Link check</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>')
    return "".join(out)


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


def render_status(results, built_at):
    rows = []
    for r in results:
        if r.get("disabled"):
            state, cls = "Off", "off"
        elif r["ok"]:
            stale = r["newest"] and parse_date(r["newest"]) < built_at - timedelta(days=STALE_AFTER_DAYS)
            state, cls = ("Working, no new posts in 3 weeks", "warn") if stale else ("Working", "ok")
        else:
            state, cls = "Failed this snapshot", "bad"
        newest = fmt_local(parse_date(r["newest"])) if r["newest"] else "None"
        note = r["error"] if r["error"] else f'{r["count"]} headlines read'
        rows.append(f'<tr><td class="name">{E(r["name"])}</td><td>{E(r["label"])}</td>'
                    f'<td class="s-{cls}">{E(state)}</td><td>{E(newest)}</td><td>{E(r.get("last_ok") or "Never")}</td><td>{E(note)}</td></tr>')
    ok = sum(1 for r in results if r["ok"])
    live = sum(1 for r in results if not r.get("disabled"))
    off = len(results) - live
    off_note = f" ({off} turned off)" if off else ""
    return (f'<h2>{ok} of {live} sources working{off_note}</h2>'
            '<div class="scroll"><table><thead><tr><th>Source</th><th>Type</th><th>This snapshot</th><th>Newest headline</th><th>Last worked</th><th>Notes</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>'
            f'<p class="note">Every source comes from the FortressOps verified sources list. A source that fails {ALERT_AFTER_DAYS} days in a row opens an alert for FortressOps to fix.</p>')


ABOUT = """
<section class="prose">
<h2>What this is</h2>
<p>FortressOps News is a cybersecurity news dashboard for small offices: dental and medical offices, tax and accounting firms, wealth management firms and law firms. Every 15 minutes it takes a new snapshot of a fixed list of vetted news sources and rebuilds every page.</p>
<h2>Where the news comes from</h2>
<p>Only sources on the FortressOps verified sources list are used. Each headline shows its source and whether that source is <b>Primary</b> (the organization that issued the advisory or did the research, such as CISA, Microsoft or the FTC) or <b>Secondary</b> (a news outlet reporting on someone else's work). The site shows headlines and links only; follow the link to read the story from its publisher.</p>
<h2>Reported by more than one source</h2>
<p>When several sources report the same story, it appears once, led by a primary source when one reported it, with <b>Reported by N sources</b> and links to the others. A story only one outlet reports, with no primary source behind it, deserves a second look before anyone acts on it.</p>
<h2>Act now, This month and Watch</h2>
<p>A story is marked <b>Act now</b> or <b>This month</b> only when an official source published a step to take, such as CISA's list of flaws attackers are actively using. The <b>Do this</b> line quotes that official step; FortressOps News never writes its own instructions. Act now covers steps published in the last 14 days, and This month the last 30 days. Everything else is <b>Watch</b>: worth knowing, with no official step yet. A story that says a flaw is being exploited but has no official step shows <b>Reported as exploited</b> instead.</p>
<h2>New</h2>
<p><b>New</b> marks stories that arrived in the latest snapshot. Because the site runs no scripts, it can't remember your last visit, so New means new since the previous snapshot, about 15 minutes earlier.</p>
<h2>Industries, client software and threat types</h2>
<p>Each story is tagged by industry, by kind of threat (ransomware, phishing and scams, vulnerability, data breach, regulation) and by any software it names that small offices commonly run. Tags come from word lists, so an occasional story lands in the wrong place.</p>
<h2>Weekly summary</h2>
<p>Every Monday, the site adds a summary of the week before (Monday to Sunday), built from its archive of every headline it has shown.</p>
<h2>Podcasts and reference links</h2>
<p>The <b>Podcasts</b> page lists the newest episodes of the security podcasts on the verified list. The <b>Reference links</b> page holds sources that have no news feed, such as yearly reports, standards, regulators and lookup tools. A small <b>Caution</b> note marks links that need care, such as sites that list live malicious addresses. Once a week every link and feed is tested, and a broken one is flagged for FortressOps to fix.</p>
<h2>Before you trust a story</h2>
<ul>
<li><b>Look for two sources.</b> Act on a story only when a primary source (the vendor's advisory, CISA, NVD or a regulator) and one other independent outlet both have it. One outlet alone means unconfirmed for now.</li>
<li><b>Check the date.</b> Old advisories get shared again as if they were new.</li>
<li><b>Vendors also sell.</b> A vendor's blog is the best source for its own research, but watch for a report that ends in a sales pitch, and look for a second vendor or CISA seeing the same thing.</li>
<li><b>Watch for ads.</b> Some news sites mix promotional pieces into their headlines without a clear sponsored label.</li>
<li><b>Community posts are tips, not facts.</b> Use Reddit, X or Medium posts to find a story, then confirm it at the primary source.</li>
</ul>
<h2>Who to listen to, in order</h2>
<ol>
<li><b>Act on:</b> CISA's exploited list and advisories, the vendor's own advisory, CERT/CC, NVD and the regulators for your industry.</li>
<li><b>Learn from:</b> vendor research teams (Talos, Unit 42, Google Threat Intelligence, Microsoft, Check Point, CrowdStrike) and NIST, NSA and FBI guidance.</li>
<li><b>Get the story from:</b> BleepingComputer, The Record, SecurityWeek, Krebs on Security, CyberScoop, Dark Reading, SC Media and Risky Bulletin.</li>
<li><b>Get the context from:</b> tl;dr sec, SANS Internet Storm Center and the podcasts.</li>
<li><b>Tips only:</b> Reddit r/netsec and X lists.</li>
</ol>
<h2>Not advice</h2>
<p>FortressOps News is general information, not security or legal advice, and not a monitoring service. Check each item with its source and your own IT provider before acting on it.</p>
</section>
"""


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
        "now": pick(lambda s: s["action"]),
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
                "date": iso(s["time"]), "official_step": s["action"], "step_from": s["action_by"],
                "industries": [TAG_LABELS[t] for t in s["tags"]], "types": [TYPE_LABELS[t] for t in s["types"]],
                "client_software": s["watch"], "sources": s["sources"],
                "also": [{"source": names.get(m["source"], m["source"]), "link": m["link"]} for m in s["others"]]}
    return {k: ([slim(s) for s in v] if isinstance(v, list) else v) for k, v in sm.items()}


def render_week(sm, names, labels, depth):
    d0, d1 = datetime.fromisoformat(sm["start"]).date(), datetime.fromisoformat(sm["end"]).date()
    partial = ('<p class="empty">Partial week: the archive started partway through or after this week, so it only holds stories '
               'the feeds still carried then.</p>') if sm.get("partial") else ""
    typ = "".join(f'<li>{E(TYPE_LABELS[t])}: <b>{n}</b></li>' for t, n in sm["types"].items())
    sec = lambda title, key, empty: f'<h2>{E(title)} <small>{len(sm[key])}</small></h2>' + flat(sm[key], names, labels, empty, depth, limit=25)
    return (f'<p class="intro">Week of {E(fmt_day(d0))} to {E(fmt_day(d1))}: {len(sm["stories"])} stories. A starting draft for FortressOps briefs; check each item at its source before using it.</p>{partial}'
            f'<ul class="types">{typ}</ul>'
            + sec("With an official step", "now", "No official steps this week.")
            + sec("Dental & medical", "dental", "Nothing for dental and medical offices this week.")
            + sec("Tax & accounting", "tax", "Nothing for tax and accounting firms this week.")
            + sec("Wealth management", "wealth", "Nothing for wealth management firms this week.")
            + sec("Law firms", "legal", "Nothing for law firms this week.")
            + sec("Client software", "software", "No headlines named client software this week.")
            + sec("Most-reported stories", "corroborated", "No story was reported by more than one source this week."))


# ---------- writing the site ----------

def write_page(path, title, desc, body, active, ctx, scope, depth=""):
    dash = dashboard(scope, ctx["stories"], ctx["results"], ctx["names"], ctx["labels"], depth)
    text = (head(title, desc, ctx["preview"], depth) + topbar(ctx["built_at"], ctx["preview"], depth)
            + f'<div class="shell">{sidemenu(active, depth)}<main class="main"><h1>{E(title)}</h1>{dash}'
            + f'<section class="list" id="latest">{body}</section></main></div>' + foot(depth))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_site(stories, results, feeds_cfg, preview, archive_start=None, pods=None, panels=None):
    built_at = now_utc()
    EXTRA["pods"], EXTRA["panels"] = pods or [], panels or {}
    names = {f["id"]: f["name"] for f in feeds_cfg["feeds"]}
    labels = {f["id"]: f["label"] for f in feeds_cfg["feeds"]}
    ctx = {"stories": stories, "results": results, "names": names, "labels": labels, "preview": preview, "built_at": built_at}
    EXTRA["names"] = names
    OUT.mkdir(exist_ok=True)
    (OUT / "style.css").write_text((ROOT / "style.css").read_text(encoding="utf-8"), encoding="utf-8")
    D = lambda ss, msg, depth="": by_day(ss, names, labels, msg, depth)
    counts = {}

    all7 = recent(stories, WINDOW_DAYS["all"])
    counts["all"] = len(all7)
    write_page(OUT / "index.html", "All news", "Every story from the vetted sources.",
               '<h2>Latest stories <small>last 7 days</small></h2>' + D(all7, "No headlines in the last 7 days. The sources may be down; see Sources and status."),
               "all", ctx, stories)
    (OUT / "feed.xml").write_text(rss(all7, names, "FortressOps News", f"{SITE_URL}/"), encoding="utf-8")

    now = [s for s in recent(stories, WINDOW_DAYS["now"]) if s["urgency"] == "now"]
    month = [s for s in recent(stories, WINDOW_DAYS["month"]) if s["urgency"] == "month"]
    counts["now"], counts["month"] = len(now), len(month)
    write_page(OUT / "act-now.html", "Act now", "Every item with an official step.",
               '<h2>Every item with an official step</h2><p class="intro">Only items where an official source published a step to take. '
               'Act now: last 14 days. This month: last 30 days.</p>'
               '<h3 class="sub">Act now</h3>' + flat(now, names, labels, "Nothing needs action right now.")
               + '<h3 class="sub">This month</h3>' + flat(month, names, labels, "Nothing for this month."),
               "urgent", ctx, stories)
    (OUT / "act-now.xml").write_text(rss(now + month, names, "FortressOps News: Act now", f"{SITE_URL}/act-now.html"), encoding="utf-8")

    for key, fn, label, desc in [
            ("dental", "dental.html", "Dental & medical", "Patient data, HIPAA and dental and medical software"),
            ("tax", "tax.html", "Tax & accounting", "Tax fraud, tax software and the FTC Safeguards Rule"),
            ("wealth", "wealth.html", "Wealth management", "Financial advisors, broker-dealers, custodians and SEC Regulation S-P"),
            ("legal", "law.html", "Law firms", "Law firms, legal practice software and client confidentiality")]:
        scope = [s for s in stories if key in s["tags"]]
        ss = recent(scope, WINDOW_DAYS[key])
        counts[key] = len(ss)
        write_page(OUT / fn, label, desc, f'<h2>{E(label)} stories <small>last 30 days</small></h2><p class="intro">{E(desc)}.</p>'
                   + D(ss, f"Nothing new for {label.lower()} in the last 30 days."), key, ctx, scope)
        (OUT / fn.replace(".html", ".xml")).write_text(rss(ss, names, f"FortressOps News: {label}", f"{SITE_URL}/{fn}"), encoding="utf-8")

    swscope = [s for s in stories if s["watch"]]
    sw = recent(swscope, WINDOW_DAYS["software"])
    counts["software"] = len(sw)
    write_page(OUT / "software.html", "Client software", "Stories that name software small offices run.",
               '<h2>Stories that name client software <small>last 30 days</small></h2><p class="intro">Headlines and CISA exploited-list entries that name software '
               'small offices commonly run, from Microsoft 365 to dental, tax, wealth and legal practice software.</p>'
               + D(sw, "No headlines named client software in the last 30 days."), "software", ctx, swscope)
    (OUT / "software.xml").write_text(rss(sw, names, "FortressOps News: Client software", f"{SITE_URL}/software.html"), encoding="utf-8")

    tw = recent(stories, WINDOW_DAYS["types"])
    jump = " ".join(f'<a href="#{t}">{E(TYPE_LABELS[t])}</a>' for t in TYPE_ORDER)
    body = f'<h2>Stories by kind of threat <small>last 14 days</small></h2><p class="jump">{jump}</p>'
    for t in TYPE_ORDER:
        ss = [s for s in tw if t in s["types"]]
        counts[t] = len(ss)
        body += f'<h3 class="sub" id="{t}">{E(TYPE_LABELS[t])} <small>{len(ss)}</small></h3>' + flat(ss, names, labels, "None in the last 14 days.", limit=30)
    write_page(OUT / "types.html", "Threat types", "Stories by kind of threat.", body, "types", ctx, stories)

    weeks = []
    for monday in completed_weeks():
        sm = week_summary(stories, monday, archive_start)
        if not sm["stories"]:
            continue
        weeks.append(sm)
        write_page(OUT / "weekly" / f"{sm['week']}.html", f"Week of {fmt_day(monday)}", "Weekly summary.",
                   render_week(sm, names, labels, "../"), "weekly", ctx, sm["stories"], depth="../")
        save_json(OUT / "weekly" / f"{sm['week']}.json", weekly_json(sm, names))
    today = now_utc().astimezone(LOCAL_TZ).date()
    next_monday = today + timedelta(days=(7 - today.weekday()) % 7 or 7)
    if weeks:
        rows = "".join(f'<li><a href="weekly/{E(w["week"])}.html">Week of {E(fmt_day(datetime.fromisoformat(w["start"]).date()))}</a> '
                       f'<small>{len(w["stories"])} stories, {len(w["now"])} with an official step{", partial week" if w["partial"] else ""}</small></li>' for w in weeks)
        wbody = f'<ol class="weeks">{rows}</ol>'
    else:
        wbody = f'<p class="empty">The first weekly summary appears on Monday, {E(fmt_day(next_monday))}.</p>'
    write_page(OUT / "weekly.html", "Weekly summary", "Weekly summaries.",
               '<h2>Weekly summaries</h2><p class="intro">A summary of each completed week (Monday to Sunday), built from the archive. Each one is a starting draft for FortressOps briefs.</p>' + wbody,
               "weekly", ctx, stories)
    counts["weeks"] = len(weeks)

    write_page(OUT / "podcasts.html", "Podcasts", "Newest episodes of the podcasts on the verified list.",
               render_podcasts(EXTRA["pods"], names), "podcasts", ctx, stories)
    if REFS["sections"]:
        write_page(OUT / "reference.html", "Reference links", "Sources with no feed, as plain links.",
                   render_references(REFS, load_json(LINK_STATUS_FILE, {})), "ref", ctx, stories)
    write_page(OUT / "status.html", "Sources and status", "Which sources are working.", render_status(results, built_at), "status", ctx, stories)
    write_page(OUT / "about.html", "How to read this", "How FortressOps News chooses and labels stories.", ABOUT, "about", ctx, stories)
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
    fresh, results, pods = collect(feeds_cfg, tagger, kw_cfg["kev_vendors"], args.snapshot)
    panels = load_panels(args.snapshot)
    added = save_today(fresh)
    pool = load_recent(ARCHIVE_DAYS)
    seen_before = set(pool)
    for it in pool.values():  # older archive entries: re-tag with today's keyword lists
        if "exploited" not in it or "types" not in it:
            it.update(tagger.apply(it["title"], it.get("tags", []) if it.get("source") == "kev" else (), it.get("source") == "kev"))
    for it in fresh:  # keep first_seen from the archive, refresh tags
        if it["id"] in pool:
            it["first_seen"] = pool[it["id"]]["first_seen"]
        pool[it["id"]] = it
    if args.snapshot:  # a preview has no previous snapshot: treat the last 12 hours as new
        cutoff = now_utc() - timedelta(hours=12)
        for it in pool.values():
            it["_new"] = when(it) >= cutoff
    else:
        for it in fresh:
            it["_new"] = it["id"] not in seen_before
    stories = group_stories(list(pool.values()), labels)
    first = min((it["first_seen"] for it in pool.values()), default=None)
    archive_start = parse_date(first).astimezone(LOCAL_TZ).date() if first else None
    counts = write_site(stories, results, feeds_cfg, args.preview, archive_start, pods, panels)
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
