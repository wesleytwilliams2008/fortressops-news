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
WINDOW_DAYS = {"all": 7, "actnow": 14, "dental": 30, "tax": 30}
MAX_ITEMS = {"all": 150, "actnow": 60, "dental": 60, "tax": 60}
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
    cutoff = (now_utc() - timedelta(days=WINDOW_DAYS["actnow"] + 2)).date().isoformat()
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
            "force_tags": ["actnow", "basics"],
        })
    return out


# ---------- tagging ----------

def compile_tags(cfg):
    def rx(words):
        return re.compile(r"(?<![\w-])(" + "|".join(re.escape(w) for w in words) + r")(?![\w-])", re.I)
    return ({k: rx(v["words"]) for k, v in cfg["tags"].items()},
            rx(cfg["security_words"]), rx(cfg["skip_words"]))


def tag_text(text, tag_res):
    return [k for k, r in tag_res.items() if r.search(text)]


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


# ---------- main build ----------

def collect(feeds_cfg, kw_cfg, snapshot=None):
    tag_res, sec_re, skip_re = compile_tags(kw_cfg)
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
                    raw = kev_items(Path(snap["kev_file"]).read_bytes(), feed, kw_cfg["kev_vendors"])
                else:
                    sf = snap["feeds"].get(fid)
                    if not sf or not sf.get("ok"):
                        raise ValueError("not in the saved headlines this preview uses")
                    raw = [{"title": i["t"], "link": i["l"], "summary": "", "date": i.get("d") or ""} for i in sf["items"]]
            else:
                data = fetch(feed["url"], feed.get("max_bytes", DEFAULT_MAX_BYTES))
                raw = kev_items(data, feed, kw_cfg["kev_vendors"]) if feed["kind"] == "kev" else parse_feed(data, feed)
            kept = 0
            for r in raw:
                title = plain_text(r.get("title"), 220)
                link = safe_link(plain_text(r.get("link")), feed["domains"])
                if not title or not link:
                    continue
                summary = plain_text(r.get("summary"), 600)
                text = f"{title} {summary}"
                if skip_re.search(title):
                    continue
                tags = sorted(set(tag_text(text, tag_res)) | set(r.get("force_tags", [])))
                if feed.get("require_match") and not tags and not sec_re.search(text):
                    continue
                published = parse_date(r.get("date"))
                if published and published > run_at + timedelta(hours=1):
                    published = run_at
                fresh.append({"id": item_id(link), "title": title, "link": link, "source": fid,
                              "published": iso(published) if published else None,
                              "first_seen": iso(run_at), "tags": tags})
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


def norm_title(t):
    return set(re.findall(r"[a-z0-9]+", t.lower())) - {"the", "a", "an", "of", "to", "in", "and", "for", "on", "with", "is", "are"}


def dedupe(items):
    """Same story from several outlets shows once; later copies become 'also reported by'."""
    out = []
    for it in sorted(items, key=lambda x: (x.get("published") or x["first_seen"])):
        words = norm_title(it["title"])
        cves = set(re.findall(r"CVE-\d{4}-\d{4,7}", it["title"]))
        match = None
        for o in out:
            ow = o["_words"]
            if cves and cves & o["_cves"]:
                match = o
            elif words and ow and len(words & ow) / len(words | ow) >= 0.8:
                match = o
            if match:
                break
        if match and match["source"] != it["source"]:
            match.setdefault("also", [])
            if it["source"] not in match["also"]:
                match["also"].append(it["source"])
            match["tags"] = sorted(set(match["tags"]) | set(it["tags"]))
            continue
        if match:
            continue
        it = dict(it, _words=words, _cves=cves)
        out.append(it)
    for o in out:
        o.pop("_words", None)
        o.pop("_cves", None)
    return out


def when(it):
    return parse_date(it.get("published") or it["first_seen"])


def select(items, page):
    cutoff = now_utc() - timedelta(days=WINDOW_DAYS[page])
    chosen = [i for i in items if when(i) >= cutoff and (page == "all" or page in i["tags"])]
    chosen.sort(key=when, reverse=True)
    return chosen[: MAX_ITEMS[page]]


# ---------- rendering ----------

E = html.escape
PAGES = [
    ("all", "index.html", "All news", "Every headline from the vetted sources, last 7 days."),
    ("actnow", "act-now.html", "Act now", "Flaws attackers are using right now in products small offices run, last 14 days."),
    ("dental", "dental.html", "Dental & healthcare", "Patient data, HIPAA and dental software, last 30 days."),
    ("tax", "tax.html", "Tax & accounting", "Tax fraud, tax software and the FTC Safeguards Rule, last 30 days."),
]
TAG_LABELS = {"actnow": "Act now", "dental": "Dental & healthcare", "tax": "Tax & accounting", "basics": "Small office"}


def fmt_local(dt, with_day=True):
    d = dt.astimezone(LOCAL_TZ)
    t = d.strftime("%I:%M %p").lstrip("0")
    return f"{d.strftime('%b')} {d.day}, {t} MT" if with_day else f"{t} MT"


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
              'headlines from vetted sources, with tabs for act now, dental and healthcare, and tax and accounting. '
              'Like a filtered news reader or RSS page.">\n') if preview else ""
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


def masthead(active, built_at, preview=False):
    cur = ' aria-current="page"'
    links = [(fn, label, key == active) for key, fn, label, _ in PAGES] + [("status.html", "Feed status", active == "status")]
    tabs = "".join(f'<a href="{fn}"{cur if on else ""}>{E(label)}</a>' for fn, label, on in links)
    return f"""<header class="top">
 <div class="wrap">
  <p class="brand"><a href="{MAIN_SITE}">FortressOps</a> <span>News</span></p>
  <h1>Cyber headlines for small offices</h1>
  <p class="lede">From vetted primary and secondary sources, filtered for dental offices and tax and accounting firms. Updated about every 15 minutes. Last updated {E(fmt_local(built_at))}.</p>{PREVIEW_NOTE if preview else ""}
 </div>
 <nav class="tabs wrap" aria-label="Sections">{tabs}</nav>
</header>
"""


PREVIEW_NOTE = ('<p class="lede preview">Private preview: built from headlines saved the morning of Dec 28 plus CISA\'s live '
                'exploited list. Live feeds start once the site runs on GitHub.</p>')

FOOT = f"""<footer class="foot">
 <div class="wrap">
  <p>Headlines and links only. Each story belongs to its publisher; follow the link to read it. FortressOps News is general information, not advice, and not a monitoring service.</p>
  <p>Primary means the organization that issued the advisory or did the research. Secondary means reporting on someone else's work. <a href="status.html">See every source.</a></p>
  <p><a href="{MAIN_SITE}">FortressOps Cybersecurity</a> &middot; <a href="feed.xml">RSS feed</a></p>
 </div>
</footer>
</body>
</html>
"""


def render_item(it, names, labels):
    dt = when(it)
    chips = "".join(f'<span class="chip c-{t}">{E(TAG_LABELS[t])}</span>' for t in it["tags"] if t in TAG_LABELS)
    also = ""
    if it.get("also"):
        also = f'<span class="also">also reported by {E(", ".join(names.get(s, s) for s in it["also"]))}</span>'
    return (f'<li><a class="hl" href="{E(it["link"])}" rel="noopener noreferrer">{E(it["title"])}</a>'
            f'<p class="meta"><span class="src">{E(names.get(it["source"], it["source"]))}</span>'
            f'<span class="lbl l-{E(labels.get(it["source"], "").lower())}">{E(labels.get(it["source"], ""))}</span>'
            f'<time datetime="{E(iso(dt))}">{E(fmt_local(dt, with_day=False))}</time>{chips}{also}</p></li>')


def render_list(items, names, labels, empty_msg):
    if not items:
        return f'<p class="empty">{E(empty_msg)}</p>'
    today = now_utc().astimezone(LOCAL_TZ).date()
    out, current = [], None
    for it in items:
        h = day_heading(when(it), today)
        if h != current:
            if current is not None:
                out.append("</ol>")
            out.append(f"<h2>{E(h)}</h2><ol class=\"news\">")
            current = h
        out.append(render_item(it, names, labels))
    out.append("</ol>")
    return "\n".join(out)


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
    return (f'<h2>{ok} of {live} sources working</h2>'
            '<div class="scroll"><table><thead><tr><th>Source</th><th>Type</th><th>This run</th><th>Newest headline</th><th>Last worked</th><th>Notes</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>'
            f'<p class="note">A source that fails {ALERT_AFTER_DAYS} days in a row opens an alert for FortressOps to fix.</p>')


def rss(items, names, title, page_url):
    def rfc822(dt):
        return dt.astimezone(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    entries = "".join(
        f"<item><title>{E(i['title'])}</title><link>{E(i['link'])}</link>"
        f"<guid isPermaLink=\"false\">{E(i['id'])}</guid><pubDate>{rfc822(when(i))}</pubDate>"
        f"<source url=\"{E(SITE_URL)}/feed.xml\">{E(names.get(i['source'], i['source']))}</source>"
        + "".join(f"<category>{E(TAG_LABELS[t])}</category>" for t in i["tags"] if t in TAG_LABELS)
        + "</item>" for i in items[:50])
    return ('<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0"><channel>'
            f"<title>{E(title)}</title><link>{E(page_url)}</link>"
            "<description>Cyber headlines for small offices from vetted sources. Headlines and links only.</description>"
            f"{entries}</channel></rss>\n")


def write_site(items, results, feeds_cfg, preview):
    built_at = now_utc()
    names = {f["id"]: f["name"] for f in feeds_cfg["feeds"]}
    labels = {f["id"]: f["label"] for f in feeds_cfg["feeds"]}
    OUT.mkdir(exist_ok=True)
    (OUT / "style.css").write_text((ROOT / "style.css").read_text(encoding="utf-8"), encoding="utf-8")
    empty = {
        "all": "No headlines in the last 7 days. The sources may be down; see Feed status.",
        "actnow": "Nothing on CISA's exploited list for common small-office products in the last 14 days.",
        "dental": "Nothing new for dental offices in the last 30 days.",
        "tax": "Nothing new for tax and accounting firms in the last 30 days.",
    }
    counts = {}
    for key, fn, label, desc in PAGES:
        chosen = select(items, key)
        counts[key] = len(chosen)
        body = (head(label, desc, preview) + masthead(key, built_at, preview)
                + f'<main class="wrap"><p class="intro">{E(desc)}</p>'
                + render_list(chosen, names, labels, empty[key]) + "</main>" + FOOT)
        (OUT / fn).write_text(body, encoding="utf-8")
        feed_name = "feed.xml" if key == "all" else fn.replace(".html", ".xml")
        (OUT / feed_name).write_text(rss(chosen, names, f"FortressOps News: {label}", f"{SITE_URL}/{fn}"), encoding="utf-8")
    body = (head("Feed status", "Which sources are working.", preview) + masthead("status", built_at, preview)
            + '<main class="wrap"><p class="intro">Every source on the site, and whether it worked on the latest update.</p>'
            + render_status(results, built_at) + "</main>" + FOOT)
    (OUT / "status.html").write_text(body, encoding="utf-8")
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
    fresh, results = collect(feeds_cfg, kw_cfg, args.snapshot)
    added = save_today(fresh)
    recent = load_recent(max(WINDOW_DAYS.values()))
    for it in fresh:  # keep first_seen from the archive, refresh tags
        if it["id"] in recent:
            it["first_seen"] = recent[it["id"]]["first_seen"]
        recent[it["id"]] = it
    items = dedupe(list(recent.values()))
    counts = write_site(items, results, feeds_cfg, args.preview)
    alerts = [] if args.snapshot else write_alerts(results)
    ok = sum(1 for r in results if r["ok"])
    print(f"sources ok: {ok}/{sum(1 for r in results if not r.get('disabled'))}  new headlines saved: {added}  pages: {counts}  alerts: {len(alerts)}")
    for r in results:
        if not r["ok"] and not r.get("disabled"):
            print(f"  failed: {r['name']}: {r['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
