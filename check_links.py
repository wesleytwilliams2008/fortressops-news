#!/usr/bin/env python3
"""FortressOps News weekly link check.

Tests every link in references.json and every feed in feeds.json, saves the
results to data/link-status.json (shown on the Reference links page), and lists
links that failed two checks in a row in data/link-alerts.json, which the
workflow turns into one GitHub issue labeled link-alert.

States: ok (the page answered), broken (gone: 404 or 410, or the site can't be
reached), check (the site refused an automated visit or had an error; look by
hand, no alert). Python standard library only.
"""
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATUS = ROOT / "data" / "link-status.json"
ALERTS = ROOT / "data" / "link-alerts.json"
USER_AGENT = "FortressOpsNews-LinkCheck/1.0 (+https://news.fortressops.com)"
TIMEOUT = 20


def load(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def classify(code):
    """code: HTTP status, or None when the site couldn't be reached at all."""
    if code is None or code in (404, 410):
        return "broken"
    if 200 <= code < 400:
        return "ok"
    return "check"


def probe(url):
    """Return the HTTP status, None if unreachable, or -1 on a timeout (a timeout is 'check', not 'broken')."""
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (https URLs from our own config)
                if method == "GET":
                    resp.read(2048)
                return resp.status
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (400, 403, 405, 429, 501):
                continue  # some sites refuse HEAD; try a small GET
            return e.code
        except TimeoutError:
            return -1
        except urllib.error.URLError as e:
            if isinstance(e.reason, TimeoutError):
                return -1
            return None
        except Exception:  # noqa: BLE001 (any other failure: look by hand)
            return -1
    return -1


def targets():
    out = []
    for sec in load(ROOT / "references.json", {"sections": []})["sections"]:
        for ln in sec["links"]:
            if ln.get("url", "").startswith("https://"):
                out.append((ln["url"], ln["name"], "reference link"))
    for f in load(ROOT / "feeds.json", {"feeds": []})["feeds"]:
        if not f.get("disabled") and f.get("url", "").startswith("https://"):
            out.append((f["url"], f["name"], "feed"))
    return out


def update(status, url, name, kind, code, today):
    state = "check" if code == -1 else classify(code)
    old = status.get(url, {})
    fails = old.get("fails", 0) + 1 if state == "broken" else 0
    since = old.get("since") if old.get("state") == state else today
    status[url] = {"name": name, "kind": kind, "state": state, "code": code, "checked": today, "since": since, "fails": fails}


def main(prober=probe):
    today = datetime.now(timezone.utc).date().isoformat()
    status = load(STATUS, {})
    seen = set()
    for url, name, kind in targets():
        if url in seen:
            continue
        seen.add(url)
        update(status, url, name, kind, prober(url), today)
    for url in [u for u in status if u not in seen]:  # links no longer listed
        del status[url]
    alerts = [{"name": v["name"], "kind": v["kind"], "url": u, "since": v["since"], "code": v["code"]}
              for u, v in sorted(status.items()) if v["state"] == "broken" and v["fails"] >= 2]
    STATUS.parent.mkdir(parents=True, exist_ok=True)
    STATUS.write_text(json.dumps(status, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    ALERTS.write_text(json.dumps(alerts, indent=1) + "\n", encoding="utf-8")
    counts = {s: sum(1 for v in status.values() if v["state"] == s) for s in ("ok", "check", "broken")}
    print(f"links checked: {len(seen)}  working: {counts['ok']}  check by hand: {counts['check']}  broken: {counts['broken']}  alerts: {len(alerts)}")
    for a in alerts:
        print(f"  broken twice in a row: {a['name']} ({a['kind']}) since {a['since']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
