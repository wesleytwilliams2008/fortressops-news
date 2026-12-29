# FortressOps News

Cyber headlines for small offices, from vetted sources, filtered for FortressOps's four target industries: dental and medical offices, tax and accounting firms, wealth management firms and law firms. A plain static site rebuilt about every 15 minutes by GitHub Actions and published on GitHub Pages.

## How it works

1. `feeds.json` lists the sources. Every one comes from the FortressOps verified sources list (primary or secondary).
2. `build.py` (Python standard library only) reads the feeds, tags each headline using `keywords.json`, saves the day's headlines to `archive/YYYY/YYYY-MM-DD.json`, and writes the pages to `_site/`.
3. `.github/workflows/build.yml` runs the tests and the build on a schedule, saves the archive, and publishes `_site/` to GitHub Pages.

Every page is a dashboard that refreshes with each 15-minute snapshot:
1. **Status row:** Act now, This month, new this snapshot, and sources up, counted for that page.
2. **What to do:** Act now and This month items with their official **Do this** step.
3. **Side panels:** last 7 days by industry, by threat type, and client software named.
4. **The full story list** underneath.

Menu: News (All news, Act now, Weekly summary), Industries (Dental & medical, Tax & accounting, Wealth management, Law firms), Filters (Client software, Threat types), About (Sources and status, How to read this).

Rules:
- A story is **Act now** (last 14 days) or **This month** (last 30 days) only when an official source published a step to take, such as CISA's required action on its exploited list. The site quotes that step and never writes its own advice.
- The same story from several sources shows once, led by a primary source, with "Reported by N sources".
- **New** means new since the previous snapshot (no scripts, so it can't remember a visitor).
- Every row shows its source and whether it is Primary or Secondary.

Most pages also have an RSS feed.

## Security choices

- **No login, database, plugins, cookies, forms or JavaScript.** The page sets a Content Security Policy that blocks scripts.
- **Feeds are untrusted input.** Titles are reduced to plain text and escaped. Links must be https (http is upgraded) and point at the source's own domain, or the headline is dropped. Downloads have size and time limits. XML that declares entities is refused.
- **Nothing secret in the repository.** The build only reads public feeds. No client data ever goes here.
- **Locked-down automation.** Only GitHub's own actions, to be pinned to full commit SHAs. The default token is read-only; the build job gets only what it needs to save the archive, publish the site and open an alert. Dependabot proposes action updates monthly.
- **Headlines and links only,** credited to the publisher. No article text or images.

## Upkeep

- GitHub emails the owner when a run fails.
- If a source fails 3 days in a row, the build opens an issue labeled `feed-alert`.
- To fix a source, edit its `url` in `feeds.json`. To tune the filter, edit the word lists in `keywords.json` (industries, threat types, words that mean Act now, and client software).

## Run it locally

```
python3 -m unittest discover -s tests
python3 build.py            # writes _site/
```
