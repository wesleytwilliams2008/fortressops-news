# FortressOps News

Cyber headlines for small offices, from vetted sources, filtered for dental offices and tax and accounting firms. A plain static site rebuilt about every 15 minutes by GitHub Actions and published on GitHub Pages.

## How it works

1. `feeds.json` lists the sources. Every one comes from the FortressOps verified sources list (primary or secondary).
2. `build.py` (Python standard library only) reads the feeds, tags each headline using `keywords.json`, saves the day's headlines to `archive/YYYY/YYYY-MM-DD.json`, and writes the pages to `_site/`.
3. `.github/workflows/build.yml` runs the tests and the build on a schedule, saves the archive, and publishes `_site/` to GitHub Pages.

Pages: All news (7 days), Act now (14 days), Dental & healthcare (30 days), Tax & accounting (30 days), Feed status. Each page also has an RSS feed.

## Security choices

- **No login, database, plugins, cookies, forms or JavaScript.** The page sets a Content Security Policy that blocks scripts.
- **Feeds are untrusted input.** Titles are reduced to plain text and escaped. Links must be https (http is upgraded) and point at the source's own domain, or the headline is dropped. Downloads have size and time limits. XML that declares entities is refused.
- **Nothing secret in the repository.** The build only reads public feeds. No client data ever goes here.
- **Locked-down automation.** Only GitHub's own actions, to be pinned to full commit SHAs. The default token is read-only; the build job gets only what it needs to save the archive, publish the site and open an alert. Dependabot proposes action updates monthly.
- **Headlines and links only,** credited to the publisher. No article text or images.

## Upkeep

- GitHub emails the owner when a run fails.
- If a source fails 3 days in a row, the build opens an issue labeled `feed-alert`.
- To fix a source, edit its `url` in `feeds.json`. To tune the filter, edit the word lists in `keywords.json`.

## Run it locally

```
python3 -m unittest discover -s tests
python3 build.py            # writes _site/
```
