# Changelog

## 0.2.1

- Fixed a false alarm: the insecure address is now checked for the page itself, not the root of the server.

## 0.2.0

- `track` and `compare`: progress reports that show a client what was fixed, what broke and what is open.
- `audit --pages N`: a shorter check of other pages on the site, including duplicate titles.
- A check for broken links.
- `[hours]` in `auditpitch.toml` for your own time estimates, and `rules` to list every check.
- Links and extra pages respect robots.txt.

## 0.1.0

- First version: audits, quotes, pitch emails, lead ranking, PDF export and a local web app.
