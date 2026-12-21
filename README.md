# AuditPitch

[![CI](https://github.com/abdulrehmanh1678-hub/auditpitch/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulrehmanh1678-hub/auditpitch/actions/workflows/ci.yml)

**Turn any business website into a client-ready audit report, a priced quote and a pitch email.**

Freelancers lose hours looking for clients and writing proposals. AuditPitch checks a homepage against
37 rules, explains each problem in words a business owner understands, and prices the fixes at your
hourly rate. Give it a list of leads and it tells you which ones to contact first.

![A sample report for a made-up bakery](docs/report.png)

See the full [live sample report](https://abdulrehmanh1678-hub.github.io/auditpitch/) or the [PDF version](docs/sample-report.pdf). The bakery is fictional.

## Try it

You need Python 3.11 or newer.

```bash
pip install git+https://github.com/abdulrehmanh1678-hub/auditpitch
auditpitch demo                  # sample report, no network needed
auditpitch audit example.com     # HTML report and email draft in ./reports
auditpitch serve                 # the same thing as a local web app
```

## Use it to find clients

```bash
auditpitch init                  # creates auditpitch.toml: your name, brand color and rate
auditpitch audit example.com --pdf
auditpitch batch leads.csv       # a CSV with a "website" column, and optionally "name"
```

`batch` writes a report and an email draft for every site, plus `leads.csv` ranked by opportunity: how much
the site needs work, and whether it lists a way to reach the owner.

## Use it to keep clients

One-off fixes end. A monthly check gives a client a reason to keep paying you.

```bash
auditpitch track example.com     # run it once now, then again after your work or next month
```

`track` saves every audit and writes a progress report: what was fixed, what broke and what is still open.
Compare any two saved audits with `auditpitch compare before.json after.json`.

![A sample progress report](docs/progress.png)

## Make it yours

- `auditpitch audit example.com --pages 5` also checks other pages of the site.
- `auditpitch rules` lists every check. Put your own time estimates under `[hours]` in `auditpitch.toml`.
- `--no-quote` leaves prices out of the report.

## Before you send anything

Read each report before you send it, and make the email personal. Many countries have rules about
unsolicited business email, so check the ones that apply to you and your leads.

## What it checks

| Area | Examples |
|---|---|
| Security | HTTPS, certificate, security headers, cookies, exposed software versions |
| Search visibility | titles, descriptions, headings, sitemap, structured data, link previews |
| Speed | server response, page weight, compression, caching, blocking scripts |
| Accessibility | image descriptions, form labels, link names, page language, zoom |
| Turning visitors into customers | mobile setup, tap-to-call, broken links, clear next step, analytics |

## How it works

```mermaid
flowchart LR
  URL --> F[fetch.py<br>Snapshot] --> C[checks.py<br>Findings and score] --> P[pitch.py<br>Quote and email]
  C --> R[report.py<br>HTML and PDF]
  C --> T[progress.py<br>Before and after] --> R
  P --> R
```

- **Checks never touch the network.** `fetch.py` records everything in one `Snapshot`, and each rule is a
  small function that reads it. That makes the rules easy to test and to add to.
- **Unknown is not a failure.** If something can't be measured, the rule is skipped and doesn't affect the
  score. Pages drawn by JavaScript skip the content rules, and sites that block bots are never scored.
- **Audited sites are not trusted.** Their text is escaped in reports, neutralised in spreadsheets, and
  every redirect is checked so a site can't point the tool at your private network.
- **It is polite.** It checks the size of up to 40 files and the status of up to 40 links, and follows
  robots.txt beyond the homepage. It sends no attacks, form submissions or logins.

## Limits

- The score and price cover the homepage. Up to 9 other pages get a shorter check.
- It reads the HTML without running JavaScript, so it can't measure Core Web Vitals.
- Response time is one measurement from your own connection.
- The default hours are rough. Set your own to match how you work.
- The web app is meant for your own computer. The private-network check looks up a name before connecting,
  so a public deployment would also need network-level protection against DNS rebinding.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
```

## Author

Abdul Rehman Haider, [LinkedIn](https://www.linkedin.com/in/abdul-rehman-haider-752b39387/)

Built with help from [Claude Code](https://claude.com/claude-code). MIT licensed.
