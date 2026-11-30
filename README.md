# 🐾 Hyena — DMARC Reporting Suite

> **Website &amp; documentation:** https://hyena.1h.cx

I wanted to have one tool that assists with 3 things at the same time:
1. Setup proper SPF, DMARC, DKIM and MTA-STS
2. Check the above configuration, to verify that there are no issues. (Still a TODO)
3. Ongoing maintenance by pulling the reports sent by other mailproviders and
identifying possible issues.

Hyena it self is a self-contained **DMARC and TLS aggregate-report pipeline** 
that ties to answer the above 3 requirements, while focusing mostly on the reporting.
It is written in Perl that turns the XML reports mailbox providers send you into an 
interactive dashboard. The choice for Perl is no coicendance, since it is one of 
the best programing languages for working with text.

It is split into 4 distinct parts, that allow for scalable use of the application.
The fetcher, parser and API share the same config.
```
┌───────────────┐   ┌───────────────┐   ┌───────────────┐   ┌───────────────┐
│ 1. Fetcher    │ → │ 2. Parser     │ → │ 3. API        │ → │ 4. Hyena UI   │
│ IMAP/POP3 SSL │   │ XML → SQL DB  │   │ CGI/FastCGI   │   │ HTML/CSS/JS   │
└───────────────┘   └───────────────┘   └───────────────┘   └───────────────┘
        └───── config/hyena.conf (shared) ──────┘
```

The API requires a web server (nginx / apache / lighttpd) to serve the static 
`web/` front-end and proxy the `/api` to the script via `fcgiwrap` (or native 
FastCGI).

---

## Table of contents

- [Features](#features)
- [Architecture & layout](#architecture--layout)
- [Dependencies](#dependencies)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [The four parts](#the-four-parts)
- [API reference](#api-reference)
- [Web interface](#web-interface)
- [Message classification](#message-classification)
- [Production deployment (systemd)](#production-deployment-systemd)
- [Troubleshooting](#troubleshooting)
- [Versioning](#versioning)

---

## Features

- Pulls DMARC reports from **one or more mailboxes** over **IMAP or POP3 with
  SSL/TLS** (protocols implemented in-house — no mail CPAN modules required).
- Extracts attachments and **decompresses `.zip` / `.gz`** archives automatically.
- Parses DMARC **aggregate (RUA)** XML into a normalised schema.
- Also ingests **SMTP TLS Reporting (TLS-RPT, RFC 8460)** reports — gzipped
  JSON — into their own tables; report type is auto-detected by content.
- Consumes DMARC **forensic/failure (RUF)** reports — the AFRF
  (`multipart/report; report-type=feedback-report`) format of
  [RFC 6591](https://www.rfc-editor.org/rfc/rfc6591) — storing a per-message
  failure sample shown in a **Forensic reports** dashboard panel.
- Consumes **ARF** abuse feedback reports ([RFC 5965](https://www.rfc-editor.org/rfc/rfc5965))
  and **XARF** (eXtended ARF, JSON) reports from the same mailbox, with a
  dedicated **ARF** dashboard view: totals, breakdowns by feedback-type and
  reporting vendor, a reports-vs-vendors-per-day graph, and a drill-down table.
- Pluggable database: **SQLite** (default, zero-config), **MySQL** or **PostgreSQL**.
- JSON API suitable for running behind **fcgiwrap / FastCGI**.
- Modern dashboard: per-domain breakdown, a zoomable compliance graph, and
  fully **sortable** sender-domain and source-IP tables.
- One shared, commented **INI config** for parts 1–3.
- A `VERSION` string in every source file.

---

## Architecture & layout

```
hyena/
├── VERSION                       Top-level version string (1.0.0)
├── README.md
├── config/
│   └── hyena.conf.example         Shared configuration template
├── bin/
│   ├── hyena-fetch.pl            Part 1 — mailbox fetcher
│   ├── hyena-parse.pl            Part 2 — report parser
│   └── hyena-api.pl              Part 3 — JSON API (CGI/FastCGI)
├── lib/Hyena/
│   ├── Version.pm                Central VERSION
│   ├── Config.pm                 INI parser
│   ├── DB.pm                     DBI abstraction + schema (SQLite/MySQL/Pg)
│   ├── Mail.pm                   IMAP/POP3-over-SSL client
│   ├── Attachment.pm             MIME + zip/gz extraction
│   ├── DmarcParse.pm             DMARC aggregate XML parser
│   ├── TlsrptParse.pm            TLS-RPT JSON parser
│   ├── ForensicParse.pm          DMARC forensic (RUF/AFRF) parser
│   └── ArfParse.pm               ARF (RFC 5965) + XARF abuse report parser
├── web/                          Part 4 — the "Hyena" front-end
│   ├── index.html
│   ├── css/style.css
│   └── js/{app,chart,table}.js
├── deploy/systemd/
│   ├── hyena-poller.service      Oneshot: fetch + parse
│   ├── hyena-poller.timer        Schedules the poller
│   └── hyena-api.service         Optional native FastCGI responder
└── data/
    └── reports/                  Downloaded/extracted reports (git-ignored)
```

---

## Dependencies

Perl 5 plus a small set of modules. Install only what your setup needs:

```sh
# Core to all deployments
cpanm IO::Socket::SSL DBI Archive::Zip XML::Parser JSON::XS
#   (MIME::Base64, IO::Uncompress::Gunzip, POSIX, Getopt::Long,
#    Digest::MD5, Time::Local are Perl core.)
#   JSON::XS is used for fast TLS-RPT JSON parsing and state files.

# Pick ONE database driver
cpanm DBD::SQLite          # default
# cpanm DBD::mysql         # for MySQL/MariaDB
# cpanm DBD::Pg            # for PostgreSQL

# Only if you use the native FastCGI service (deploy/systemd/hyena-api.service)
cpanm FCGI                 # plus the 'spawn-fcgi' system package
```

On Debian/Ubuntu these are also available as distro packages
(`libio-socket-ssl-perl`, `libdbi-perl`, `libdbd-sqlite3-perl`,
`libarchive-zip-perl`, `libxml-parser-perl`, `libjson-xs-perl`,
`libfcgi-perl`, `fcgiwrap`,
`spawn-fcgi`).

---

## Quick start

> For a complete step-by-step setup (OS packages, database, mailbox, systemd,
> nginx + TLS), see **[INSTALL.md](INSTALL.md)**.
>
> For the **DNS/domain records** that make receivers send you DMARC and TLS-RPT
> reports in the first place, see **[DOMAIN_SETUP.md](DOMAIN_SETUP.md)**.
>
> 🛠 Build the records with the **[DNS record generator](https://hyena.1h.cx/dns-tools.html)**:
> [SPF](https://hyena.1h.cx/dns-tools.html#sec-spf) ·
> [DMARC](https://hyena.1h.cx/dns-tools.html#sec-dmarc) ·
> [TLS-RPT](https://hyena.1h.cx/dns-tools.html#sec-tls) ·
> [MTA-STS](https://hyena.1h.cx/dns-tools.html#sec-mta).

```sh
git clone <your-repo> hyena && cd hyena

cp config/hyena.conf.example config/hyena.conf
$EDITOR config/hyena.conf            # add your mailbox + DB settings

# 1) download + extract reports from the mailbox(es)
perl bin/hyena-fetch.pl --config config/hyena.conf --debug

# 2) parse everything into the database
perl bin/hyena-parse.pl --config config/hyena.conf --verbose

# 3) smoke-test the API as a CGI request
REQUEST_METHOD=GET PATH_INFO=/api/version \
  perl bin/hyena-api.pl --config config/hyena.conf
```

Then wire up a web server + fcgiwrap (see
[Production deployment](#production-deployment-systemd)) and open the site.

---

## Configuration

Everything lives in `config/hyena.conf` (copy from `hyena.conf.example`). The
same file is shared by parts 1–3. Secrets are kept out of git by `.gitignore`.

```ini
[general]
storage_dir  = ./data/reports     ; where reports are stored
keep_archives = 1                 ; keep original .zip/.gz after extraction
delete_after_fetch = 0            ; default: delete mail from server after a
                                  ; COMPLETE fetch (attachments stored). Can be
                                  ; overridden per [mailbox:*].

[database]
driver = sqlite                   ; sqlite | mysql | pgsql
dbname = ./data/hyena.db          ; file (sqlite) or db name (mysql/pgsql)
; host/port/user/password used by mysql & pgsql only
host     = localhost
user     = hyena
password = changeme

[mailbox:primary]                 ; one section per mailbox; add as many as you like
protocol = imap                   ; imap | pop3
host     = imap.example.com
port     = 993                    ; 993 imaps / 995 pop3s
username = dmarc@example.com
password = changeme
ssl      = 1
folder   = INBOX                  ; IMAP folder to scan
subject_pattern = (dmarc|report domain|aggregate report|Report-ID)
; delete_after_fetch = 0          ; per-mailbox override of the [general] default

[api]
; API is CGI/FastCGI only (no host/port). Optional bearer token:
auth_token =
```

- **Multiple mailboxes:** repeat `[mailbox:<name>]` with different names.
- `subject_pattern` is a case-insensitive Perl regex matched against `Subject`.
- **`delete_after_fetch`**: set in `[general]` as the default and/or per
  `[mailbox:*]` to override. A message is removed from the server **only after it
  is fully fetched** — i.e. at least one report file was successfully extracted
  and stored; otherwise it is kept so nothing is lost.
- Point `HYENA_CONFIG` at this file for the API under fcgiwrap (see below).

---

## The four parts

### 1. Fetcher — `bin/hyena-fetch.pl`

Connects to every `[mailbox:*]` over SSL, finds messages whose Subject matches
`subject_pattern`, downloads attachments, decompresses `.zip`/`.gz`, and stores
the resulting files under `storage_dir/<mailbox>/<YYYY-MM-DD>/`.

```sh
perl bin/hyena-fetch.pl [--config FILE] [--mailbox NAME] [--debug] [--refetch]
```

It remembers which messages it has already downloaded, so repeated runs only
fetch **new** mail. State is kept per mailbox in `storage_dir/.state/<name>.json`
(keyed by IMAP `UIDVALIDITY`+`UID`, or POP3 `UIDL`). Use `--refetch` to ignore
that state and download everything again.

### 2. Parser — `bin/hyena-parse.pl`

Scans `storage_dir` for `.xml/.gz/.zip/.eml`, parses each aggregate, TLS-RPT,
DMARC forensic (RUF) or ARF/XARF abuse report (type auto-detected),
classifies records, and writes them to the database. Already-imported files are
skipped via a content hash.

```sh
perl bin/hyena-parse.pl [--config FILE] [--reparse] [--verbose]
```

### 3. API — `bin/hyena-api.pl`

A JSON **CGI/FastCGI** API. Config comes from the `HYENA_CONFIG` environment 
variable (or `--config`). Plain CGI by default (for `fcgiwrap`); 
  add `--fastcgi` / `HYENA_FASTCGI=1` for a native FastCGI loop.

### 4. Hyena UI — `web/`

Static HTML/CSS/JS served by your web server. See [Web interface](#web-interface).

---

## API reference

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/version` | Suite name + version |
| GET | `/api/domains` | Domains with report / volume totals |
| GET | `/api/summary?domain=&from=&to=` | Daily classification counts (graph) |
| GET | `/api/sender-domains?domain=&from=&to=` | Sender-domain table |
| GET | `/api/source-ips?domain=&from=&to=` | Source-IP table |
| GET | `/api/reports?domain=&from=&to=` | List of aggregate reports |
| GET | `/api/report?id=N` | A single report in full (metadata + records) |
| GET | `/api/records?domain=&from=&to=&source_ip=&header_from=` | Individual records (drill-down) |
| GET | `/api/extent?domain=` | Min/max report date + count (drives the auto-default range) |
| GET | `/api/summary` & tables accept `classification=` | Filter DMARC data to one class |
| GET | `/api/tls-summary?domain=&from=&to=` | Daily successful/failed TLS sessions |
| GET | `/api/tls-domains` | TLS policy domains + volume |
| GET | `/api/tls-reports?domain=&from=&to=` | List of TLS reports |
| GET | `/api/tls-report?id=N` | A single TLS report (policies + failures) |
| GET | `/api/tls-policies?domain=&from=&to=` | TLS policy table |
| GET | `/api/tls-failures?domain=&from=&to=` | TLS failure detail table |
| GET | `/api/tls-extent?domain=` | TLS data extent (auto-default range) |
| GET | `/api/forensic?domain=&from=&to=` | DMARC forensic (RUF) report samples |
| GET | `/api/forensic-report?id=N` | A single forensic report in full |
| GET | `/api/arf-summary?from=&to=` | ARF/XARF totals, per-day series, breakdowns by type & vendor |
| GET | `/api/arf-reports?from=&to=&feedback_type=&vendor=` | ARF/XARF report table |
| GET | `/api/arf-report?id=N` | A single ARF/XARF report in full |
| GET | `/api/arf-extent` | ARF data extent (auto-default range) |

- `from` / `to` accept `YYYY-MM-DD` or epoch seconds. Default window = last 7 days.
- `domain` omitted (or `all`) aggregates across every domain.
- If `[api] auth_token` is set, clients must send `Authorization: Bearer <token>`.

---

## Web interface

The dashboard (named **Hyena**) provides, at minimum:

- A **DMARC / TLS interface switch** next to the logo (keeps the "Reporting"
  wordmark); each mode renders its own graph and tables for that data only.
- On the DMARC view the **summary counters are clickable filter buttons**
  (Total / Compliant / Forwarded / Non-compliant / Threat) — clicking one
  highlights it and filters the graph and all tables to that class.
- A **TLS Reporting** view (RFC 8460) with a successful-vs-failed sessions
  graph, a reports table (click for the full report), a policies table and a
  failures table.
- A **domain dropdown** (top-left) listing every domain with parsed data for the
  active interface.
- An **area/line graph** of **compliant / forwarded / non-compliant /
  threat-unknown** volumes (one translucent-filled line per class), defaulting
  to the **last 7 days**, with **drag-to-zoom**, 7d / 30d / 90d / 1y presets and
  hover tooltips. If the last 7 days are sparse, the window **auto-expands** to
  the most recent data (or to cover all recent reports) and shows a notice;
  picking a preset or zooming overrides this, and *Reset zoom* returns to the
  smart default.
- **Domain selection** that drills every panel down to one domain.
- A **Reports table** listing every aggregate report for the selected domain;
  **click a report** to open a human-readable detail view (reporter, published
  policy, alignment, and a full per-record breakdown with pass/fail badges).
- A **sender-domain table** (sending domain, volume, SPF pass %, DKIM pass %) —
  **click a row** to drill into all records for that From domain.
- A **source-IP table** (sending IP, volume, DMARC pass, SPF pass, SPF
  alignment, DKIM pass, DKIM alignment, event date) — **click a row** to drill
  into all records sent from that IP.
- **Every table column is click-to-sort** (toggles ascending/descending).

The chart is hand-rolled on `<canvas>` — **no JavaScript dependencies / CDNs**.

---

## Message classification

| Class | Meaning |
|-------|---------|
| `compliant` | DMARC passes (SPF **or** DKIM aligned & pass) |
| `forwarded` | Auth passed on the raw check but not aligned (relay/forwarder) |
| `non-compliant` | DMARC fail with an enforced policy (quarantine/reject) |
| `threat` | Fail with no alignment and no enforcement (unknown / abuse) |

---

## Production deployment (systemd)

A typical layout installs the project at `/opt/hyena` and runs as a dedicated
`hyena` user. Adjust the paths/user in the unit files if yours differ.

```sh
sudo useradd --system --home /opt/hyena --shell /usr/sbin/nologin hyena
sudo mkdir -p /opt/hyena && sudo cp -a . /opt/hyena/
sudo cp /opt/hyena/config/hyena.conf.example /opt/hyena/config/hyena.conf
sudo $EDITOR /opt/hyena/config/hyena.conf
sudo chown -R hyena:hyena /opt/hyena
```

### Poller (fetch + parse) — scheduled

`deploy/systemd/hyena-poller.service` is a **oneshot** unit that runs the
fetcher and then the parser; `hyena-poller.timer` runs it on a schedule
(by default 5 min after boot, then every 15 min).

```sh
sudo cp /opt/hyena/deploy/systemd/hyena-poller.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hyena-poller.timer

# verify
systemctl list-timers hyena-poller.timer
journalctl -u hyena-poller.service -f
# run once right now
sudo systemctl start hyena-poller.service
```

> Enable the **`.timer`**, not the `.service`. Tune the interval by editing
> `OnUnitActiveSec` in the timer.

### API behind nginx + fcgiwrap (recommended)

Serve the static UI and proxy `/api` to the script via `fcgiwrap`. Note the
**absolute** `SCRIPT_FILENAME` and the explicit `PATH_INFO`/`SCRIPT_NAME` — these
are what let `fcgiwrap` locate and run the script:

```nginx
server {
    listen 80;
    server_name dmarc.example.com;
    root /opt/hyena/web;          # static Hyena UI
    index index.html;

    location /api/ {
        fastcgi_pass  unix:/run/fcgiwrap.socket;
        include       fastcgi_params;
        # split "/api/<endpoint>" into SCRIPT_NAME=/api and PATH_INFO=/<endpoint>
        fastcgi_split_path_info ^(/api)(/.*)$;
        # MUST be the absolute path to the (executable) script:
        fastcgi_param SCRIPT_FILENAME /opt/hyena/bin/hyena-api.pl;
        fastcgi_param SCRIPT_NAME     /api;
        fastcgi_param PATH_INFO       $fastcgi_path_info;
        fastcgi_param HYENA_CONFIG    /opt/hyena/config/hyena.conf;
    }
}
```

> `fcgiwrap` executes the file named by `SCRIPT_FILENAME`, so that path must be
> **absolute** and the script must be **executable and readable by the fcgiwrap
> user** (often `www-data`). After installing:
>
> ```sh
> sudo chmod 755 /opt/hyena/bin/hyena-api.pl
> sudo chown -R hyena:www-data /opt/hyena          # let www-data read the tree
> sudo chmod 640 /opt/hyena/config/hyena.conf       # readable by group www-data
> # the fcgiwrap user must also read the DB / write it for SQLite:
> sudo chmod 775 /opt/hyena/data /opt/hyena/data/reports
> ```
>
> If you see `fcgiwrap: Cannot get script name ... is the script executable?`,
> it means `SCRIPT_FILENAME` was empty/relative, the file isn't `+x`, or the
> fcgiwrap user can't read it — fix one of those three.

```sh
sudo apt-get install nginx fcgiwrap   # Debian/Ubuntu
sudo systemctl enable --now fcgiwrap
sudo systemctl reload nginx
```

### API as a native FastCGI service (alternative)

If you prefer a long-lived responder instead of per-request CGI, use
`deploy/systemd/hyena-api.service` (needs `FCGI` + `spawn-fcgi`). It listens on
`unix:/run/hyena/hyena-api.sock`; point nginx's `fastcgi_pass` at that socket.

```sh
sudo apt-get install libfcgi-perl spawn-fcgi
sudo cp /opt/hyena/deploy/systemd/hyena-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hyena-api.service
```

---

## Troubleshooting

- **Nothing is fetched** — run `hyena-fetch.pl --debug`; it prints each matched
  subject and stored file. If reports arrive but aren't matched, loosen
  `subject_pattern`. Forwarded reports must be *forwarded as attachment*.
- **"Can't locate DBD/SQLite.pm"** — install the driver for your `driver=`
  setting, and make sure `PERL5LIB` in the systemd units includes where it lives.
- **`fcgiwrap: Cannot get script name ... is the script executable?`** — the
  single most common deployment error. It means one of: `SCRIPT_FILENAME` is
  empty or relative (set it to the **absolute** path), the script is not
  executable (`sudo chmod 755 /opt/hyena/bin/hyena-api.pl`), or the fcgiwrap
  user can't read it (fix ownership/permissions — see the nginx section).
- **API returns 404 for a known path** — routing keys off the *last* path
  segment (`/api/summary` → `summary`), so it works whether mounted at `/api/*`,
  with `fastcgi_split_path_info`, or as plain `PATH_INFO`. If it still 404s,
  check the request actually reaches the script (nginx `location` + `fastcgi_pass`).
  The response logs the parsed endpoint to the error log (`ep=...`).
- **`attempt to write a readonly database` (parser)** — the SQLite file is owned
  by another user (usually `www-data`, which created it when the dashboard was
  first opened), so the poller/`hyena` user can't write it. The API now opens
  the DB **read-only** and never creates it, but an existing wrong-owner file
  must be fixed once:
  ```sh
  sudo chown -R hyena:hyena /opt/hyena/data        # include any -wal/-shm
  sudo chmod -R g+rwX /opt/hyena/data
  sudo find /opt/hyena/data -type d -exec chmod g+s {} +
  sudo usermod -aG hyena www-data                   # web user reads via group
  sudo systemctl restart fcgiwrap nginx
  ```
  Always let the **poller/parser create the database first** (it then owns it);
  the API only reads.
- **`unable to open database file` (SQLite, from the API)** — the web-server
  user (`www-data`) can't read the `.db` or its directory. WAL mode needs read
  access to `*-wal`/`*-shm` next to the file, so add `www-data` to the `hyena`
  group and make the data dir group-readable (commands above), then restart
  nginx/fcgiwrap. See [INSTALL.md §5](INSTALL.md#5-choose--prepare-a-database).
  The API returns a clean JSON `500 database unavailable` (with a hint) instead
  of crashing.
- **Dashboard shows nothing / 0 imported reports** — run `hyena-parse.pl`
  manually; if you see `readonly database` or `unable to open`, it's the DB
  permission issue above. The fetcher stores files on disk regardless, so
  reports can download fine while parsing fails.
- **Fetcher keeps re-downloading the same mails** — fixed: the fetcher now
  tracks seen messages in `storage_dir/.state/<mailbox>.json`. If you upgraded
  from an earlier version you may have duplicate `*_1.xml`, `*_2.gz` etc. on
  disk; they are harmless (the parser dedupes by content hash) but you can tidy
  up with e.g. `find storage_dir -name '*_[0-9]*' -delete`. If duplicates still
  appear, the server may not support IMAP `UIDVALIDITY`/POP3 `UIDL`, or the
  `.state` directory isn't writable by the fetch user.
- **Reports download but Subject matched a `[Preview]`** — that is normal; the
  parser reads the attachment, not the subject, and dedupes by content.
  `delete_after_fetch = 1` keeps the mailbox tidy once you trust the pipeline.
  The parser skips re-imports, which is why you'll see `Skipped N`.
- **Permission denied writing the DB** — ensure the `hyena` user owns
  `data/` and that `ReadWritePaths=/opt/hyena/data` matches your layout.
- **Authorization header missing** — some servers drop it; if you use
  `auth_token`, ensure the web server forwards `HTTP_AUTHORIZATION`.

---

## License

Hyena — Reporting Suite
Copyright (C) 2025 **Marian Marinov** <mm@yuhu.biz>

This program is free software; you can redistribute it and/or modify it under
the terms of the **GNU General Public License, version 2** (GPLv2) as published
by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY. See the
[LICENSE](LICENSE) file for the full text.
