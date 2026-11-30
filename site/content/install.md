# Hyena — Installation Guide

**VERSION 1.0.0**

> Website &amp; documentation: **https://hyena.1h.cx**
>
> 🛠 For the DNS records that make receivers send you reports, use the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html)
> ([SPF](https://hyena.1h.cx/dns-tools.html#sec-spf) ·
> [DMARC](https://hyena.1h.cx/dns-tools.html#sec-dmarc) ·
> [TLS-RPT](https://hyena.1h.cx/dns-tools.html#sec-tls) ·
> [MTA-STS](https://hyena.1h.cx/dns-tools.html#sec-mta)) and see
> [DOMAIN_SETUP.md](DOMAIN_SETUP.md).

The quickest way to install Hyena is from the **pre-built distribution packages**
(`.deb` / `.rpm`) attached to the latest GitHub release. Jump to your
distribution: [**Debian / Ubuntu**](#install-on-debian--ubuntu-deb),
[**AlmaLinux / RHEL / Rocky**](#install-on-almalinux--rhel--rocky-rpm) or
[**Fedora**](#install-on-fedora-rpm). The numbered sections further down describe
a **manual / from-source** install for development or unsupported distros. For a
feature overview and reference material, see [README.md](README.md).

> Conventions: commands prefixed with `sudo` need root. The **package** install
> follows the FHS (config in `/etc/hyena`, data in `/var/lib/hyena`); the
> **from-source** examples install to `/opt/hyena`. Both run as a dedicated
> `hyena` user.

---

## Contents

**Install from a distribution package (recommended):**

- [Install on Debian / Ubuntu](#install-on-debian--ubuntu-deb)
- [Install on AlmaLinux / RHEL / Rocky](#install-on-almalinux--rhel--rocky-rpm)
- [Install on Fedora](#install-on-fedora-rpm)
- [After installing a package](#after-installing-a-package)

**Manual / from-source install:**

1. [Requirements](#1-requirements)
2. [Install Perl dependencies](#2-install-perl-dependencies)
3. [Get the code](#3-get-the-code)
4. [Create the configuration](#4-create-the-configuration)
5. [Choose & prepare a database](#5-choose--prepare-a-database)
6. [Configure your mailbox(es)](#6-configure-your-mailboxes)
7. [First run (manual test)](#7-first-run-manual-test)
8. [Install as a service (systemd)](#8-install-as-a-service-systemd)
9. [Serve the API + web UI](#9-serve-the-api--web-ui)
10. [Verify the installation](#10-verify-the-installation)
11. [Upgrading](#11-upgrading)
12. [Uninstalling](#12-uninstalling)

---

Pre-built packages are published on the project's
**[GitHub releases page](https://github.com/hackman/hyena/releases/latest)** for
every version (the latest is
[**1.0.1**](https://github.com/hackman/hyena/releases/tag/1.0.1)). Each release
attaches a Debian/Ubuntu `.deb`, an Enterprise-Linux `.rpm` and a Fedora `.rpm`.
They install everything to the proper FHS locations, create the `hyena` system
user, and ship the systemd units plus nginx/Apache sample configs — no manual
dependency wrangling. Pick your distribution below; set `VER` to the release you
want.

## Install on Debian / Ubuntu (`.deb`)

Download the `.deb` from the latest release and install it with `apt-get`, which
resolves the Perl dependencies automatically:

```sh
VER=1.0.1
curl -LO https://github.com/hackman/hyena/releases/download/$VER/hyena_${VER}-1_all.deb
sudo apt-get install -y ./hyena_${VER}-1_all.deb
```

(or `sudo dpkg -i hyena_${VER}-1_all.deb && sudo apt-get -f install` on older
systems). Then continue with
[**After installing a package**](#after-installing-a-package).

## Install on AlmaLinux / RHEL / Rocky (`.rpm`)

For Enterprise Linux 8/9. First enable **EPEL**, which provides a couple of the
Perl modules (e.g. `perl-JSON-XS`), then install the `el8` package (it is a
noarch pure-Perl build that works on EL8 and EL9) directly from the release URL:

```sh
VER=1.0.1
sudo dnf install -y epel-release
sudo dnf install -y \
  https://github.com/hackman/hyena/releases/download/$VER/hyena-${VER}-1.el8.noarch.rpm
```

`dnf` pulls the remaining `perl(...)` dependencies from the base repos. Then
continue with [**After installing a package**](#after-installing-a-package).

## Install on Fedora (`.rpm`)

Fedora ships every Perl dependency in its own repositories, so you can install
the Fedora RPM straight from the release URL — no EPEL needed:

```sh
VER=1.0.1
sudo dnf install -y \
  https://github.com/hackman/hyena/releases/download/$VER/hyena-${VER}-1.fc45.noarch.rpm
```

(Replace `fc45` with your Fedora version if a matching asset is published for
it.) Then continue with
[**After installing a package**](#after-installing-a-package).

## After installing a package

Whichever package you used, it lays everything out for you:

| What | Where |
|------|-------|
| CLI tools | `/usr/bin/hyena-fetch`, `/usr/bin/hyena-parse` |
| Web endpoints (CGI) | `/usr/libexec/hyena/hyena-api` (and `hyena-bimi`, `hyena-validate*`) |
| Perl modules | the vendor perl path (`Hyena::*`) |
| Dashboard | `/usr/share/hyena/web/` |
| Config | **`/etc/hyena/hyena.conf`** (`0640`, `root:hyena`) |
| Database / reports | **`/var/lib/hyena/`** |
| systemd units | `hyena-poller.timer`, `hyena-fcgiwrap.socket`, `hyena-fcgiwrap.service`, `hyena-api.service` |
| Web-server samples | `/usr/share/hyena/nginx-hyena.conf`, `/usr/share/hyena/apache-hyena.conf` |

Configure it, wire a web server, and enable the services:

```sh
# 1. Add your mailbox + database settings (see sections 4-6 for the fields):
sudo ${EDITOR:-nano} /etc/hyena/hyena.conf

# 2. Web server (nginx shown; Apache sample alongside it). Edit server_name:
sudo cp /usr/share/hyena/nginx-hyena.conf /etc/nginx/conf.d/hyena.conf

# 3. Run the API (via fcgiwrap, as the hyena user) and the scheduled poller:
sudo systemctl enable --now hyena-fcgiwrap.socket hyena-poller.timer
sudo nginx -t && sudo systemctl reload nginx
```

Fetch + parse happen automatically on the timer; to run them once immediately:

```sh
sudo -u hyena hyena-fetch --config /etc/hyena/hyena.conf
sudo -u hyena hyena-parse --config /etc/hyena/hyena.conf
```

**Upgrading** is just installing the newer package from the next release
(`apt-get install ./hyena_<new>-1_all.deb` / `dnf upgrade` the new `.rpm`);
your `/etc/hyena/hyena.conf` and `/var/lib/hyena` are preserved.

> The config field reference (mailbox, database, API) is the same as for the
> from-source install — see sections **4–6** below; just remember the packaged
> config lives at `/etc/hyena/hyena.conf` with absolute `/var/lib/hyena` paths.

---

## 1. Requirements

- **Linux** (any modern distribution) with **Perl 5.10+** (5.30+ recommended).
- Outbound network access to your mail server (IMAPS 993 / POP3S 995).
- A web server (**nginx**, Apache or lighttpd) to serve the UI and the API.
- One of: **SQLite** (simplest), **MySQL/MariaDB**, or **PostgreSQL**.

Check Perl:

```sh
perl -v
```

---

## 2. Install Perl dependencies

Hyena deliberately uses few non-core modules. Install the common set, then the
driver for your chosen database.

### Debian / Ubuntu (distro packages — recommended)

```sh
sudo apt-get update
sudo apt-get install -y \
    libio-socket-ssl-perl \
    libdbi-perl \
    libarchive-zip-perl \
    libxml-parser-perl \
    libjson-xs-perl

# Database driver — pick ONE:
sudo apt-get install -y libdbd-sqlite3-perl      # SQLite (default)
# sudo apt-get install -y libdbd-mysql-perl      # MySQL/MariaDB
# sudo apt-get install -y libdbd-pg-perl         # PostgreSQL

# Web glue (one of these):
sudo apt-get install -y fcgiwrap nginx           # per-request CGI (recommended)
# sudo apt-get install -y libfcgi-perl spawn-fcgi  # native FastCGI (optional)
```

### RHEL / Rocky / Alma / Fedora

```sh
sudo dnf install -y perl-IO-Socket-SSL perl-DBI \
    perl-Archive-Zip perl-XML-Parser perl-JSON-XS
sudo dnf install -y perl-DBD-SQLite              # or perl-DBD-MySQL / perl-DBD-Pg
sudo dnf install -y fcgiwrap nginx
```

### Any system (via cpanminus)

```sh
sudo cpanm IO::Socket::SSL DBI Archive::Zip XML::Parser JSON::XS DBD::SQLite
# plus DBD::mysql or DBD::Pg, and FCGI if using native FastCGI
```

> `JSON::XS` is an external module (fast JSON for TLS-RPT parsing and the
> fetcher's state files). These Perl **core** modules are also required and ship
> with Perl: `MIME::Base64`, `IO::Uncompress::Gunzip`, `Digest::MD5`,
> `Time::Local`, `POSIX`, `Getopt::Long`, `FindBin`, `File::Path`, `File::Find`.

Verify everything loads:

```sh
perl -MIO::Socket::SSL -MDBI -MArchive::Zip -MXML::Parser -MJSON::XS -MDBD::SQLite \
     -e 'print "All modules OK\n"'
```

---

## 3. Get the code

```sh
sudo useradd --system --home-dir /opt/hyena --shell /usr/sbin/nologin hyena

# Copy/clone the project into place
sudo git clone <your-repo-url> /opt/hyena      # or: sudo cp -a ./hyena /opt/hyena

sudo chown -R hyena:hyena /opt/hyena
sudo chmod +x /opt/hyena/bin/*.pl
```

---

## 4. Create the configuration

All three tools share one INI file. Copy the template and edit it:

```sh
sudo -u hyena cp /opt/hyena/config/hyena.conf.example /opt/hyena/config/hyena.conf
sudo -u hyena ${EDITOR:-nano} /opt/hyena/config/hyena.conf
```

The real `config/hyena.conf` holds mailbox and DB passwords and is excluded from
git by `.gitignore`. Keep it readable only by the service user:

```sh
sudo chmod 600 /opt/hyena/config/hyena.conf
sudo chown hyena:hyena /opt/hyena/config/hyena.conf
```

---

## 5. Choose & prepare a database

The schema is created automatically on first run — you only need the empty
database/credentials.

### SQLite (default, zero-setup)

Create the data directory and set `config/hyena.conf`:

```ini
[database]
driver = sqlite
dbname = /opt/hyena/data/hyena.db
```

```sh
sudo mkdir -p /opt/hyena/data/reports
```

**Important — ownership order matters.** Two users touch the database: the
**poller** (runs as `hyena`, **writes**) and the **API** (runs as the web-server
/ fcgiwrap user, usually `www-data`, **reads only**). You must let the *poller*
create the database so it owns the file — if the API creates it first, the file
ends up owned by `www-data` and the poller fails with
`attempt to write a readonly database`. (The API opens the DB read-only and will
not create it; it returns a clean `500` until the poller has run.)

SQLite's WAL mode also keeps `hyena.db-wal`/`hyena.db-shm` *next to* the database,
so the reading user needs access to the **directory**, not just the file. Set it
up with a shared group:

```sh
# 1) create the DB as the poller user first (so 'hyena' owns it)
sudo -u hyena perl /opt/hyena/bin/hyena-parse.pl --config /opt/hyena/config/hyena.conf

# 2) let the web/API user read it via the shared 'hyena' group
sudo usermod -aG hyena www-data

# 3) ownership + group perms on the whole data tree (incl. any -wal/-shm)
sudo chown -R hyena:hyena /opt/hyena/data
sudo chmod -R g+rwX /opt/hyena/data
sudo find /opt/hyena/data -type d -exec chmod g+s {} +   # setgid: new files inherit group
```

> Restart the web server after `usermod -aG` so the new group membership takes
> effect (`sudo systemctl restart nginx fcgiwrap`).
>
> If you keep the DB elsewhere (e.g. `dbname = /var/www/hyena/data/hyena.db`),
> apply the same ownership/permissions to *that* directory. `attempt to write a
> readonly database` (from the parser) means the `.db` is owned by another user;
> `unable to open database file` (from the API) means the web user can't read the
> directory holding the `.db`. Both are fixed by the ownership/group steps above.

### MySQL / MariaDB

```sql
CREATE DATABASE hyena CHARACTER SET utf8mb4;
CREATE USER 'hyena'@'localhost' IDENTIFIED BY 'strong-password';
GRANT ALL PRIVILEGES ON hyena.* TO 'hyena'@'localhost';
FLUSH PRIVILEGES;
```

```ini
[database]
driver   = mysql
dbname   = hyena
host     = localhost
port     = 3306
user     = hyena
password = strong-password
```

### PostgreSQL

```sql
CREATE DATABASE hyena;
CREATE USER hyena WITH PASSWORD 'strong-password';
GRANT ALL PRIVILEGES ON DATABASE hyena TO hyena;
```

```ini
[database]
driver   = pgsql
dbname   = hyena
host     = localhost
port     = 5432
user     = hyena
password = strong-password
```

---

## 6. Configure your mailbox(es)

Add one `[mailbox:<name>]` section per mailbox. You can list several.

```ini
[general]
storage_dir   = /opt/hyena/data/reports
keep_archives = 1

[mailbox:primary]
protocol = imap                 ; imap | pop3
host     = imap.example.com
port     = 993                  ; 993 imaps / 995 pop3s
username = dmarc@example.com
password = mailbox-password
ssl      = 1
folder   = INBOX                ; IMAP folder to scan
subject_pattern = (dmarc|report domain|aggregate report|Report-ID)
delete_after_fetch = 0          ; 1 removes mail from the server after download
```

Tips:

- `subject_pattern` is a case-insensitive Perl regex. Loosen it if your reports
  use unusual subjects, e.g. `(dmarc|report|aggregate|rua|Report-ID)`.
- Start with `delete_after_fetch = 0` until you've confirmed parsing works.
- To ingest **existing** reports you already have, either point a mailbox at the
  folder that holds them, or *forward them as attachments* into this mailbox.

---

## 7. First run (manual test)

Run the pipeline by hand once to confirm the config before enabling the timer:

```sh
cd /opt/hyena

# 1) fetch + extract (verbose protocol logging)
sudo -u hyena perl bin/hyena-fetch.pl --config config/hyena.conf --debug

# 2) parse into the database
sudo -u hyena perl bin/hyena-parse.pl --config config/hyena.conf --verbose

# 3) smoke-test the API as a CGI request
sudo -u hyena env REQUEST_METHOD=GET PATH_INFO=/api/version \
     perl bin/hyena-api.pl --config config/hyena.conf
```

You should see matched subjects and stored report files in step 1, imported
record counts in step 2, and a JSON `{"name":"Hyena","version":"1.0.0"}` in
step 3.

---

## 8. Install as a service (systemd)

The **poller** fetches and parses on a schedule.

```sh
sudo cp /opt/hyena/deploy/systemd/hyena-poller.service /etc/systemd/system/
sudo cp /opt/hyena/deploy/systemd/hyena-poller.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hyena-poller.timer
```

Operate / inspect:

```sh
systemctl list-timers hyena-poller.timer       # next scheduled run
sudo systemctl start hyena-poller.service       # run once now
journalctl -u hyena-poller.service -f           # live logs
```

> Enable the **`.timer`**, not the `.service`. Default cadence: 5 min after boot,
> then every 15 min — change `OnUnitActiveSec` in the timer to adjust.

If your DB driver is installed under a user `~/perl5` directory, uncomment and
extend the `PERL5LIB=` line in the unit file(s).

---

## 9. Serve the API + web UI

Hyena's API is **CGI/FastCGI only** — a real web server serves the static UI and
runs the script.

### Option A — nginx + fcgiwrap (recommended)

```sh
sudo systemctl enable --now fcgiwrap
```

`/etc/nginx/sites-available/hyena` (symlink into `sites-enabled/`):

```nginx
server {
    listen 80;
    server_name dmarc.example.com;
    root /opt/hyena/web;          # static Hyena UI
    index index.html;

    location /api/ {
        fastcgi_pass  unix:/run/fcgiwrap.socket;
        include       fastcgi_params;
        # split "/api/<endpoint>" -> SCRIPT_NAME=/api, PATH_INFO=/<endpoint>
        fastcgi_split_path_info ^(/api)(/.*)$;
        # fcgiwrap runs the file named here: it MUST be an absolute path to the
        # executable script, otherwise fcgiwrap reports "Cannot get script name".
        fastcgi_param SCRIPT_FILENAME /opt/hyena/bin/hyena-api.pl;
        fastcgi_param SCRIPT_NAME     /api;
        fastcgi_param PATH_INFO       $fastcgi_path_info;
        fastcgi_param HYENA_CONFIG    /opt/hyena/config/hyena.conf;
    }
}
```

```sh
sudo ln -s /etc/nginx/sites-available/hyena /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

**Permissions matter.** `fcgiwrap` must be able to *execute* the script and
*read* the project, and (for SQLite) *write* the data directory. The fcgiwrap
worker usually runs as `www-data`:

```sh
sudo chmod 755 /opt/hyena/bin/hyena-api.pl         # executable
sudo chown -R hyena:www-data /opt/hyena            # group-readable by www-data
sudo chmod 640 /opt/hyena/config/hyena.conf         # secrets, group-readable
sudo chmod -R 775 /opt/hyena/data                  # SQLite needs write access
```

> **If you get** `fcgiwrap: Cannot get script name, are DOCUMENT_ROOT and
> SCRIPT_NAME (or SCRIPT_FILENAME) set and is the script executable?` — it is
> always one of these three: `SCRIPT_FILENAME` is empty/relative, the script is
> not `+x`, or the fcgiwrap user cannot read it. The config and `chmod` above
> fix all three.

### Option B — native FastCGI service (optional)

```sh
sudo apt-get install -y libfcgi-perl spawn-fcgi
sudo cp /opt/hyena/deploy/systemd/hyena-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hyena-api.service
```

Then point nginx at the socket instead of fcgiwrap:

```nginx
    location /api/ {
        fastcgi_pass unix:/run/hyena/hyena-api.sock;
        include fastcgi_params;
    }
```

### HTTPS

Front the site with TLS (strongly recommended), e.g.:

```sh
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d dmarc.example.com
```

---

## 10. Verify the installation

```sh
# API reachable through the web server
curl -s http://dmarc.example.com/api/version
curl -s http://dmarc.example.com/api/domains

# UI loads
curl -sI http://dmarc.example.com/ | head -1
```

Open `http://dmarc.example.com/` in a browser — you should see the Hyena
dashboard with your domains in the sidebar and the 7-day compliance graph.

If `auth_token` is set in `[api]`, add `-H "Authorization: Bearer <token>"`.

---

## 11. Upgrading

```sh
cd /opt/hyena
sudo -u hyena git pull            # or copy the new files over
sudo systemctl restart hyena-api.service 2>/dev/null || true
# the next poller run picks up parser/fetcher changes automatically
```

The parser is idempotent (it hashes processed files), so re-running is safe. Use
`hyena-parse.pl --reparse` only if you intentionally want to re-import.

---

## 12. Uninstalling

```sh
sudo systemctl disable --now hyena-poller.timer
sudo systemctl disable --now hyena-api.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/hyena-poller.* /etc/systemd/system/hyena-api.service
sudo systemctl daemon-reload

sudo rm /etc/nginx/sites-enabled/hyena
sudo systemctl reload nginx

sudo rm -rf /opt/hyena
sudo userdel hyena
# drop the database (MySQL/PgSQL) if you created one
```

---

Need the conceptual overview, API details, or classification logic? See
[README.md](README.md).
