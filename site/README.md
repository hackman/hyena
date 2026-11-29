# Hyena website (hyena.1h.cx)

Static marketing + documentation site for the Hyena project. **HTML, CSS and
JavaScript only** — no build step and no external/CDN dependencies.

## Layout

```
site/
├── index.html           Landing page (hero, features, screenshots, quick start)
├── overview.html        Renders content/overview.md      (from README.md)
├── install.html         Renders content/install.md       (from INSTALL.md)
├── domain-setup.html    Renders content/domain-setup.md  (from DOMAIN_SETUP.md)
├── css/site.css         Dark theme
├── js/site.js           Nav behaviour
├── js/docs.js           Tiny Markdown renderer + doc loader (+ TOC)
├── content/*.md         Markdown copies rendered by the doc pages
└── img/                 Drop screenshot-1.png … screenshot-3.png here
```

The three doc pages fetch their Markdown from `content/` at runtime and render
it client-side, so they must be served over HTTP (they won't render from a
`file://` path). Any static web server works.

## Deploy

Point your web server's document root at this `site/` directory, e.g. nginx:

```nginx
server {
    listen 80;
    server_name hyena.1h.cx;
    root /var/www/hyena-site;      # a copy of this site/ directory
    index index.html;
}
```

(Front it with TLS via certbot for `https://hyena.1h.cx`.)

### The "Check / verify" button (record validation API)

The DNS tools page has a **Check / verify published records** button that calls
a small taint-mode Perl API (`bin/hyena-validate.pl`) which performs live DNS and
HTTPS checks. Serve it **same-origin** (so the CSRF cookie works) at
`/api/validate` via `fcgiwrap`:

```nginx
server {
    listen 443 ssl;
    server_name hyena.1h.cx;
    root /var/www/hyena-site;
    index index.html;

    location = /api/validate       { try_files @empty @validate; }
    location = /api/validate/token { try_files @empty @validate; }
    location @validate {
        fastcgi_pass  unix:/run/fcgiwrap.socket;
        include       fastcgi_params;
        fastcgi_param SCRIPT_FILENAME /opt/hyena/bin/hyena-validate.pl;
    }
}
```

(Or simply map `location /api/ { … SCRIPT_FILENAME …/bin/hyena-validate.pl; }`.)

Two interchangeable implementations are provided — point `SCRIPT_FILENAME` at
whichever fits your environment:

* **`bin/hyena-validate.pl`** — uses the in-house pure-Perl resolver
  (`lib/Hyena/Resolver.pm` must sit alongside); no `Net::DNS` needed.
* **`bin/hyena-validate-netdns.pl`** — identical, but uses **`Net::DNS`**
  instead of the bundled resolver.

Both need `JSON::XS` + `IO::Socket::SSL`, are **CSRF-protected** (double-submit
cookie), validate all inputs, and run under `perl -T`.

### BIMI check (`/bimi`)

BIMI validation (DNS + logo + VMC crypto) lives in a **separate** script,
`bin/hyena-bimi.pl`, served at `/bimi` (same pattern as `/validate`):

```nginx
location ^~ /bimi {
    fastcgi_pass  unix:/run/fcgiwrap.socket;
    include       fastcgi_params;
    fastcgi_param SCRIPT_FILENAME /opt/hyena/bin/hyena-bimi.pl;
    fastcgi_param PATH_INFO       $uri;
    # choose the VMC crypto backend: auto | crypt | openssl | off
    fastcgi_param HYENA_BIMI_CRYPTO auto;
}
```

The `HYENA_BIMI_CRYPTO` environment variable selects how the VMC signature /
expiration is checked: `crypt` uses `Crypt::OpenSSL::X509`, `openssl` shells out
to the `openssl` command (also attempts a best-effort chain verify), `auto`
tries `crypt` then `openssl`, and `off` skips crypto (fetch-only). Install the
backend you pick (`cpanm Crypt::OpenSSL::X509`, or the `openssl` package).

## Updating the docs

The `content/*.md` files are copies of the project docs with the author's email
address removed. To refresh them after editing the top-level docs:

```sh
for p in "README.md overview.md" "INSTALL.md install.md" "DOMAIN_SETUP.md domain-setup.md"; do
  set -- $p
  sed -e 's/ *<[^>]*@[^>]*>//g' -e 's/[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]*//g' "../$1" > "content/$2"
done
```

> Keep personal email addresses out of `content/*.md` — the pages are public.
