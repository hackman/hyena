#!/bin/sh
# =====================================================================
# Hyena DMARC Reporting Suite - Debian package builder
# VERSION 1.0.1
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Builds a .deb from /tmp/hyena-payload.tgz using only dpkg-deb.
#   Usage: sh build-deb.sh [payload.tgz] [outdir]
# =====================================================================
set -e

PAYLOAD="${1:-/tmp/hyena-payload.tgz}"
OUTDIR="${2:-/tmp}"
REV="1"

WORK="$(mktemp -d)"
SRC="$WORK/src"
mkdir -p "$SRC"
tar xzf "$PAYLOAD" -C "$SRC"
VER="$(cat "$SRC/VERSION")"

ROOT="$WORK/hyena_${VER}-${REV}_all"
mkdir -p "$ROOT/DEBIAN" \
         "$ROOT/opt/hyena/bin" \
         "$ROOT/opt/hyena/lib/Hyena" \
         "$ROOT/opt/hyena/web" \
         "$ROOT/opt/hyena/config" \
         "$ROOT/opt/hyena/docs" \
         "$ROOT/opt/hyena/deploy/web" \
         "$ROOT/lib/systemd/system" \
         "$ROOT/usr/lib/tmpfiles.d" \
         "$ROOT/usr/share/doc/hyena"

cp "$SRC"/bin/*.pl          "$ROOT/opt/hyena/bin/"
cp "$SRC"/lib/Hyena/*.pm    "$ROOT/opt/hyena/lib/Hyena/"
cp -r "$SRC"/web/*          "$ROOT/opt/hyena/web/"
cp "$SRC"/config/hyena.conf.example "$ROOT/opt/hyena/config/"
cp "$SRC"/README.md "$SRC"/INSTALL.md "$SRC"/DOMAIN_SETUP.md "$SRC"/ARTICLE.md "$SRC"/LICENSE "$ROOT/opt/hyena/docs/"
cp "$SRC"/deploy/web/*.conf "$ROOT/opt/hyena/deploy/web/"
cp "$SRC"/deploy/systemd/*.service "$SRC"/deploy/systemd/*.timer "$SRC"/deploy/systemd/*.socket "$ROOT/lib/systemd/system/"
cp "$SRC"/deploy/systemd/hyena.tmpfiles "$ROOT/usr/lib/tmpfiles.d/hyena.conf"
cp "$SRC"/LICENSE "$ROOT/usr/share/doc/hyena/copyright"
chmod 0755 "$ROOT"/opt/hyena/bin/*.pl

# ---- control ----
INSTSIZE=$(du -k -s "$ROOT" | cut -f1)
cat > "$ROOT/DEBIAN/control" <<EOF
Package: hyena
Version: ${VER}-${REV}
Section: mail
Priority: optional
Architecture: all
Installed-Size: ${INSTSIZE}
Maintainer: Marian Marinov <mm@yuhu.biz>
Depends: perl, libdbi-perl, libdbd-sqlite3-perl, libarchive-zip-perl, libxml-parser-perl, libjson-xs-perl, libio-socket-ssl-perl, adduser
Recommends: libnet-dns-perl, fcgiwrap
Suggests: libdbd-mysql-perl, libdbd-pg-perl, nginx, apache2, spawn-fcgi
Homepage: https://hyena.1h.cx
Description: Self-hosted DMARC and TLS-RPT reporting suite
 Hyena fetches DMARC aggregate (RUA), SMTP TLS Reporting (TLS-RPT) and DMARC
 forensic/failure (RUF) reports from IMAP/POP3 mailboxes, parses them into a
 SQL database (SQLite/MySQL/PostgreSQL) and serves a dark-themed dashboard plus
 a JSON API. The parser and API run under Perl taint mode.
EOF

cat > "$ROOT/DEBIAN/conffiles" <<EOF
EOF

cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
case "$1" in
  configure)
    if ! getent group hyena >/dev/null; then addgroup --system hyena; fi
    if ! getent passwd hyena >/dev/null; then
      adduser --system --home /opt/hyena --no-create-home --ingroup hyena \
              --disabled-password --shell /usr/sbin/nologin hyena
    fi
    mkdir -p /opt/hyena/data/reports
    if [ ! -f /opt/hyena/config/hyena.conf ]; then
      cp /opt/hyena/config/hyena.conf.example /opt/hyena/config/hyena.conf
      # Absolute paths: under fcgiwrap the CGI CWD is /opt/hyena/bin, so a
      # relative ./data would not resolve. Pin to /opt/hyena/data.
      sed -i 's#\./data#/opt/hyena/data#g' /opt/hyena/config/hyena.conf
      chmod 0640 /opt/hyena/config/hyena.conf
    fi
    chown -R hyena:hyena /opt/hyena/data /opt/hyena/config
    chmod 0750 /opt/hyena/data
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload || true
      systemd-tmpfiles --create /usr/lib/tmpfiles.d/hyena.conf >/dev/null 2>&1 || true
    fi
    # --- Web server integration (nginx / Apache) + fcgiwrap for the API ---
    web_grp=""
    if command -v nginx >/dev/null 2>&1 || [ -d /etc/nginx/conf.d ]; then
      web_grp="$(id -gn www-data 2>/dev/null || id -gn nginx 2>/dev/null || echo www-data)"
      [ -e /etc/nginx/conf.d/hyena.conf ] || \
        cp /opt/hyena/deploy/web/nginx-hyena.conf /etc/nginx/conf.d/hyena.conf
      echo "hyena: nginx site at /etc/nginx/conf.d/hyena.conf - set server_name, then: nginx -t && systemctl reload nginx"
    fi
    if [ -d /etc/apache2/conf-available ]; then
      [ -n "$web_grp" ] || web_grp="$(id -gn www-data 2>/dev/null || echo www-data)"
      [ -e /etc/apache2/conf-available/hyena.conf ] || \
        cp /opt/hyena/deploy/web/apache-hyena.conf /etc/apache2/conf-available/hyena.conf
      echo "hyena: apache site at /etc/apache2/conf-available/hyena.conf - run: a2enconf hyena; a2enmod proxy proxy_fcgi rewrite; reload apache2"
    fi
    if [ -n "$web_grp" ] && [ -d /run/systemd/system ]; then
      mkdir -p /etc/systemd/system/hyena-fcgiwrap.socket.d
      printf '[Socket]\nSocketGroup=%s\n' "$web_grp" \
        > /etc/systemd/system/hyena-fcgiwrap.socket.d/group.conf
      systemctl daemon-reload || true
      systemctl enable --now hyena-fcgiwrap.socket >/dev/null 2>&1 || true
      echo "hyena: hyena-fcgiwrap.socket enabled (SocketGroup=$web_grp); runs the API as user hyena"
    fi
    ;;
esac
exit 0
EOF

cat > "$ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
  if [ -d /run/systemd/system ]; then
    systemctl stop hyena-api.service hyena-poller.timer hyena-fcgiwrap.socket hyena-fcgiwrap.service 2>/dev/null || true
  fi
fi
exit 0
EOF

cat > "$ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
if [ "$1" = purge ]; then
  rm -f /opt/hyena/config/hyena.conf
  rm -rf /etc/systemd/system/hyena-fcgiwrap.socket.d
fi
exit 0
EOF

chmod 0755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

dpkg-deb --build --root-owner-group "$ROOT" >/dev/null
DEB="$OUTDIR/hyena_${VER}-${REV}_all.deb"
mv "$ROOT.deb" "$DEB"
echo "Built: $DEB"
dpkg-deb --info "$DEB" | sed -n '1,20p'
echo "--- contents (top) ---"
dpkg-deb --contents "$DEB" | awk '{print $6}' | sed -n '1,20p'
rm -rf "$WORK"
