Name:           hyena
Version:        __VERSION__
Release:        1%{?dist}
Summary:        Self-hosted DMARC and TLS-RPT reporting suite

License:        GPLv2
URL:            https://hyena.1h.cx
Source0:        hyena-payload.tgz
BuildArch:      noarch

Requires:       perl, perl-DBI, perl-DBD-SQLite, perl-Archive-Zip
Requires:       perl-XML-Parser, perl-JSON-XS, perl-IO-Socket-SSL
Requires(pre):  shadow-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
Recommends:     fcgiwrap
Suggests:       nginx, perl-DBD-MySQL, perl-DBD-Pg

%description
Hyena fetches DMARC aggregate (RUA), SMTP TLS Reporting (TLS-RPT) and DMARC
forensic/failure (RUF) reports from IMAP/POP3 mailboxes, parses them into a SQL
database (SQLite, MySQL or PostgreSQL) and serves a dark-themed dashboard plus a
JSON API. The report parser and the API run under Perl taint mode.

%prep
%setup -q -c -n hyena-payload

%build

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/opt/hyena/bin
mkdir -p %{buildroot}/opt/hyena/lib/Hyena
mkdir -p %{buildroot}/opt/hyena/web
mkdir -p %{buildroot}/opt/hyena/config
mkdir -p %{buildroot}/opt/hyena/docs
mkdir -p %{buildroot}/opt/hyena/deploy/web
mkdir -p %{buildroot}%{_unitdir}
mkdir -p %{buildroot}%{_tmpfilesdir}
install -m 0755 bin/*.pl                %{buildroot}/opt/hyena/bin/
install -m 0644 lib/Hyena/*.pm          %{buildroot}/opt/hyena/lib/Hyena/
cp -r web/*                             %{buildroot}/opt/hyena/web/
install -m 0644 config/hyena.conf.example %{buildroot}/opt/hyena/config/
install -m 0644 README.md INSTALL.md DOMAIN_SETUP.md ARTICLE.md LICENSE %{buildroot}/opt/hyena/docs/
install -m 0644 deploy/web/*.conf       %{buildroot}/opt/hyena/deploy/web/
install -m 0644 deploy/systemd/*.service deploy/systemd/*.timer deploy/systemd/*.socket %{buildroot}%{_unitdir}/
install -m 0644 deploy/systemd/hyena.tmpfiles %{buildroot}%{_tmpfilesdir}/hyena.conf

%files
%dir /opt/hyena
/opt/hyena/bin
/opt/hyena/lib
/opt/hyena/web
/opt/hyena/docs
/opt/hyena/config/hyena.conf.example
/opt/hyena/deploy
%{_unitdir}/hyena-api.service
%{_unitdir}/hyena-poller.service
%{_unitdir}/hyena-poller.timer
%{_unitdir}/hyena-fcgiwrap.service
%{_unitdir}/hyena-fcgiwrap.socket
%{_tmpfilesdir}/hyena.conf

%pre
getent group hyena >/dev/null || groupadd -r hyena
getent passwd hyena >/dev/null || \
    useradd -r -g hyena -d /opt/hyena -s /sbin/nologin \
            -c "Hyena DMARC reporting" hyena
exit 0

%post
mkdir -p /opt/hyena/data/reports
if [ ! -f /opt/hyena/config/hyena.conf ]; then
    cp /opt/hyena/config/hyena.conf.example /opt/hyena/config/hyena.conf
    # Absolute paths: the CGI runs with CWD=/opt/hyena/bin under fcgiwrap, so
    # relative ./data would not resolve. Pin storage/db to /opt/hyena/data.
    sed -i 's#\./data#/opt/hyena/data#g' /opt/hyena/config/hyena.conf
    chmod 0640 /opt/hyena/config/hyena.conf
fi
chown -R hyena:hyena /opt/hyena/data /opt/hyena/config
chmod 0750 /opt/hyena/data
systemctl daemon-reload >/dev/null 2>&1 || true
systemd-tmpfiles --create %{_tmpfilesdir}/hyena.conf >/dev/null 2>&1 || true

# --- Web server integration (nginx / Apache) + fcgiwrap for the API -------
web_grp=""
if command -v nginx >/dev/null 2>&1 || [ -d /etc/nginx/conf.d ]; then
    web_grp="$(id -gn nginx 2>/dev/null || id -gn www-data 2>/dev/null || echo nginx)"
    [ -e /etc/nginx/conf.d/hyena.conf ] || \
        cp /opt/hyena/deploy/web/nginx-hyena.conf /etc/nginx/conf.d/hyena.conf
    echo "hyena: nginx site at /etc/nginx/conf.d/hyena.conf - set server_name, then: nginx -t && systemctl reload nginx"
fi
if [ -d /etc/httpd/conf.d ]; then
    [ -n "$web_grp" ] || web_grp="$(id -gn apache 2>/dev/null || echo apache)"
    [ -e /etc/httpd/conf.d/hyena.conf ] || \
        cp /opt/hyena/deploy/web/apache-hyena.conf /etc/httpd/conf.d/hyena.conf
    echo "hyena: apache site at /etc/httpd/conf.d/hyena.conf - needs mod_proxy_fcgi; then reload httpd"
fi
if [ -n "$web_grp" ]; then
    mkdir -p /etc/systemd/system/hyena-fcgiwrap.socket.d
    printf '[Socket]\nSocketGroup=%s\n' "$web_grp" \
        > /etc/systemd/system/hyena-fcgiwrap.socket.d/group.conf
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now hyena-fcgiwrap.socket >/dev/null 2>&1 || true
    echo "hyena: hyena-fcgiwrap.socket enabled (SocketGroup=$web_grp); runs the API as user hyena"
else
    echo "hyena: no nginx/Apache detected - see /opt/hyena/deploy/web/ for sample configs"
fi
exit 0

%preun
if [ $1 -eq 0 ]; then
    systemctl --no-reload disable --now hyena-api.service hyena-poller.timer hyena-fcgiwrap.socket hyena-fcgiwrap.service >/dev/null 2>&1 || true
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || true
if [ $1 -eq 0 ]; then
    rm -f /opt/hyena/config/hyena.conf
    rm -rf /etc/systemd/system/hyena-fcgiwrap.socket.d
fi
exit 0

%changelog
* Fri Nov 28 2025 Marian Marinov <mm@yuhu.biz> - __VERSION__-1
- DMARC aggregate (RUA), TLS-RPT and DMARC forensic (RUF, AFRF) report ingestion.
- Parser and API run under Perl taint mode.
