Name:           hyena
Version:        __VERSION__
Release:        1%{?dist}
Summary:        Self-hosted DMARC and TLS-RPT reporting suite

License:        GPL-2.0-only
URL:            https://hyena.1h.cx
Source0:        https://hyena.1h.cx/releases/%{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  systemd
BuildRequires:  perl-generators
%{?systemd_requires}

# Core runtime perl modules (the rest are picked up by the perl dep generator).
Requires:       perl(DBI)
Requires:       perl-DBD-SQLite
Requires:       perl(Archive::Zip)
Requires:       perl(XML::Parser)
Requires:       perl(JSON::XS)
Requires:       perl(IO::Socket::SSL)

Requires(pre):  shadow-utils

Recommends:     fcgiwrap
Recommends:     perl(Net::DNS)
Suggests:       nginx
Suggests:       perl-DBD-MySQL
Suggests:       perl-DBD-Pg

%description
Hyena fetches DMARC aggregate (RUA), SMTP TLS Reporting (TLS-RPT) and DMARC
forensic/failure (RUF) reports from IMAP/POP3 mailboxes, parses them into a SQL
database (SQLite, MySQL or PostgreSQL) and serves a dark-themed dashboard plus a
JSON API.

The fetcher, parser and API all run under Perl taint mode. The dashboard API
runs as the unprivileged "hyena" user, and the provided service units follow
least-privilege confinement.

%prep
%setup -q

%build
# Nothing to build (pure Perl + static assets).

%install
# Admin CLI tools -> /usr/bin (no .pl extension).
install -D -m 0755 bin/hyena-fetch.pl %{buildroot}%{_bindir}/hyena-fetch
install -D -m 0755 bin/hyena-parse.pl %{buildroot}%{_bindir}/hyena-parse

# Web endpoints (CGI/FastCGI) -> /usr/libexec/hyena.
install -D -m 0755 bin/hyena-api.pl            %{buildroot}%{_libexecdir}/%{name}/hyena-api
install -D -m 0755 bin/hyena-bimi.pl           %{buildroot}%{_libexecdir}/%{name}/hyena-bimi
install -D -m 0755 bin/hyena-validate.pl       %{buildroot}%{_libexecdir}/%{name}/hyena-validate
install -D -m 0755 bin/hyena-validate-netdns.pl %{buildroot}%{_libexecdir}/%{name}/hyena-validate-netdns

# Perl modules -> vendor perl path.
for m in lib/Hyena/*.pm; do
    install -D -m 0644 "$m" %{buildroot}%{perl_vendorlib}/Hyena/$(basename "$m")
done

# Static dashboard -> /usr/share/hyena/web.
mkdir -p %{buildroot}%{_datadir}/%{name}/web
cp -r web/css web/js web/index.html %{buildroot}%{_datadir}/%{name}/web/

# Web-server sample configs (FHS paths).
install -D -m 0644 packaging/fedora/nginx-hyena.conf  %{buildroot}%{_datadir}/%{name}/nginx-hyena.conf
install -D -m 0644 packaging/fedora/apache-hyena.conf %{buildroot}%{_datadir}/%{name}/apache-hyena.conf

# Man pages.
install -D -m 0644 packaging/fedora/hyena-fetch.1 %{buildroot}%{_mandir}/man1/hyena-fetch.1
install -D -m 0644 packaging/fedora/hyena-parse.1 %{buildroot}%{_mandir}/man1/hyena-parse.1
install -D -m 0644 packaging/fedora/hyena.conf.5  %{buildroot}%{_mandir}/man5/hyena.conf.5

# Config -> /etc/hyena/hyena.conf, absolute /var/lib paths.
install -d %{buildroot}%{_sysconfdir}/%{name}
sed -e 's#\./data/reports#%{_sharedstatedir}/hyena/reports#g' \
    -e 's#\./data/hyena\.db#%{_sharedstatedir}/hyena/hyena.db#g' \
    config/hyena.conf.example > %{buildroot}%{_sysconfdir}/%{name}/hyena.conf
chmod 0640 %{buildroot}%{_sysconfdir}/%{name}/hyena.conf

# Point the installed scripts at the system config by default.
sed -i 's#"$FindBin::RealBin/../config/hyena.conf"#"%{_sysconfdir}/%{name}/hyena.conf"#' \
    %{buildroot}%{_bindir}/hyena-fetch %{buildroot}%{_bindir}/hyena-parse \
    %{buildroot}%{_libexecdir}/%{name}/hyena-api %{buildroot}%{_libexecdir}/%{name}/hyena-bimi \
    %{buildroot}%{_libexecdir}/%{name}/hyena-validate %{buildroot}%{_libexecdir}/%{name}/hyena-validate-netdns

# systemd units.
install -D -m 0644 packaging/fedora/units/hyena-poller.service   %{buildroot}%{_unitdir}/hyena-poller.service
install -D -m 0644 packaging/fedora/units/hyena-poller.timer     %{buildroot}%{_unitdir}/hyena-poller.timer
install -D -m 0644 packaging/fedora/units/hyena-api.service      %{buildroot}%{_unitdir}/hyena-api.service
install -D -m 0644 packaging/fedora/units/hyena-fcgiwrap.service %{buildroot}%{_unitdir}/hyena-fcgiwrap.service
install -D -m 0644 packaging/fedora/units/hyena-fcgiwrap.socket  %{buildroot}%{_unitdir}/hyena-fcgiwrap.socket

# sysusers + tmpfiles.
install -D -m 0644 packaging/fedora/hyena.sysusers %{buildroot}%{_sysusersdir}/hyena.conf
install -D -m 0644 packaging/fedora/hyena.tmpfiles %{buildroot}%{_tmpfilesdir}/hyena.conf

# State dir owned via tmpfiles; ship it so rpm tracks it.
install -d -m 0750 %{buildroot}%{_sharedstatedir}/hyena/reports

%pre
getent group hyena >/dev/null || groupadd -r hyena
if ! getent passwd hyena >/dev/null; then
    useradd -r -g hyena -d %{_sharedstatedir}/hyena -s /sbin/nologin \
            -c "Hyena DMARC reporting" hyena
fi
exit 0

%post
%systemd_post hyena-poller.timer hyena-fcgiwrap.socket hyena-api.service hyena-fcgiwrap.service
%tmpfiles_create %{_tmpfilesdir}/hyena.conf

%preun
%systemd_preun hyena-poller.timer hyena-fcgiwrap.socket hyena-api.service hyena-fcgiwrap.service

%postun
%systemd_postun_with_restart hyena-fcgiwrap.socket

%files
%license LICENSE
%doc README.md DOMAIN_SETUP.md ARTICLE.md INSTALL.md
%dir %{_sysconfdir}/%{name}
%config(noreplace) %attr(0640,root,hyena) %{_sysconfdir}/%{name}/hyena.conf
%{_bindir}/hyena-fetch
%{_bindir}/hyena-parse
%{_mandir}/man1/hyena-fetch.1*
%{_mandir}/man1/hyena-parse.1*
%{_mandir}/man5/hyena.conf.5*
%dir %{_libexecdir}/%{name}
%{_libexecdir}/%{name}/hyena-api
%{_libexecdir}/%{name}/hyena-bimi
%{_libexecdir}/%{name}/hyena-validate
%{_libexecdir}/%{name}/hyena-validate-netdns
%{perl_vendorlib}/Hyena
%{_datadir}/%{name}
%{_unitdir}/hyena-poller.service
%{_unitdir}/hyena-poller.timer
%{_unitdir}/hyena-api.service
%{_unitdir}/hyena-fcgiwrap.service
%{_unitdir}/hyena-fcgiwrap.socket
%{_sysusersdir}/hyena.conf
%{_tmpfilesdir}/hyena.conf
%attr(0750,hyena,hyena) %dir %{_sharedstatedir}/hyena
%attr(0750,hyena,hyena) %dir %{_sharedstatedir}/hyena/reports
%ghost %attr(0755,hyena,hyena) %dir /run/hyena

%changelog
* Fri Nov 28 2025 Marian Marinov <mm@yuhu.biz> - __VERSION__-1
- Initial RPM package (FHS layout).
- DMARC aggregate (RUA), TLS-RPT and DMARC forensic (RUF/AFRF) report ingestion.
- Fetcher, parser and API run under Perl taint mode; dashboard API served via
  fcgiwrap as the unprivileged hyena user.
