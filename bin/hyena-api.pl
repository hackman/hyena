#!/usr/bin/perl -T
# =====================================================================
# Hyena DMARC Reporting Suite - Part 3: API
# VERSION 1.0.0
# Copyright (C) 2025-2026 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# This API is designed to run as a CGI/FastCGI application behind a 
# real web server via fcgiwrap (or any similar mechanism such as spawn-fcgi, 
# Apache mod_fcgid, lighttpd, etc).
#
# Deployment notes:
#   * Config path is taken from the HYENA_CONFIG environment variable
#     (set it in the web-server/fcgiwrap environment), or --config on CLI.
#   * Set HYENA_FASTCGI=1 (and have FCGI.pm installed) to run as a native
#     FastCGI responder loop instead, e.g. under spawn-fcgi.
#
# Example nginx + fcgiwrap:
#   location /api/ {
#       fastcgi_pass unix:/run/fcgiwrap.socket;
#       include fastcgi_params;
#		fastcgi_split_path_info ^(/api)(/.*)$;
#		fastcgi_param SCRIPT_NAME     /api;
#       fastcgi_param SCRIPT_FILENAME /path/to/bin/hyena-api.pl;
#       fastcgi_param HYENA_CONFIG    /path/to/config/hyena.conf;
#		fastcgi_param PATH_INFO       $fastcgi_path_info;
#   }
#
# Endpoints:
#   GET /api/version
#   GET /api/domains
#   GET /api/summary?domain=&from=&to=      (daily classification counts)
#   GET /api/sender-domains?domain=&from=&to=
#   GET /api/source-ips?domain=&from=&to=
# =====================================================================
use strict;
use warnings;

BEGIN {
    $ENV{PATH} = '/usr/bin:/bin';
    delete @ENV{qw(IFS CDPATH ENV BASH_ENV)};
}
use FindBin ();
use lib do { my ($d) = ($FindBin::RealBin =~ m{\A(.+)\z}s); "$d/../lib" };
use lib do { my ($h) = (($ENV{HOME} // '') =~ m{\A(.+)\z}s); defined $h ? "$h/perl5/lib/perl5" : () };
use Getopt::Long;
use POSIX qw(strftime);
use JSON::XS ();

use Hyena::Config;
use Hyena::DB;

our $VERSION = '1.0.1';

my $config_file = $ENV{HYENA_CONFIG} || "$FindBin::RealBin/../config/hyena.conf";
my ($help, $opt_fastcgi, $opt_debug);
GetOptions(
    'config=s'  => \$config_file,
    'fastcgi'   => \$opt_fastcgi,
    'debug'     => \$opt_debug,
    'help'      => \$help,
) or die "Bad options\n";

# Untaint the operator-supplied config path (used only to open a local file).
($config_file) = ($config_file =~ m{\A([\w./-]+)\z})
    or die "Unsafe config path\n";

if ($help) {
    print <<"USAGE";
Hyena API (CGI/FastCGI) v$VERSION

This is an API only - run it behind a web server via fcgiwrap or similar.

  --config FILE   Path to hyena.conf (or set HYENA_CONFIG env var)
  --fastcgi       Run as a native FastCGI responder loop (needs FCGI.pm;
                  or set HYENA_FASTCGI=1). Default is plain CGI (fcgiwrap).
  --debug         Log each request to STDERR (also HYENA_DEBUG=1 / [api]
                  debug=1). NOTE: some fcgiwrap builds 502 on any CGI stderr,
                  so leave this OFF behind fcgiwrap.

Diagnostics are silent by default so the plain-CGI path emits nothing on
STDERR (required for fcgiwrap compatibility).
USAGE
    exit 0;
}

die "Config not found: $config_file\n" unless -f $config_file;
my $cfg = Hyena::Config->new($config_file);
my $api = $cfg->section('api');
my $auth_token = $api->{auth_token} || '';

# Per-request diagnostics are OFF by default. Many fcgiwrap builds (e.g. 1.1.0)
# treat ANY CGI stderr output as a fatal error and return 502, so we stay
# silent unless explicitly asked (--debug, HYENA_DEBUG=1, or [api] debug=1).
my $DEBUG = ($opt_debug || $ENV{HYENA_DEBUG} || ($api->{debug} // 0)) ? 1 : 0;

my $json = JSON::XS->new->canonical->utf8;
my $db;
my $dbh;

$SIG{PIPE} = 'IGNORE';

sub ensure_db {
    return $dbh if $dbh;
    my $ok = eval {
        # Read-only: the API never creates the DB or its schema - that is the
        # poller/parser's job, which keeps the file owned by the poller user
        # and avoids "attempt to write a readonly database".
        $db  = Hyena::DB->new($cfg->section('database'), readonly => 1);
        $dbh = $db->dbh;
        1;
    };
    unless ($ok) {
        my $err = $@ || 'unknown error';
        $db = undef; $dbh = undef;
        logmsg("database unavailable: $err");
        die "DB_UNAVAILABLE $err";
    }
    return $dbh;
}

my $use_fastcgi = ($opt_fastcgi || $ENV{HYENA_FASTCGI}) ? 1 : 0;
if ($use_fastcgi) {
    require FCGI;
    my $request = FCGI::Request();
    while ($request->Accept() >= 0) {
        eval { handle_request(); 1 } or do {
            warn "request error: $@";
            send_json(500, { error => 'internal error' });
        };
    }
} else {
    eval { handle_request(); 1 } or do {
        warn "request error: $@";
        send_json(500, { error => 'internal error' });
    };
}
exit 0;

sub handle_request {
    my $method = $ENV{REQUEST_METHOD} || 'GET';

    # Determine the request path. Different front-ends (fcgiwrap, mod_cgi,
    # native FastCGI) populate PATH_INFO / SCRIPT_NAME / REQUEST_URI
    # inconsistently, so we do NOT try to subtract SCRIPT_NAME. Instead we take
    # whichever variable carries the full path and route on the LAST segment,
    # which is robust regardless of where the script is mounted.
    my $path = '';
    for my $cand ($ENV{PATH_INFO}, (split /\?/, ($ENV{REQUEST_URI} || ''), 2)[0]) {
        if (defined $cand && $cand ne '' && $cand ne '/') { $path = $cand; last; }
    }

    my %params = parse_query($ENV{QUERY_STRING});

    # Endpoint = final path segment (e.g. /api/sender-domains -> sender-domains).
    my ($ep) = $path =~ m{([^/]+)/*$};
    $ep = defined $ep ? lc $ep : '';
    $ep = '/' . $ep;

    logmsg("$method $path  (ep=$ep)");

    # Optional bearer-token auth.
    if ($auth_token ne '') {
        my $auth = $ENV{HTTP_AUTHORIZATION} || '';
        unless ($auth eq "Bearer $auth_token") {
            return send_json(401, { error => 'unauthorized' });
        }
    }

    # /version is a dependency-free health check - no DB needed.
    if ($ep eq '/version') {
        return send_json(200, { name => 'Hyena', version => $VERSION });
    }

    # All data endpoints need the database. Connect lazily and turn any
    # connection/permission failure into a clean JSON 500.
    unless (eval { ensure_db(); 1 }) {
        return send_json(500, {
            error => 'database unavailable',
            hint  => 'check [database] settings and that the DB file/dir are '
                   . 'readable AND writable by the web-server user (SQLite WAL '
                   . 'needs write access to the directory too)',
        });
    }

    if ($ep eq '/domains') {
        return send_json(200, api_domains());
    }
    if ($ep eq '/summary') {
        return send_json(200, api_summary(\%params));
    }
    if ($ep eq '/sender-domains') {
        return send_json(200, api_sender_domains(\%params));
    }
    if ($ep eq '/source-ips') {
        return send_json(200, api_source_ips(\%params));
    }
    if ($ep eq '/reports') {
        return send_json(200, api_reports(\%params));
    }
    if ($ep eq '/report') {
        return send_json(200, api_report(\%params));
    }
    if ($ep eq '/records') {
        return send_json(200, api_records(\%params));
    }
    if ($ep eq '/extent') {
        return send_json(200, api_extent(\%params));
    }
    if ($ep eq '/tls-domains') {
        return send_json(200, api_tls_domains(\%params));
    }
    if ($ep eq '/tls-summary') {
        return send_json(200, api_tls_summary(\%params));
    }
    if ($ep eq '/tls-reports') {
        return send_json(200, api_tls_reports(\%params));
    }
    if ($ep eq '/tls-report') {
        return send_json(200, api_tls_report(\%params));
    }
    if ($ep eq '/tls-policies') {
        return send_json(200, api_tls_policies(\%params));
    }
    if ($ep eq '/tls-failures') {
        return send_json(200, api_tls_failures(\%params));
    }
    if ($ep eq '/tls-extent') {
        return send_json(200, api_tls_extent(\%params));
    }
    if ($ep eq '/forensic') {
        return send_json(200, api_forensic(\%params));
    }
    if ($ep eq '/forensic-report') {
        return send_json(200, api_forensic_report(\%params));
    }
    if ($ep eq '/arf-summary') {
        return send_json(200, api_arf_summary(\%params));
    }
    if ($ep eq '/arf-reports') {
        return send_json(200, api_arf_reports(\%params));
    }
    if ($ep eq '/arf-report') {
        return send_json(200, api_arf_report(\%params));
    }
    if ($ep eq '/arf-extent') {
        return send_json(200, api_arf_extent(\%params));
    }
    return send_json(404, { error => 'not found', path => $path });
}

sub date_bounds {
    my ($p) = @_;
    my $now = time;
    my $from = $p->{from} ? parse_date($p->{from}) : ($now - 7*86400);
    my $to   = $p->{to}   ? parse_date($p->{to})   : $now;
    # A bare YYYY-MM-DD 'to' should include the WHOLE day, not just 00:00.
    if ($p->{to} && $p->{to} =~ /^\d{4}-\d{2}-\d{2}$/) { $to += 86399; }
    return ($from, $to);
}

# Overall data extent for a domain (ignores the date range) - used by the UI to
# auto-pick a sensible default window when the last 7 days are sparse.
# ----------------------- DMARC forensic (RUF) ------------------------
sub api_forensic {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my @w = ('arrival_date >= ?', 'arrival_date <= ?');
    my @args = ($from, $to);
    if ($p->{domain} && $p->{domain} ne '' && lc($p->{domain}) ne 'all') {
        push @w, 'reported_domain = ?';
        push @args, $p->{domain};
    }
    my $where = 'WHERE ' . join(' AND ', @w);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT id, reported_domain, arrival_date, source_ip, original_from,
               original_subject, spf_result, dkim_result, dmarc_result,
               auth_failure, delivery_result
        FROM forensic_reports
        $where
        ORDER BY arrival_date DESC, id DESC
    }, { Slice => {} }, @args);
    for my $r (@$rows) {
        $r->{date} = $r->{arrival_date}
            ? strftime('%Y-%m-%d %H:%M', localtime($r->{arrival_date})) : '';
    }
    return { rows => $rows || [] };
}

sub api_forensic_report {
    my ($p) = @_;
    my $id = $p->{id};
    return { error => 'missing or invalid id' } unless defined $id && $id =~ /^\d+$/;
    my $r = $dbh->selectrow_hashref('SELECT * FROM forensic_reports WHERE id = ?', undef, $id);
    return { error => 'report not found' } unless $r;
    $r->{date} = $r->{arrival_date}
        ? strftime('%Y-%m-%d %H:%M:%S', localtime($r->{arrival_date})) : '';
    $r->{imported_at_str} = $r->{imported_at}
        ? strftime('%Y-%m-%d %H:%M:%S', localtime($r->{imported_at})) : '';
    return { report => $r };
}

# ----------------------- ARF / XARF feedback -------------------------
sub arf_filter {
    my ($p, $from, $to) = @_;
    my @w = ('report_date >= ?', 'report_date <= ?');
    my @args = ($from, $to);
    if ($p->{feedback_type} && lc($p->{feedback_type}) ne 'all') {
        push @w, 'feedback_type = ?'; push @args, lc $p->{feedback_type};
    }
    if ($p->{vendor} && lc($p->{vendor}) ne 'all') {
        push @w, 'reporting_domain = ?'; push @args, $p->{vendor};
    }
    return ('WHERE ' . join(' AND ', @w), \@args);
}

sub api_arf_extent {
    my $row = $dbh->selectrow_hashref(
        'SELECT MIN(report_date) AS min_date, MAX(report_date) AS max_date, COUNT(*) AS total FROM arf_reports');
    return {
        min_date => $row->{min_date} ? $row->{min_date} + 0 : undef,
        max_date => $row->{max_date} ? $row->{max_date} + 0 : undef,
        total    => ($row->{total} || 0) + 0,
    };
}

sub api_arf_summary {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = arf_filter($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(
        "SELECT report_date, reporting_domain, feedback_type FROM arf_reports $where",
        { Slice => {} }, @$args);
    my (%by_day, %ft, %ven);
    my $total = 0;
    for my $r (@$rows) {
        $total++;
        my $day = strftime('%Y-%m-%d', localtime($r->{report_date} || 0));
        $by_day{$day} ||= { date => $day, reports => 0, _v => {} };
        $by_day{$day}{reports}++;
        $by_day{$day}{_v}{ $r->{reporting_domain} // 'unknown' } = 1;
        $ft{ $r->{feedback_type}    // 'unknown' }++;
        $ven{ $r->{reporting_domain} // 'unknown' }++;
    }
    my @series = map {
        my $d = $by_day{$_};
        { date => $d->{date}, reports => $d->{reports}, vendors => scalar keys %{ $d->{_v} } }
    } sort keys %by_day;
    my @by_ft  = map { { type => $_,   count => $ft{$_}  } } sort { $ft{$b}  <=> $ft{$a}  || $a cmp $b } keys %ft;
    my @by_ven = map { { vendor => $_, count => $ven{$_} } } sort { $ven{$b} <=> $ven{$a} || $a cmp $b } keys %ven;
    return { from => $from, to => $to, total => $total,
             series => \@series, by_feedback_type => \@by_ft, by_vendor => \@by_ven };
}

sub api_arf_reports {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = arf_filter($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT id, format, feedback_type, reporting_domain, report_date, arrival_date,
               subject, original_from, original_to
        FROM arf_reports
        $where
        ORDER BY report_date DESC, id DESC
    }, { Slice => {} }, @$args);
    for my $r (@$rows) {
        $r->{date}    = $r->{report_date}  ? strftime('%Y-%m-%d %H:%M', localtime($r->{report_date}))  : '';
        $r->{arrival} = $r->{arrival_date} ? strftime('%Y-%m-%d %H:%M', localtime($r->{arrival_date})) : '';
    }
    return { rows => $rows || [] };
}

sub api_arf_report {
    my ($p) = @_;
    my $id = $p->{id};
    return { error => 'missing or invalid id' } unless defined $id && $id =~ /^\d+$/;
    my $r = $dbh->selectrow_hashref('SELECT * FROM arf_reports WHERE id = ?', undef, $id);
    return { error => 'report not found' } unless $r;
    $r->{date}    = $r->{report_date}  ? strftime('%Y-%m-%d %H:%M:%S', localtime($r->{report_date}))  : '';
    $r->{arrival} = $r->{arrival_date} ? strftime('%Y-%m-%d %H:%M:%S', localtime($r->{arrival_date})) : '';
    $r->{imported_at_str} = $r->{imported_at} ? strftime('%Y-%m-%d %H:%M:%S', localtime($r->{imported_at})) : '';
    return { report => $r };
}

sub api_extent {
    my ($p) = @_;
    my (@w, @args);
    if ($p->{domain} && $p->{domain} ne '' && lc($p->{domain}) ne 'all') {
        push @w, "domain = ?";
        push @args, $p->{domain};
    }
    my $where = @w ? ('WHERE ' . join(' AND ', @w)) : '';
    my $row = $dbh->selectrow_hashref(qq{
        SELECT MIN(date_begin) AS min_date,
               MAX(date_begin) AS max_date,
               COUNT(*)        AS total
        FROM reports $where
    }, undef, @args);
    return {
        min_date => $row->{min_date} ? $row->{min_date} + 0 : undef,
        max_date => $row->{max_date} ? $row->{max_date} + 0 : undef,
        total    => ($row->{total} || 0) + 0,
    };
}

# ======================= TLS Reporting (TLS-RPT) =====================

sub tls_where_clause {
    my ($p, $from, $to) = @_;
    my @w = ("r.date_begin >= ?", "r.date_begin <= ?");
    my @args = ($from, $to);
    if ($p->{domain} && $p->{domain} ne '' && lc($p->{domain}) ne 'all') {
        push @w, "r.domain = ?";
        push @args, $p->{domain};
    }
    return ("WHERE " . join(' AND ', @w), \@args);
}

sub api_tls_extent {
    my ($p) = @_;
    my (@w, @args);
    if ($p->{domain} && $p->{domain} ne '' && lc($p->{domain}) ne 'all') {
        push @w, "domain = ?"; push @args, $p->{domain};
    }
    my $where = @w ? ('WHERE ' . join(' AND ', @w)) : '';
    my $row = $dbh->selectrow_hashref(qq{
        SELECT MIN(date_begin) AS min_date, MAX(date_begin) AS max_date, COUNT(*) AS total
        FROM tlsrpt_reports $where
    }, undef, @args);
    return {
        min_date => $row->{min_date} ? $row->{min_date} + 0 : undef,
        max_date => $row->{max_date} ? $row->{max_date} + 0 : undef,
        total    => ($row->{total} || 0) + 0,
    };
}

sub api_tls_domains {
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT r.domain AS domain,
               COUNT(DISTINCT r.id) AS reports,
               COALESCE(SUM(p.success_count + p.failure_count),0) AS volume,
               MAX(r.date_end) AS last_seen
        FROM tlsrpt_reports r
        LEFT JOIN tlsrpt_policies p ON p.report_id = r.id
        GROUP BY r.domain
        ORDER BY volume DESC
    }, { Slice => {} });
    return { domains => $rows || [] };
}

sub api_tls_summary {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = tls_where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT r.date_begin AS db,
               COALESCE(SUM(p.success_count),0) AS succ,
               COALESCE(SUM(p.failure_count),0) AS fail
        FROM tlsrpt_policies p
        JOIN tlsrpt_reports r ON r.id = p.report_id
        $where
        GROUP BY r.date_begin
    }, { Slice => {} }, @$args);

    my %by_day;
    for my $row (@$rows) {
        my $day = strftime('%Y-%m-%d', localtime($row->{db} || 0));
        $by_day{$day} ||= { date => $day, successful => 0, failed => 0 };
        $by_day{$day}{successful} += $row->{succ};
        $by_day{$day}{failed}     += $row->{fail};
    }
    my @series = map { $by_day{$_} } sort keys %by_day;
    my %tot = (successful => 0, failed => 0);
    for my $d (@series) { $tot{successful} += $d->{successful}; $tot{failed} += $d->{failed}; }
    return { from => $from, to => $to, series => \@series, totals => \%tot };
}

sub api_tls_reports {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = tls_where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT r.id AS id, r.report_id AS report_id, r.org_name AS org_name,
               r.contact_info AS contact_info, r.domain AS domain,
               r.date_begin AS date_begin, r.date_end AS date_end,
               COUNT(p.id) AS policy_count,
               COALESCE(SUM(p.success_count),0) AS successful,
               COALESCE(SUM(p.failure_count),0) AS failed
        FROM tlsrpt_reports r
        LEFT JOIN tlsrpt_policies p ON p.report_id = r.id
        $where
        GROUP BY r.id
        ORDER BY r.date_begin DESC, r.id DESC
    }, { Slice => {} }, @$args);
    for my $row (@$rows) {
        my $tot = ($row->{successful} || 0) + ($row->{failed} || 0);
        $row->{total} = $tot;
        $row->{success_pct} = $tot ? sprintf('%.1f', 100 * $row->{successful} / $tot) + 0 : 0;
        $row->{date} = $row->{date_begin} ? strftime('%Y-%m-%d', localtime($row->{date_begin})) : '';
    }
    return { rows => $rows || [] };
}

sub api_tls_report {
    my ($p) = @_;
    my $id = $p->{id};
    return { error => 'missing or invalid id' } unless defined $id && $id =~ /^\d+$/;
    my $rep = $dbh->selectrow_hashref("SELECT * FROM tlsrpt_reports WHERE id = ?", undef, $id);
    return { error => 'report not found' } unless $rep;
    for my $k (qw(date_begin date_end imported_at)) {
        $rep->{"${k}_str"} = $rep->{$k} ? strftime('%Y-%m-%d %H:%M:%S', localtime($rep->{$k})) : '';
    }
    my $pols = $dbh->selectall_arrayref(
        "SELECT * FROM tlsrpt_policies WHERE report_id = ? ORDER BY id", { Slice => {} }, $id);
    for my $pol (@$pols) {
        $pol->{failures} = $dbh->selectall_arrayref(
            "SELECT * FROM tlsrpt_failures WHERE policy_id = ? ORDER BY failed_session_count DESC",
            { Slice => {} }, $pol->{id});
    }
    return { report => $rep, policies => $pols || [] };
}

sub api_tls_policies {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = tls_where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT COALESCE(NULLIF(p.policy_domain,''),'unknown') AS policy_domain,
               p.policy_type AS policy_type,
               COALESCE(SUM(p.success_count),0) AS successful,
               COALESCE(SUM(p.failure_count),0) AS failed
        FROM tlsrpt_policies p
        JOIN tlsrpt_reports r ON r.id = p.report_id
        $where
        GROUP BY p.policy_domain, p.policy_type
        ORDER BY successful + failed DESC
    }, { Slice => {} }, @$args);
    for my $row (@$rows) {
        my $tot = ($row->{successful} || 0) + ($row->{failed} || 0);
        $row->{total} = $tot;
        $row->{success_pct} = $tot ? sprintf('%.1f', 100 * $row->{successful} / $tot) + 0 : 0;
    }
    return { rows => $rows || [] };
}

sub api_tls_failures {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = tls_where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT COALESCE(f.result_type,'') AS result_type,
               COALESCE(f.sending_mta_ip,'') AS sending_mta_ip,
               COALESCE(f.receiving_mx_hostname,'') AS receiving_mx_hostname,
               COALESCE(f.receiving_ip,'') AS receiving_ip,
               COALESCE(f.failure_reason_code,'') AS failure_reason_code,
               COALESCE(SUM(f.failed_session_count),0) AS failed_sessions,
               MAX(r.date_begin) AS last_event
        FROM tlsrpt_failures f
        JOIN tlsrpt_policies p ON p.id = f.policy_id
        JOIN tlsrpt_reports r ON r.id = p.report_id
        $where
        GROUP BY f.result_type, f.sending_mta_ip, f.receiving_mx_hostname,
                 f.receiving_ip, f.failure_reason_code
        ORDER BY failed_sessions DESC
    }, { Slice => {} }, @$args);
    for my $row (@$rows) {
        $row->{date} = $row->{last_event} ? strftime('%Y-%m-%d', localtime($row->{last_event})) : '';
    }
    return { rows => $rows || [] };
}

# ======================= DMARC (aggregate) ==========================

sub where_clause {
    my ($p, $from, $to) = @_;
    my @w = ("r.date_begin >= ?", "r.date_begin <= ?");
    my @args = ($from, $to);
    if ($p->{domain} && $p->{domain} ne '' && lc($p->{domain}) ne 'all') {
        push @w, "r.domain = ?";
        push @args, $p->{domain};
    }
    # Optional drill-down filters (used by detail views).
    if (defined $p->{header_from} && $p->{header_from} ne '') {
        push @w, "rec.header_from = ?";
        push @args, $p->{header_from};
    }
    if (defined $p->{source_ip} && $p->{source_ip} ne '') {
        push @w, "rec.source_ip = ?";
        push @args, $p->{source_ip};
    }
    # Optional classification filter (compliant / forwarded / non-compliant / threat).
    if (defined $p->{classification} && $p->{classification} ne ''
        && lc($p->{classification}) ne 'all') {
        push @w, "rec.classification = ?";
        push @args, $p->{classification};
    }
    return ("WHERE " . join(' AND ', @w), \@args);
}

sub api_domains {
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT r.domain AS domain,
               COUNT(DISTINCT r.id) AS reports,
               COALESCE(SUM(rec.count),0) AS volume,
               MAX(r.date_end) AS last_seen
        FROM reports r
        LEFT JOIN records rec ON rec.report_id = r.id
        GROUP BY r.domain
        ORDER BY volume DESC
    }, { Slice => {} });
    return { domains => $rows || [] };
}

sub api_summary {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = where_clause($p, $from, $to);
    # Fetch grouped by report date + classification; aggregate per day in Perl
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT r.date_begin AS db, rec.classification AS cls,
               COALESCE(SUM(rec.count),0) AS vol
        FROM records rec
        JOIN reports r ON r.id = rec.report_id
        $where
        GROUP BY r.date_begin, rec.classification
    }, { Slice => {} }, @$args);

    my %by_day;
    for my $row (@$rows) {
        my $day = strftime('%Y-%m-%d', localtime($row->{db} || 0));
        my $cls = $row->{cls} || 'threat';
        $by_day{$day} ||= { date => $day, compliant => 0, 'non-compliant' => 0,
                            forwarded => 0, threat => 0 };
        $by_day{$day}{$cls} += $row->{vol};
    }
    my @series = map { $by_day{$_} } sort keys %by_day;

    # totals
    my %tot = (compliant => 0, 'non-compliant' => 0, forwarded => 0, threat => 0);
    for my $d (@series) {
        $tot{$_} += $d->{$_} for qw(compliant non-compliant forwarded threat);
    }
    return { from => $from, to => $to, series => \@series, totals => \%tot };
}

sub api_sender_domains {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT
          COALESCE(NULLIF(rec.header_from,''), 'unknown') AS sender_domain,
          COALESCE(SUM(rec.count),0) AS volume,
          COALESCE(SUM(CASE WHEN LOWER(rec.spf_auth)='pass'  THEN rec.count ELSE 0 END),0) AS spf_pass,
          COALESCE(SUM(CASE WHEN LOWER(rec.dkim_auth)='pass' THEN rec.count ELSE 0 END),0) AS dkim_pass
        FROM records rec
        JOIN reports r ON r.id = rec.report_id
        $where
        GROUP BY sender_domain
        ORDER BY volume DESC
    }, { Slice => {} }, @$args);

    for my $row (@$rows) {
        my $v = $row->{volume} || 0;
        $row->{spf_pass_pct}  = $v ? sprintf('%.1f', 100 * $row->{spf_pass}  / $v) + 0 : 0;
        $row->{dkim_pass_pct} = $v ? sprintf('%.1f', 100 * $row->{dkim_pass} / $v) + 0 : 0;
    }
    return { rows => $rows || [] };
}

sub api_source_ips {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT
          COALESCE(rec.source_ip,'') AS source_ip,
          COALESCE(SUM(rec.count),0) AS volume,
          COALESCE(SUM(CASE WHEN LOWER(rec.spf_result)='pass' OR LOWER(rec.dkim_result)='pass' THEN rec.count ELSE 0 END),0) AS dmarc_pass,
          COALESCE(SUM(CASE WHEN LOWER(rec.spf_auth)='pass'   THEN rec.count ELSE 0 END),0) AS spf_pass,
          COALESCE(SUM(CASE WHEN LOWER(rec.spf_result)='pass' THEN rec.count ELSE 0 END),0) AS spf_align,
          COALESCE(SUM(CASE WHEN LOWER(rec.dkim_auth)='pass'  THEN rec.count ELSE 0 END),0) AS dkim_pass,
          COALESCE(SUM(CASE WHEN LOWER(rec.dkim_result)='pass' THEN rec.count ELSE 0 END),0) AS dkim_align,
          MAX(r.date_begin) AS last_event
        FROM records rec
        JOIN reports r ON r.id = rec.report_id
        $where
        GROUP BY rec.source_ip
        ORDER BY volume DESC
    }, { Slice => {} }, @$args);

    for my $row (@$rows) {
        my $v = $row->{volume} || 0;
        $row->{dmarc_pass_pct} = $v ? sprintf('%.1f', 100*$row->{dmarc_pass}/$v)+0 : 0;
        $row->{spf_pass_pct}   = $v ? sprintf('%.1f', 100*$row->{spf_pass}/$v)+0   : 0;
        $row->{spf_align_pct}  = $v ? sprintf('%.1f', 100*$row->{spf_align}/$v)+0  : 0;
        $row->{dkim_pass_pct}  = $v ? sprintf('%.1f', 100*$row->{dkim_pass}/$v)+0  : 0;
        $row->{dkim_align_pct} = $v ? sprintf('%.1f', 100*$row->{dkim_align}/$v)+0 : 0;
        $row->{date} = $row->{last_event}
            ? strftime('%Y-%m-%d', localtime($row->{last_event})) : '';
    }
    return { rows => $rows || [] };
}

# List of aggregate reports for the selected domain / period.
sub api_reports {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT
          r.id            AS id,
          r.report_id     AS report_id,
          r.org_name      AS org_name,
          r.email         AS email,
          r.domain        AS domain,
          r.date_begin    AS date_begin,
          r.date_end      AS date_end,
          r.policy_p      AS policy_p,
          r.policy_adkim  AS policy_adkim,
          r.policy_aspf   AS policy_aspf,
          COUNT(rec.id)   AS record_count,
          COUNT(DISTINCT rec.source_ip) AS senders,
          COALESCE(SUM(rec.count),0) AS volume,
          COALESCE(SUM(CASE WHEN LOWER(rec.spf_result)='pass' OR LOWER(rec.dkim_result)='pass' THEN rec.count ELSE 0 END),0) AS pass_volume,
          COALESCE(SUM(CASE WHEN LOWER(COALESCE(rec.spf_auth,''))   NOT IN ('pass','none','') THEN rec.count ELSE 0 END),0) AS spf_auth_issues,
          COALESCE(SUM(CASE WHEN LOWER(COALESCE(rec.spf_result,'')) NOT IN ('pass','none','') THEN rec.count ELSE 0 END),0) AS spf_align_issues,
          COALESCE(SUM(CASE WHEN LOWER(COALESCE(rec.dkim_auth,''))   NOT IN ('pass','none','') THEN rec.count ELSE 0 END),0) AS dkim_auth_issues,
          COALESCE(SUM(CASE WHEN LOWER(COALESCE(rec.dkim_result,'')) NOT IN ('pass','none','') THEN rec.count ELSE 0 END),0) AS dkim_align_issues
        FROM reports r
        LEFT JOIN records rec ON rec.report_id = r.id
        $where
        GROUP BY r.id
        ORDER BY r.date_begin DESC, r.id DESC
    }, { Slice => {} }, @$args);

    for my $row (@$rows) {
        my $v = $row->{volume} || 0;
        $row->{pass_pct} = $v ? sprintf('%.1f', 100 * $row->{pass_volume} / $v) + 0 : 0;
        $row->{date_begin_str} = $row->{date_begin} ? strftime('%Y-%m-%d %H:%M', localtime($row->{date_begin})) : '';
        $row->{date_end_str}   = $row->{date_end}   ? strftime('%Y-%m-%d %H:%M', localtime($row->{date_end}))   : '';
        $row->{date} = $row->{date_begin} ? strftime('%Y-%m-%d', localtime($row->{date_begin})) : '';
    }
    return { rows => $rows || [] };
}

# A single aggregate report in full, for human-readable display.
sub api_report {
    my ($p) = @_;
    my $id = $p->{id};
    return { error => 'missing or invalid id' } unless defined $id && $id =~ /^\d+$/;

    my $rep = $dbh->selectrow_hashref(
        "SELECT * FROM reports WHERE id = ?", undef, $id);
    return { error => 'report not found' } unless $rep;

    for my $k (qw(date_begin date_end imported_at)) {
        $rep->{"${k}_str"} = $rep->{$k}
            ? strftime('%Y-%m-%d %H:%M:%S', localtime($rep->{$k})) : '';
    }

    my $recs = $dbh->selectall_arrayref(
        "SELECT * FROM records WHERE report_id = ? ORDER BY count DESC, id ASC",
        { Slice => {} }, $id);

    return { report => $rep, records => $recs || [] };
}

# Individual records, filtered (used by sender-domain / source-IP detail views).
sub api_records {
    my ($p) = @_;
    my ($from, $to) = date_bounds($p);
    my ($where, $args) = where_clause($p, $from, $to);
    my $rows = $dbh->selectall_arrayref(qq{
        SELECT
          r.org_name      AS org_name,
          r.report_id     AS report_id,
          r.id            AS report_pk,
          r.domain        AS domain,
          r.date_begin    AS date_begin,
          rec.source_ip   AS source_ip,
          rec.header_from AS header_from,
          rec.count       AS count,
          rec.disposition AS disposition,
          rec.dkim_result AS dkim_result,
          rec.spf_result  AS spf_result,
          rec.dkim_auth   AS dkim_auth,
          rec.spf_auth    AS spf_auth,
          rec.dkim_domain AS dkim_domain,
          rec.spf_domain  AS spf_domain,
          rec.classification AS classification
        FROM records rec
        JOIN reports r ON r.id = rec.report_id
        $where
        ORDER BY rec.count DESC, r.date_begin DESC
    }, { Slice => {} }, @$args);

    for my $row (@$rows) {
        $row->{date} = $row->{date_begin}
            ? strftime('%Y-%m-%d', localtime($row->{date_begin})) : '';
    }
    return { rows => $rows || [] };
}

# --------------------------- helpers ---------------------------------

sub parse_date {
    my ($s) = @_;
    return $s if $s =~ /^\d{9,}$/;        # epoch
    if ($s =~ /^(\d{4})-(\d{2})-(\d{2})/) {
        require Time::Local;
        return Time::Local::timelocal(0,0,0,$3,$2-1,$1-1900);
    }
    return time;
}

sub parse_query {
    my ($q) = @_;
    my %p;
    return %p unless defined $q;
    for my $pair (split /&/, $q) {
        my ($k, $v) = split /=/, $pair, 2;
        next unless defined $k;
        $v = '' unless defined $v;
        $_ = url_decode($_) for ($k, $v);
        $p{$k} = $v;
    }
    return %p;
}

sub url_decode {
    my ($s) = @_;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
    return $s;
}

# Emit a CGI/FastCGI response (headers + JSON body) on STDOUT.
sub send_json {
    my ($code, $data) = @_;
    my $body = $json->encode($data);
    print "Status: $code " . status_text($code) . "\r\n";
    print "Content-Type: application/json; charset=utf-8\r\n";
    print "Access-Control-Allow-Origin: *\r\n";
    print "Content-Length: " . length($body) . "\r\n";
    print "\r\n";
    print $body;
}

sub status_text {
    my ($c) = @_;
    return { 200=>'OK', 400=>'Bad Request', 401=>'Unauthorized',
             404=>'Not Found', 500=>'Internal Server Error' }->{$c} || 'OK';
}

# Diagnostics go to STDERR so they land in the web-server error log and never
# corrupt the CGI response on STDOUT.
sub logmsg {
    return unless $DEBUG;   # silent by default - see $DEBUG note above
    my ($m) = @_;
    my $ts = strftime('%Y-%m-%d %H:%M:%S', localtime);
    print STDERR "[hyena-api $ts] $m\n";
}
