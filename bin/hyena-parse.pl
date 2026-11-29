#!/usr/bin/perl -T
# =====================================================================
# Hyena DMARC Reporting Suite - Part 2: Report Parser
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Scans the storage directory for DMARC aggregate XML reports, parses them
# and stores the normalised data into the configured database
# (SQLite / MySQL / PgSQL). Already-imported files are skipped via a hash.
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
use File::Find;
use Digest::MD5 qw(md5_hex);
use POSIX qw(strftime);

use Hyena::Config;
use Hyena::DB;
use Hyena::DmarcParse;
use Hyena::TlsrptParse;
use Hyena::ForensicParse;
use Hyena::ArfParse;
use Hyena::Attachment;

our $VERSION = '1.0.0';

my $config_file = "$FindBin::RealBin/../config/hyena.conf";
my ($help, $reparse, $verbose);
GetOptions(
    'config=s' => \$config_file,
    'reparse'  => \$reparse,
    'verbose'  => \$verbose,
    'help'     => \$help,
) or die "Bad options\n";

# Untaint the operator-supplied config path (used only to open a local file).
($config_file) = ($config_file =~ m{\A([\w./-]+)\z})
    or die "Unsafe --config path\n";

if ($help) {
    print <<"USAGE";
Hyena report parser v$VERSION
Usage: $0 [--config FILE] [--reparse] [--verbose]

  --config FILE   Path to hyena.conf
  --reparse       Ignore the processed-files cache and parse everything
  --verbose       Print per-file details
USAGE
    exit 0;
}

die "Config not found: $config_file\n" unless -f $config_file;

my $cfg = Hyena::Config->new($config_file);
my $storage = $cfg->get('general', 'storage_dir') || './data/reports';

my $db = Hyena::DB->new($cfg->section('database'));
$db->init_schema;
my $dbh = $db->dbh;

# collect candidate files (.xml, .json, .gz, .zip)
my @files;
if (-d $storage) {
    # no_chdir: File::Find's chdir is a taint sink, and we only need the paths.
    find({ no_chdir => 1, wanted => sub {
        return unless -f $_;
        push @files, $File::Find::name if /\.(xml|json|gz|zip|eml)$/i;
    } }, $storage);
} else {
    die "Storage dir not found: $storage\n";
}

logmsg("Found " . scalar(@files) . " candidate file(s) in $storage");

my ($imported_reports, $imported_records, $imported_tls, $imported_forensic, $imported_arf, $skipped) = (0, 0, 0, 0, 0, 0);

for my $file (sort @files) {
    my @cands = load_candidates($file);
    for my $c (@cands) {
        my ($label, $type, $payload) = @$c;
        my $hash = md5_hex($payload);
        unless ($reparse) {
            my ($seen) = $dbh->selectrow_array(
                "SELECT 1 FROM processed_files WHERE file_hash = ?", undef, $hash);
            if ($seen) { $skipped++; next; }
        }

        if ($type eq 'eml') {
            my $did = 0;
            # DMARC forensic (RUF) - only the auth-failure sub-type belongs in
            # the DMARC view; other ARF feedback types go to the ARF view below.
            if (Hyena::ForensicParse::is_forensic($payload)) {
                my $r = eval { Hyena::ForensicParse::parse_string($payload) };
                if ($r && lc($r->{feedback_type} // '') eq 'auth-failure') {
                    my $fid = store_forensic($dbh, $db, $r, $label);
                    if (defined $fid) { $imported_forensic++; $did = 1;
                        logmsg("  imported forensic $label: id=$fid ($r->{reported_domain})") if $verbose; }
                } elsif ($@) { warn "  forensic parse failed ($label): $@"; }
            }
            # ARF / XARF abuse feedback (all feedback types), for the ARF view.
            if (Hyena::ArfParse::is_arf($payload)) {
                my $a = eval { Hyena::ArfParse::parse_string($payload) };
                if ($a) {
                    my $aid = store_arf($dbh, $db, $a, $label);
                    if (defined $aid) { $imported_arf++; $did = 1;
                        logmsg("  imported ARF $label: id=$aid ($a->{feedback_type}/$a->{reporting_domain})") if $verbose; }
                } elsif ($@) { warn "  ARF parse failed ($label): $@"; }
            }
            record_processed($dbh, $hash, $label) if $did;
        } elsif ($type eq 'tls') {
            my $report = eval { Hyena::TlsrptParse::parse_string($payload) };
            if ($@ || !$report) { warn "  TLS parse failed ($label): $@" if $@; next; }
            my ($rid, $pols) = store_tls_report($dbh, $db, $report, $label);
            if (defined $rid) {
                $imported_tls++;
                record_processed($dbh, $hash, $label);
                logmsg("  imported TLS $label: report_id=$rid, $pols policy(ies)") if $verbose;
            }
        } else {
            my $report = eval { Hyena::DmarcParse::parse_string($payload) };
            if ($@ || !$report) { warn "  parse failed ($label): $@" if $@; next; }
            my ($rid, $recs) = store_report($dbh, $db, $report, $label);
            if (defined $rid) {
                $imported_reports++;
                $imported_records += $recs;
                record_processed($dbh, $hash, $label);
                logmsg("  imported $label: report_id=$rid, $recs record(s)") if $verbose;
            }
        }
    }
}

logmsg("Done. Imported $imported_reports DMARC report(s)/$imported_records record(s), "
     . "$imported_tls TLS report(s), $imported_forensic forensic report(s), "
     . "$imported_arf ARF report(s). Skipped $skipped.");
exit 0;

# ---------------------------------------------------------------------

# Returns a list of [ label, type ('dmarc'|'tls'), payload ] tuples for a file.
sub load_candidates {
    my ($file) = @_;
    open(my $fh, '<', $file) or do { warn "open $file: $!\n"; return (); };
    binmode $fh;
    local $/;
    my $data = <$fh>;
    close $fh;

    my @out;
    if ($file =~ /\.xml$/i) {
        my $t = classify_report($data);
        push @out, [ $file, $t || 'dmarc', $data ] if !$t || $t eq 'dmarc';
    } elsif ($file =~ /\.json$/i) {
        my $t = classify_report($data);
        push @out, [ $file, 'tls', $data ] if $t && $t eq 'tls';
    } elsif ($file =~ /\.eml$/i) {
        push @out, [ $file, 'eml', $data ]
            if Hyena::ArfParse::is_arf($data) || Hyena::ForensicParse::is_forensic($data);
    } else {
        # .gz or .zip -> expand, then classify each extracted file by content
        my $expanded = Hyena::Attachment::expand_archive($file, $data);
        for my $f (@$expanded) {
            my $t = classify_report($f->{data});
            next unless $t;
            push @out, [ "$file:$f->{filename}", $t, $f->{data} ];
        }
    }
    return @out;
}

# Decide whether a payload is a DMARC aggregate (XML) or TLS-RPT (JSON) report.
sub classify_report {
    my ($data) = @_;
    return undef unless defined $data;
    return 'dmarc' if $data =~ /<feedback\b/i;
    if ($data =~ /^\s*[\{\[]/) {
        return 'tls' if $data =~ /"policies"\s*:/ || $data =~ /"report-id"\s*:/
                     || $data =~ /"policy-type"\s*:/;
    }
    return undef;
}

sub store_report {
    my ($dbh, $db, $r, $source) = @_;
    my $m = $r->{report_metadata} || {};
    my $p = $r->{policy_published} || {};
    my $domain = $p->{domain} || 'unknown';
    my $report_id = $m->{report_id} || md5_hex($source);
    my $org = $m->{org_name} || 'unknown';

    # Skip if this report already stored (same report_id/org/domain)
    my ($exist) = $dbh->selectrow_array(
        "SELECT id FROM reports WHERE report_id=? AND org_name=? AND domain=?",
        undef, $report_id, $org, $domain);
    if ($exist && !$reparse) {
        return (undef, 0);
    }

    my $now = time;
    $dbh->begin_work;
    my $rid;
    eval {
        $dbh->do(qq{
            INSERT INTO reports
              (report_id, org_name, email, extra_contact, domain,
               date_begin, date_end, policy_adkim, policy_aspf, policy_p,
               policy_sp, policy_pct, source_file, imported_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        }, undef,
            $report_id, $org, $m->{email}, $m->{extra_contact_info}, $domain,
            ($m->{date_range}{begin} || 0) + 0, ($m->{date_range}{end} || 0) + 0,
            $p->{adkim}, $p->{aspf}, $p->{p}, $p->{sp},
            defined $p->{pct} ? $p->{pct} + 0 : undef,
            $source, $now);

        $rid = last_insert_id($dbh, $db, 'reports');

        for my $rec (@{ $r->{records} || [] }) {
            my $pe  = $rec->{policy_evaluated} || {};
            my $ids = $rec->{identifiers} || {};
            my $ar  = $rec->{auth_results} || {};
            my $dkim = ($ar->{dkim} && @{$ar->{dkim}}) ? $ar->{dkim}[0] : {};
            my $spf  = ($ar->{spf}  && @{$ar->{spf}})  ? $ar->{spf}[0]  : {};

            my $class = classify($pe, $dkim, $spf, $ids);

            $dbh->do(qq{
                INSERT INTO records
                  (report_id, source_ip, count, disposition, dkim_result,
                   spf_result, header_from, envelope_from, envelope_to,
                   dkim_domain, dkim_selector, dkim_auth, spf_domain,
                   spf_auth, classification)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            }, undef,
                $rid, $rec->{source_ip}, ($rec->{count} || 0) + 0,
                $pe->{disposition}, $pe->{dkim}, $pe->{spf},
                $ids->{header_from}, $ids->{envelope_from}, $ids->{envelope_to},
                $dkim->{domain}, $dkim->{selector}, $dkim->{result},
                $spf->{domain}, $spf->{result}, $class);
        }
        $dbh->commit;
        1;
    } or do {
        my $err = $@;
        eval { $dbh->rollback };
        warn "  store failed ($source): $err";
        return (undef, 0);
    };
    return ($rid, scalar @{ $r->{records} || [] });
}

# Store a parsed TLS-RPT report (and its policies + failures).
sub store_tls_report {
    my ($dbh, $db, $r, $source) = @_;
    my $report_id = $r->{report_id} || md5_hex($source);
    my $org       = $r->{org_name} || 'unknown';
    my $domain    = (@{ $r->{policies} || [] } && $r->{policies}[0]{policy_domain})
        ? $r->{policies}[0]{policy_domain} : 'unknown';

    my ($exist) = $dbh->selectrow_array(
        "SELECT id FROM tlsrpt_reports WHERE report_id=? AND org_name=? AND domain=?",
        undef, $report_id, $org, $domain);
    return (undef, 0) if $exist && !$reparse;

    my $now = time;
    $dbh->begin_work;
    my $rid;
    eval {
        $dbh->do(qq{
            INSERT INTO tlsrpt_reports
              (report_id, org_name, contact_info, domain, date_begin, date_end,
               source_file, imported_at)
            VALUES (?,?,?,?,?,?,?,?)
        }, undef,
            $report_id, $org, $r->{contact_info}, $domain,
            ($r->{date_range}{begin} || 0) + 0, ($r->{date_range}{end} || 0) + 0,
            $source, $now);

        $rid = last_insert_id($dbh, $db, 'tlsrpt_reports');

        for my $pol (@{ $r->{policies} || [] }) {
            $dbh->do(qq{
                INSERT INTO tlsrpt_policies
                  (report_id, policy_type, policy_domain, policy_string, mx_host,
                   success_count, failure_count)
                VALUES (?,?,?,?,?,?,?)
            }, undef,
                $rid, $pol->{policy_type}, $pol->{policy_domain},
                join('; ', @{ $pol->{policy_string} || [] }),
                join('; ', @{ $pol->{mx_host} || [] }),
                ($pol->{success} || 0) + 0, ($pol->{failure} || 0) + 0);

            my $pid = last_insert_id($dbh, $db, 'tlsrpt_policies');

            for my $f (@{ $pol->{failures} || [] }) {
                $dbh->do(qq{
                    INSERT INTO tlsrpt_failures
                      (policy_id, result_type, sending_mta_ip, receiving_mx_hostname,
                       receiving_mx_helo, receiving_ip, failed_session_count,
                       additional_info, failure_reason_code)
                    VALUES (?,?,?,?,?,?,?,?,?)
                }, undef,
                    $pid, $f->{result_type}, $f->{sending_mta_ip},
                    $f->{receiving_mx_hostname}, $f->{receiving_mx_helo},
                    $f->{receiving_ip}, ($f->{failed_session_count} || 0) + 0,
                    $f->{additional_information}, $f->{failure_reason_code});
            }
        }
        $dbh->commit;
        1;
    } or do {
        my $err = $@;
        eval { $dbh->rollback };
        warn "  TLS store failed ($source): $err";
        return (undef, 0);
    };
    return ($rid, scalar @{ $r->{policies} || [] });
}

# Store a parsed DMARC forensic/failure (RUF) report.
sub store_forensic {
    my ($dbh, $db, $r, $source) = @_;
    my $domain = $r->{reported_domain} || 'unknown';
    my $now = time;
    my $fid;
    eval {
        $dbh->do(qq{
            INSERT INTO forensic_reports
              (reported_domain, arrival_date, source_ip, original_mail_from,
               original_rcpt_to, original_from, original_to, original_subject,
               original_message_id, auth_results, dkim_result, spf_result,
               dmarc_result, auth_failure, delivery_result, reported_uri,
               source_file, imported_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        }, undef,
            $domain, ($r->{arrival_date} || 0) + 0, $r->{source_ip},
            $r->{original_mail_from}, $r->{original_rcpt_to}, $r->{original_from},
            $r->{original_to}, $r->{original_subject}, $r->{original_message_id},
            $r->{authentication_results}, $r->{dkim_result}, $r->{spf_result},
            $r->{dmarc_result}, $r->{auth_failure}, $r->{delivery_result},
            $r->{reported_uri}, $source, $now);
        $fid = last_insert_id($dbh, $db, 'forensic_reports');
        1;
    } or do {
        warn "  forensic store failed ($source): $@";
        return undef;
    };
    return $fid;
}

# Store a parsed ARF / XARF abuse feedback report.
sub store_arf {
    my ($dbh, $db, $a, $source) = @_;
    my $now = time;
    my $aid;
    eval {
        $dbh->do(qq{
            INSERT INTO arf_reports
              (format, feedback_type, reporting_domain, report_date, arrival_date,
               subject, source_ip, reported_domain, user_agent,
               authentication_results, original_from, original_to,
               original_subject, original_message_id, original_mail_from,
               original_rcpt_to, details_json, source_file, imported_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        }, undef,
            $a->{format}, $a->{feedback_type}, $a->{reporting_domain},
            ($a->{report_date} || 0) + 0, ($a->{arrival_date} || 0) + 0,
            $a->{subject}, $a->{source_ip}, $a->{reported_domain}, $a->{user_agent},
            $a->{authentication_results}, $a->{original_from}, $a->{original_to},
            $a->{original_subject}, $a->{original_message_id}, $a->{original_mail_from},
            $a->{original_rcpt_to}, $a->{details_json}, $source, $now);
        $aid = last_insert_id($dbh, $db, 'arf_reports');
        1;
    } or do {
        warn "  ARF store failed ($source): $@";
        return undef;
    };
    return $aid;
}

# Classification used by the dashboard:
#   compliant     - DMARC passes (dkim OR spf aligned & pass)
#   forwarded     - auth failed but looks like legit forwarding
#   non-compliant - DMARC fail with policy action
#   threat        - fail with no alignment at all (unknown/threat)
sub classify {
    my ($pe, $dkim, $spf, $ids) = @_;
    my $pe_dkim = lc($pe->{dkim} || '');
    my $pe_spf  = lc($pe->{spf}  || '');
    my $disp    = lc($pe->{disposition} || 'none');

    my $dmarc_pass = ($pe_dkim eq 'pass' || $pe_spf eq 'pass') ? 1 : 0;
    return 'compliant' if $dmarc_pass;

    # Not DMARC-aligned. Distinguish forwarding vs threat.
    my $spf_raw  = lc($spf->{result}  || '');
    my $dkim_raw = lc($dkim->{result} || '');
    # DKIM passed on signature but not aligned => classic forwarding
    if ($dkim_raw eq 'pass') {
        return 'forwarded';
    }
    # SPF passed for a different domain (relay) => likely forwarded
    if ($spf_raw eq 'pass') {
        return 'forwarded';
    }
    # Everything failed, disposition enforced => non-compliant/threat
    if ($disp eq 'reject' || $disp eq 'quarantine') {
        return 'non-compliant';
    }
    return 'threat';
}

sub last_insert_id {
    my ($dbh, $db, $table) = @_;
    my $d = $db->driver;
    if ($d eq 'pgsql') {
        my ($id) = $dbh->selectrow_array("SELECT currval(pg_get_serial_sequence(?, 'id'))", undef, $table);
        return $id;
    }
    return $dbh->last_insert_id(undef, undef, $table, undef);
}

sub record_processed {
    my ($dbh, $hash, $name) = @_;
    eval {
        $dbh->do("INSERT INTO processed_files (file_hash, file_name, processed_at) VALUES (?,?,?)",
            undef, $hash, $name, time);
    };
}

sub logmsg {
    my ($m) = @_;
    my $ts = strftime('%Y-%m-%d %H:%M:%S', localtime);
    print "[$ts] $m\n";
}
