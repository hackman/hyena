package Hyena::DB;
# Hyena DMARC Reporting Suite - database abstraction layer.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Supports SQLite (default), MySQL and PostgreSQL through DBI.
# Only the chosen DBD driver needs to be installed.
#
use strict;
use warnings;
use DBI;

our $VERSION = '1.0.0';

sub new {
    my ($class, $cfg, %opts) = @_;    # $cfg is the [database] section hashref
    # opts: readonly => 1  (API/readers: don't create or modify the schema)
    my $self = bless { cfg => $cfg, readonly => $opts{readonly} ? 1 : 0 }, $class;
    $self->_connect;
    return $self;
}

sub _connect {
    my ($self) = @_;
    my $cfg = $self->{cfg};
    my $driver = lc($cfg->{driver} || 'sqlite');
    my ($dsn, $user, $pass);

    if ($driver eq 'sqlite') {
        my $dbfile = $cfg->{dbname} || './data/hyena.db';
        # Readers must never create the database file. If it is missing, fail
        # loudly so it is created (and owned) by the poller/parser instead - a
        # web-server-owned DB leads to "attempt to write a readonly database".
        if ($self->{readonly} && !-e $dbfile) {
            die "SQLite database '$dbfile' does not exist yet - run "
              . "hyena-parse.pl (as the poller user) to create it first.\n";
        }
        $dsn = "dbi:SQLite:dbname=$dbfile";
        ($user, $pass) = (undef, undef);
    } elsif ($driver eq 'mysql') {
        my $host = $cfg->{host} || 'localhost';
        my $port = $cfg->{port} || 3306;
        my $db   = $cfg->{dbname} || 'hyena';
        $dsn = "dbi:mysql:database=$db;host=$host;port=$port";
        ($user, $pass) = ($cfg->{user}, $cfg->{password});
    } elsif ($driver eq 'pgsql' || $driver eq 'postgresql' || $driver eq 'pg') {
        my $host = $cfg->{host} || 'localhost';
        my $port = $cfg->{port} || 5432;
        my $db   = $cfg->{dbname} || 'hyena';
        $dsn = "dbi:Pg:dbname=$db;host=$host;port=$port";
        ($user, $pass) = ($cfg->{user}, $cfg->{password});
        $driver = 'pgsql';
    } else {
        die "Unsupported database driver: $driver\n";
    }

    $self->{driver} = $driver;
    my $dbh = DBI->connect($dsn, $user, $pass, {
        RaiseError => 1,
        PrintError => 0,
        AutoCommit => 1,
    }) or die "DB connect failed: $DBI::errstr\n";

    if ($driver eq 'sqlite') {
        # Wait up to 5s on a locked DB instead of erroring immediately - lets
        # the API read while the poller is mid-write.
        $dbh->do("PRAGMA busy_timeout = 5000");
        unless ($self->{readonly}) {
            # Only writers touch schema/journal settings (both require write
            # access); readers skip these so they don't need to modify the DB.
            $dbh->do("PRAGMA foreign_keys = ON");
            $dbh->do("PRAGMA journal_mode = WAL");
        }
    }
    $self->{dbh} = $dbh;
    return $dbh;
}

sub dbh { $_[0]->{dbh} }
sub driver { $_[0]->{driver} }

# Auto-increment primary key clause per driver
sub _pk {
    my ($self) = @_;
    my $d = $self->{driver};
    return 'INTEGER PRIMARY KEY AUTOINCREMENT' if $d eq 'sqlite';
    return 'BIGINT AUTO_INCREMENT PRIMARY KEY'  if $d eq 'mysql';
    return 'BIGSERIAL PRIMARY KEY'              if $d eq 'pgsql';
}

sub init_schema {
    my ($self) = @_;
    my $dbh = $self->{dbh};
    my $pk  = $self->_pk;

    # Reports (one per aggregate report / XML file)
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS reports (
            id            $pk,
            report_id     VARCHAR(255) NOT NULL,
            org_name      VARCHAR(255),
            email         VARCHAR(255),
            extra_contact VARCHAR(255),
            domain        VARCHAR(255) NOT NULL,
            date_begin    BIGINT,
            date_end      BIGINT,
            policy_adkim  VARCHAR(16),
            policy_aspf   VARCHAR(16),
            policy_p      VARCHAR(16),
            policy_sp     VARCHAR(16),
            policy_pct    INTEGER,
            source_file   VARCHAR(512),
            imported_at   BIGINT
        )
    });
    # Uniqueness: a report_id from an org for a domain is unique
    eval { $dbh->do("CREATE UNIQUE INDEX idx_report_unique ON reports(report_id, org_name, domain)"); };
    eval { $dbh->do("CREATE INDEX idx_report_domain ON reports(domain)"); };
    eval { $dbh->do("CREATE INDEX idx_report_dates ON reports(date_begin, date_end)"); };

    # Records (one per <record> row inside a report)
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS records (
            id              $pk,
            report_id       BIGINT NOT NULL,
            source_ip       VARCHAR(64),
            count           INTEGER,
            disposition     VARCHAR(32),
            dkim_result     VARCHAR(16),
            spf_result      VARCHAR(16),
            header_from     VARCHAR(255),
            envelope_from   VARCHAR(255),
            envelope_to     VARCHAR(255),
            dkim_domain     VARCHAR(255),
            dkim_selector   VARCHAR(255),
            dkim_auth       VARCHAR(16),
            spf_domain      VARCHAR(255),
            spf_auth        VARCHAR(16),
            classification  VARCHAR(32)
        )
    });
    eval { $dbh->do("CREATE INDEX idx_rec_report ON records(report_id)"); };
    eval { $dbh->do("CREATE INDEX idx_rec_ip ON records(source_ip)"); };

    # Processed files tracking (dedupe)
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS processed_files (
            id          $pk,
            file_hash   VARCHAR(64) NOT NULL,
            file_name   VARCHAR(512),
            processed_at BIGINT
        )
    });
    eval { $dbh->do("CREATE UNIQUE INDEX idx_pf_hash ON processed_files(file_hash)"); };

    # ------------------------------------------------------------------
    # SMTP TLS Reporting (RFC 8460) - gzipped JSON reports.
    # ------------------------------------------------------------------
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS tlsrpt_reports (
            id            $pk,
            report_id     VARCHAR(255) NOT NULL,
            org_name      VARCHAR(255),
            contact_info  VARCHAR(255),
            domain        VARCHAR(255) NOT NULL,
            date_begin    BIGINT,
            date_end      BIGINT,
            source_file   VARCHAR(512),
            imported_at   BIGINT
        )
    });
    eval { $dbh->do("CREATE UNIQUE INDEX idx_tls_report_unique ON tlsrpt_reports(report_id, org_name, domain)"); };
    eval { $dbh->do("CREATE INDEX idx_tls_report_domain ON tlsrpt_reports(domain)"); };
    eval { $dbh->do("CREATE INDEX idx_tls_report_dates ON tlsrpt_reports(date_begin, date_end)"); };

    # One row per policy evaluated inside a TLS report.
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS tlsrpt_policies (
            id            $pk,
            report_id     BIGINT NOT NULL,
            policy_type   VARCHAR(32),
            policy_domain VARCHAR(255),
            policy_string TEXT,
            mx_host       TEXT,
            success_count INTEGER,
            failure_count INTEGER
        )
    });
    eval { $dbh->do("CREATE INDEX idx_tls_pol_report ON tlsrpt_policies(report_id)"); };

    # Failure detail rows for a policy.
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS tlsrpt_failures (
            id                   $pk,
            policy_id            BIGINT NOT NULL,
            result_type          VARCHAR(64),
            sending_mta_ip       VARCHAR(64),
            receiving_mx_hostname VARCHAR(255),
            receiving_mx_helo    VARCHAR(255),
            receiving_ip         VARCHAR(64),
            failed_session_count INTEGER,
            additional_info      TEXT,
            failure_reason_code  VARCHAR(128)
        )
    });
    eval { $dbh->do("CREATE INDEX idx_tls_fail_policy ON tlsrpt_failures(policy_id)"); };

    # ------------------------------------------------------------------
    # DMARC forensic / failure reports (RUF, AFRF - RFC 6591).
    # ------------------------------------------------------------------
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS forensic_reports (
            id                  $pk,
            reported_domain     VARCHAR(255) NOT NULL,
            arrival_date        BIGINT,
            source_ip           VARCHAR(64),
            original_mail_from  VARCHAR(255),
            original_rcpt_to    VARCHAR(255),
            original_from       VARCHAR(255),
            original_to         VARCHAR(255),
            original_subject    VARCHAR(512),
            original_message_id VARCHAR(255),
            auth_results        TEXT,
            dkim_result         VARCHAR(16),
            spf_result          VARCHAR(16),
            dmarc_result        VARCHAR(16),
            auth_failure        VARCHAR(32),
            delivery_result     VARCHAR(32),
            reported_uri        VARCHAR(255),
            source_file         VARCHAR(512),
            imported_at         BIGINT
        )
    });
    eval { $dbh->do("CREATE INDEX idx_forensic_domain ON forensic_reports(reported_domain)"); };
    eval { $dbh->do("CREATE INDEX idx_forensic_date ON forensic_reports(arrival_date)"); };

    # ------------------------------------------------------------------
    # ARF / XARF abuse feedback reports (RFC 5965 / eXtended ARF).
    # ------------------------------------------------------------------
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS arf_reports (
            id                  $pk,
            format              VARCHAR(8),
            feedback_type       VARCHAR(48),
            reporting_domain    VARCHAR(255),
            report_date         BIGINT,
            arrival_date        BIGINT,
            subject             VARCHAR(512),
            source_ip           VARCHAR(64),
            reported_domain     VARCHAR(255),
            user_agent          VARCHAR(255),
            authentication_results TEXT,
            original_from       VARCHAR(255),
            original_to         VARCHAR(255),
            original_subject    VARCHAR(512),
            original_message_id VARCHAR(255),
            original_mail_from  VARCHAR(255),
            original_rcpt_to    VARCHAR(255),
            details_json        TEXT,
            source_file         VARCHAR(512),
            imported_at         BIGINT
        )
    });
    eval { $dbh->do("CREATE INDEX idx_arf_type ON arf_reports(feedback_type)"); };
    eval { $dbh->do("CREATE INDEX idx_arf_vendor ON arf_reports(reporting_domain)"); };
    eval { $dbh->do("CREATE INDEX idx_arf_date ON arf_reports(report_date)"); };

    return 1;
}

1;
