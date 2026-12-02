#!/usr/bin/perl -T
# =====================================================================
# Hyena DMARC Reporting Suite - Part 1: Mailbox Fetcher
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Connects to one or more mailboxes (IMAP or POP3 over SSL), finds messages
# whose Subject matches a DMARC report pattern, downloads their attachments,
# extracts archives (.zip/.gz) and stores the resulting report files locally.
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
use File::Path qw(make_path);
use File::Spec;
use Digest::MD5 qw(md5_hex);
use POSIX qw(strftime);
use JSON::XS;

use Hyena::Config;
use Hyena::Mail;
use Hyena::Attachment;
use Hyena::ForensicParse;
use Hyena::ArfParse;

our $VERSION = '1.0.0';

my $config_file = "$FindBin::RealBin/../config/hyena.conf";
my ($help, $debug, $only_mb);
GetOptions(
    'config=s'  => \$config_file,
    'mailbox=s' => \$only_mb,
    'debug'     => \$debug,
    'refetch'   => \my $refetch,
    'help'      => \$help,
) or die "Bad options\n";

# Untaint the operator-supplied config path (used only to open a local file).
($config_file) = ($config_file =~ m{\A([\w./-]+)\z})
    or die "Unsafe --config path\n";

if ($help) {
    print <<"USAGE";
Hyena mailbox fetcher v$VERSION
Usage: $0 [--config FILE] [--mailbox NAME] [--debug] [--refetch]

  --config FILE   Path to hyena.conf (default: ../config/hyena.conf)
  --mailbox NAME  Only process the named [mailbox:NAME] section
  --debug         Verbose protocol logging
  --refetch       Ignore the per-mailbox 'seen' state and download everything
USAGE
    exit 0;
}

die "Config not found: $config_file\n(Did you copy config/hyena.conf.example?)\n"
    unless -f $config_file;

my $cfg = Hyena::Config->new($config_file);
my $storage = $cfg->get('general', 'storage_dir') || './data/reports';
# Launder the operator-configured storage path: taint mode blocks mkdir()/open()
# on tainted paths, and config values are tainted. (Operator-trusted input.)
($storage) = ($storage =~ m{\A(.+)\z}s);
my $keep_archives = $cfg->get('general', 'keep_archives');
$keep_archives = 1 unless defined $keep_archives;
# Global default for deleting mail from the server after a complete fetch.
my $default_delete = $cfg->get('general', 'delete_after_fetch') ? 1 : 0;

make_path($storage) unless -d $storage;

my @mailboxes = $cfg->mailboxes;
die "No [mailbox:*] sections defined in config.\n" unless @mailboxes;

my $total_files = 0;
for my $name (@mailboxes) {
    next if $only_mb && $name ne $only_mb;
    my $mb = $cfg->mailbox($name);
    logmsg("=== Mailbox '$name' ($mb->{protocol}://$mb->{host}) ===");

    my $client = Hyena::Mail->new(
        host     => $mb->{host},
        port     => $mb->{port},
        username => $mb->{username},
        password => $mb->{password},
        protocol => $mb->{protocol},
        ssl      => defined $mb->{ssl} ? $mb->{ssl} : 1,
        folder   => $mb->{folder} || 'INBOX',
        debug    => $debug,
    );

    my $pattern = $mb->{subject_pattern} || '(dmarc|tls|report domain|report-id)';
    my $re = qr/$pattern/i;
    # Per-mailbox setting overrides the [general] default when present.
    my $delete_after = (defined $mb->{delete_after_fetch} && $mb->{delete_after_fetch} ne '')
        ? ($mb->{delete_after_fetch} ? 1 : 0)
        : $default_delete;

    # Per-mailbox 'seen' state so we don't re-download the same messages.
    my $statefile = state_path($storage, $name);
    my $state = $refetch ? { seen => {} } : load_state($statefile);
    $state->{seen} ||= {};

    my @to_delete;
    eval {
        $client->connect;

        # If the IMAP UIDVALIDITY changed, old UIDs are meaningless - reset.
        my $uv = $client->uidvalidity;
        if (defined $uv) {
            if (defined $state->{uidvalidity} && $state->{uidvalidity} ne $uv) {
                logmsg("  UIDVALIDITY changed ($state->{uidvalidity} -> $uv); resetting seen state");
                $state->{seen} = {};
            }
            $state->{uidvalidity} = $uv;
        }

        my $n = $client->fetch_matching($re, sub {
            my ($raw, $meta) = @_;
            logmsg("  [match] #$meta->{id} subject: $meta->{subject}");
            my $saved = process_message($raw, $name, $storage, $keep_archives);
            $total_files += $saved;
            # Remember this message so it is not fetched again next run.
            $state->{seen}{$meta->{key}} = time if defined $meta->{key};
            # Only delete once the report was FULLY fetched: at least one report
            # file (attachment extracted and stored) must have been written.
            if ($delete_after) {
                if ($saved > 0) {
                    push @to_delete, $meta->{id};
                } else {
                    logmsg("  keeping #$meta->{id} on server: no report files were stored");
                }
            }
        }, { skip => $state->{seen} });
        logmsg("  matched $n new message(s)");
        if ($delete_after) {
            for my $id (@to_delete) {
                $client->delete_message($id);
            }
            logmsg("  deleted " . scalar(@to_delete) . " message(s) from server");
        }
        $client->disconnect;
        1;
    } or do {
        warn "  ERROR mailbox '$name': $@";
        eval { $client->disconnect };
    };

    save_state($statefile, $state);
}

logmsg("Done. Stored $total_files report file(s) under $storage");
exit 0;

# ---------------------------------------------------------------------

# Per-mailbox state lives in <storage>/.state/<mailbox>.json and records the
# UIDVALIDITY plus the set of already-fetched message keys.
sub state_path {
    my ($base, $name) = @_;
    my $dir = File::Spec->catdir($base, '.state');
    make_path($dir) unless -d $dir;
    (my $safe = $name) =~ s/[^\w.-]/_/g;
    ($safe) = ($safe =~ m{\A(.+)\z});   # launder for open() under -T
    $safe = 'mailbox' unless defined $safe && $safe ne '';
    return File::Spec->catfile($dir, "$safe.json");
}

sub load_state {
    my ($path) = @_;
    return { seen => {} } unless -f $path;
    open(my $fh, '<', $path) or return { seen => {} };
    local $/;
    my $raw = <$fh>;
    close $fh;
    my $data = eval { JSON::XS->new->decode($raw) };
    return { seen => {} } unless ref $data eq 'HASH';
    $data->{seen} ||= {};
    return $data;
}

sub save_state {
    my ($path, $state) = @_;
    my $tmp = "$path.tmp.$$";
    open(my $fh, '>', $tmp) or do { warn "state save $tmp: $!\n"; return; };
    print $fh JSON::XS->new->canonical->pretty->encode($state);
    close $fh;
    rename($tmp, $path) or warn "state rename: $!\n";
}

sub process_message {
    my ($raw, $mbname, $base, $keep) = @_;
    my $attachments = Hyena::Attachment::extract_attachments($raw);
    my $saved = 0;

    # Sanitise + launder the mailbox name - it becomes a path component.
    $mbname = 'mailbox' unless defined $mbname && $mbname ne '';
    $mbname =~ s/[^\w.\-]/_/g;
    ($mbname) = ($mbname =~ m{\A(.+)\z});

    # organise by date folder for a clean structure
    my $datedir = strftime('%Y-%m-%d', localtime);
    my $dir = File::Spec->catdir($base, $mbname, $datedir);
    make_path($dir) unless -d $dir;

    for my $att (@$attachments) {
        my $fname = $att->{filename};
        my $data  = $att->{data};
        next unless defined $data && length $data;

        # Save the raw archive/attachment first (optional)
        if ($keep && $fname =~ /\.(zip|gz)$/i) {
            my $arc_path = unique_path($dir, $fname);
            write_file($arc_path, $data);
            logmsg("    saved archive: $arc_path");
        }

        # Expand archives into report files
        my $files = Hyena::Attachment::expand_archive($fname, $data);
        for my $f (@$files) {
            next unless defined $f->{data} && length $f->{data};
            # Only store things that look like reports (xml) or keep all
            my $out_name = $f->{filename};
            $out_name =~ s{.*/}{};   # strip any path
            $out_name = 'report.xml' if $out_name eq '';
            my $path = unique_path($dir, $out_name);
            write_file($path, $f->{data});
            logmsg("    stored report: $path");
            $saved++;
        }
    }

    # DMARC forensic/failure (RUF) reports and ARF/XARF abuse reports are the
    # e-mail itself (not an attachment) - store the raw message as .eml for the
    # parser. is_arf() is a superset that also matches DMARC auth-failure RUF.
    if (Hyena::ArfParse::is_arf($raw) || Hyena::ForensicParse::is_forensic($raw)) {
        my $ts = strftime('%H%M%S', localtime);
        my $path = unique_path($dir, "feedback-$ts.eml");
        write_file($path, $raw);
        logmsg("    stored feedback report: $path");
        $saved++;
    }
    return $saved;
}

sub unique_path {
    my ($dir, $name) = @_;
    # Attachment filenames are attacker-controlled: strip any directory
    # components and reduce to a safe charset so we can never escape $dir.
    $name = '' unless defined $name;
    $name =~ s{.*[\\/]}{}s;          # drop any path (incl. backslashes)
    $name =~ s/[^\w.\-]+/_/g;        # keep only word chars, dot, dash
    $name =~ s/^\.+//;               # no leading dots (hidden / traversal)
    $name = 'report' if $name eq '';
    # Launder: the charset is already restricted above, so this is safe. Perl
    # taint only clears via a regexp capture (needed for open() under -T).
    ($name) = ($name =~ m{\A([\w.\-]+)\z});
    $name = 'report' unless defined $name && $name ne '';
    my $path = File::Spec->catfile($dir, $name);
    return $path unless -e $path;
    my ($stem, $ext) = $name =~ /^(.*?)(\.[^.]+)?$/;
    $ext //= '';
    my $i = 1;
    while (-e (my $p = File::Spec->catfile($dir, "${stem}_$i$ext"))) { $i++; }
    return File::Spec->catfile($dir, "${stem}_$i$ext");
}

sub write_file {
    my ($path, $data) = @_;
    open(my $fh, '>', $path) or die "write $path: $!\n";
    binmode $fh;
    print $fh $data;
    close $fh;
}

sub logmsg {
    my ($m) = @_;
    my $ts = strftime('%Y-%m-%d %H:%M:%S', localtime);
    print "[$ts] $m\n";
}
