package Hyena::ForensicParse;
# Hyena DMARC Reporting Suite - DMARC forensic/failure (RUF) report parser.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Parses an AFRF (RFC 6591) message - a multipart/report; report-type=
# feedback-report e-mail - into a normalised structure. These are the reports
# published via the DMARC ruf= tag.
#
use strict;
use warnings;
use Time::Local ();

our $VERSION = '1.0.0';

my %MON = (jan=>0,feb=>1,mar=>2,apr=>3,may=>4,jun=>5,
           jul=>6,aug=>7,sep=>8,oct=>9,nov=>10,dec=>11);

# Does this raw message look like a DMARC forensic/failure report?
sub is_forensic {
    my ($raw) = @_;
    return 0 unless defined $raw;
    return 1 if $raw =~ /Content-Type:\s*multipart\/report[^\n]*report-type\s*=\s*"?feedback-report/i;
    return 1 if $raw =~ /Content-Type:\s*message\/feedback-report/i;
    return 1 if $raw =~ /^Feedback-Type:\s*auth-failure/mi;
    return 0;
}

# Parse raw message -> hashref of forensic fields.
sub parse_string {
    my ($raw) = @_;
    my ($head, $body) = _split($raw);
    my $ct = _header($head, 'content-type') || '';
    my %r;

    my @parts;
    if ($ct =~ m{multipart/}i) {
        my $b = _boundary($ct);
        @parts = $b ? _split_parts($body, $b) : ();
    }
    _scan_parts(\@parts, \%r);

    # Fallback: some senders put the ARF fields straight in the body.
    if (!$r{reported_domain} && $raw =~ /^Feedback-Type:/mi) {
        _parse_feedback($body, \%r);
    }
    return \%r;
}

sub _scan_parts {
    my ($parts, $r) = @_;
    for my $p (@$parts) {
        my ($ph, $pb) = _split($p);
        my $pct = _header($ph, 'content-type') || '';
        if ($pct =~ m{message/feedback-report}i) {
            _parse_feedback($pb, $r);
        } elsif ($pct =~ m{(?:message/rfc822|text/rfc822-headers)}i) {
            _parse_original($pb, $r);
        } elsif ($pct =~ m{multipart/}i) {
            my $nb = _boundary($pct);
            _scan_parts([ _split_parts($pb, $nb) ], $r) if $nb;
        }
    }
}

sub _parse_feedback {
    my ($txt, $r) = @_;
    my %f = _parse_fields($txt);
    $r->{feedback_type}          = $f{'feedback-type'};
    $r->{user_agent}             = $f{'user-agent'};
    $r->{version}                = $f{'version'};
    $r->{source_ip}              = $f{'source-ip'} || $f{'source-ipv4'} || $f{'source-ipv6'};
    $r->{reported_domain}        = $f{'reported-domain'};
    $r->{original_mail_from}     = $f{'original-mail-from'};
    $r->{original_rcpt_to}       = $f{'original-rcpt-to'};
    $r->{authentication_results} = $f{'authentication-results'};
    $r->{delivery_result}        = $f{'delivery-result'};
    $r->{auth_failure}           = $f{'auth-failure'};
    $r->{reported_uri}           = $f{'reported-uri'};
    $r->{arrival_date}           = _date_epoch($f{'arrival-date'}) if $f{'arrival-date'};

    my $ar = lc($f{'authentication-results'} || '');
    ($r->{dmarc_result}) = $ar =~ /dmarc=(\w+)/;
    ($r->{dkim_result})  = $ar =~ /dkim=(\w+)/;
    ($r->{spf_result})   = $ar =~ /spf=(\w+)/;
}

sub _parse_original {
    my ($txt, $r) = @_;
    my ($oh) = _split($txt);
    my %h = _parse_fields($oh);
    $r->{original_from}       = $h{'from'};
    $r->{original_to}         = $h{'to'};
    $r->{original_subject}    = _decode_words($h{'subject'});
    $r->{original_message_id} = $h{'message-id'};
    $r->{arrival_date} ||= _date_epoch($h{'date'}) if $h{'date'};
    $r->{reported_domain} ||= ($h{'from'} =~ /@([A-Za-z0-9.-]+)/ ? $1 : undef);
}

# ---- MIME / header helpers ----
sub _split {
    my ($raw) = @_;
    return ($raw, '') unless defined $raw;
    if ($raw =~ /\r?\n\r?\n/) { return split /\r?\n\r?\n/, $raw, 2; }
    return ($raw, '');
}
sub _parse_fields {
    my ($head) = @_;
    my %h; my $cur;
    for my $l (split /\r?\n/, ($head // '')) {
        if ($l =~ /^\s+(.*)$/ && defined $cur) { $h{$cur} .= ' ' . $1; }
        elsif ($l =~ /^([A-Za-z0-9-]+):\s*(.*)$/) { $cur = lc $1; $h{$cur} = $2; }
        else { $cur = undef; }
    }
    return %h;
}
sub _header {
    my ($head, $name) = @_;
    my %h = _parse_fields($head);
    return $h{lc $name};
}
sub _boundary {
    my ($ct) = @_;
    return undef unless defined $ct;
    return $1 if $ct =~ /boundary\s*=\s*"([^"]+)"/i;
    return $1 if $ct =~ /boundary\s*=\s*([^;\s]+)/i;
    return undef;
}
sub _split_parts {
    my ($body, $boundary) = @_;
    return () unless defined $body && defined $boundary;
    my @p = split /--\Q$boundary\E(?:--)?\r?\n?/, $body;
    return grep { defined && /\S/ } @p;
}

sub _decode_words {
    my ($s) = @_;
    return $s unless defined $s;
    require MIME::Base64;
    $s =~ s{=\?([^?]+)\?([BbQq])\?([^?]*)\?=}{
        my ($enc, $d) = (uc $2, $3);
        if ($enc eq 'B') { MIME::Base64::decode_base64($d); }
        else { $d =~ s/_/ /g; $d =~ s/=([0-9A-Fa-f]{2})/chr(hex($1))/ge; $d; }
    }ge;
    return $s;
}

sub _date_epoch {
    my ($s) = @_;
    return 0 unless defined $s;
    if ($s =~ /(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2})(?::(\d{2}))?\s*([+-]\d{4})?/) {
        my ($d, $mon, $y, $H, $M, $S, $tz) = ($1, lc $2, $3, $4, $5, $6 || 0, $7);
        my $mo = $MON{$mon};
        return 0 unless defined $mo;
        my $e = eval { Time::Local::timegm($S, $M, $H, $d, $mo, $y - 1900) };
        return 0 unless $e;
        if (defined $tz && $tz =~ /([+-])(\d{2})(\d{2})/) {
            my $off = ($2 * 3600 + $3 * 60) * ($1 eq '-' ? -1 : 1);
            $e -= $off;
        }
        return $e;
    }
    return 0;
}

1;
