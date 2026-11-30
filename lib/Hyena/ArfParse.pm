package Hyena::ArfParse;
# Hyena DMARC Reporting Suite - ARF / XARF abuse report parser.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Parses two abuse-reporting formats that arrive in the same mailbox:
#
#   * ARF   - RFC 5965 "An Extensible Format for Email Feedback Reports"
#             (multipart/report; report-type=feedback-report, with a
#             message/feedback-report part). DMARC RUF is the auth-failure
#             sub-type; abuse/fraud/virus/not-spam etc. are the general cases.
#   * XARF  - eXtended ARF: an ARF-style e-mail carrying a machine-readable
#             JSON report (report.json / application/x-arf / application/json).
#
# Returns a normalised hashref used by the dashboard's ARF view.
#
use strict;
use warnings;
use Time::Local ();
use JSON::XS ();
use MIME::Base64 ();

our $VERSION = '1.0.0';

my %MON = (jan=>0,feb=>1,mar=>2,apr=>3,may=>4,jun=>5,
           jul=>6,aug=>7,sep=>8,oct=>9,nov=>10,dec=>11);

# Does this raw message look like an ARF or XARF report?
sub is_arf {
    my ($raw) = @_;
    return 0 unless defined $raw;
    # ARF
    return 1 if $raw =~ m{Content-Type:\s*multipart/report[^\n]*report-type\s*=\s*"?feedback-report}i;
    return 1 if $raw =~ m{Content-Type:\s*message/feedback-report}i;
    return 1 if $raw =~ /^Feedback-Type:\s*\S/mi;
    # XARF
    return 1 if $raw =~ /^X-XARF:/mi;
    return 1 if $raw =~ /^X-ARF:\s*(?:yes|pgp)/mi;
    return 1 if $raw =~ m{Content-Type:\s*application/x-arf}i;
    return 1 if $raw =~ /name="?report\.json"?/i;
    return 0;
}

# Parse raw message -> normalised hashref.
sub parse_string {
    my ($raw) = @_;
    my ($head, $body) = _split($raw);
    my %h = _parse_fields($head);
    my %r;

    $r{format}           = 'arf';
    $r{subject}          = _decode_words($h{subject});
    $r{report_date}      = _date_epoch($h{date});
    $r{reporting_domain} = _domain_of($h{from});

    my $ct = $h{'content-type'} || '';
    my @parts;
    if ($ct =~ m{multipart/}i) {
        my $b = _boundary($ct);
        @parts = $b ? _split_parts($body, $b) : ();
    }

    my %fb;        # message/feedback-report fields
    my $json;      # decoded XARF report (hashref)
    _scan(\@parts, \%r, \%fb, \$json);

    # XARF carried as a non-multipart body (Content-Type: application/x-arf|json).
    if (!$json && $ct =~ m{application/(?:x-arf|json)}i) {
        my $data = $body;
        $data = MIME::Base64::decode_base64($data)
            if ($h{'content-transfer-encoding'} // '') =~ /base64/i;
        my $obj = eval { JSON::XS->new->utf8->relaxed->decode($data) };
        $json = $obj if ref $obj eq 'HASH';
    }

    # Fallback: ARF fields sitting directly in the body.
    if (!%fb && !$json && $raw =~ /^Feedback-Type:/mi) {
        %fb = _parse_fields($body);
    }

    _map_arf(\%fb, \%r)  if %fb;
    _map_xarf($json, \%r) if $json;

    $r{reporting_domain} ||= _domain_of($fb{'reporting-mta'});
    $r{reporting_domain} ||= 'unknown';
    $r{feedback_type}      = lc($r{feedback_type} // 'unknown');
    $r{report_date}      ||= $r{arrival_date} || 0;

    # Everything else goes into a details blob for the drill-down modal.
    my %details = %fb;
    $details{xarf} = $json if $json;
    $r{details_json} = eval { JSON::XS->new->canonical->allow_nonref->encode(\%details) } || '{}';

    return \%r;
}

# ---- part walking ----
sub _scan {
    my ($parts, $r, $fb, $jsonref) = @_;
    for my $p (@$parts) {
        my ($ph, $pb) = _split($p);
        my %ph = _parse_fields($ph);
        my $pct = $ph{'content-type'} || '';
        my $cte = lc($ph{'content-transfer-encoding'} || '');

        if ($pct =~ m{message/feedback-report}i) {
            %$fb = (%$fb, _parse_fields($pb));
        }
        elsif ($pct =~ m{(?:message/rfc822|text/rfc822-headers)}i) {
            _parse_original($pb, $r);
        }
        elsif ($pct =~ m{application/(?:x-arf|json)}i
               || ($ph{'content-disposition'} || '') =~ /report\.json/i
               || $pct =~ /name="?report\.json"?/i) {
            my $data = $pb;
            $data = MIME::Base64::decode_base64($data) if $cte eq 'base64';
            my $obj = eval { JSON::XS->new->utf8->relaxed->decode($data) };
            $$jsonref = $obj if ref $obj eq 'HASH';
        }
        elsif ($pct =~ m{multipart/}i) {
            my $nb = _boundary($pct);
            _scan([ _split_parts($pb, $nb) ], $r, $fb, $jsonref) if $nb;
        }
    }
}

sub _map_arf {
    my ($fb, $r) = @_;
    $r->{feedback_type}          = $fb->{'feedback-type'}        if $fb->{'feedback-type'};
    $r->{source_ip}            ||= $fb->{'source-ip'} || $fb->{'source-ipv4'} || $fb->{'source-ipv6'};
    $r->{reported_domain}      ||= $fb->{'reported-domain'};
    $r->{user_agent}           ||= $fb->{'user-agent'};
    $r->{authentication_results} ||= $fb->{'authentication-results'};
    $r->{original_mail_from}   ||= $fb->{'original-mail-from'};
    $r->{original_rcpt_to}     ||= $fb->{'original-rcpt-to'};
    $r->{arrival_date}         ||= _date_epoch($fb->{'arrival-date'} || $fb->{'received-date'});
}

sub _map_xarf {
    my ($j, $r) = @_;
    $r->{format} = 'xarf';
    # XARF schemas vary; look at the top level and a nested "Report" object.
    my $rep = (ref $j->{Report} eq 'HASH') ? $j->{Report}
            : (ref $j->{report} eq 'HASH') ? $j->{report} : $j;
    $r->{feedback_type} = _ci($rep, qw(ReportType Report-Type Category Class Type Reason))
                          // $r->{feedback_type};
    $r->{source_ip}   ||= _ci($rep, qw(SourceIp Source-Ip Source IP Ip ReportedFromIp));
    $r->{reported_domain} ||= _ci($rep, qw(ReportedDomain Domain ReportedFrom));
    $r->{reporting_domain} = _domain_of(_ci($j, qw(ReporterOrg ReporterInfo Reporter ReportingParty)))
                             || $r->{reporting_domain};
    my $d = _ci($rep, qw(Date DateTime Occurred IncidentDate ReportedAt));
    $r->{arrival_date} ||= _date_epoch($d) || _epoch_iso($d);
}

sub _parse_original {
    my ($txt, $r) = @_;
    my ($oh) = _split($txt);
    my %h = _parse_fields($oh);
    $r->{original_from}       ||= $h{from};
    $r->{original_to}         ||= $h{to};
    $r->{original_subject}    ||= _decode_words($h{subject});
    $r->{original_message_id} ||= $h{'message-id'};
}

# ---- helpers ----
sub _ci {
    my ($h, @keys) = @_;
    return undef unless ref $h eq 'HASH';
    my %lc = map { lc($_) => $h->{$_} } keys %$h;
    for my $k (@keys) {
        my $v = $lc{lc $k};
        return $v if defined $v && !ref $v && $v ne '';
    }
    return undef;
}
sub _domain_of {
    my ($s) = @_;
    return undef unless defined $s;
    return $1 if $s =~ /@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/;
    return lc $1 if $s =~ /\b([A-Za-z0-9-]+\.[A-Za-z]{2,})\b/;
    return undef;
}
sub _split {
    my ($raw) = @_;
    return ($raw, '') unless defined $raw;
    return split /\r?\n\r?\n/, $raw, 2 if $raw =~ /\r?\n\r?\n/;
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
        my ($d,$mon,$y,$H,$M,$S,$tz) = ($1,lc $2,$3,$4,$5,$6||0,$7);
        my $mo = $MON{$mon}; return 0 unless defined $mo;
        my $e = eval { Time::Local::timegm($S,$M,$H,$d,$mo,$y-1900) }; return 0 unless $e;
        if (defined $tz && $tz =~ /([+-])(\d{2})(\d{2})/) {
            my $off = ($2*3600+$3*60)*($1 eq '-'?-1:1); $e -= $off;
        }
        return $e;
    }
    return 0;
}
# ISO-8601 (XARF JSON) -> epoch.
sub _epoch_iso {
    my ($s) = @_;
    return 0 unless defined $s;
    if ($s =~ /(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?\s*(Z|[+-]\d{2}:?\d{2})?/) {
        my ($y,$mo,$d,$H,$M,$S,$tz) = ($1,$2,$3,$4,$5,$6||0,$7);
        my $e = eval { Time::Local::timegm($S,$M,$H,$d,$mo-1,$y-1900) }; return 0 unless $e;
        if (defined $tz && $tz =~ /([+-])(\d{2}):?(\d{2})/) {
            my $off = ($2*3600+$3*60)*($1 eq '-'?-1:1); $e -= $off;
        }
        return $e;
    }
    return 0;
}

1;
