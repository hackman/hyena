package Hyena::TlsrptParse;
# Hyena DMARC Reporting Suite - SMTP TLS Reporting (RFC 8460) JSON parser.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# TLS-RPT reports are gzipped JSON documents (media type
# application/tlsrpt+gzip). This parses one into a normalised Perl structure.
#
use strict;
use warnings;
use JSON::XS;
use Time::Local ();

our $VERSION = '1.0.0';

# Parse a JSON string -> hashref:
# {
#   org_name, contact_info, report_id,
#   date_range => { begin => epoch, end => epoch },
#   policies => [ {
#     policy_type, policy_domain, policy_string (arrayref), mx_host (arrayref),
#     success (int), failure (int),
#     failures => [ { result_type, sending_mta_ip, receiving_mx_hostname,
#                     receiving_mx_helo, receiving_ip, failed_session_count,
#                     additional_information, failure_reason_code } ]
#   } ]
# }
sub parse_string {
    my ($text) = @_;
    my $d = eval { JSON::XS->new->utf8->decode($text) };
    die "TLS-RPT JSON parse error: $@\n" if $@;
    die "Not a TLS-RPT document\n" unless ref $d eq 'HASH';

    my %r;
    $r{org_name}     = $d->{'organization-name'};
    $r{contact_info} = $d->{'contact-info'};
    $r{report_id}    = $d->{'report-id'};

    my $dr = $d->{'date-range'} || {};
    $r{date_range} = {
        begin => _rfc3339($dr->{'start-datetime'}),
        end   => _rfc3339($dr->{'end-datetime'}),
    };

    my @pols;
    for my $p (@{ $d->{policies} || [] }) {
        my $pol = $p->{policy}  || {};
        my $sum = $p->{summary} || {};
        push @pols, {
            policy_type   => $pol->{'policy-type'},
            policy_domain => $pol->{'policy-domain'},
            policy_string => _as_array($pol->{'policy-string'}),
            mx_host       => _as_array($pol->{'mx-host'}),
            success       => ($sum->{'total-successful-session-count'} || 0) + 0,
            failure       => ($sum->{'total-failure-session-count'}    || 0) + 0,
            failures      => [ map {
                {
                    result_type            => $_->{'result-type'},
                    sending_mta_ip         => $_->{'sending-mta-ip'},
                    receiving_mx_hostname  => $_->{'receiving-mx-hostname'},
                    receiving_mx_helo      => $_->{'receiving-mx-helo'},
                    receiving_ip           => $_->{'receiving-ip'},
                    failed_session_count   => ($_->{'failed-session-count'} || 0) + 0,
                    additional_information => $_->{'additional-information'},
                    failure_reason_code    => $_->{'failure-reason-code'},
                }
            } @{ $p->{'failure-details'} || [] } ],
        };
    }
    $r{policies} = \@pols;
    return \%r;
}

sub _as_array {
    my ($v) = @_;
    return [] unless defined $v;
    return $v if ref $v eq 'ARRAY';
    return [$v];
}

# RFC 3339 timestamp (e.g. 2016-04-01T00:00:00Z) -> epoch seconds (UTC).
sub _rfc3339 {
    my ($s) = @_;
    return undef unless defined $s;
    if ($s =~ /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})/) {
        return eval { Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1 - 1900) };
    }
    return undef;
}

1;
