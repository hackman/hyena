package Hyena::DmarcParse;
# Hyena DMARC Reporting Suite - DMARC aggregate (RUA) XML parser.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Uses XML::Parser (libexpat) which is widely available. Parses an aggregate
# report into a normalised Perl structure.
#
use strict;
use warnings;
use XML::Parser;

our $VERSION = '1.0.0';

# Parse XML string -> hashref:
# {
#   report_metadata => { org_name, email, extra_contact_info, report_id,
#                        date_range => { begin, end } },
#   policy_published => { domain, adkim, aspf, p, sp, pct },
#   records => [ { source_ip, count, policy_evaluated => {disposition,dkim,spf},
#                  identifiers => {header_from, envelope_from, envelope_to},
#                  auth_results => { dkim => [{domain,result,selector}],
#                                    spf  => [{domain,result}] } } ]
# }
sub parse_string {
    my ($xml) = @_;
    my $parser = XML::Parser->new(Style => 'Tree');
    my $tree = eval { $parser->parse($xml) };
    if ($@) {
        die "XML parse error: $@\n";
    }
    return _tree_to_report($tree);
}

# XML::Parser Tree format: [ tag => [ {attrs}, tag => [...], 0 => "text", ... ] ]
# Helper: find first child element by name within a content arrayref
sub _children {
    my ($content) = @_;   # arrayref: {attrs}, then tag/content pairs
    my @kids;
    return \@kids unless ref $content eq 'ARRAY';
    for (my $i = 1; $i < @$content; $i += 2) {
        my $tag = $content->[$i];
        my $val = $content->[$i+1];
        next if $tag eq '0';   # text node handled separately
        push @kids, [ $tag, $val ];
    }
    return \@kids;
}

sub _text {
    my ($content) = @_;
    return '' unless ref $content eq 'ARRAY';
    my $txt = '';
    for (my $i = 1; $i < @$content; $i += 2) {
        $txt .= $content->[$i+1] if $content->[$i] eq '0';
    }
    $txt =~ s/^\s+//; $txt =~ s/\s+$//;
    return $txt;
}

# Get child element content by name (first match)
sub _child {
    my ($content, $name) = @_;
    for my $k (@{ _children($content) }) {
        return $k->[1] if $k->[0] eq $name;
    }
    return undef;
}

sub _child_text {
    my ($content, $name) = @_;
    my $c = _child($content, $name);
    return defined $c ? _text($c) : undef;
}

sub _tree_to_report {
    my ($tree) = @_;
    # $tree = [ 'feedback', [ {attrs}, ... ] ]
    my ($root_tag, $root_content) = @$tree;
    die "Not a DMARC feedback document (root=$root_tag)\n"
        unless $root_tag eq 'feedback';

    my %report;

    my $meta = _child($root_content, 'report_metadata');
    if ($meta) {
        my $dr = _child($meta, 'date_range');
        $report{report_metadata} = {
            org_name           => _child_text($meta, 'org_name'),
            email              => _child_text($meta, 'email'),
            extra_contact_info => _child_text($meta, 'extra_contact_info'),
            report_id          => _child_text($meta, 'report_id'),
            date_range => {
                begin => $dr ? _child_text($dr, 'begin') : undef,
                end   => $dr ? _child_text($dr, 'end')   : undef,
            },
        };
    }

    my $pol = _child($root_content, 'policy_published');
    if ($pol) {
        $report{policy_published} = {
            domain => _child_text($pol, 'domain'),
            adkim  => _child_text($pol, 'adkim'),
            aspf   => _child_text($pol, 'aspf'),
            p      => _child_text($pol, 'p'),
            sp     => _child_text($pol, 'sp'),
            pct    => _child_text($pol, 'pct'),
        };
    }

    my @records;
    for my $k (@{ _children($root_content) }) {
        next unless $k->[0] eq 'record';
        my $rc = $k->[1];
        my $row = {};

        my $srow = _child($rc, 'row');
        if ($srow) {
            $row->{source_ip} = _child_text($srow, 'source_ip');
            $row->{count}     = _child_text($srow, 'count');
            my $pe = _child($srow, 'policy_evaluated');
            if ($pe) {
                $row->{policy_evaluated} = {
                    disposition => _child_text($pe, 'disposition'),
                    dkim        => _child_text($pe, 'dkim'),
                    spf         => _child_text($pe, 'spf'),
                };
            }
        }

        my $ids = _child($rc, 'identifiers');
        if ($ids) {
            $row->{identifiers} = {
                header_from   => _child_text($ids, 'header_from'),
                envelope_from => _child_text($ids, 'envelope_from'),
                envelope_to   => _child_text($ids, 'envelope_to'),
            };
        }

        my $ar = _child($rc, 'auth_results');
        $row->{auth_results} = { dkim => [], spf => [] };
        if ($ar) {
            for my $ak (@{ _children($ar) }) {
                if ($ak->[0] eq 'dkim') {
                    push @{ $row->{auth_results}{dkim} }, {
                        domain   => _child_text($ak->[1], 'domain'),
                        result   => _child_text($ak->[1], 'result'),
                        selector => _child_text($ak->[1], 'selector'),
                    };
                } elsif ($ak->[0] eq 'spf') {
                    push @{ $row->{auth_results}{spf} }, {
                        domain => _child_text($ak->[1], 'domain'),
                        result => _child_text($ak->[1], 'result'),
                    };
                }
            }
        }
        push @records, $row;
    }
    $report{records} = \@records;
    return \%report;
}

1;
