package Hyena::Config;
# Hyena DMARC Reporting Suite - shared INI configuration parser.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Minimal dependency INI parser. Supports:
#   [section]
#   [section:subname]   -> grouped under {section}{subname}
#   key = value
#   ; and # comments
#
use strict;
use warnings;

our $VERSION = '1.0.0';

sub new {
    my ($class, $path) = @_;
    my $self = bless { path => $path, data => {} }, $class;
    $self->_load($path) if $path;
    return $self;
}

sub _trim {
    my $s = shift;
    return '' unless defined $s;
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return $s;
}

sub _load {
    my ($self, $path) = @_;
    open(my $fh, '<', $path) or die "Cannot open config '$path': $!\n";
    my $section = 'general';
    my $subname;
    while (my $line = <$fh>) {
        chomp $line;
        $line =~ s/\r$//;
        # strip comments (not inside values that contain ; ? keep simple: full-line or trailing)
        $line =~ s/\s+[;#].*$//;
        $line =~ s/^\s*[;#].*$//;
        next if $line =~ /^\s*$/;

        if ($line =~ /^\s*\[([^\]]+)\]\s*$/) {
            my $name = _trim($1);
            if ($name =~ /^([^:]+):(.+)$/) {
                $section = _trim($1);
                $subname = _trim($2);
            } else {
                $section = $name;
                $subname = undef;
            }
            next;
        }
        if ($line =~ /^\s*([^=]+?)\s*=\s*(.*)$/) {
            my ($k, $v) = (_trim($1), _trim($2));
            # strip surrounding quotes
            $v =~ s/^"(.*)"$/$1/;
            $v =~ s/^'(.*)'$/$1/;
            if (defined $subname) {
                $self->{data}{$section}{$subname}{$k} = $v;
            } else {
                $self->{data}{$section}{$k} = $v;
            }
        }
    }
    close($fh);
    return $self;
}

# get('section', 'key') or get('section', 'sub', 'key')
sub get {
    my ($self, @keys) = @_;
    my $ref = $self->{data};
    for my $k (@keys) {
        return undef unless ref $ref eq 'HASH' && exists $ref->{$k};
        $ref = $ref->{$k};
    }
    return $ref;
}

# section('database') -> hashref of that section
sub section {
    my ($self, $name) = @_;
    return $self->{data}{$name} || {};
}

# Return list of mailbox subsection names (sections named "mailbox:<name>")
sub mailboxes {
    my ($self) = @_;
    my $mb = $self->{data}{mailbox} || {};
    return sort keys %$mb;
}

sub mailbox {
    my ($self, $name) = @_;
    return $self->{data}{mailbox}{$name} || {};
}

1;
