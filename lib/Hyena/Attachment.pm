package Hyena::Attachment;
# Hyena DMARC Reporting Suite - MIME attachment extraction + archive handling.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Parses a raw RFC822 message, pulls attachments, and (if the attachment is a
# .zip or .gz archive) extracts the contained report files.
#
use strict;
use warnings;
use MIME::Base64 qw(decode_base64);

our $VERSION = '1.0.0';

# Parse raw message -> arrayref of { filename => ..., data => ... }
sub extract_attachments {
    my ($raw) = @_;
    my @out;
    _walk_part($raw, \@out);
    return \@out;
}

sub _split_headers_body {
    my ($raw) = @_;
    my ($head, $body);
    if ($raw =~ /\r?\n\r?\n/) {
        ($head, $body) = split /\r?\n\r?\n/, $raw, 2;
    } else {
        ($head, $body) = ($raw, '');
    }
    return ($head, $body);
}

sub _parse_headers {
    my ($head) = @_;
    my %h;
    my @lines = split /\r?\n/, $head;
    my $cur;
    for my $l (@lines) {
        if ($l =~ /^\s+(.*)$/ && defined $cur) {
            $h{$cur} .= ' ' . $1;
        } elsif ($l =~ /^([^:]+):\s*(.*)$/) {
            $cur = lc $1;
            $h{$cur} = $2;
        }
    }
    return \%h;
}

sub _get_boundary {
    my ($ct) = @_;
    return undef unless defined $ct;
    if ($ct =~ /boundary\s*=\s*"([^"]+)"/i) { return $1; }
    if ($ct =~ /boundary\s*=\s*([^;\s]+)/i)  { return $1; }
    return undef;
}

sub _get_filename {
    my ($headers) = @_;
    my $cd = $headers->{'content-disposition'} || '';
    my $ct = $headers->{'content-type'} || '';
    for my $src ($cd, $ct) {
        if ($src =~ /name\s*\*?\s*=\s*"([^"]+)"/i) { return _decode_hdr($1); }
        if ($src =~ /name\s*\*?\s*=\s*([^;\s]+)/i)  { return _decode_hdr($1); }
    }
    return undef;
}

sub _decode_hdr {
    my ($s) = @_;
    $s =~ s{=\?([^?]+)\?([BbQq])\?([^?]*)\?=}{
        my ($enc, $data) = (uc($2), $3);
        if ($enc eq 'B') { decode_base64($data); }
        else { $data =~ s/_/ /g; $data =~ s/=([0-9A-Fa-f]{2})/chr(hex($1))/ge; $data; }
    }ge;
    return $s;
}

sub _decode_body {
    my ($body, $encoding) = @_;
    $encoding = lc($encoding || '');
    if ($encoding eq 'base64') {
        return decode_base64($body);
    } elsif ($encoding eq 'quoted-printable') {
        $body =~ s/=\r?\n//g;
        $body =~ s/=([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        return $body;
    }
    return $body;
}

sub _walk_part {
    my ($raw, $out) = @_;
    my ($head, $body) = _split_headers_body($raw);
    my $headers = _parse_headers($head);
    my $ct = $headers->{'content-type'} || 'text/plain';

    if ($ct =~ m{^\s*multipart/}i) {
        my $boundary = _get_boundary($ct);
        return unless $boundary;
        my @parts = split /--\Q$boundary\E(?:--)?\r?\n?/, $body;
        for my $p (@parts) {
            next if $p =~ /^\s*$/;
            _walk_part($p, $out);
        }
        return;
    }

    # leaf part: is it an attachment / archive / report?
    my $fname = _get_filename($headers);
    my $disp  = $headers->{'content-disposition'} || '';
    my $is_attachment = ($disp =~ /attachment/i) || defined($fname);
    # Also treat application/* and gzip/zip types as attachments
    $is_attachment = 1 if $ct =~ m{application/(zip|gzip|x-gzip|octet-stream|x-zip|tlsrpt\+gzip|tlsrpt\+json)}i;

    return unless $is_attachment;

    my $data = _decode_body($body, $headers->{'content-transfer-encoding'});
    $fname ||= 'report.dat';
    push @$out, { filename => $fname, data => $data, content_type => $ct };
}

# Given filename + binary data, return list of { filename => , data => }
# of extracted report files. Handles .zip and .gz, and both DMARC (XML) and
# TLS-RPT (JSON) payloads - the correct extension is chosen by sniffing the
# decompressed content.
sub expand_archive {
    my ($filename, $data) = @_;
    my @files;
    if ($filename =~ /\.gz$/i || _is_gzip($data)) {
        my $out = _gunzip($data);
        (my $base = $filename) =~ s/\.gz$//i;
        $base = _ensure_ext($base, $out);
        push @files, { filename => $base, data => $out } if defined $out;
    } elsif ($filename =~ /\.zip$/i || _is_zip($data)) {
        push @files, @{ _unzip($data) };
    } else {
        push @files, { filename => $filename, data => $data };
    }
    return \@files;
}

# Ensure a sensible .xml/.json extension based on the payload content.
sub _ensure_ext {
    my ($base, $data) = @_;
    return $base if $base =~ /\.(xml|json)$/i;
    $base .= _sniff_ext($data);
    return $base;
}

sub _sniff_ext {
    my ($data) = @_;
    return '.xml'  if defined($data) && $data =~ /^\s*<\?xml/i;
    return '.xml'  if defined($data) && $data =~ /<feedback\b/i;
    return '.json' if defined($data) && $data =~ /^\s*[\{\[]/;
    return '.xml';   # default for legacy DMARC payloads
}

sub _is_gzip { my $d = shift; return defined($d) && length($d) >= 2 && substr($d,0,2) eq "\x1f\x8b"; }
sub _is_zip  { my $d = shift; return defined($d) && length($d) >= 4 && substr($d,0,4) eq "PK\x03\x04"; }

sub _gunzip {
    my ($data) = @_;
    require IO::Uncompress::Gunzip;
    no warnings 'once';
    my $out;
    my $in = $data;
    if (IO::Uncompress::Gunzip::gunzip(\$in, \$out)) {
        return $out;
    }
    warn "gunzip failed: $IO::Uncompress::Gunzip::GunzipError\n";
    return undef;
}

sub _unzip {
    my ($data) = @_;
    my @files;
    require Archive::Zip;
    require IO::String if 0;  # not needed
    my $zip = Archive::Zip->new;
    # Archive::Zip reads from filehandle; use an in-memory file.
    open(my $fh, '+<', \$data) or do {
        warn "cannot open in-memory zip\n";
        return \@files;
    };
    my $status = $zip->readFromFileHandle($fh);
    unless ($status == Archive::Zip::AZ_OK()) {
        warn "zip read failed\n";
        return \@files;
    }
    for my $member ($zip->members) {
        next if $member->isDirectory;
        my $name = $member->fileName;
        my $contents = $member->contents;
        # nested gz inside zip?
        if ($name =~ /\.gz$/i || _is_gzip($contents)) {
            my $x = _gunzip($contents);
            (my $b = $name) =~ s/\.gz$//i;
            $b = _ensure_ext($b, $x);
            push @files, { filename => $b, data => $x } if defined $x;
        } else {
            push @files, { filename => $name, data => $contents };
        }
    }
    return \@files;
}

1;
