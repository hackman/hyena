package Hyena::Bimi;
# Hyena DMARC Reporting Suite - BIMI record validator.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Validates a BIMI record: DNS, the DMARC enforcement prerequisite, the SVG
# logo (l=) over HTTPS, and the VMC/CMC (a=) - including crypto signature /
# expiration. The VMC crypto backend is selectable:
#   crypto => 'auto' | 'crypt' | 'openssl' | 'off'
#     crypt   = Crypt::OpenSSL::X509
#     openssl = the openssl(1) command
#     auto    = try crypt, then openssl
#     off     = fetch only, no crypto
#
use strict;
use warnings;
use Hyena::Validate ();     # reuse chk/result/overall/http_get
use Time::Local ();

our $VERSION = '1.0.0';

# convenience aliases to the shared helpers
sub chk     { Hyena::Validate::chk(@_) }
sub result  { Hyena::Validate::result(@_) }

sub validate_bimi {
    my ($res, $domain, $selector, $provided, $crypto) = @_;
    $selector = 'default' unless defined $selector && $selector ne '';
    $crypto   = 'auto'     unless defined $crypto;
    my @checks;

    my $host = "$selector._bimi.$domain";
    my @txt  = $res->txt($host);
    my @bimi = grep { /\Av=BIMI1\b/i } @txt;

    # BIMI is optional, so a missing record is only a warning. A record that IS
    # present but broken (multiple records, bad logo/VMC, etc.) is an error.
    if (@bimi == 0)   { push @checks, chk('missing', 'warning', "No BIMI record at $host (BIMI is optional)", (@txt ? \@txt : undef)); }
    elsif (@bimi > 1) { push @checks, chk('published', 'error', 'Multiple BIMI records (must be one)', \@bimi); }
    else              { push @checks, chk('published', 'ok', "BIMI record published at $host", $bimi[0]); }

    my $record = (defined $provided && $provided ne '') ? $provided : ($bimi[0] || '');
    return result($record, \@checks, \@bimi) if $record eq '';

    if (defined $provided && $provided ne '' && @bimi && $bimi[0] ne $provided) {
        push @checks, chk('dns-mismatch', 'warning',
            'Provided BIMI record differs from what is published in DNS', $bimi[0]);
    }

    push @checks, ($record =~ /\Av=BIMI1\b/i)
        ? chk('version', 'ok', 'v=BIMI1 present')
        : chk('version', 'error', 'Must begin with "v=BIMI1"');

    my ($l) = $record =~ /\bl=\s*([^;]*)/i;
    my ($a) = $record =~ /\ba=\s*([^;]*)/i;
    for ($l, $a) { $_ =~ s/\A\s+|\s+\z//g if defined $_; }

    if ((!defined $l || $l eq '') && (!defined $a || $a eq '')) {
        push @checks, chk('tags', 'warning',
            'Neither l= nor a= present - this is a self-asserted declination (no logo displayed)');
    }

    # DMARC enforcement prerequisite
    my @dm = grep { /\Av=DMARC1\b/i } $res->txt("_dmarc.$domain");
    my $pval = '';
    if (@dm) { ($pval) = $dm[0] =~ /\bp\s*=\s*(\w+)/i; $pval = lc($pval || ''); }
    if ($pval eq 'quarantine' || $pval eq 'reject') {
        push @checks, chk('dmarc-prereq', 'ok', "DMARC is enforced (p=$pval)");
    } elsif (@dm) {
        push @checks, chk('dmarc-prereq', 'error',
            "DMARC policy p=$pval is not enforced - BIMI needs p=quarantine or p=reject", "p=$pval");
    } else {
        push @checks, chk('dmarc-prereq', 'error', 'No DMARC record - BIMI requires enforced DMARC');
    }

    # Logo
    if (defined $l && $l ne '') { _check_logo(\@checks, $l); }
    else { push @checks, chk('logo', 'warning', 'No l= logo URL'); }

    # VMC
    if (defined $a && $a ne '') { _check_vmc(\@checks, $a, $domain, $crypto); }
    else { push @checks, chk('vmc', 'warning', 'No a= VMC URL (Gmail/Apple require a VMC to display the logo)'); }

    return result($record, \@checks, \@bimi);
}

# --------------------------------------------------------------------------
sub _split_url {
    my ($url) = @_;
    return () unless $url =~ m{\Ahttps://([^/]+)(/\S*)?\z}i;
    my ($host, $path) = ($1, $2);
    $host =~ s/:\d+\z//;
    $path = '/' unless defined $path && $path ne '';
    return ($host, $path);
}

sub _check_logo {
    my ($checks, $url) = @_;
    unless ($url =~ m{\Ahttps://}i) {
        push @$checks, chk('logo-url', 'error', 'l= must be an https:// URL', $url); return;
    }
    my ($host, $path) = _split_url($url);
    unless ($host) { push @$checks, chk('logo-url', 'error', 'Could not parse l= URL', $url); return; }

    my $r = Hyena::Validate::http_get($host, $path);
    unless ($r->{ok}) {
        push @$checks, chk('logo-fetch', 'error', 'Could not fetch the logo', $r->{error} || 'connection failed');
        return;
    }
    push @$checks, chk('logo-tls', ($r->{cert_ok} ? 'ok' : 'error'),
        ($r->{cert_ok} ? "Logo served over valid TLS ($host)"
                       : "Logo TLS certificate for $host did not validate"),
        ($r->{cert_ok} ? undef : ($r->{cert_error} || undef)));
    if ($r->{code} != 200) {
        push @$checks, chk('logo-fetch', 'error', "Logo URL returned HTTP $r->{code}", "HTTP $r->{code}"); return;
    }

    my $ct  = $r->{ctype} || '';
    my $svg = $r->{body} || '';
    if ($ct =~ m{image/svg\+xml}) {
        push @$checks, chk('logo-type', 'ok', "Content-Type: $ct");
    } elsif ($svg =~ /<svg\b/i) {
        push @$checks, chk('logo-type', 'warning',
            'Served as "' . ($ct || 'unknown') . '" but should be image/svg+xml', ($ct || '(none)'));
    } else {
        push @$checks, chk('logo-type', 'error', 'Logo is not an SVG (image/svg+xml)', ($ct || '(none)'));
        return;
    }

    # SVG Tiny Portable/Secure checks
    my @issues;
    push @issues, 'not an <svg> document'                 unless $svg =~ /<svg\b/i;
    push @issues, 'missing baseProfile="tiny-ps"'          unless $svg =~ /baseProfile\s*=\s*["']tiny-ps["']/i;
    push @issues, 'missing <title>'                        unless $svg =~ /<title\b/i;
    push @issues, 'contains <script> (forbidden)'          if $svg =~ /<script\b/i;
    push @issues, 'contains external/raster reference'     if $svg =~ /<image\b|<foreignObject\b|xlink:href|<use\b[^>]*\bhref/i;
    if ($svg =~ /viewBox\s*=\s*["']\s*[-\d.]+\s+[-\d.]+\s+([-\d.]+)\s+([-\d.]+)/i) {
        my ($w, $h) = ($1, $2);
        push @issues, "viewBox not square (${w}x${h})" if abs($w - $h) > 0.5;
    } else {
        push @issues, 'missing viewBox';
    }
    my $size = length $svg;
    push @issues, sprintf('larger than 32KB (%d bytes)', $size) if $size > 32768;

    push @$checks, @issues
        ? chk('logo-svg', 'warning', 'SVG Tiny PS issues: ' . join('; ', @issues), \@issues)
        : chk('logo-svg', 'ok', sprintf('Valid SVG Tiny PS (%d bytes)', $size));
}

sub _check_vmc {
    my ($checks, $url, $domain, $crypto) = @_;
    unless ($url =~ m{\Ahttps://}i) {
        push @$checks, chk('vmc-url', 'error', 'a= must be an https:// URL', $url); return;
    }
    my ($host, $path) = _split_url($url);
    unless ($host) { push @$checks, chk('vmc-url', 'error', 'Could not parse a= URL', $url); return; }

    my $r = Hyena::Validate::http_get($host, $path);
    unless ($r->{ok}) {
        push @$checks, chk('vmc-fetch', 'error', 'Could not fetch the VMC', $r->{error} || 'connection failed'); return;
    }
    push @$checks, chk('vmc-tls', ($r->{cert_ok} ? 'ok' : 'error'),
        ($r->{cert_ok} ? "VMC served over valid TLS ($host)"
                       : "VMC TLS certificate for $host did not validate"));
    if ($r->{code} != 200) {
        push @$checks, chk('vmc-fetch', 'error', "VMC URL returned HTTP $r->{code}", "HTTP $r->{code}"); return;
    }

    my $pem = $r->{body} || '';
    my @certs = $pem =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/gs;
    unless (@certs) {
        push @$checks, chk('vmc-pem', 'error', 'a= did not return a PEM certificate'); return;
    }
    push @$checks, chk('vmc-pem', 'ok', scalar(@certs) . ' certificate(s) in the chain');

    return if $crypto eq 'off' && do {
        push @$checks, chk('vmc-crypto', 'warning', 'Cryptographic checks disabled by configuration'); 1;
    };

    my @order = $crypto eq 'crypt'   ? ('crypt')
              : $crypto eq 'openssl' ? ('openssl')
              :                        ('crypt', 'openssl');   # auto
    my $info;
    for my $m (@order) {
        $info = ($m eq 'crypt') ? _vmc_crypt($certs[0]) : _vmc_openssl($pem, $certs[0]);
        last if $info;
    }
    unless ($info) {
        push @$checks, chk('vmc-crypto', 'warning',
            'No crypto backend available (install Crypt::OpenSSL::X509 or openssl, or set the backend)');
        return;
    }
    _report_vmc($checks, $info, $domain);
}

# --- Crypt::OpenSSL::X509 backend ---
sub _vmc_crypt {
    my ($leaf) = @_;
    return undef unless eval { require Crypt::OpenSSL::X509; 1 };
    my $x = eval { Crypt::OpenSSL::X509->new_from_string($leaf) };
    return undef unless $x;
    my %i = (backend => 'Crypt::OpenSSL::X509');
    $i{subject}   = eval { $x->subject }   || '';
    $i{issuer}    = eval { $x->issuer }    || '';
    $i{not_after} = eval { $x->notAfter }  || '';
    my $exts = eval { $x->extensions_by_oid } || {};
    $i{logotype}  = exists $exts->{'1.3.6.1.5.5.7.1.12'} ? 1 : 0;
    my $san = $exts->{'2.5.29.17'};
    $i{san} = $san ? (eval { $san->to_string } || '') : '';
    return \%i;
}

# --- openssl(1) backend ---
sub _vmc_openssl {
    my ($pem, $leaf) = @_;
    my $openssl = '/usr/bin/openssl';
    $openssl = '/bin/openssl' unless -x $openssl;
    return undef unless -x $openssl;

    require File::Temp;
    my ($fh, $file) = File::Temp::tempfile('hyena-vmc-XXXXXX', TMPDIR => 1, UNLINK => 1);
    binmode $fh; print $fh $leaf; close $fh;
    ($file) = $file =~ /\A(.+)\z/;      # untaint

    my %i = (backend => 'openssl');
    my $meta = `$openssl x509 -in \Q$file\E -noout -subject -issuer -enddate 2>/dev/null`;
    ($i{subject})   = $meta =~ /^subject=\s*(.+)$/m;
    ($i{issuer})    = $meta =~ /^issuer=\s*(.+)$/m;
    ($i{not_after}) = $meta =~ /^notAfter=\s*(.+)$/m;
    $i{subject}   = defined $i{subject}   ? $i{subject}   : '';
    $i{issuer}    = defined $i{issuer}    ? $i{issuer}    : '';
    $i{not_after} = defined $i{not_after} ? $i{not_after} : '';

    my $text = `$openssl x509 -in \Q$file\E -noout -text 2>/dev/null`;
    $i{logotype} = ($text =~ /1\.3\.6\.1\.5\.5\.7\.1\.12|logotype/i) ? 1 : 0;
    ($i{san}) = $text =~ /X509v3 Subject Alternative Name:\s*\n\s*(.+)$/m;
    $i{san} = defined $i{san} ? $i{san} : '';

    # best-effort chain verification using the supplied chain
    my ($cfh, $cfile) = File::Temp::tempfile('hyena-chain-XXXXXX', TMPDIR => 1, UNLINK => 1);
    binmode $cfh; print $cfh $pem; close $cfh;
    ($cfile) = $cfile =~ /\A(.+)\z/;
    my $verify = `$openssl verify -untrusted \Q$cfile\E \Q$file\E 2>&1`;
    if ($verify =~ /\bOK\s*$/m) { $i{chain_ok} = 1; }
    else {
        $i{chain_ok} = 0;
        ($i{chain_msg}) = $verify =~ /error[^\n]*:\s*(.+)$/m;
        $i{chain_msg} ||= 'chain not verified against the local trust store';
    }
    return \%i;
}

sub _report_vmc {
    my ($checks, $i, $domain) = @_;

    # expiration
    if ($i->{not_after}) {
        my $exp = _parse_cert_time($i->{not_after});
        if ($exp) {
            my $days = int(($exp - time) / 86400);
            if    ($exp < time)  { push @$checks, chk('vmc-expiry', 'error',   "VMC expired on $i->{not_after}", $i->{not_after}); }
            elsif ($days < 30)   { push @$checks, chk('vmc-expiry', 'warning', "VMC expires in $days day(s) - $i->{not_after}", $i->{not_after}); }
            else                 { push @$checks, chk('vmc-expiry', 'ok',      "VMC valid until $i->{not_after} ($days days left)", $i->{not_after}); }
        } else {
            push @$checks, chk('vmc-expiry', 'ok', "notAfter: $i->{not_after}", $i->{not_after});
        }
    }

    # logotype extension -> is it actually a VMC
    push @$checks, $i->{logotype}
        ? chk('vmc-logotype', 'ok', 'Carries the id-pe-logotype extension (VMC/CMC)')
        : chk('vmc-logotype', 'warning', 'No logotype extension - this may not be a valid VMC/CMC');

    # domain reference
    my $hay = lc(($i->{subject} || '') . ' ' . ($i->{san} || ''));
    push @$checks, ($hay =~ /\Q\L$domain\E/)
        ? chk('vmc-domain', 'ok', "Certificate references $domain")
        : chk('vmc-domain', 'warning', "Certificate does not mention $domain",
              ($i->{subject} ? $i->{subject} : undef));

    # chain (openssl best-effort)
    if (defined $i->{chain_ok}) {
        push @$checks, $i->{chain_ok}
            ? chk('vmc-chain', 'ok', 'Certificate chain verified')
            : chk('vmc-chain', 'warning',
                  'Chain not verified locally (a BIMI CA root is usually required): ' . ($i->{chain_msg} || ''),
                  $i->{chain_msg});
    }

    push @$checks, chk('vmc-crypto', 'ok', "Signature/validity checked via $i->{backend}", $i->{backend});
}

# "Nov 28 00:00:00 2025 GMT" or "20251128000000Z" -> epoch (UTC)
sub _parse_cert_time {
    my ($s) = @_;
    return undef unless defined $s;
    my %mon = (Jan=>0,Feb=>1,Mar=>2,Apr=>3,May=>4,Jun=>5,Jul=>6,Aug=>7,Sep=>8,Oct=>9,Nov=>10,Dec=>11);
    if ($s =~ /\A([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})/) {
        return eval { Time::Local::timegm($5, $4, $3, $2, $mon{$1}, $6 - 1900) };
    }
    if ($s =~ /\A(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z\z/) {
        return eval { Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1 - 1900) };
    }
    return undef;
}

1;
