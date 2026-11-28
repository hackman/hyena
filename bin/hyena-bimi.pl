#!/usr/bin/perl -T
# =====================================================================
# Hyena DMARC Reporting Suite - BIMI record validation API
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Validates a BIMI record via live DNS + HTTPS: the DNS record, the DMARC
# enforcement prerequisite, the SVG logo (l=), and the VMC/CMC (a=) including
# crypto signature + expiration.
#
# Config: the VMC crypto backend is chosen with the HYENA_BIMI_CRYPTO
# environment variable (set it in the fcgiwrap/web-server environment):
#     auto    - try Crypt::OpenSSL::X509, then openssl   (default)
#     crypt   - Crypt::OpenSSL::X509 only
#     openssl - the openssl(1) command only
#     off     - fetch only, no cryptographic checks
#
# * Taint mode (-T). * CSRF protected (double-submit cookie, hyena_bimi_csrf).
# * Minimal deps: JSON::XS, Digest::SHA (core), IO::Socket::SSL, Hyena::*.
#
#   GET  /bimi/token   -> { csrf: "..." }  (+ Set-Cookie)
#   POST /bimi         -> { domain, selector, resolver, crypto, results: { bimi: {...} } }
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

use JSON::XS ();
use Digest::SHA ();
use IO::Socket::SSL;
use Hyena::Resolver;
use Hyena::Bimi;

our $VERSION = '1.0.0';

my $JSON = JSON::XS->new->utf8->canonical;
my $MAX_BODY = 8192;
my $COOKIE = 'hyena_bimi_csrf';

# Config: crypto backend (untainted to an allowed value).
my $CRYPTO = 'auto';
if (defined $ENV{HYENA_BIMI_CRYPTO} && $ENV{HYENA_BIMI_CRYPTO} =~ /\A(auto|crypt|openssl|off)\z/) {
    $CRYPTO = $1;
}

# ----------------------------------------------------------------- run
my $use_fastcgi = $ENV{HYENA_FASTCGI} ? 1 : 0;
if ($use_fastcgi) {
    require FCGI;
    my $req = FCGI::Request();
    while ($req->Accept() >= 0) {
        eval { handle_request(); 1 } or send_json(500, { error => 'internal error' });
    }
} else {
    eval { handle_request(); 1 } or send_json(500, { error => 'internal error' });
}
exit 0;

sub handle_request {
    my $method = $ENV{REQUEST_METHOD} || 'GET';
    my $path   = defined $ENV{PATH_INFO} && $ENV{PATH_INFO} ne ''
        ? $ENV{PATH_INFO}
        : (split /\?/, ($ENV{REQUEST_URI} || ''), 2)[0];
    $path = '' unless defined $path;
    my ($ep) = $path =~ m{([^/]+)/*$};
    $ep = defined $ep ? lc $ep : '';

    if ($method eq 'GET' && $ep eq 'token') { return issue_token(); }
    if ($method eq 'POST') { return do_bimi(); }
    return send_json(405, { error => 'use GET .../token then POST the domain' });
}

# ---- CSRF ----
sub gen_token {
    my $raw;
    if (open(my $u, '<', '/dev/urandom')) { binmode $u; read($u, $raw, 16); close $u; }
    $raw = Digest::SHA::sha256(pack('N4', int(rand(2**32)), $$, time, int(rand(2**32))))
        unless defined $raw && length($raw) >= 16;
    return unpack('H*', substr($raw, 0, 16));
}
sub issue_token {
    my $tok = gen_token();
    my $secure = _is_https() ? '; Secure' : '';
    my $body = $JSON->encode({ csrf => $tok });
    print "Status: 200 OK\r\n";
    print "Content-Type: application/json; charset=utf-8\r\n";
    print "Set-Cookie: $COOKIE=$tok; Path=/; SameSite=Strict; HttpOnly$secure\r\n";
    print "Cache-Control: no-store\r\n";
    print "Content-Length: " . length($body) . "\r\n\r\n";
    print $body;
}
sub _is_https {
    return 1 if ($ENV{HTTPS} || '') =~ /^on$/i;
    return 1 if ($ENV{REQUEST_SCHEME} || '') eq 'https';
    return 1 if ($ENV{SERVER_PORT} || '') eq '443';
    return 0;
}
sub _cookie {
    my ($name) = @_;
    my $c = $ENV{HTTP_COOKIE} || '';
    for my $pair (split /;\s*/, $c) {
        my ($k, $v) = split /=/, $pair, 2;
        return $v if defined $k && $k eq $name;
    }
    return undef;
}
sub ct_eq {
    my ($a, $b) = @_;
    return 0 unless defined $a && defined $b;
    return 0 unless length($a) == length($b) && length($a) > 0;
    my $r = 0;
    $r |= ord(substr($a, $_, 1)) ^ ord(substr($b, $_, 1)) for 0 .. length($a) - 1;
    return $r == 0;
}

# ---- validate ----
sub do_bimi {
    my $cookie = _cookie($COOKIE);
    my $hdr    = $ENV{HTTP_X_CSRF_TOKEN};
    unless (defined $cookie && defined $hdr
            && $cookie =~ /\A[0-9a-f]{32}\z/ && ct_eq($cookie, $hdr)) {
        return send_json(403, { error => 'invalid or missing CSRF token' });
    }

    my $len = $ENV{CONTENT_LENGTH} || 0;
    $len =~ /\A(\d+)\z/ or return send_json(400, { error => 'bad content length' });
    $len = $1;
    return send_json(413, { error => 'request too large' }) if $len > $MAX_BODY;
    my $body = '';
    read(STDIN, $body, $len) if $len;
    my $in = eval { $JSON->decode($body) };
    return send_json(400, { error => 'invalid JSON body' }) unless ref $in eq 'HASH';

    my $domain = $in->{domain};
    return send_json(400, { error => 'missing "domain"' }) unless defined $domain;
    $domain = lc $domain;
    $domain =~ s/\.\z//;
    unless (length($domain) <= 253
            && $domain =~ /\A[a-z0-9]([a-z0-9-]{0,62})?(\.[a-z0-9]([a-z0-9-]{0,62})?)+\z/) {
        return send_json(400, { error => 'invalid domain', field => 'domain' });
    }
    ($domain) = $domain =~ /\A([a-z0-9.-]+)\z/;

    my $selector = defined $in->{selector} ? lc $in->{selector} : 'default';
    unless ($selector =~ /\A[a-z0-9_-]{1,63}\z/) {
        return send_json(400, { error => 'invalid BIMI selector', field => 'selector' });
    }
    ($selector) = $selector =~ /\A([a-z0-9_-]+)\z/;

    my $record = $in->{record};
    if (defined $record) {
        return send_json(400, { error => 'invalid "record" value', field => 'record' })
            if length($record) > 2048 || $record =~ /[^\x09\x20-\x7E]/;
    } else {
        $record = '';
    }

    my $res = Hyena::Resolver->new(timeout => 6);
    my $bimi = Hyena::Bimi::validate_bimi($res, $domain, $selector, $record, $CRYPTO);

    send_json(200, {
        domain   => $domain,
        selector => $selector,
        resolver => $res->server,
        crypto   => $CRYPTO,
        results  => { bimi => $bimi },
    });
}

sub send_json {
    my ($code, $data) = @_;
    my %txt = (200=>'OK', 400=>'Bad Request', 403=>'Forbidden', 405=>'Method Not Allowed',
               413=>'Payload Too Large', 500=>'Internal Server Error');
    my $body = $JSON->encode($data);
    print "Status: $code " . ($txt{$code} || 'OK') . "\r\n";
    print "Content-Type: application/json; charset=utf-8\r\n";
    print "Cache-Control: no-store\r\n";
    print "Content-Length: " . length($body) . "\r\n\r\n";
    print $body;
}
