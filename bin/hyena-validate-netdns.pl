#!/usr/bin/perl -T
# =====================================================================
# Hyena DMARC Reporting Suite - DNS/HTTP record validation API
#                               (Net::DNS variant)
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Identical to bin/hyena-validate.pl but uses Net::DNS instead of the in-house
# pure-Perl resolver. Pick whichever suits your environment; only one is needed.
#
# Validates SPF / DKIM / DMARC / TLS-RPT / MTA-STS records via live DNS and
# (for MTA-STS) HTTPS, returning detailed per-record, per-check results.
#
# * Runs under taint mode (-T).
# * Dependencies: JSON::XS, Digest::SHA (core), IO::Socket::SSL and Net::DNS.
# * CSRF protected (double-submit cookie): GET .../token issues a token in a
#   cookie + body; POST must echo it in the X-CSRF-Token header.
#
# CGI/FastCGI - serve it behind fcgiwrap, same origin as the DNS tools page.
#   GET  /api/validate/token   -> { csrf: "..." }  (+ Set-Cookie)
#   POST /api/validate         -> { domain, resolver, results: {...} }
# =====================================================================
use strict;
use warnings;

# --- taint-mode hygiene ---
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
use Net::DNS ();
use Hyena::Validate;

our $VERSION = '1.0.0';

# ---------------------------------------------------------------------
# Thin adapter giving Net::DNS the same tiny interface the validators use
# (txt/mx/a/aaaa/server), so the rest of this file is identical to the
# pure-Perl variant.
# ---------------------------------------------------------------------
{
    package Hyena::NetDNSAdapter;
    sub new {
        my ($class, %o) = @_;
        my $r = Net::DNS::Resolver->new;
        $r->tcp_timeout($o{timeout} || 5);
        $r->udp_timeout($o{timeout} || 5);
        $r->persistent_udp(0);
        return bless { r => $r }, $class;
    }
    sub server {
        my ($self) = @_;
        my @ns = $self->{r}->nameservers;
        return $ns[0] || 'system';
    }
    sub query {
        my ($self, $name, $type) = @_;
        $type = uc $type;
        my $pkt = eval { $self->{r}->query($name, $type) };
        return ([], -1) unless $pkt;
        my @out;
        for my $rr ($pkt->answer) {
            next unless uc($rr->type) eq $type;
            if    ($type eq 'TXT')  { push @out, join('', $rr->char_str_list); }
            elsif ($type eq 'MX')   { push @out, $rr->preference . ' ' . $rr->exchange; }
            elsif ($type eq 'A')    { push @out, $rr->address; }
            elsif ($type eq 'AAAA') { push @out, $rr->address; }
            elsif ($type eq 'CNAME'){ push @out, $rr->cname; }
            elsif ($type eq 'NS')   { push @out, $rr->nsdname; }
        }
        return (\@out, 0);
    }
    sub txt  { my ($s, $n) = @_; (my $r) = $s->query($n, 'TXT');  @$r }
    sub mx   { my ($s, $n) = @_; (my $r) = $s->query($n, 'MX');   @$r }
    sub a    { my ($s, $n) = @_; (my $r) = $s->query($n, 'A');    @$r }
    sub aaaa { my ($s, $n) = @_; (my $r) = $s->query($n, 'AAAA'); @$r }
}

my $JSON = JSON::XS->new->utf8->canonical;
my $MAX_BODY = 65536;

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

# ------------------------------------------------------------- routing
sub handle_request {
    my $method = $ENV{REQUEST_METHOD} || 'GET';
    my $path   = defined $ENV{PATH_INFO} && $ENV{PATH_INFO} ne ''
        ? $ENV{PATH_INFO}
        : (split /\?/, ($ENV{REQUEST_URI} || ''), 2)[0];
    $path = '' unless defined $path;
    my ($ep) = $path =~ m{([^/]+)/*$};
    $ep = defined $ep ? lc $ep : '';

    if ($method eq 'GET' && $ep eq 'token') { return issue_token(); }
    if ($method eq 'POST') { return do_validate(); }
    return send_json(405, { error => 'use GET .../token then POST the records' });
}

# ------------------------------------------------------------- CSRF
sub gen_token {
    my $raw;
    if (open(my $u, '<', '/dev/urandom')) {
        binmode $u; read($u, $raw, 16); close $u;
    }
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
    print "Set-Cookie: hyena_csrf=$tok; Path=/; SameSite=Strict; HttpOnly$secure\r\n";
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

# ------------------------------------------------------------- validate
sub do_validate {
    # 1) CSRF
    my $cookie = _cookie('hyena_csrf');
    my $hdr    = $ENV{HTTP_X_CSRF_TOKEN};
    unless (defined $cookie && defined $hdr
            && $cookie =~ /\A[0-9a-f]{32}\z/ && ct_eq($cookie, $hdr)) {
        return send_json(403, { error => 'invalid or missing CSRF token' });
    }

    # 2) read + parse body
    my $len = $ENV{CONTENT_LENGTH} || 0;
    $len =~ /\A(\d+)\z/ or return send_json(400, { error => 'bad content length' });
    $len = $1;
    return send_json(413, { error => 'request too large' }) if $len > $MAX_BODY;
    my $body = '';
    read(STDIN, $body, $len) if $len;
    my $in = eval { $JSON->decode($body) };
    return send_json(400, { error => 'invalid JSON body' }) unless ref $in eq 'HASH';

    # 3) validate inputs
    my $domain = $in->{domain};
    return send_json(400, { error => 'missing "domain"' }) unless defined $domain;
    $domain = lc $domain;
    $domain =~ s/\.\z//;
    unless (length($domain) <= 253
            && $domain =~ /\A[a-z0-9]([a-z0-9-]{0,62})?(\.[a-z0-9]([a-z0-9-]{0,62})?)+\z/) {
        return send_json(400, { error => 'invalid domain', field => 'domain' });
    }
    ($domain) = $domain =~ /\A([a-z0-9.-]+)\z/;   # untaint

    my $selector = defined $in->{dkim_selector} ? lc $in->{dkim_selector} : 'default';
    unless ($selector =~ /\A[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*\z/) {
        return send_json(400, { error => 'invalid DKIM selector', field => 'dkim_selector' });
    }
    ($selector) = $selector =~ /\A([a-z0-9._-]+)\z/;   # untaint

    # optional provided record strings (validated: printable, bounded)
    my %prov;
    for my $k (qw(spf dkim dmarc tlsrpt mtasts)) {
        next unless exists $in->{$k};
        my $v = $in->{$k};
        $v = '' unless defined $v;
        return send_json(400, { error => "invalid \"$k\" value", field => $k })
            if length($v) > 4096 || $v =~ /[^\x09\x20-\x7E]/;
        $prov{$k} = $v;
    }

    # 4) which record types to check: any explicitly provided, else all five.
    my @want = grep { exists $prov{$_} } qw(spf dkim dmarc tlsrpt mtasts);
    @want = qw(spf dkim dmarc tlsrpt mtasts) unless @want;

    my $res = Hyena::NetDNSAdapter->new(timeout => 5);
    my $results = Hyena::Validate::validate_all($res, $domain, $selector, \%prov, \@want);

    send_json(200, {
        domain   => $domain,
        resolver => $res->server,
        results  => $results,
    });
}

# ------------------------------------------------------------- output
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
