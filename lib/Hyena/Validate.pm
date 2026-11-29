package Hyena::Validate;
# Hyena DMARC Reporting Suite - record validators (SPF/DKIM/DMARC/TLS-RPT/MTA-STS)
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Shared by both bin/hyena-validate.pl (pure-Perl resolver) and
# bin/hyena-validate-netdns.pl (Net::DNS). A resolver object with the methods
# txt($name), mx($name) and server() is passed in.
#
# Every check reports { name, status, message } and, where a discrepancy or an
# observation is relevant, a "found" field with exactly what the validator saw.
# Each record result also carries "published" = the raw record(s) found in DNS.
#
use strict;
use warnings;
use IO::Socket::SSL;

our $VERSION = '1.0.0';

# --------------------------------------------------------------------------
sub validate_all {
    my ($res, $domain, $selector, $prov, $want) = @_;
    my %r;
    for my $t (@$want) {
        $r{spf}    = validate_spf($res, $domain, $prov->{spf}),             next if $t eq 'spf';
        $r{dkim}   = validate_dkim($res, $domain, $selector, $prov->{dkim}),next if $t eq 'dkim';
        $r{dmarc}  = validate_dmarc($res, $domain, $prov->{dmarc}),         next if $t eq 'dmarc';
        $r{tlsrpt} = validate_tlsrpt($res, $domain, $prov->{tlsrpt}),       next if $t eq 'tlsrpt';
        $r{mtasts} = validate_mtasts($res, $domain, $prov->{mtasts}),       next if $t eq 'mtasts';
    }
    return \%r;
}

# ---- helpers -------------------------------------------------------------
sub chk {
    my ($name, $status, $message, $found) = @_;
    return {
        name => $name, status => $status, message => $message,
        (defined $found ? (found => $found) : ()),
    };
}
sub overall {
    my ($checks) = @_;
    my $s = 'ok';
    for my $c (@$checks) {
        return 'error' if $c->{status} eq 'error';
        $s = 'warning' if $c->{status} eq 'warning';
    }
    return $s;
}
sub result {
    my ($rec, $checks, $published) = @_;
    return {
        record => $rec, checks => $checks, status => overall($checks),
        (defined $published ? (published => $published) : ()),
    };
}

# ---- SPF -----------------------------------------------------------------
sub validate_spf {
    my ($res, $domain, $provided) = @_;
    my @checks;
    my @txt = $res->txt($domain);
    my @spf = grep { /\Av=spf1\b/i } @txt;

    if (@spf == 0) {
        push @checks, chk('published', 'error', "No SPF record (v=spf1) found at $domain",
            (@txt ? \@txt : undef));
    } elsif (@spf > 1) {
        push @checks, chk('published', 'error',
            'Multiple SPF records published; there must be exactly one', \@spf);
    } else {
        push @checks, chk('published', 'ok', 'Exactly one SPF record published');
    }

    my $record = (defined $provided && $provided ne '') ? $provided : ($spf[0] || '');
    return result($record, \@checks, \@spf) if $record eq '';

    if (defined $provided && $provided ne '' && @spf && $spf[0] ne $provided) {
        push @checks, chk('dns-mismatch', 'warning',
            'Provided SPF differs from what is published in DNS', $spf[0]);
    }

    my @bad;
    push @bad, 'must start with "v=spf1"' unless $record =~ /\Av=spf1(\s|$)/i;
    my $has_all = 0; my $all_qual = '';
    for my $term (split /\s+/, $record) {
        next if $term =~ /\Av=spf1\z/i || $term eq '';
        (my $t = $term) =~ s/\A([+\-~?])//;
        my $q = $1 || '+';
        if ($t =~ /\Aall\z/i) { $has_all = 1; $all_qual = $q; }
        elsif ($t =~ /\A(?:a|mx|ptr)(?::[A-Za-z0-9._-]+)?(?:\/\d{1,3})?\z/i) {}
        elsif ($t =~ /\Ainclude:[A-Za-z0-9._-]+\z/i) {}
        elsif ($t =~ /\Aexists:[A-Za-z0-9._-]+\z/i) {}
        elsif ($t =~ /\Aip4:[0-9.]+(?:\/\d{1,2})?\z/i) {}
        elsif ($t =~ /\Aip6:[0-9A-Fa-f:]+(?:\/\d{1,3})?\z/i) {}
        elsif ($t =~ /\Aredirect=[A-Za-z0-9._-]+\z/i) {}
        elsif ($t =~ /\Aexp=[A-Za-z0-9._-]+\z/i) {}
        else { push @bad, "unknown term \"$term\"" }
    }
    push @checks, @bad
        ? chk('syntax', 'error', 'Syntax problems: ' . join('; ', @bad), \@bad)
        : chk('syntax', 'ok', 'Record syntax is valid');

    if ($record =~ /redirect=/i) {
        push @checks, chk('policy', 'ok', 'Uses a redirect modifier');
    } elsif (!$has_all) {
        push @checks, chk('policy', 'warning', 'No "all" mechanism and no redirect - result is undefined');
    } elsif ($all_qual eq '+') {
        push @checks, chk('policy', 'warning', '"+all" allows anyone to send - not recommended', '+all');
    } elsif ($all_qual eq '?') {
        push @checks, chk('policy', 'warning', '"?all" (neutral) provides no protection', '?all');
    } else {
        my %m = ('-' => 'fail (recommended)', '~' => 'softfail');
        push @checks, chk('policy', 'ok', "Policy \"${all_qual}all\" - " . ($m{$all_qual} || $all_qual));
    }

    # RFC 7208 lookup limit (recursive, loop-safe) with a trace of what counted.
    my $count = 0; my %seen = ($domain => 1); my $exceeded = 0; my @trace;
    _spf_lookups($res, $record, \$count, \%seen, \$exceeded, 0, \@trace);
    if ($exceeded) {
        push @checks, chk('lookup-count', 'error',
            'Exceeds the RFC 7208 limit of 10 DNS lookups (stopped at >10; also guards against include loops)',
            \@trace);
    } else {
        push @checks, chk('lookup-count', 'ok', "$count of 10 DNS-lookup terms used",
            (@trace ? \@trace : undef));
    }
    return result($record, \@checks, \@spf);
}

sub _spf_lookups {
    my ($res, $record, $cnt, $seen, $exceeded, $depth, $trace) = @_;
    return if $$exceeded;
    return if $depth > 20;
    $record = '' unless defined $record;
    my $pad = '  ' x $depth;
    for my $term (split /\s+/, $record) {
        return if $$exceeded;
        next if $term =~ /\Av=spf1\z/i || $term eq '';
        (my $t = $term) =~ s/\A[+\-~?]//;
        if ($t =~ /\A(?:a|mx|ptr|exists)(?::.*)?\z/i) {
            $$cnt++;
            push @$trace, "$pad$term  (#$$cnt)";
        } elsif ($t =~ /\A(?:include:|redirect=)(.+)\z/i) {
            $$cnt++;
            push @$trace, "$pad$term  (#$$cnt)";
            if ($$cnt > 10) { $$exceeded = 1; return; }
            my $target = lc $1;
            $target =~ s/\.\z//;
            if ($seen->{$target}++) { push @$trace, "$pad  (already seen $target - skipped)"; next; }
            next unless $target =~ /\A[a-z0-9.-]+\z/;
            ($target) = $target =~ /\A([a-z0-9.-]+)\z/;
            my @txt = $res->txt($target);
            my ($sub) = grep { /\Av=spf1\b/i } @txt;
            _spf_lookups($res, $sub, $cnt, $seen, $exceeded, $depth + 1, $trace);
        }
        if ($$cnt > 10) { $$exceeded = 1; return; }
    }
}

# ---- DKIM ----------------------------------------------------------------
sub validate_dkim {
    my ($res, $domain, $selector, $provided) = @_;
    $selector = 'default' unless defined $selector && $selector ne '';
    my @checks;

    # DKIM has no standard selector, so probe a set of likely ones: the
    # requested selector, the common 'default'/'mail'/'smtp', and the first
    # label of each MX host (e.g. MX mpoo.example.com -> selector 'mpoo').
    my @cands = ($selector, 'default', 'mail', 'smtp');
    for my $mx ($res->mx($domain)) {
        my $host = (split /\s+/, $mx)[1];
        next unless defined $host;
        $host =~ s/\.\z//;
        my ($label) = split /\./, $host;
        push @cands, $label if defined $label && $label ne '';
    }
    my (%seen, @sel);
    for my $s (@cands) {
        $s = lc $s;
        next unless $s =~ /\A[a-z0-9_-]{1,63}\z/;
        next if $seen{$s}++;
        push @sel, $s;
    }

    my %found;   # selector -> record
    for my $s (@sel) {
        my @txt = $res->txt("$s._domainkey.$domain");
        my ($rec) = grep { /(?:\Av=DKIM1\b)|(?:\bp=)/i } @txt;
        $found{$s} = $rec if defined $rec;
    }

    if (%found) {
        push @checks, chk('published', 'ok',
            'DKIM found for selector(s): ' . join(', ', sort keys %found),
            [ map { "$_._domainkey.$domain" } sort keys %found ]);
    } else {
        push @checks, chk('published', 'error',
            'No DKIM record for any probed selector (' . join(', ', @sel) . ')', \@sel);
    }

    # Record to validate: provided, else the requested selector's, else the
    # first one that was found.
    my $record;
    my $used_selector;
    if (defined $provided && $provided ne '') {
        $record = $provided;
    } elsif (exists $found{$selector}) {
        $record = $found{$selector}; $used_selector = $selector;
    } elsif (%found) {
        ($used_selector) = sort keys %found; $record = $found{$used_selector};
    } else {
        $record = '';
    }
    my @dk = values %found;
    return result($record, \@checks, \@dk) if $record eq '';

    push @checks, chk('selector', 'ok', "Validating selector '$used_selector'")
        if defined $used_selector;

    if (defined $provided && $provided ne '' && exists $found{$selector}
        && $found{$selector} ne $provided) {
        push @checks, chk('dns-mismatch', 'warning',
            'Provided DKIM record differs from what is published in DNS', $found{$selector});
    }

    push @checks, ($record =~ /\bv=DKIM1\b/i)
        ? chk('version', 'ok', 'v=DKIM1 present')
        : chk('version', 'warning', 'v=DKIM1 missing (recommended as first tag)');

    my ($k) = $record =~ /\bk=\s*([A-Za-z0-9]+)/i;
    $k = lc($k || 'rsa');
    push @checks, ($k eq 'rsa' || $k eq 'ed25519')
        ? chk('key-type', 'ok', "Key type k=$k")
        : chk('key-type', 'warning', "Unusual key type k=$k", $k);

    my ($p) = $record =~ /\bp=\s*([A-Za-z0-9+\/=]*)/i;
    if (!defined $p) {
        push @checks, chk('public-key', 'error', 'No p= public key tag');
    } elsif ($p eq '') {
        push @checks, chk('public-key', 'warning', 'Empty p= - this selector is revoked');
    } elsif ($p !~ /\A[A-Za-z0-9+\/]+={0,2}\z/) {
        push @checks, chk('public-key', 'error', 'p= is not valid base64', $p);
    } else {
        my $bytes = _b64len($p);
        if ($k eq 'ed25519' && $bytes != 32) {
            push @checks, chk('public-key', 'warning', "Ed25519 key should be 32 bytes (got $bytes)", "$bytes bytes");
        } elsif ($k eq 'rsa' && $bytes < 128) {
            push @checks, chk('public-key', 'warning', 'RSA key looks shorter than 1024 bits', "$bytes bytes");
        } else {
            push @checks, chk('public-key', 'ok', "Valid base64 public key ($bytes bytes)");
        }
    }
    return result($record, \@checks, \@dk);
}
sub _b64len { my ($b) = @_; (my $x = $b) =~ s/=+\z//; return int(length($x) * 3 / 4); }

# ---- DMARC ---------------------------------------------------------------
sub validate_dmarc {
    my ($res, $domain, $provided) = @_;
    my @checks;
    my $host = "_dmarc.$domain";
    my @txt = $res->txt($host);
    my @dm = grep { /\Av=DMARC1\b/i } @txt;

    if (@dm == 0)    { push @checks, chk('published', 'error', "No DMARC record at $host", (@txt ? \@txt : undef)); }
    elsif (@dm > 1)  { push @checks, chk('published', 'error', 'Multiple DMARC records (must be one)', \@dm); }
    else             { push @checks, chk('published', 'ok', "DMARC record published at $host", $dm[0]); }

    my $record = (defined $provided && $provided ne '') ? $provided : ($dm[0] || '');
    return result($record, \@checks, \@dm) if $record eq '';

    if (defined $provided && $provided ne '' && @dm && $dm[0] ne $provided) {
        push @checks, chk('dns-mismatch', 'warning',
            'Provided DMARC record differs from what is published in DNS', $dm[0]);
    }

    push @checks, chk('version', 'error', 'Must begin with "v=DMARC1;"')
        unless $record =~ /\Av=DMARC1\s*;/i;

    my %tag;
    for my $pair (split /;/, $record) {
        $pair =~ s/\A\s+|\s+\z//g;
        next if $pair eq '';
        my ($k, $v) = split /=/, $pair, 2;
        next unless defined $k;
        $tag{lc $k} = defined $v ? $v : '';
    }
    my $p = lc($tag{p} // '');
    if ($p =~ /\A(none|quarantine|reject)\z/) {
        push @checks, chk('policy', ($p eq 'none' ? 'warning' : 'ok'),
            "p=$p" . ($p eq 'none' ? ' (monitoring only - no enforcement)' : ''), "p=$p");
    } else {
        push @checks, chk('policy', 'error', 'p= must be none, quarantine or reject',
            (defined $tag{p} ? "p=$tag{p}" : '(p= missing)'));
    }
    if (defined $tag{sp} && $tag{sp} !~ /\A(none|quarantine|reject)\z/i) {
        push @checks, chk('subdomain-policy', 'error', 'sp= must be none, quarantine or reject', "sp=$tag{sp}");
    }
    if (exists $tag{rua}) {
        my @bad = _bad_uris($tag{rua});
        push @checks, @bad
            ? chk('rua', 'error', 'Invalid rua URI(s): ' . join(', ', @bad), \@bad)
            : chk('rua', 'ok', 'Aggregate report address(es) look valid', $tag{rua});
    } else {
        push @checks, chk('rua', 'warning', 'No rua= - you will not receive aggregate reports');
    }
    if (exists $tag{ruf}) {
        my @bad = _bad_uris($tag{ruf});
        push @checks, chk('ruf', (@bad ? 'error' : 'ok'),
            @bad ? 'Invalid ruf URI(s): ' . join(', ', @bad) : 'Forensic report address(es) look valid',
            (@bad ? \@bad : $tag{ruf}));
    }
    for my $al (qw(adkim aspf)) {
        if (defined $tag{$al} && $tag{$al} !~ /\A[rs]\z/i) {
            push @checks, chk($al, 'error', "$al= must be r or s", "$al=$tag{$al}");
        }
    }
    if (defined $tag{pct} && ($tag{pct} !~ /\A\d{1,3}\z/ || $tag{pct} > 100)) {
        push @checks, chk('pct', 'error', 'pct= must be 0-100', "pct=$tag{pct}");
    }

    # External destination authorization (RFC 7489 7.1) for off-domain rua/ruf.
    my @uris;
    push @uris, split /\s*,\s*/, $tag{rua} if defined $tag{rua};
    push @uris, split /\s*,\s*/, $tag{ruf} if defined $tag{ruf};
    _external_auth($res, $domain, \@uris, '_report._dmarc', 'v=DMARC1', \@checks);

    return result($record, \@checks, \@dm);
}

# For each off-domain mailto: report address, verify the external domain has
# published the authorization record  <domain>.<suffix>.<external>  TXT <ver>.
sub _external_auth {
    my ($res, $domain, $uris, $suffix, $ver, $checks) = @_;
    my %ext;
    for my $u (@$uris) {
        my ($d) = $u =~ /\Amailto:[^@]+@([^!,\s]+)/i;
        next unless defined $d;
        $d = lc $d; $d =~ s/\.\z//;
        next if $d eq '' || $d eq $domain;
        next unless $d =~ /\A[a-z0-9.-]+\z/;
        $ext{$d} = 1;
    }
    for my $d (sort keys %ext) {
        my $host = "$domain.$suffix.$d";
        my @txt  = $res->txt($host);
        my @okr  = grep { /\A\Q$ver\E/i } @txt;
        push @$checks, @okr
            ? chk('external-auth', 'ok',
                  "External destination $d authorizes reports from $domain", $host)
            : chk('external-auth', 'error',
                  "External destination $d is not authorized - publish $host TXT \"$ver;\"",
                  $host);
    }
}

sub _bad_uris {
    my ($list) = @_;
    my @bad;
    for my $u (split /\s*,\s*/, $list) {
        next if $u eq '';
        my $base = $u; $base =~ s/!\w+\z//;
        push @bad, $u unless $base =~ m{\Amailto:[^@\s]+@[^@\s]+\.[^@\s]+\z}i
                           || $base =~ m{\Ahttps?://\S+\z}i;
    }
    return @bad;
}

# ---- TLS-RPT -------------------------------------------------------------
sub validate_tlsrpt {
    my ($res, $domain, $provided) = @_;
    my @checks;
    my $host = "_smtp._tls.$domain";
    my @txt = $res->txt($host);
    my @t = grep { /\Av=TLSRPTv1\b/i } @txt;

    if (@t == 0)   { push @checks, chk('published', 'error', "No TLS-RPT record at $host", (@txt ? \@txt : undef)); }
    elsif (@t > 1) { push @checks, chk('published', 'error', 'Multiple TLS-RPT records (must be one)', \@t); }
    else           { push @checks, chk('published', 'ok', "TLS-RPT record published at $host", $t[0]); }

    my $record = (defined $provided && $provided ne '') ? $provided : ($t[0] || '');
    return result($record, \@checks, \@t) if $record eq '';

    push @checks, ($record =~ /\Av=TLSRPTv1\s*;/i)
        ? chk('version', 'ok', 'Begins with v=TLSRPTv1')
        : chk('version', 'error', 'Must begin with "v=TLSRPTv1;"');

    my ($rua) = $record =~ /\brua=\s*([^;]+)/i;
    if (!defined $rua || $rua eq '') {
        push @checks, chk('rua', 'error', 'No rua= destination');
    } else {
        my @bad;
        for my $u (split /\s*,\s*/, $rua) {
            push @bad, $u unless $u =~ m{\Amailto:[^@\s]+@[^@\s]+\.[^@\s]+\z}i
                               || $u =~ m{\Ahttps://\S+\z}i;
        }
        push @checks, @bad
            ? chk('rua', 'error', 'Invalid rua destination(s): ' . join(', ', @bad), \@bad)
            : chk('rua', 'ok', 'Report destination(s) look valid', $rua);

        # External destination authorization (RFC 8460 3) for off-domain mailto.
        _external_auth($res, $domain, [ split /\s*,\s*/, $rua ],
                       '_report._smtp._tls', 'v=TLSRPTv1', \@checks);
    }
    return result($record, \@checks, \@t);
}

# ---- MTA-STS (DNS + HTTPS policy) ---------------------------------------
sub validate_mtasts {
    my ($res, $domain, $provided) = @_;
    my @checks;
    my $host = "_mta-sts.$domain";
    my @txt = $res->txt($host);
    my @t = grep { /\Av=STSv1\b/i } @txt;

    if (@t == 0)   { push @checks, chk('dns', 'error', "No MTA-STS TXT record at $host", (@txt ? \@txt : undef)); }
    elsif (@t > 1) { push @checks, chk('dns', 'error', 'Multiple MTA-STS TXT records (must be one)', \@t); }
    else {
        my ($id) = $t[0] =~ /\bid=\s*([A-Za-z0-9]+)/i;
        push @checks, $id
            ? chk('dns', 'ok', "MTA-STS TXT published (id=$id)", $t[0])
            : chk('dns', 'error', 'MTA-STS TXT present but missing id=', $t[0]);
    }

    my $phost = "mta-sts.$domain";
    my $url = "https://$phost/.well-known/mta-sts.txt";
    my $r = http_get($phost, '/.well-known/mta-sts.txt');
    if (!$r->{ok}) {
        push @checks, chk('policy-https', 'error', "Could not fetch $url", $r->{error} || 'connection failed');
        return result($t[0] || '', \@checks, \@t);
    }
    push @checks, chk('policy-tls', ($r->{cert_ok} ? 'ok' : 'error'),
        ($r->{cert_ok} ? "Valid TLS certificate for $phost"
                       : "TLS certificate for $phost did not validate"),
        ($r->{cert_ok} ? undef : ($r->{cert_error} || undef)));
    if ($r->{code} != 200) {
        push @checks, chk('policy-https', 'error', "Policy file returned HTTP $r->{code}", "HTTP $r->{code}");
        return result($t[0] || '', \@checks, \@t);
    }

    my %pol;
    for my $line (split /\r?\n/, $r->{body}) {
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '';
        my ($k, $v) = split /\s*:\s*/, $line, 2;
        next unless defined $k && defined $v;
        push @{ $pol{lc $k} }, $v;
    }
    my $pv = $pol{version}[0] // '';
    push @checks, ($pv =~ /\ASTSv1\z/i)
        ? chk('policy-version', 'ok', 'version: STSv1')
        : chk('policy-version', 'error', 'policy "version" must be STSv1', ($pv ne '' ? $pv : '(missing)'));
    my $mode = lc($pol{mode}[0] // '');
    if ($mode =~ /\A(enforce|testing|none)\z/) {
        push @checks, chk('policy-mode', ($mode eq 'enforce' ? 'ok' : 'warning'), "mode: $mode", $mode);
    } else {
        push @checks, chk('policy-mode', 'error', 'mode must be enforce, testing or none',
            ($mode ne '' ? $mode : '(missing)'));
    }
    my @mx = @{ $pol{mx} || [] };
    push @checks, @mx
        ? chk('policy-mx', 'ok', scalar(@mx) . ' mx host pattern(s) listed', \@mx)
        : chk('policy-mx', 'error', 'policy has no mx: lines');
    if (defined $pol{max_age}[0] && $pol{max_age}[0] =~ /\A\d+\z/) {
        push @checks, chk('policy-max-age', 'ok', "max_age: $pol{max_age}[0]", $pol{max_age}[0]);
    } else {
        push @checks, chk('policy-max-age', 'error', 'max_age must be a number of seconds',
            (defined $pol{max_age}[0] ? $pol{max_age}[0] : '(missing)'));
    }

    my @realmx = map { (split /\s+/, $_)[1] } $res->mx($domain);
    if (@realmx && @mx) {
        my @uncovered;
        for my $m (@realmx) {
            $m =~ s/\.\z//;
            my $ok = 0;
            for my $pat (@mx) {
                (my $pp = lc $pat) =~ s/\.\z//;
                if ($pp =~ /\A\*\.(.+)\z/) { $ok = 1 if lc($m) =~ /\.\Q$1\E\z/; }
                else { $ok = 1 if lc($m) eq $pp; }
            }
            push @uncovered, $m unless $ok;
        }
        push @checks, @uncovered
            ? chk('mx-coverage', 'warning', 'MX not covered by policy: ' . join(', ', @uncovered),
                  { mx => \@realmx, policy => \@mx })
            : chk('mx-coverage', 'ok', 'All MX hosts are covered by the policy', \@realmx);
    }
    return result($t[0] || '', \@checks, \@t);
}

# ---- minimal HTTPS GET ---------------------------------------------------
sub http_get {
    my ($host, $path) = @_;
    ($host) = $host =~ /\A([a-z0-9.-]+)\z/i;
    return { ok => 0, error => 'bad host' } unless $host;
    my %r = (ok => 0, code => 0, body => '', cert_ok => 0, error => '', cert_error => '');

    for my $verify (1, 0) {
        my $sock = IO::Socket::SSL->new(
            PeerHost        => $host,
            PeerPort        => 443,
            Timeout         => 10,
            SSL_hostname    => $host,
            SSL_verify_mode => $verify ? SSL_VERIFY_PEER() : SSL_VERIFY_NONE(),
        );
        if (!$sock) {
            if ($verify) { $r{cert_error} = "$SSL_ERROR"; next; }
            $r{error} = "$SSL_ERROR" || "$!";
            return \%r;
        }
        $r{cert_ok} = $verify;
        print $sock "GET $path HTTP/1.0\r\nHost: $host\r\n"
            . "User-Agent: Hyena-validator/$VERSION\r\nConnection: close\r\n\r\n";
        my $resp = '';
        eval {
            local $SIG{ALRM} = sub { die "timeout\n" };
            alarm 12;
            local $/;
            $resp = <$sock> // '';
            alarm 0;
            1;
        } or $r{error} = ($@ || 'read error');
        close $sock;
        my ($head, $b) = split /\r?\n\r?\n/, $resp, 2;
        $head ||= '';
        my ($code) = $head =~ m{\AHTTP/\d\.\d\s+(\d+)};
        my ($ctype) = $head =~ /^content-type:\s*([^\r\n;]+)/im;
        $r{ok} = 1; $r{code} = $code || 0; $r{body} = defined $b ? $b : '';
        $r{ctype} = defined $ctype ? lc($ctype) : '';
        return \%r;
    }
    return \%r;
}

1;
