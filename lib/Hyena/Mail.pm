package Hyena::Mail;
# Hyena DMARC Reporting Suite - minimal IMAP/POP3 over SSL client.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Implemented directly on IO::Socket::SSL to keep external dependencies
# to a minimum (no Net::IMAP::* / Mail::* required).
#
use strict;
use warnings;
use IO::Socket::SSL;

our $VERSION = '1.0.0';

sub new {
    my ($class, %args) = @_;
    my $self = bless {
        host     => $args{host},
        port     => $args{port},
        username => $args{username},
        password => $args{password},
        protocol => lc($args{protocol} || 'imap'),
        ssl      => defined $args{ssl} ? $args{ssl} : 1,
        folder   => $args{folder} || 'INBOX',
        timeout  => $args{timeout} || 30,
        debug    => $args{debug} || 0,
        _tag     => 0,
    }, $class;
    return $self;
}

sub _connect_socket {
    my ($self) = @_;
    my $port = $self->{port} || ($self->{protocol} eq 'pop3' ? 995 : 993);
    my $sock;
    if ($self->{ssl}) {
        $sock = IO::Socket::SSL->new(
            PeerHost        => $self->{host},
            PeerPort        => $port,
            Timeout         => $self->{timeout},
            SSL_verify_mode => SSL_VERIFY_NONE,
        ) or die "SSL connect to $self->{host}:$port failed: $!, $SSL_ERROR\n";
    } else {
        require IO::Socket::INET;
        $sock = IO::Socket::INET->new(
            PeerHost => $self->{host},
            PeerPort => $port,
            Timeout  => $self->{timeout},
        ) or die "Connect to $self->{host}:$port failed: $!\n";
    }
    $sock->autoflush(1);
    $self->{sock} = $sock;
    return $sock;
}

sub _dbg { my ($self, $d, $m) = @_; print STDERR "[$d] $m\n" if $self->{debug}; }

# ---------------------------------------------------------------------------
# Public API: connect, fetch_dmarc_messages(callback), disconnect
# ---------------------------------------------------------------------------

sub connect {
    my ($self) = @_;
    $self->_connect_socket;
    if ($self->{protocol} eq 'pop3') {
        $self->_pop3_login;
    } else {
        $self->_imap_login;
    }
    return 1;
}

# UIDVALIDITY of the selected IMAP folder (undef for POP3). If this changes,
# previously stored UIDs are no longer valid and the caller should reset state.
sub uidvalidity { $_[0]->{uidvalidity} }

# Iterate messages whose Subject matches $pattern (compiled regex or string).
# For each matching message, calls $cb->($raw_message_string, $meta_hashref).
# $meta contains: id (uid/num), key (STABLE identifier for dedupe) and subject.
# Optional \%opts: { skip => \%seen_keys } - messages whose stable key is in the
# skip hash are not downloaded at all. Returns number of matched messages.
sub fetch_matching {
    my ($self, $pattern, $cb, $opts) = @_;
    $opts ||= {};
    my $skip = $opts->{skip} || {};
    my $re = ref($pattern) eq 'Regexp' ? $pattern : qr/$pattern/i;
    if ($self->{protocol} eq 'pop3') {
        return $self->_pop3_fetch_matching($re, $cb, $skip);
    } else {
        return $self->_imap_fetch_matching($re, $cb, $skip);
    }
}

sub delete_message {
    my ($self, $id) = @_;
    if ($self->{protocol} eq 'pop3') {
        $self->_pop3_cmd("DELE $id");
    } else {
        my $tag = $self->_imap_cmd("UID STORE $id +FLAGS (\\Deleted)");
    }
}

sub disconnect {
    my ($self) = @_;
    return unless $self->{sock};
    eval {
        if ($self->{protocol} eq 'pop3') {
            $self->_pop3_cmd("QUIT");
        } else {
            $self->_imap_cmd("EXPUNGE");
            $self->_imap_cmd("LOGOUT");
        }
    };
    close($self->{sock});
    delete $self->{sock};
}

# ---------------------------------------------------------------------------
# IMAP implementation
# ---------------------------------------------------------------------------

sub _imap_readline {
    my ($self) = @_;
    my $sock = $self->{sock};
    my $line = <$sock>;
    die "IMAP connection closed unexpectedly\n" unless defined $line;
    $line =~ s/\r?\n$//;
    $self->_dbg('IMAP<', $line);
    return $line;
}

# Send command, read until tagged response. Returns (status, \@lines)
sub _imap_cmd {
    my ($self, $cmd) = @_;
    my $tag = sprintf('H%04d', ++$self->{_tag});
    my $sock = $self->{sock};
    $self->_dbg('IMAP>', "$tag $cmd");
    print $sock "$tag $cmd\r\n";
    my @lines;
    while (1) {
        my $line = $self->_imap_readline;
        if ($line =~ /^$tag\s+(OK|NO|BAD)\s*(.*)$/i) {
            return (uc($1), \@lines, $2);
        }
        push @lines, $line;
    }
}

sub _imap_login {
    my ($self) = @_;
    my $greet = $self->_imap_readline;   # * OK greeting
    my ($st) = $self->_imap_cmd(sprintf('LOGIN %s %s',
        _imap_quote($self->{username}), _imap_quote($self->{password})));
    die "IMAP login failed\n" unless $st eq 'OK';
    my ($st2, $lines2) = $self->_imap_cmd("SELECT " . _imap_quote($self->{folder}));
    die "IMAP SELECT $self->{folder} failed\n" unless $st2 eq 'OK';
    # Capture UIDVALIDITY so UIDs can be used as stable dedupe keys.
    for my $l (@$lines2) {
        if ($l =~ /\[UIDVALIDITY\s+(\d+)\]/i) { $self->{uidvalidity} = $1; last; }
    }
    return 1;
}

sub _imap_quote {
    my $s = shift // '';
    $s =~ s/(["\\])/\\$1/g;
    return "\"$s\"";
}

sub _imap_fetch_matching {
    my ($self, $re, $cb, $skip) = @_;
    $skip ||= {};
    my $uv = $self->{uidvalidity} // 0;
    # Get all UIDs
    my ($st, $lines) = $self->_imap_cmd("UID SEARCH ALL");
    return 0 unless $st eq 'OK';
    my @uids;
    for my $l (@$lines) {
        if ($l =~ /^\*\s+SEARCH\s+(.*)$/i) {
            push @uids, grep { /^\d+$/ } split /\s+/, $1;
        }
    }
    my $matched = 0;
    for my $uid (@uids) {
        my $key = "imap:$uv:$uid";
        next if $skip->{$key};   # already fetched in a previous run
        # Fetch the Subject header first to test the pattern cheaply.
        my $subj = $self->_imap_fetch_subject($uid);
        next unless defined $subj && $subj =~ $re;
        my $raw = $self->_imap_fetch_body($uid);
        next unless defined $raw;
        $matched++;
        $cb->($raw, { id => $uid, key => $key, subject => $subj });
    }
    return $matched;
}

sub _imap_fetch_subject {
    my ($self, $uid) = @_;
    my ($st, $lines) = $self->_imap_cmd(
        "UID FETCH $uid (BODY.PEEK[HEADER.FIELDS (SUBJECT)])");
    return undef unless $st eq 'OK';
    my $subj = '';
    my $capture = 0;
    for my $l (@$lines) {
        if ($l =~ /Subject:\s*(.*)$/i) { $subj = $1; $capture = 1; next; }
        if ($capture && $l =~ /^\s+(.*)$/) { $subj .= ' ' . $1; next; }
        $capture = 0;
    }
    $subj = _decode_mime_words($subj);
    $subj =~ s/\s+$//;
    return $subj;
}

sub _imap_fetch_body {
    my ($self, $uid) = @_;
    # We need literal handling: BODY[] returns {size}\r\n<data>
    my $tag = sprintf('H%04d', ++$self->{_tag});
    my $sock = $self->{sock};
    my $cmd = "UID FETCH $uid (BODY.PEEK[])";
    $self->_dbg('IMAP>', "$tag $cmd");
    print $sock "$tag $cmd\r\n";
    my $raw;
    while (1) {
        my $line = <$sock>;
        die "IMAP closed during fetch\n" unless defined $line;
        if ($line =~ /\{(\d+)\}\r?\n$/) {
            my $len = $1;
            my $buf = '';
            while (length($buf) < $len) {
                my $chunk;
                my $r = read($sock, $chunk, $len - length($buf));
                last unless $r;
                $buf .= $chunk;
            }
            $raw = $buf;
            # consume trailing of this response line until tagged completion
            next;
        }
        $line =~ s/\r?\n$//;
        if ($line =~ /^$tag\s+(OK|NO|BAD)/i) { last; }
    }
    return $raw;
}

# ---------------------------------------------------------------------------
# POP3 implementation
# ---------------------------------------------------------------------------

sub _pop3_readline {
    my ($self) = @_;
    my $sock = $self->{sock};
    my $line = <$sock>;
    die "POP3 connection closed\n" unless defined $line;
    $line =~ s/\r?\n$//;
    $self->_dbg('POP3<', $line);
    return $line;
}

sub _pop3_cmd {
    my ($self, $cmd) = @_;
    my $sock = $self->{sock};
    $self->_dbg('POP3>', $cmd);
    print $sock "$cmd\r\n";
    my $resp = $self->_pop3_readline;
    die "POP3 command failed ($cmd): $resp\n" if $resp =~ /^-ERR/;
    return $resp;
}

# Read a multiline response terminated by a lone "."
sub _pop3_read_multiline {
    my ($self) = @_;
    my $sock = $self->{sock};
    my @lines;
    while (1) {
        my $line = <$sock>;
        die "POP3 closed during multiline\n" unless defined $line;
        $line =~ s/\r?\n$//;
        last if $line eq '.';
        $line =~ s/^\.//;   # de-stuff leading dot
        push @lines, $line;
    }
    return \@lines;
}

sub _pop3_login {
    my ($self) = @_;
    my $greet = $self->_pop3_readline;   # +OK greeting
    $self->_pop3_cmd("USER $self->{username}");
    $self->_pop3_cmd("PASS $self->{password}");
    return 1;
}

sub _pop3_fetch_matching {
    my ($self, $re, $cb, $skip) = @_;
    $skip ||= {};
    my %uidl = $self->_pop3_uidl_map;    # message-number => stable UIDL
    my $stat = $self->_pop3_cmd("STAT");
    my ($count) = $stat =~ /^\+OK\s+(\d+)/;
    $count ||= 0;
    my $matched = 0;
    for my $n (1 .. $count) {
        # Prefer the stable UIDL; fall back to the (session-local) number.
        my $key = exists $uidl{$n} ? "pop3:$uidl{$n}" : "pop3:n$n";
        next if $skip->{$key};
        # TOP n 0 -> headers only
        $self->_pop3_cmd("TOP $n 0");
        my $hdr = $self->_pop3_read_multiline;
        my $subj = _extract_subject($hdr);
        next unless defined $subj && $subj =~ $re;
        $self->_pop3_cmd("RETR $n");
        my $body = $self->_pop3_read_multiline;
        my $raw = join("\r\n", @$body);
        $matched++;
        $cb->($raw, { id => $n, key => $key, subject => $subj });
    }
    return $matched;
}

# Returns a hash message-number => UIDL. Empty if the server lacks UIDL.
sub _pop3_uidl_map {
    my ($self) = @_;
    my %map;
    eval {
        $self->_pop3_cmd("UIDL");
        my $lines = $self->_pop3_read_multiline;
        for my $l (@$lines) {
            if ($l =~ /^(\d+)\s+(\S+)/) { $map{$1} = $2; }
        }
        1;
    };
    return %map;
}

sub _extract_subject {
    my ($lines) = @_;
    my $subj = '';
    my $capture = 0;
    for my $l (@$lines) {
        if ($l =~ /^Subject:\s*(.*)$/i) { $subj = $1; $capture = 1; next; }
        if ($capture && $l =~ /^\s+(.*)$/) { $subj .= ' ' . $1; next; }
        $capture = 0 if $l =~ /^\S/;
    }
    return _decode_mime_words($subj);
}

# ---------------------------------------------------------------------------
# MIME helpers (shared)
# ---------------------------------------------------------------------------

sub _decode_mime_words {
    my ($str) = @_;
    return $str unless defined $str;
    require MIME::Base64;
    $str =~ s{=\?([^?]+)\?([BbQq])\?([^?]*)\?=}{
        my ($cs, $enc, $data) = ($1, uc($2), $3);
        if ($enc eq 'B') {
            MIME::Base64::decode_base64($data);
        } else {
            $data =~ s/_/ /g;
            $data =~ s/=([0-9A-Fa-f]{2})/chr(hex($1))/ge;
            $data;
        }
    }ge;
    return $str;
}

1;
