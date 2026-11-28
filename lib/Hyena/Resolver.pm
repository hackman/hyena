package Hyena::Resolver;
# Hyena DMARC Reporting Suite - minimal pure-Perl DNS resolver.
# VERSION 1.0.0
# Copyright (C) 2025 Marian Marinov
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Resolves A / AAAA / MX / TXT / CNAME / NS over UDP using only core modules
# (no Net::DNS). Handles DNS name compression. Taint-safe.
#
use strict;
use warnings;
use Socket;
use IO::Socket::INET;

our $VERSION = '1.0.0';

my %TYPE = (A => 1, NS => 2, CNAME => 5, MX => 15, TXT => 16, AAAA => 28);

sub new {
    my ($class, %o) = @_;
    my $server = $o{server} || _resolv_conf() || '1.1.1.1';
    # untaint the nameserver address
    ($server) = $server =~ /\A([0-9A-Fa-f:.]+)\z/;
    $server ||= '1.1.1.1';
    return bless { server => $server, timeout => $o{timeout} || 5 }, $class;
}

sub server { $_[0]->{server} }

sub _resolv_conf {
    open(my $fh, '<', '/etc/resolv.conf') or return undef;
    while (my $l = <$fh>) {
        if ($l =~ /^\s*nameserver\s+(\S+)/) { close $fh; return $1; }
    }
    close $fh;
    return undef;
}

# query($name, $type) -> (\@records, $rcode)
#   TXT  -> each record is the concatenated text
#   MX   -> "<pref> <host>"
#   A/AAAA -> address string
sub query {
    my ($self, $name, $type) = @_;
    my $qt = $TYPE{uc $type} or die "unknown DNS type: $type\n";
    $name =~ s/\.\z//;
    my $id = int(rand(65536));
    # header: id, flags(RD), qd=1, an=0, ns=0, ar=1 (EDNS0 OPT below)
    my $pkt = pack('n C2 n4', $id, 0x01, 0x00, 1, 0, 0, 1);
    for my $label (split /\./, $name) {
        $label = substr($label, 0, 63);
        $pkt .= pack('C', length $label) . $label;
    }
    $pkt .= pack('C', 0) . pack('n2', $qt, 1);   # root, qtype, qclass=IN
    # EDNS0 OPT record advertising a 4096-byte UDP buffer so larger RRsets
    # (e.g. big TXT/SPF) are not truncated.
    $pkt .= pack('C n n N n', 0, 41, 4096, 0, 0);

    my $sock = IO::Socket::INET->new(
        PeerAddr => $self->{server}, PeerPort => 53,
        Proto => 'udp', Timeout => $self->{timeout},
    ) or return ([], -1);
    $sock->send($pkt);

    my $rin = '';
    vec($rin, fileno($sock), 1) = 1;
    my $resp = '';
    if (select($rin, undef, undef, $self->{timeout})) {
        $sock->recv($resp, 8192);
    }
    close $sock;
    return ([], -1) unless length $resp >= 12;
    return $self->_parse($resp, uc $type, $qt);
}

# Convenience wrappers returning just the list.
sub txt   { my ($s,$n)=@_; (my $r)=$s->query($n,'TXT');   @$r }
sub mx    { my ($s,$n)=@_; (my $r)=$s->query($n,'MX');    @$r }
sub a     { my ($s,$n)=@_; (my $r)=$s->query($n,'A');     @$r }
sub aaaa  { my ($s,$n)=@_; (my $r)=$s->query($n,'AAAA');  @$r }

sub _parse {
    my ($self, $data, $type, $qt) = @_;
    my ($id, $flags, $qd, $an, $ns, $ar) = unpack('n6', substr($data, 0, 12));
    my $rcode = $flags & 0x0F;
    my $off = 12;
    # skip question section
    for (1 .. $qd) {
        (undef, $off) = _read_name($data, $off);
        $off += 4;
    }
    my @out;
    for (1 .. $an) {
        (my $name, $off) = _read_name($data, $off);
        last if $off + 10 > length $data;
        my ($t, $class, $ttl, $rdlen) = unpack('n n N n', substr($data, $off, 10));
        $off += 10;
        my $rdoff = $off;
        $off += $rdlen;
        next unless $t == $qt;
        if ($type eq 'TXT') {
            my $rd = substr($data, $rdoff, $rdlen);
            my ($p, $s) = (0, '');
            while ($p < length $rd) {
                my $l = ord substr($rd, $p, 1); $p++;
                $s .= substr($rd, $p, $l); $p += $l;
            }
            push @out, $s;
        } elsif ($type eq 'A') {
            push @out, join('.', unpack('C4', substr($data, $rdoff, 4)));
        } elsif ($type eq 'AAAA') {
            push @out, _fmt_ipv6(substr($data, $rdoff, 16));
        } elsif ($type eq 'MX') {
            my $pref = unpack('n', substr($data, $rdoff, 2));
            my ($h) = _read_name($data, $rdoff + 2);
            push @out, "$pref $h";
        } elsif ($type eq 'CNAME' || $type eq 'NS') {
            my ($h) = _read_name($data, $rdoff);
            push @out, $h;
        }
    }
    return (\@out, $rcode);
}

# Read a (possibly compressed) DNS name. Returns (name, offset_after_name).
sub _read_name {
    my ($data, $off) = @_;
    my @labels;
    my $end;
    my $guard = 0;
    while (1) {
        last if $off >= length $data;
        last if $guard++ > 128;                 # loop protection
        my $len = ord substr($data, $off, 1);
        if ($len == 0) { $end = $off + 1 unless defined $end; last; }
        if (($len & 0xC0) == 0xC0) {
            $end = $off + 2 unless defined $end;
            $off = unpack('n', substr($data, $off, 2)) & 0x3FFF;
            next;
        }
        push @labels, substr($data, $off + 1, $len);
        $off += 1 + $len;
    }
    $end = $off unless defined $end;
    return (join('.', @labels), $end);
}

sub _fmt_ipv6 {
    my ($bytes) = @_;
    return '::' unless length $bytes == 16;
    return join(':', map { sprintf('%x', $_) } unpack('n8', $bytes));
}

1;
