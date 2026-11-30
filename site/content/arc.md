# ARC — Authenticated Received Chain setup

**What is ARC?** Even with perfectly configured setup, one that you have verified with
Hyena, your mail can still fail verification. The reason for that might be that your
e-mail has been forwarder or passed via multiple MTAs on the way to its final destination.
In such cases, if you have control over the intermediary MTA, you can configure them 
to preserve the signing and sign the messages with their own valid keys.

**ARC** ([RFC 8617](https://www.rfc-editor.org/rfc/rfc8617)) preserves SPF/DKIM/DMARC
authentication results across **intermediaries** (mailing lists, forwarders,
aliases, security gateways). When your server forwards a message it usually
breaks SPF (new source IP) and can break DKIM (modified body/headers), so DMARC
would fail at the next hop. ARC lets your server record the authentication
results it saw **before** it touched the message and cryptographically seal them,
so a trusting receiver can still accept legitimately-forwarded mail.

> For the full protocol explanation (the `ARC-Authentication-Results`,
> `ARC-Message-Signature` and `ARC-Seal` headers, instance numbers and the
> `cv=` chain state) see the summary in the project notes and
> [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617).

---

## Do you actually need to sign ARC?

- **Yes** — if your server **forwards or re-mails** other people's messages:
  mailing-list managers, `~/.forward`/aliases, role accounts that redirect,
  inbound gateways/filters that re-inject, or any "remailer".
- **Not really** — if your server only **originates** your own mail. You already
  sign that with DKIM; you don't seal your own outbound. You still *benefit* from
  ARC because large receivers honour the ARC seals added by forwarders of your
  mail.

ARC is **advisory**: a receiver only trusts your seal if your domain has a good
reputation. Deploy it on the hosts that forward, and keep DKIM/SPF/DMARC correct.

---

## 1. The DNS key (shared with DKIM)

ARC signs with the **same key format as DKIM**. Publish a public key under an ARC
selector (commonly `arc`):

```
arc._domainkey.example.com.  IN TXT  "v=DKIM1; k=rsa; p=MIGfMA0GCSq...AQAB"
```

**Important** give every intermediary MTA their own key, so you don't end up with 
a message that was signed by multiple servers but with the same key.

Using a dedicated selector allows you to rotate it independently of your primary 
DKIM selector. A 2048-bit RSA key is recommended (split the TXT into 255-char 
strings as usual). You can generate a key with `opendkim-genkey`/`openarc-genkey`
(below) or `openssl`.

---

## 2. Exim

Modern Exim (4.93+) ships with ARC built in when DKIM support is enabled. Check:

```
exim -bV | grep -i arc        # expect "Support for: ... ARC ..."
```

### 2.1 Verify the incoming chain and add Authentication-Results

In the DATA ACL, verify any existing ARC chain and write an
`Authentication-Results:` header (ARC signing reuses it). SPF, DKIM and DMARC
must have been evaluated earlier for `${authresults}` to include them.

```exim
# in the main config
acl_smtp_data = acl_check_data

acl_check_data:
  # Validate an existing ARC chain; sets $arc_state (pass|fail|none|...)
  warn
    verify = arc

  # Prepend our Authentication-Results (includes arc=, dkim=, spf=, dmarc=, iprev=)
  warn
    add_header = :at_start:${authresults {$primary_hostname}}

  accept
```

After this runs, `$arc_state` is `pass`, `none` (no prior chain) or `fail`, and
`$arc_domains` lists the sealing domains.

### 2.2 Seal (sign) on the outbound transport

Add `arc_sign` to the `smtp` transport that **forwards/relays** mail onward. Exim
adds a new ARC set only when the chain is still valid (`cv=pass` or `cv=none`):

```exim
remote_smtp:
  driver = smtp
  # arc_sign = <signing domain> : <selector> : <private key>
  arc_sign = example.com : arc : /etc/exim4/arc.private.key
```

- The signing domain should be a domain you control (it needs the
  `arc._domainkey` record above).
- The third field is the private key — a path beginning with `/` is read as a
  file, otherwise it is treated as inline PEM (e.g. `${readfile{...}}`).
- Protect the key: `chown Debian-exim /etc/exim4/arc.private.key && chmod 640`.

Reload Exim after the change.

---

## 3. Postfix

Postfix has **no native ARC** — add it with a milter. The canonical choice is
**OpenARC** (Trusted Domain Project, sibling of OpenDKIM); **rspamd** is a modern
alternative.

### 3.1 OpenARC milter

Generate a key (same format as DKIM):

```sh
mkdir -p /etc/openarc
openarc-genkey -D /etc/openarc -d example.com -s arc
# -> /etc/openarc/arc.private  and  /etc/openarc/arc.txt (the DNS record)
chown openarc:openarc /etc/openarc/arc.private
chmod 600 /etc/openarc/arc.private
```

Publish the contents of `arc.txt` as the `arc._domainkey.example.com` TXT record.

`/etc/openarc.conf`:

```
Syslog              yes
Socket              inet:8894@localhost
PidFile             /run/openarc/openarc.pid
UserID              openarc:openarc

Mode                sv                 # s=sign, v=verify, sv=both (use on forwarders)
Domain              example.com
Selector            arc
KeyFile             /etc/openarc/arc.private
SignatureAlgorithm  rsa-sha256
Canonicalization    relaxed/relaxed

# Must match the authserv-id in the Authentication-Results header written by
# your OpenDKIM/OpenDMARC milters, so OpenARC trusts and reuses those results.
AuthservID          mail.example.com

# Do not seal mail from these trusted hosts (optional)
# PeerList          127.0.0.1, 10.0.0.0/8
```

> **Milter order matters.** OpenARC seals based on the `Authentication-Results:`
> header added by earlier milters, so it must run **last** — after OpenDKIM and
> OpenDMARC (or whatever writes your Authentication-Results).

`/etc/postfix/main.cf`:

```
milter_default_action = accept
milter_protocol       = 6

# 8891 = OpenDKIM, 8893 = OpenDMARC, 8894 = OpenARC (LAST)
smtpd_milters     = inet:localhost:8891, inet:localhost:8893, inet:localhost:8894
non_smtpd_milters = $smtpd_milters
```

Enable and restart:

```sh
systemctl enable --now openarc
systemctl restart postfix
```

### 3.2 rspamd (alternative)

If you already run rspamd as a Postfix milter, enable its ARC module instead of
OpenARC — `/etc/rspamd/local.d/arc.conf`:

```
enabled = true;
# reuse (or create) a signing key; same format as DKIM
selector = "arc";
path = "/var/lib/rspamd/arc/$domain.$selector.key";
# seal mail you relay for authenticated users / internal networks
allow_username_mismatch = true;
sign_authenticated = true;
sign_networks = "10.0.0.0/8, 192.168.0.0/16";
```

Postfix then talks to rspamd's milter:

```
smtpd_milters     = inet:localhost:11332
non_smtpd_milters = $smtpd_milters
milter_protocol   = 6
milter_default_action = accept
```

Do **not** run both OpenARC and the rspamd ARC module — pick one.

---

## 4. Verify it works

Forward a test message through your server to a mailbox you can inspect (e.g.
Gmail → *Show original*, or your own IMAP). You should see, in the delivered
message, a new **top** ARC set added by your domain:

```
ARC-Seal: i=2; a=rsa-sha256; d=example.com; s=arc; cv=pass; b=...
ARC-Message-Signature: i=2; a=rsa-sha256; d=example.com; s=arc; bh=...; b=...
ARC-Authentication-Results: i=2; mail.example.com;
    dkim=pass header.d=sender.com; spf=pass; dmarc=pass
```

- `cv=pass` on the newest seal (or `cv=none` if yours is the first hop) means the
  chain is intact.
- At the receiver, a DMARC override via ARC appears in **aggregate (RUA)**
  reports as a `policy_evaluated` with a `<reason>` of type `local_policy`
  (often noted `arc=pass`) — i.e. "SPF/DKIM failed but delivered". Those rows in
  your Hyena DMARC view are usually forwarded mail accepted on the strength of a
  trusted ARC chain.

---

## 5. Caveats

- ARC does **not** replace SPF/DKIM/DMARC — keep them correct. It only helps the
  **forwarding** case.
- Your seal is only as useful as your domain's reputation; a brand-new domain's
  ARC chain carries little weight.
- Once any hop sets `cv=fail`, the chain is broken for everyone downstream, so
  verify before you sign (both Exim's `verify = arc` and OpenARC `Mode sv` do
  this automatically).
