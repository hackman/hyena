# Hyena — Domain / DNS Setup for DMARC and TLS-RPT

> **Website &amp; documentation:** https://hyena.1h.cx
>
> 🛠 **Prefer a form?** Generate every record on this page with the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html) —
> [SPF](https://hyena.1h.cx/dns-tools.html#sec-spf) ·
> [DKIM](https://hyena.1h.cx/dns-tools.html#sec-dkim) ·
> [DMARC](https://hyena.1h.cx/dns-tools.html#sec-dmarc) ·
> [TLS-RPT](https://hyena.1h.cx/dns-tools.html#sec-tls) ·
> [MTA-STS](https://hyena.1h.cx/dns-tools.html#sec-mta) ·
> [BIMI](https://hyena.1h.cx/dns-tools.html#sec-bimi).

Hyena only *collects and displays* the reports that mailbox providers send you.
For those reports to be generated and delivered in the first place, you must
publish the right DNS records on each domain you want to monitor and point the
reporting addresses at the mailbox Hyena reads.

This document explains exactly what to configure for:

- **DMARC aggregate reports** (RUA) — the XML reports Hyena parses into the
  DMARC view.
- **SMTP TLS Reporting (TLS-RPT, RFC 8460)** — the JSON reports Hyena parses
  into the TLS view.

Throughout, replace `example.com` with your domain and
`dmarc@reports.example.com` / `tlsrpt@reports.example.com` with the mailbox(es)
you configured in `config/hyena.conf`.

---

## Contents

1. [How it fits together](#1-how-it-fits-together)
2. [The reporting mailbox](#2-the-reporting-mailbox)
3. [DMARC aggregate reports (RUA)](#3-dmarc-aggregate-reports-rua)
4. [Sending reports to a different domain (external destination)](#4-sending-reports-to-a-different-domain-external-destination)
5. [SMTP TLS Reporting (TLS-RPT)](#5-smtp-tls-reporting-tls-rpt)
6. [MTA-STS / DANE (what TLS-RPT reports on)](#6-mta-sts--dane-what-tls-rpt-reports-on)
7. [BIMI (brand logos)](#7-bimi-brand-logos)
8. [Verifying your records](#8-verifying-your-records)
9. [Mapping it back to Hyena](#9-mapping-it-back-to-hyena)
10. [Timing & expectations](#10-timing--expectations)
11. [Quick checklist](#11-quick-checklist)
12. [References (RFCs)](#12-references-rfcs)

---

## 1. How it fits together

```
          You publish DNS records                Receivers (Google, Microsoft, …)
          ┌───────────────────────┐              ┌──────────────────────────────┐
 DMARC →  │ _dmarc.example.com    │ ── rua= ───▶ │ generate daily XML aggregate │
          │   (rua=mailto:…)      │              │ reports, email them to rua   │
          └───────────────────────┘              └──────────────┬───────────────┘
 TLS-RPT →┌────────────────────────┐                            │
          │ _smtp._tls.example.com │ ─ rua= ───▶  generate daily JSON TLS reports
          │   (rua=mailto:…)       │                            │
          └────────────────────────┘                            ▼
                                               mailbox  dmarc@reports.example.com
                                                             │  (IMAP/POP3+SSL)
                                                             ▼
                                             hyena-fetch.pl → hyena-parse.pl → DB → UI
```

Receivers read your DNS records, produce reports once per day, and email them to
the addresses you listed. Hyena pulls those emails and parses them.

---

## 2. The reporting mailbox

Create (or reuse) a mailbox that will receive the reports, e.g.
`dmarc@reports.example.com`. You can use one mailbox for both DMARC and TLS-RPT,
or separate ones.

- It must be reachable over **IMAP or POP3 with SSL/TLS** (that is what
  `hyena-fetch.pl` connects to).
- Reports can be large and frequent; give it enough quota.
- Put its credentials in a `[mailbox:*]` section of `config/hyena.conf`.

> Using a mailbox **on the same domain** you are reporting (e.g. a `reports.example.com`
> address for `example.com`) is simplest, because it avoids the external-destination
> authorization step in §4.

---

## 3. DMARC aggregate reports (RUA) — RFC 7489

### 3.1 Prerequisites: SPF and DKIM (SPF: RFC 7208, DKIM: RFC 6376)

DMARC builds on SPF and DKIM. You should already publish:

- **SPF** (RFC 7208) — a TXT record on the domain, e.g.
  ```dns
  example.com.            IN TXT "v=spf1 a include:_spf.google.com -all"
  ```
- **DKIM** (RFC 6376) — a public key TXT record for each signing selector, e.g.
  ```dns
  selector1._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=MIIBIjANBg…"
  ```

  > 🛠 **Generate it:** create a DKIM key pair and record with the
  > [DNS record generator](https://hyena.1h.cx/dns-tools.html#sec-dkim)
  > (note: generating keys in a browser is for testing/convenience — prefer
  > `openssl` on your mail server for production).

Aggregate reports are produced even without SPF/DKIM, but the data is only
meaningful once your legitimate mail is authenticated and aligned.

> 🛠 **Generate it:** build an SPF record with the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html#sec-spf)
> (includes one-click Google Workspace / Microsoft 365 presets).

### 3.2 The DMARC record

Publish a TXT record at **`_dmarc.example.com`**:

```dns
_dmarc.example.com. IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@reports.example.com; fo=1; ri=86400; adkim=r; aspf=r"
```

> 🛠 **Generate it:** build a DMARC record with the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html#sec-dmarc).

Key tags:

| Tag | Meaning | Notes |
|-----|---------|-------|
| `v=DMARC1` | Version | Required, must be first |
| `p=` | Policy: `none` / `quarantine` / `reject` | Start at `none` while you tune |
| `rua=` | **Aggregate report address(es)** | **This is what Hyena ingests.** `mailto:` URI(s), comma-separated |
| `ruf=` | Forensic/failure report address | Optional; rarely sent, but Hyena parses them (AFRF, RFC 6591) when received |
| `ri=` | Requested report interval (seconds) | Default/typical `86400` (daily); receivers may ignore |
| `fo=` | Forensic options | `1` = report on any auth failure |
| `adkim=`,`aspf=` | Alignment mode | `r` relaxed (default) or `s` strict |
| `pct=` | Percentage of mail the policy applies to | Optional |

You can list several destinations:

```dns
rua=mailto:dmarc@reports.example.com,mailto:dmarc-archive@thirdparty.example
```

Optional size limit per message (receivers may split/withhold if exceeded):

```dns
rua=mailto:dmarc@reports.example.com!10m
```
(`!10m` = accept up to 10 MB.)

---

## 4. Sending reports to a different domain (external destination)

If the **rua/ruf mailbox domain differs** from the domain the DMARC record is
on, the receiving domain must *authorize* receiving those reports — otherwise
most receivers will refuse to send them (RFC 7489 §7.1).

Example: `example.com` wants reports delivered to `dmarc@reports.vendor.net`.
Because `vendor.net` ≠ `example.com`, publish this TXT record **on the
destination domain**:

```dns
example.com._report._dmarc.vendor.net. IN TXT "v=DMARC1;"
```

General form:

```
<reported-domain>._report._dmarc.<destination-domain>  IN TXT "v=DMARC1;"
```

- `<reported-domain>` = the domain whose DMARC record names the external address.
- `<destination-domain>` = the domain part of the `rua`/`ruf` mailbox.

If you keep the reporting mailbox on the **same** domain (or a subdomain you
control and host identically), you do **not** need this record.

> The same concept applies to TLS-RPT external destinations (see §5.2).

---

## 5. SMTP TLS Reporting (TLS-RPT) — RFC 8460

TLS-RPT lets sending mail servers tell you how TLS negotiation to **your inbound
mail servers (MX)** went — successes and failures. Hyena parses these into the
TLS view.

### 5.1 Prerequisites

- Your domain must **receive mail**: it needs `MX` records pointing at hosts
  that serve SMTP over TLS (STARTTLS).
- TLS-RPT is most useful alongside an enforced TLS policy — **MTA-STS** or
  **DANE** (see §6) — but a sending MTA will still emit TLS-RPT reports as long
  as the `_smtp._tls` record exists.

### 5.2 The TLS-RPT record

Publish a TXT record at **`_smtp._tls.example.com`**:

```dns
_smtp._tls.example.com. IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@reports.example.com"
```

> 🛠 **Generate it:** build a TLS-RPT record with the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html#sec-tls).

- `v=TLSRPTv1` — required, must be first.
- `rua=` — where to send the aggregate TLS reports. Supports:
  - `mailto:` — e.g. `rua=mailto:tlsrpt@reports.example.com` (what Hyena reads).
  - `https:` — e.g. `rua=https://tls.example.com/report` (HTTPS POST; Hyena does
    not implement an HTTPS receiver, so use `mailto:` for Hyena).
- Multiple destinations are comma-separated:
  ```dns
  rua=mailto:tlsrpt@reports.example.com,https://tls.example.com/ingest
  ```

**External destination note:** like DMARC, if the `mailto:` domain differs from
the reported domain, authorize it on the destination domain:

```
<reported-domain>._report._smtp._tls.<destination-domain> IN TXT "v=TLSRPTv1;"
```

Again, keeping the mailbox on your own domain avoids this.

---

## 6. MTA-STS / DANE (what TLS-RPT reports on)

TLS-RPT reports are far more valuable when you publish a TLS policy that sending
servers must honour. Two options:

### 6.1 MTA-STS — RFC 8461

Three pieces:

1. **Policy TXT record:**
   ```dns
   _mta-sts.example.com. IN TXT "v=STSv1; id=20240101T000000"
   ```
   (`id` is any changing string; bump it whenever you change the policy file.)

2. **Policy file over HTTPS** at
   `https://mta-sts.example.com/.well-known/mta-sts.txt`:
   ```
   version: STSv1
   mode: enforce
   mx: mx1.example.com
   mx: mx2.example.com
   max_age: 604800
   ```
   - `mode:` can be `enforce`, `testing`, or `none`. Use `testing` first.
   - `mx:` must list all your MX hostnames (wildcards like `*.example.com` allowed).

3. A valid TLS certificate on the `mta-sts.example.com` web host.

> 🛠 **Generate it:** build the MTA-STS TXT record **and** the policy file with the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html#sec-mta).

### 6.2 DANE (alternative/complement) — RFC 7672 (SMTP DANE), RFC 6698 (TLSA)

If you run DNSSEC, publish `TLSA` records for your MX hosts, e.g.:

```dns
_25._tcp.mx1.example.com. IN TLSA 3 1 1 <sha256-of-cert-or-key>
```

DANE requires a DNSSEC-signed zone. TLS-RPT will report DANE validation results
too.

> You do **not** need MTA-STS/DANE for Hyena to ingest TLS-RPT reports, but
> without a policy the reports mostly show "no policy found" and are less useful.

---

## 7. BIMI (brand logos)

BIMI (Brand Indicators for Message Identification) lets supporting mailbox
providers show your logo next to authenticated mail. It is **optional** and
**requires enforced DMARC**.

### 7.1 Prerequisites

- **DMARC must be enforced** on the domain: `p=quarantine` or `p=reject`
  (effectively `pct=100`). BIMI will not display under `p=none`.
- A brand logo in **SVG Tiny Portable/Secure (SVG Tiny 1.2 "tiny-ps")** — square
  `viewBox`, a `<title>`, no scripts, no external/raster references, hosted over
  **HTTPS**.
- For Gmail, Apple Mail and others to actually display it, a **Verified Mark
  Certificate (VMC)** — or a Common Mark Certificate (CMC) — in PEM form, hosted
  over HTTPS. VMCs are issued by specific CAs (e.g. DigiCert, Entrust) and embed
  the logo in an `id-pe-logotype` extension.

### 7.2 The BIMI record

Publish a TXT record at **`<selector>._bimi.<domain>`** (the default selector is
`default`, overridable by a `BIMI-Selector:` message header):

```dns
default._bimi.example.com. IN TXT "v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"
```

- `v=BIMI1` — required, first.
- `l=` — HTTPS URL of the **SVG logo**.
- `a=` — HTTPS URL of the **VMC/CMC** PEM (optional in the spec, but required by
  the big providers to display the logo). A record with neither `l=` nor `a=`
  is a valid "declination".

> 🛠 **Generate it:** build a BIMI record with the
> [DNS record generator](https://hyena.1h.cx/dns-tools.html#sec-bimi), and use
> its **Check / verify** to confirm the DNS record, the DMARC prerequisite, the
> SVG logo, and the VMC (signature + expiration) are all in order.

---

## 8. Verifying your records

Use `dig` (or `drill`) to confirm each record resolves:

```sh
# DMARC
dig +short TXT _dmarc.example.com

# DMARC external authorization (only if using a different report domain)
dig +short TXT example.com._report._dmarc.vendor.net

# TLS-RPT
dig +short TXT _smtp._tls.example.com

# MTA-STS policy record + policy file
dig +short TXT _mta-sts.example.com
curl -s https://mta-sts.example.com/.well-known/mta-sts.txt

# MX (needed for TLS-RPT to be meaningful)
dig +short MX example.com
```

Each TXT lookup should return exactly one matching record with the correct
version tag. Watch out for duplicate/again-published records or quoting issues.

---

## 9. Mapping it back to Hyena

1. The `rua=mailto:` addresses in your DMARC and TLS-RPT records must point to a
   mailbox Hyena can read.
2. Configure that mailbox in `config/hyena.conf`:
   ```ini
   [mailbox:primary]
   protocol = imap
   host     = imap.reports.example.com
   port     = 993
   username = dmarc@reports.example.com
   password = …
   ssl      = 1
   folder   = INBOX
   ; Matches both DMARC and TLS-RPT subjects
   subject_pattern = (dmarc|tls|report domain|aggregate report|Report-ID)
   delete_after_fetch = 0
   ```
3. Run the pipeline (or let the systemd timer do it):
   ```sh
   perl bin/hyena-fetch.pl --config config/hyena.conf
   perl bin/hyena-parse.pl --config config/hyena.conf
   ```

Hyena auto-detects each report's type (DMARC XML vs TLS-RPT JSON) by content, so
both kinds can arrive in the same mailbox. They appear under the **DMARC** and
**TLS** interfaces respectively.

---

## 10. Timing & expectations

- Aggregate reports (both DMARC and TLS-RPT) are generated **once per day** by
  each receiver, for the previous UTC day. Expect a **24–48 hour** delay before
  the first reports arrive after publishing the records.
- You only get reports from receivers that actually processed mail **to** (TLS-RPT)
  or **claiming to be from** (DMARC) your domain. Low-volume domains get few
  reports.
- Report "dates" reflect the activity window, not when they arrived — this is why
  Hyena's dashboard auto-expands the range when the last 7 days look sparse.

---

## 11. Quick checklist

Per domain you want to monitor:

- [ ] SPF record published (`v=spf1 … -all`)
- [ ] DKIM selector key(s) published and mail is being signed
- [ ] `_dmarc.<domain>` TXT with `rua=mailto:` pointing at the Hyena mailbox
- [ ] If the report mailbox is on another domain: `<domain>._report._dmarc.<dest>` authorization record
- [ ] `MX` records present (for TLS-RPT to be meaningful)
- [ ] `_smtp._tls.<domain>` TXT with `v=TLSRPTv1; rua=mailto:` pointing at the Hyena mailbox
- [ ] (Recommended) MTA-STS policy (`_mta-sts` TXT + HTTPS policy file) or DANE
- [ ] (Optional) BIMI: `default._bimi.<domain>` TXT with an SVG logo (and VMC) — needs enforced DMARC
- [ ] Mailbox configured in `config/hyena.conf` and reachable over IMAP/POP3+SSL
- [ ] Verified every record with `dig`

Once reports start landing in the mailbox, `hyena-fetch.pl` + `hyena-parse.pl`
will populate the dashboard.

---

## 12. References (RFCs)

The standards behind the records described above:

| Technology | RFC | Title |
|------------|-----|-------|
| SPF | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) | Sender Policy Framework (SPF) for Authorizing Use of Domains in Email |
| DKIM | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) | DomainKeys Identified Mail (DKIM) Signatures |
| DMARC | [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) | Domain-based Message Authentication, Reporting, and Conformance (DMARC) |
| DMARC aggregate report format | [RFC 7489 §7.2 / Appendix C](https://www.rfc-editor.org/rfc/rfc7489#section-7.2) | Aggregate (RUA) report XML schema & delivery |
| DMARC external destinations | [RFC 7489 §7.1](https://www.rfc-editor.org/rfc/rfc7489#section-7.1) | Verifying External Destinations |
| DMARC forensic/failure report format | [RFC 6591](https://www.rfc-editor.org/rfc/rfc6591) | Authentication Failure Reporting Format (AFRF) used by `ruf=` |
| Messaging Abuse Reporting Format | [RFC 5965](https://www.rfc-editor.org/rfc/rfc5965) | The base ARF `message/feedback-report` format |
| ARC (optional, forwarding) | [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617) | The Authenticated Received Chain (ARC) Protocol &mdash; see the [ARC setup guide](https://hyena.1h.cx/arc.html) for Exim &amp; Postfix |
| TLS-RPT | [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) | SMTP TLS Reporting |
| MTA-STS | [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) | SMTP MTA Strict Transport Security (MTA-STS) |
| DANE for SMTP | [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672) | SMTP Security via Opportunistic DNS-Based Authentication of Named Entities (DANE) TLS |
| DANE TLSA records | [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698) | The DNS-Based Authentication of Named Entities (DANE) TLSA Protocol |
| BIMI | [BIMI (IETF draft)](https://datatracker.ietf.org/doc/draft-blank-ietf-bimi/) / [VMC (draft-fetch-validation-vmc-wchuang)](https://datatracker.ietf.org/doc/draft-fetch-validation-vmc-wchuang/) | Brand Indicators for Message Identification &amp; Verified Mark Certificates |
| STARTTLS for SMTP | [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207) | SMTP Service Extension for Secure SMTP over TLS |
| DNSSEC (required for DANE) | [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033)–[4035](https://www.rfc-editor.org/rfc/rfc4035) | DNS Security Introduction and Requirements |

> Hyena parses DMARC **aggregate** reports (RFC 7489), TLS-RPT reports
> (RFC 8460), and DMARC **forensic/failure** reports (`ruf=`, AFRF per
> [RFC 6591](https://www.rfc-editor.org/rfc/rfc6591)). Forensic reports are a
> separate, rarely-sent format (many receivers never emit them for privacy
> reasons); when they do arrive, Hyena stores a redacted sample per failing
> message and surfaces it in the dashboard's **Forensic reports** panel.
>
> If your server **forwards or re-mails** other people's messages (mailing
> lists, aliases, gateways), deploy **ARC** so DMARC survives the hop &mdash; see
> the **[ARC setup guide](https://hyena.1h.cx/arc.html)** for ready-to-use Exim
> and Postfix (OpenARC / rspamd) configuration.
>
> From the **same mailbox** Hyena also ingests general **ARF** abuse feedback
> reports ([RFC 5965](https://www.rfc-editor.org/rfc/rfc5965) — abuse, fraud,
> virus, not-spam, auth-failure, …) and **XARF** (eXtended ARF, JSON) reports.
> These are shown in a dedicated **ARF** dashboard view with totals, breakdowns
> by feedback-type and reporting vendor, a reports-vs-vendors-per-day graph, and
> a drill-down table. No extra DNS is required to receive them — point your
> abuse/FBL address at the same mailbox.
