/* Hyena website - DNS record generator | VERSION 1.0.0
 * Builds SPF / DMARC / TLS-RPT / MTA-STS records from the forms, live.
 * No external dependencies.
 */
(function () {
  'use strict';

  function $(sel) { return document.querySelector(sel); }
  function val(id) { var el = document.getElementById(id); return el ? el.value.trim() : ''; }
  function checked(id) { var el = document.getElementById(id); return !!(el && el.checked); }

  // Split a textarea/input into a clean token list (newlines, commas, spaces).
  function list(id) {
    return val(id).split(/[\s,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
  }

  function domain() {
    var d = val('g-domain').replace(/\.+$/, '');
    return d || 'example.com';
  }
  function fqdn(host) { return host ? host + '.' : domain() + '.'; }
  function zoneLine(host, txt) { return fqdn(host) + ' IN TXT "' + txt + '"'; }
  // Long TXT values must be split into 255-char quoted strings (e.g. DKIM keys).
  function txtRecord(host, txt) {
    if (txt.length <= 255) return zoneLine(host, txt);
    var chunks = txt.match(/.{1,255}/g).map(function (c) { return '"' + c + '"'; });
    return fqdn(host) + ' IN TXT ( ' + chunks.join(' ') + ' )';
  }

  // ---------------------------------------------------------------- SPF
  function buildSPF() {
    var parts = ['v=spf1'];
    if (checked('spf-a')) parts.push('a');
    if (checked('spf-mx')) parts.push('mx');
    list('spf-ip4').forEach(function (x) { parts.push('ip4:' + x); });
    list('spf-ip6').forEach(function (x) { parts.push('ip6:' + x); });
    list('spf-include').forEach(function (x) { parts.push('include:' + x); });

    var all = val('spf-all');
    var redirField = document.getElementById('spf-redirect-field');
    if (all === 'redirect') {
      if (redirField) redirField.style.display = '';
      var rd = val('spf-redirect');
      if (rd) parts.push('redirect=' + rd);
    } else {
      if (redirField) redirField.style.display = 'none';
      parts.push(all);
    }
    return zoneLine(domain(), parts.join(' '));
  }

  // Count DNS-querying terms (RFC 7208 §4.6.4 limits these to 10):
  // a, mx, include and the redirect modifier. ip4/ip6/all do not count.
  function spfLookups() {
    var n = 0;
    if (checked('spf-a')) n++;
    if (checked('spf-mx')) n++;
    n += list('spf-include').length;
    if (val('spf-all') === 'redirect' && val('spf-redirect')) n++;
    return n;
  }

  function updateSpfLookups() {
    var lk = spfLookups();
    var el = document.getElementById('spf-lookups');
    var over = lk > 10;
    if (el) {
      el.textContent = 'DNS lookups used: ' + lk + ' / 10' +
        (over ? ' — exceeds the RFC 7208 limit; the record will fail (permerror).'
              : ' — note: each include may use more lookups internally.');
      el.classList.toggle('over', over);
    }
    var out = document.getElementById('spf-out');
    if (out) out.classList.toggle('invalid', over);
  }

  // ---------------------------------------------------------------- email
  // Basic e-mail validation. Invalid addresses are not added to any record.
  var EMAIL_RE = /^[^\s@,:]+@[^\s@,:]+\.[^\s@,:]+$/;

  function setValidity(id, invalid) {
    var el = document.getElementById(id);
    var err = document.getElementById(id + '-err');
    if (!el) return;
    el.classList.toggle('invalid', invalid.length > 0);
    if (err) err.textContent = invalid.length
      ? 'Not a valid e-mail, ignored: ' + invalid.join(', ') : '';
  }

  // Parse a field of e-mail addresses -> list of valid "mailto:addr[!size]".
  // Accepts an optional leading "mailto:" and optional "!<size>" suffix.
  function mailtoList(id) {
    var valid = [], invalid = [];
    list(id).forEach(function (tok) {
      var body = tok.replace(/^mailto:/i, '');
      var bang = body.split('!');
      var email = bang[0];
      var size = bang[1] ? '!' + bang[1] : '';
      if (EMAIL_RE.test(email)) valid.push('mailto:' + email + size);
      else invalid.push(tok);
    });
    setValidity(id, invalid);
    return valid;
  }
  function buildDMARC() {
    var t = ['v=DMARC1', 'p=' + val('dmarc-p')];
    var sp = val('dmarc-sp'); if (sp) t.push('sp=' + sp);
    var rua = mailtoList('dmarc-rua'); if (rua.length) t.push('rua=' + rua.join(','));
    var ruf = mailtoList('dmarc-ruf'); if (ruf.length) t.push('ruf=' + ruf.join(','));
    var adkim = val('dmarc-adkim'); if (adkim === 's') t.push('adkim=s');
    var aspf = val('dmarc-aspf'); if (aspf === 's') t.push('aspf=s');
    var pct = val('dmarc-pct'); if (pct !== '' && pct !== '100') t.push('pct=' + pct);
    var ri = val('dmarc-ri'); if (ri !== '' && ri !== '86400') t.push('ri=' + ri);
    var fo = [];
    if (checked('dmarc-fo-1')) fo.push('1');
    if (checked('dmarc-fo-d')) fo.push('d');
    if (checked('dmarc-fo-s')) fo.push('s');
    if (checked('dmarc-fo-0')) fo.push('0');
    if (fo.length) t.push('fo=' + fo.join(':'));
    var dom = domain();
    var lines = [zoneLine('_dmarc.' + dom, t.join('; '))];

    // RFC 7489 7.1: if any rua/ruf address is on a different domain, that domain
    // must authorize receiving our reports via a _report._dmarc record.
    var ext = {};
    rua.concat(ruf).forEach(function (u) {
      var m = u.match(/^mailto:[^@]+@([^!,\s]+)/i);
      if (m) {
        var d = m[1].toLowerCase().replace(/\.$/, '');
        if (d && d !== dom) ext[d] = 1;
      }
    });
    Object.keys(ext).sort().forEach(function (d) {
      lines.push(zoneLine(dom + '._report._dmarc.' + d, 'v=DMARC1;'));
    });
    return lines.join('\n');
  }

  // ---------------------------------------------------------------- DKIM
  // The key pair is generated in-browser with the Web Crypto API (see the
  // security warning in the UI). We keep the public key for the record.
  var dkimPub = '';     // base64 public key (SPKI for RSA, raw for Ed25519)
  var dkimKind = 'rsa'; // 'rsa' | 'ed25519'

  function buildDKIM() {
    if (!dkimPub) return '';
    var t = ['v=DKIM1', 'k=' + (dkimKind === 'ed25519' ? 'ed25519' : 'rsa')];
    if (checked('dkim-h')) t.push('h=sha256');
    if (checked('dkim-s-email')) t.push('s=email');
    var flags = [];
    if (checked('dkim-t-y')) flags.push('y');
    if (checked('dkim-t-s')) flags.push('s');
    if (flags.length) t.push('t=' + flags.join(':'));
    t.push('p=' + dkimPub);
    var sel = val('dkim-selector') || 'default';
    return txtRecord(sel + '._domainkey.' + domain(), t.join('; '));
  }

  function b64(buf) {
    var bytes = new Uint8Array(buf), bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function pem(buf) {
    var lines = b64(buf).match(/.{1,64}/g).join('\n');
    return '-----BEGIN PRIVATE KEY-----\n' + lines + '\n-----END PRIVATE KEY-----';
  }

  function generateDKIM() {
    var status = document.getElementById('dkim-status');
    var type = val('dkim-keytype');
    status.classList.remove('over');
    status.textContent = 'Generating…';
    if (!(window.crypto && crypto.subtle)) {
      status.textContent = 'Web Crypto is unavailable (needs HTTPS).';
      status.classList.add('over');
      return;
    }
    var p;
    if (type === 'ed25519') {
      p = crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
        .then(function (kp) {
          return Promise.all([
            crypto.subtle.exportKey('raw', kp.publicKey),
            crypto.subtle.exportKey('pkcs8', kp.privateKey)
          ]).then(function (r) { dkimKind = 'ed25519'; return r; });
        });
    } else {
      var bits = type === 'rsa1024' ? 1024 : 2048;
      p = crypto.subtle.generateKey(
        { name: 'RSASSA-PKCS1-v1_5', modulusLength: bits,
          publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true, ['sign', 'verify'])
        .then(function (kp) {
          return Promise.all([
            crypto.subtle.exportKey('spki', kp.publicKey),
            crypto.subtle.exportKey('pkcs8', kp.privateKey)
          ]).then(function (r) { dkimKind = 'rsa'; return r; });
        });
    }
    p.then(function (r) {
      dkimPub = b64(r[0]);
      document.getElementById('dkim-priv').value = pem(r[1]);
      updateAll();
      touched['DKIM'] = true;
      commitTouched();
      status.textContent = 'Key generated locally in your browser — keep the private key secret.';
    }).catch(function (e) {
      status.classList.add('over');
      status.textContent = 'Generation failed: ' + ((e && e.message) || e) +
        (type === 'ed25519' ? ' (Ed25519 may be unsupported in this browser).' : '');
    });
  }

  // ---------------------------------------------------------------- TLS-RPT
  function buildTLS() {
    var dom = domain();
    var mailtos = mailtoList('tls-mailto');
    var ruas = mailtos.slice();
    list('tls-https').forEach(function (u) { ruas.push(u); });
    var txt = 'v=TLSRPTv1; rua=' + ruas.join(',');
    var lines = [zoneLine('_smtp._tls.' + dom, txt)];

    // RFC 8460 3: off-domain mailto destinations need an authorization record
    // published by the external domain.
    var ext = {};
    mailtos.forEach(function (u) {
      var m = u.match(/^mailto:[^@]+@([^!,\s]+)/i);
      if (m) {
        var d = m[1].toLowerCase().replace(/\.$/, '');
        if (d && d !== dom) ext[d] = 1;
      }
    });
    Object.keys(ext).sort().forEach(function (d) {
      lines.push(zoneLine(dom + '._report._smtp._tls.' + d, 'v=TLSRPTv1;'));
    });
    return lines.join('\n');
  }

  // ---------------------------------------------------------------- MTA-STS
  function genId() {
    var d = new Date();
    function p(n) { return String(n).padStart(2, '0'); }
    return d.getUTCFullYear() + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + 'T' +
      p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds());
  }
  function buildMTA() {
    var id = val('mta-id') || genId();
    var dns = zoneLine('_mta-sts.' + domain(), 'v=STSv1; id=' + id);

    var mode = val('mta-mode');
    var maxage = val('mta-maxage') || '604800';
    var policy = ['version: STSv1', 'mode: ' + mode];
    list('mta-mx').forEach(function (mx) { policy.push('mx: ' + mx); });
    if (!list('mta-mx').length) policy.push('mx: mx1.' + domain());
    policy.push('max_age: ' + maxage);

    var urlEl = document.getElementById('mta-policy-url');
    if (urlEl) urlEl.textContent = 'https://mta-sts.' + domain() + '/.well-known/mta-sts.txt';

    return { dns: dns, policy: policy.join('\n') };
  }

  // ---------------------------------------------------------------- BIMI
  function buildBIMI() {
    var sel = val('bimi-selector') || 'default';
    var t = ['v=BIMI1'];
    var l = val('bimi-l'); if (l) t.push('l=' + l);
    var a = val('bimi-a'); if (a) t.push('a=' + a);
    return zoneLine(sel + '._bimi.' + domain(), t.join('; '));
  }

  // ---------------------------------------------------------------- combined
  // A section is included in the combined output once its form has been touched.
  var entries = {};              // type -> record text
  var touched = {};             // type -> true once edited
  var ORDER = ['SPF', 'DKIM', 'DMARC', 'TLS-RPT', 'MTA-STS', 'BIMI'];
  var OUT = { 'SPF': 'spf-out', 'DKIM': 'dkim-out', 'DMARC': 'dmarc-out', 'TLS-RPT': 'tls-out', 'MTA-STS': 'mta-out', 'BIMI': 'bimi-out' };

  function autoGrow(el) {
    el.style.height = 'auto';
    el.style.height = (el.scrollHeight + 2) + 'px';
  }
  function renderCombined() {
    var out = [];
    ORDER.forEach(function (t) {
      if (entries[t]) out.push('; ' + t + '\n' + entries[t]);
    });
    var c = document.getElementById('combined');
    c.value = out.join('\n\n');
    autoGrow(c);
    // Only show the combined field + buttons once there is something to show.
    var box = document.getElementById('combined-out');
    if (box) box.style.display = out.length ? '' : 'none';
  }

  // Refresh all section preview textareas (domain changes affect every record).
  function updateAll() {
    document.getElementById('spf-out').value = buildSPF();
    updateSpfLookups();
    document.getElementById('dkim-out').value = buildDKIM();
    document.getElementById('dmarc-out').value = buildDMARC();
    document.getElementById('tls-out').value = buildTLS();
    var mta = buildMTA();
    document.getElementById('mta-out').value = mta.dns;
    document.getElementById('mta-policy').value = mta.policy;
    document.getElementById('bimi-out').value = buildBIMI();
  }

  // Copy the current record of every touched section into the combined output.
  function commitTouched() {
    ORDER.forEach(function (t) {
      if (touched[t]) {
        var el = document.getElementById(OUT[t]);
        entries[t] = el ? el.value.trim() : '';
      }
    });
    renderCombined();
  }

  function copyText(text, btn) {
    function ok() {
      if (!btn) return;
      btn.classList.add('copied');
      var span = btn.querySelector('span');
      if (span) {
        var o = span.textContent; span.textContent = 'Copied!';
        setTimeout(function () { span.textContent = o; btn.classList.remove('copied'); }, 1300);
      } else {
        var ot = btn.textContent; btn.textContent = 'Copied!';
        setTimeout(function () { btn.textContent = ot; btn.classList.remove('copied'); }, 1300);
      }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(ok, fallback);
    } else { fallback(); }
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); ok(); } catch (e) {}
      document.body.removeChild(ta);
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    // default MTA id + max_age live
    if (!val('mta-id')) document.getElementById('mta-id').value = genId();
    updateAll();

    // On any form change: refresh previews, mark the edited section touched,
    // and update the combined output.
    function onInput(e) {
      updateAll();
      var sec = e.target.closest('.gen-card[data-type]');
      if (sec) touched[sec.getAttribute('data-type')] = true;
      commitTouched();
    }
    document.querySelectorAll('.tools-wrap input, .tools-wrap select, .tools-wrap textarea.in')
      .forEach(function (el) {
        el.addEventListener('input', onInput);
        el.addEventListener('change', onInput);
      });

    // SPF "common providers" checkboxes -> add/remove the include.
    document.querySelectorAll('.spf-provider').forEach(function (cb) {
      cb.addEventListener('change', function () {
        var inc = document.getElementById('spf-include');
        var items = inc.value.trim() ? inc.value.trim().split(/[\s,]+/) : [];
        // A provider may map to several includes (space/comma separated).
        cb.value.split(/[\s,]+/).filter(Boolean).forEach(function (v) {
          var idx = items.indexOf(v);
          if (cb.checked && idx === -1) items.push(v);
          if (!cb.checked && idx !== -1) items.splice(idx, 1);
        });
        inc.value = items.join('\n');
        touched['SPF'] = true;
        updateAll();
        commitTouched();
      });
    });

    document.getElementById('dkim-gen').addEventListener('click', generateDKIM);

    document.getElementById('mta-id-gen').addEventListener('click', function () {
      document.getElementById('mta-id').value = genId();
      touched['MTA-STS'] = true;
      updateAll();
      commitTouched();
    });

    // Copy buttons (data-target) - give each an icon + label span.
    var COPY_SVG = (window.HyenaSite && window.HyenaSite.COPY_SVG) || '';
    document.querySelectorAll('.copy-btn').forEach(function (btn) {
      btn.innerHTML = COPY_SVG + '<span>' + btn.textContent.trim() + '</span>';
      btn.addEventListener('click', function () {
        var target = $(btn.getAttribute('data-target'));
        if (target) copyText(target.value, btn);
      });
    });

    document.getElementById('clear-combined').addEventListener('click', function () {
      entries = {}; touched = {}; renderCombined();
    });

    var vbtn = document.getElementById('verify-btn');
    if (vbtn) vbtn.addEventListener('click', verifyRecords);

    // Pressing Enter in the domain field runs the check.
    var gd = document.getElementById('g-domain');
    if (gd) gd.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); verifyRecords(); }
    });

  });

  // Pull the TXT value out of a generated zone line (handles chunked keys).
  // Only the first line is used - DMARC may append external authorization
  // records on following lines, which must not be sent as the record value.
  function extractTxt(id) {
    var el = document.getElementById(id);
    if (!el) return '';
    var first = el.value.split('\n')[0];
    var m = first.match(/"([^"]*)"/g);
    return m ? m.map(function (x) { return x.slice(1, -1); }).join('') : '';
  }

  // Build the provided-records map (only for touched sections) and delegate to
  // the shared validation widget (js/validate.js).
  function verifyRecords() {
    // Was the form empty (nothing selected) when the check started?
    var wasEmpty = Object.keys(touched).length === 0;
    var provided = {};
    [['spf', 'spf-out', 'SPF'], ['dkim', 'dkim-out', 'DKIM'],
     ['dmarc', 'dmarc-out', 'DMARC'], ['tlsrpt', 'tls-out', 'TLS-RPT'],
     ['mtasts', 'mta-out', 'MTA-STS']].forEach(function (p) {
      provided[p[0]] = touched[p[2]] ? extractTxt(p[1]) : '';
    });
    HyenaValidate.run(val('g-domain'), {
      provided: provided,
      dkimSelector: (val('dkim-selector') || 'default'),
      bimi: { selector: (val('bimi-selector') || 'default'),
              record: touched['BIMI'] ? extractTxt('bimi-out') : '' },
      // When the forms were empty, pre-fill them from what DNS returned.
      onResults: function (results) { if (wasEmpty) prefillFromResults(results); }
    });
  }

  // ---- pre-fill the generator forms from the published records ----
  function setVal(id, v) { var el = document.getElementById(id); if (el) el.value = (v == null ? '' : v); }
  function setChk(id, b) { var el = document.getElementById(id); if (el) el.checked = !!b; }
  function setSel(id, v) {
    var el = document.getElementById(id); if (!el) return;
    for (var i = 0; i < el.options.length; i++) if (el.options[i].value === v) { el.value = v; return; }
  }
  function pub(results, type) {
    var r = results && results[type]; if (!r) return '';
    if (r.published && r.published.length) return r.published[0];
    return r.record || '';
  }

  function prefillFromResults(results) {
    var filled = [];

    // SPF
    var spf = pub(results, 'spf');
    if (spf) {
      var ip4 = [], ip6 = [], inc = [], hasA = false, hasMX = false, allSel = '-all';
      spf.split(/\s+/).forEach(function (term) {
        if (/^v=spf1$/i.test(term) || term === '') return;
        var q = (term.match(/^([+\-~?])/) || [])[1] || '';
        var t = term.replace(/^[+\-~?]/, '');
        var m;
        if (/^a$/i.test(t)) hasA = true;
        else if (/^mx$/i.test(t)) hasMX = true;
        else if ((m = t.match(/^ip4:(.+)/i))) ip4.push(m[1]);
        else if ((m = t.match(/^ip6:(.+)/i))) ip6.push(m[1]);
        else if ((m = t.match(/^include:(.+)/i))) inc.push(m[1]);
        else if (/^all$/i.test(t)) allSel = (q || '+') + 'all';
        else if ((m = t.match(/^redirect=(.+)/i))) { allSel = 'redirect'; setVal('spf-redirect', m[1]); }
      });
      setChk('spf-a', hasA); setChk('spf-mx', hasMX);
      setVal('spf-ip4', ip4.join('\n')); setVal('spf-ip6', ip6.join('\n'));
      setVal('spf-include', inc.join('\n')); setSel('spf-all', allSel);
      document.querySelectorAll('.spf-provider').forEach(function (cb) {
        var vals = cb.value.split(/[\s,]+/).filter(Boolean);
        cb.checked = vals.length > 0 && vals.every(function (v) { return inc.indexOf(v) !== -1; });
      });
      filled.push('SPF');
    }

    // DMARC
    var dmarc = pub(results, 'dmarc');
    if (dmarc) {
      var tg = {};
      dmarc.split(/;/).forEach(function (p) {
        var m = p.trim().match(/^(\w+)\s*=\s*(.*)$/); if (m) tg[m[1].toLowerCase()] = m[2].trim();
      });
      setSel('dmarc-p', tg.p || 'none'); setSel('dmarc-sp', tg.sp || '');
      setVal('dmarc-rua', (tg.rua || '').replace(/mailto:/gi, ''));
      setVal('dmarc-ruf', (tg.ruf || '').replace(/mailto:/gi, ''));
      setSel('dmarc-adkim', (tg.adkim || 'r').toLowerCase());
      setSel('dmarc-aspf', (tg.aspf || 'r').toLowerCase());
      setVal('dmarc-pct', tg.pct || ''); setVal('dmarc-ri', tg.ri || '');
      var fo = (tg.fo || '').split(':');
      setChk('dmarc-fo-1', fo.indexOf('1') !== -1); setChk('dmarc-fo-d', fo.indexOf('d') !== -1);
      setChk('dmarc-fo-s', fo.indexOf('s') !== -1); setChk('dmarc-fo-0', fo.indexOf('0') !== -1);
      filled.push('DMARC');
    }

    // TLS-RPT
    var tls = pub(results, 'tlsrpt');
    if (tls) {
      var mt = (tls.match(/rua=\s*([^;]+)/i) || [])[1] || '';
      var mailtos = [], https = [];
      mt.split(/\s*,\s*/).forEach(function (u) {
        if (/^mailto:/i.test(u)) mailtos.push(u.replace(/^mailto:/i, ''));
        else if (/^https:/i.test(u)) https.push(u);
      });
      setVal('tls-mailto', mailtos.join(', ')); setVal('tls-https', https.join(', '));
      filled.push('TLS-RPT');
    }

    // MTA-STS (id from TXT; mode/mx/max_age from the policy checks)
    var mta = pub(results, 'mtasts');
    if (mta) {
      var id = (mta.match(/id=\s*([A-Za-z0-9]+)/i) || [])[1]; if (id) setVal('mta-id', id);
      (results.mtasts.checks || []).forEach(function (c) {
        if (c.name === 'policy-mode' && c.found) setSel('mta-mode', String(c.found));
        if (c.name === 'policy-max-age' && c.found) setVal('mta-maxage', String(c.found));
        if (c.name === 'policy-mx' && Array.isArray(c.found)) setVal('mta-mx', c.found.join('\n'));
      });
      filled.push('MTA-STS');
    }

    // BIMI
    var bimi = pub(results, 'bimi');
    if (bimi) {
      var l = (bimi.match(/\bl=\s*([^;]+)/i) || [])[1];
      var a = (bimi.match(/\ba=\s*([^;]+)/i) || [])[1];
      if (l) setVal('bimi-l', l.trim()); if (a) setVal('bimi-a', a.trim());
      filled.push('BIMI');
    }

    // DKIM: fill options we can read (the key itself is secret / not published).
    var dkim = pub(results, 'dkim');
    if (dkim) {
      var k = (dkim.match(/\bk=\s*(\w+)/i) || [])[1];
      if (/ed25519/i.test(k || '')) setSel('dkim-keytype', 'ed25519');
      setChk('dkim-h', /\bh=\s*[^;]*sha256/i.test(dkim));
      setChk('dkim-s-email', /\bs=\s*[^;]*email/i.test(dkim));
      var tflags = ((dkim.match(/\bt=\s*([a-z:]+)/i) || [])[1] || '').split(':');
      setChk('dkim-t-y', tflags.indexOf('y') !== -1);
      setChk('dkim-t-s', tflags.indexOf('s') !== -1);
    }

    // Regenerate previews and populate the combined output for filled sections.
    updateAll();
    filled.forEach(function (t) { touched[t] = true; });
    commitTouched();
  }
})();
