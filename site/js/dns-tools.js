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
    return zoneLine('_dmarc.' + domain(), t.join('; '));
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
    var ruas = mailtoList('tls-mailto');
    list('tls-https').forEach(function (u) { ruas.push(u); });
    var txt = 'v=TLSRPTv1; rua=' + ruas.join(',');
    return zoneLine('_smtp._tls.' + domain(), txt);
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

  // ---------------------------------------------------------------- combined
  // A section is included in the combined output once its form has been touched.
  var entries = {};              // type -> record text
  var touched = {};             // type -> true once edited
  var ORDER = ['SPF', 'DKIM', 'DMARC', 'TLS-RPT', 'MTA-STS'];
  var OUT = { 'SPF': 'spf-out', 'DKIM': 'dkim-out', 'DMARC': 'dmarc-out', 'TLS-RPT': 'tls-out', 'MTA-STS': 'mta-out' };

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

  // Pull the TXT value(s) out of a generated zone line (handles chunked keys).
  function extractTxt(id) {
    var el = document.getElementById(id);
    if (!el) return '';
    var m = el.value.match(/"([^"]*)"/g);
    return m ? m.map(function (x) { return x.slice(1, -1); }).join('') : '';
  }

  // Build the provided-records map (only for touched sections) and delegate to
  // the shared validation widget (js/validate.js).
  function verifyRecords() {
    var provided = {};
    [['spf', 'spf-out', 'SPF'], ['dkim', 'dkim-out', 'DKIM'],
     ['dmarc', 'dmarc-out', 'DMARC'], ['tlsrpt', 'tls-out', 'TLS-RPT'],
     ['mtasts', 'mta-out', 'MTA-STS']].forEach(function (p) {
      provided[p[0]] = touched[p[2]] ? extractTxt(p[1]) : '';
    });
    HyenaValidate.run(val('g-domain'), provided, (val('dkim-selector') || 'default'));
  }
})();
