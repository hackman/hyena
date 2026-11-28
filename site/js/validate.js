/* Hyena website - shared record validation widget | VERSION 1.0.0
 * Calls the /validate API (CSRF double-submit cookie) and renders results into
 * a #verifyModal. Used by the front page and the DNS tools page.
 */
(function (global) {
  'use strict';
  var VALIDATE_URL = '/validate';   // served same-origin via fcgiwrap

  function esc(s) {
    return (s == null ? '' : String(s)).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function openModal() {
    var m = document.getElementById('verifyModal');
    if (!m) return;
    m.classList.remove('hidden');
    m.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
    var box = m.querySelector('.vmodal-box');
    if (box) box.scrollTop = 0;
  }
  function closeModal() {
    var m = document.getElementById('verifyModal');
    if (!m || m.classList.contains('hidden')) return;
    m.classList.add('hidden');
    m.setAttribute('aria-hidden', 'true');
    document.body.style.overflow = '';
  }

  function vbadge(s) {
    var m = { ok: 'OK', warning: 'WARN', error: 'FAIL' };
    return '<span class="vr-badge vr-b-' + s + '">' + (m[s] || s) + '</span>';
  }
  function renderFound(f) {
    if (f == null) return '';
    var body;
    if (Array.isArray(f)) {
      body = f.map(function (x) {
        return esc(x && typeof x === 'object' ? JSON.stringify(x) : String(x));
      }).join('\n');
    } else if (typeof f === 'object') {
      body = Object.keys(f).map(function (k) {
        var v = f[k];
        return esc(k) + ': ' + esc(Array.isArray(v) ? v.join(', ') : String(v));
      }).join('\n');
    } else {
      body = esc(String(f));
    }
    return '<div class="vr-found"><span class="vr-found-label">found</span>' +
      '<pre>' + body + '</pre></div>';
  }
  function renderVerify(results) {
    var order = [['spf', 'SPF'], ['dkim', 'DKIM'], ['dmarc', 'DMARC'],
                 ['tlsrpt', 'TLS-RPT'], ['mtasts', 'MTA-STS']];
    var h = '';
    order.forEach(function (o) {
      var r = results[o[0]];
      if (!r) return;
      h += '<div class="vr-card vr-' + r.status + '">';
      h += '<div class="vr-head">' + vbadge(r.status) + ' <strong>' + o[1] + '</strong></div>';
      if (r.record) h += '<div class="vr-rec"><code>' + esc(r.record) + '</code></div>';
      h += '<ul class="vr-checks">';
      (r.checks || []).forEach(function (c) {
        h += '<li>' + vbadge(c.status) + ' <span class="vr-name">' + esc(c.name) + '</span> ' +
          esc(c.message) + renderFound(c.found) + '</li>';
      });
      h += '</ul></div>';
    });
    return h || '<div class="note">No results.</div>';
  }

  // run(domain, provided, selector)
  //   provided: optional map { spf, dkim, dmarc, tlsrpt, mtasts } of values to
  //   compare against DNS (empty/omitted -> just report what is published).
  function run(domain, provided, selector) {
    domain = (domain || '').trim().replace(/\.+$/, '');
    openModal();
    var status = document.getElementById('verify-status');
    var out = document.getElementById('verify-results');
    if (out) out.innerHTML = '';
    if (status) status.classList.remove('over');
    if (!domain) {
      if (status) { status.textContent = 'Enter a domain first.'; status.classList.add('over'); }
      return;
    }
    if (status) status.textContent = 'Checking live DNS & HTTPS\u2026';

    fetch(VALIDATE_URL + '/token', { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(function (t) {
        var payload = { domain: domain, dkim_selector: (selector || 'default') };
        ['spf', 'dkim', 'dmarc', 'tlsrpt', 'mtasts'].forEach(function (k) {
          payload[k] = (provided && provided[k]) ? provided[k] : '';
        });
        return fetch(VALIDATE_URL, {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': t.csrf },
          body: JSON.stringify(payload)
        });
      })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data.error) {
          if (status) { status.textContent = 'Error: ' + data.error; status.classList.add('over'); }
          return;
        }
        if (status) status.textContent = 'Checked \u00b7 resolver ' + (data.resolver || '');
        if (out) out.innerHTML = renderVerify(data.results || {});
      })
      .catch(function (e) {
        if (status) { status.textContent = 'Could not reach the validation API (' + e.message + ').'; status.classList.add('over'); }
      });
  }

  document.addEventListener('DOMContentLoaded', function () {
    if (document.getElementById('verifyModal')) {
      var c = document.getElementById('verifyClose'); if (c) c.addEventListener('click', closeModal);
      var b = document.getElementById('verifyBackdrop'); if (b) b.addEventListener('click', closeModal);
      document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeModal(); });
    }
    // Auto-wire a simple hero check form: <form id="heroCheck"><input id="hero-domain">
    var hf = document.getElementById('heroCheck');
    if (hf) {
      hf.addEventListener('submit', function (e) {
        e.preventDefault();
        run(document.getElementById('hero-domain').value);
      });
    }
  });

  global.HyenaValidate = { run: run, open: openModal, close: closeModal };
})(window);
