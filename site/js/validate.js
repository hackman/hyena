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
                 ['tlsrpt', 'TLS-RPT'], ['mtasts', 'MTA-STS'], ['bimi', 'BIMI']];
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

  // CSRF double-submit: GET base/token (sets a cookie + returns token), then
  // POST base with the token echoed in the header.
  function postCheck(base, payload) {
    return fetch(base + '/token', { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(function (t) {
        return fetch(base, {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': t.csrf },
          body: JSON.stringify(payload)
        });
      })
      .then(function (r) { return r.json(); });
  }

  // run(domain, opts)
  //   opts = { provided:{spf,dkim,dmarc,tlsrpt,mtasts}, dkimSelector,
  //            bimi:{selector, record} }  (all optional)
  function run(domain, opts) {
    opts = opts || {};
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

    var provided = opts.provided || {};
    var vpayload = { domain: domain, dkim_selector: (opts.dkimSelector || 'default') };
    ['spf', 'dkim', 'dmarc', 'tlsrpt', 'mtasts'].forEach(function (k) {
      vpayload[k] = provided[k] || '';
    });
    var bimi = opts.bimi || {};
    var bpayload = { domain: domain, selector: (bimi.selector || 'default'), record: (bimi.record || '') };

    Promise.all([
      postCheck('/validate', vpayload).catch(function () { return null; }),
      postCheck('/bimi', bpayload).catch(function () { return null; })
    ]).then(function (arr) {
      var v = arr[0], b = arr[1];
      if (!v && !b) {
        if (status) { status.textContent = 'Could not reach the validation API.'; status.classList.add('over'); }
        return;
      }
      var results = (v && v.results) || {};
      if (b && b.results && b.results.bimi) results.bimi = b.results.bimi;
      if (!Object.keys(results).length) {
        var err = (v && v.error) || (b && b.error) || 'no results';
        if (status) { status.textContent = 'Error: ' + err; status.classList.add('over'); }
        return;
      }
      if (status) status.textContent = 'Checked \u00b7 resolver ' + ((v && v.resolver) || (b && b.resolver) || '');
      if (out) out.innerHTML = renderVerify(results);
      if (typeof opts.onResults === 'function') { try { opts.onResults(results); } catch (e) {} }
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
