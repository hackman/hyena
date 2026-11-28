/* Hyena website - shared nav + copy behaviour | VERSION 1.0.0 */
(function () {
  'use strict';

  // Clipboard (copy) icon, used on every copy button across the site.
  var COPY_SVG = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" ' +
    'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ' +
    'aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>' +
    '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>';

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
      navigator.clipboard.writeText(text).then(ok, fb);
    } else { fb(); }
    function fb() {
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); ok(); } catch (e) {}
      document.body.removeChild(ta);
    }
  }

  // Add a copy button (with icon) to every <pre> code block within root.
  function addCopyButtons(root) {
    (root || document).querySelectorAll('pre').forEach(function (pre) {
      if (pre.parentElement && pre.parentElement.classList.contains('pre-wrap')) return;
      var wrap = document.createElement('div');
      wrap.className = 'pre-wrap';
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pre-copy';
      btn.innerHTML = COPY_SVG + '<span>Copy</span>';
      btn.addEventListener('click', function () { copyText(pre.innerText, btn); });
      wrap.appendChild(btn);
    });
  }

  window.HyenaSite = { COPY_SVG: COPY_SVG, copyText: copyText, addCopyButtons: addCopyButtons };

  document.addEventListener('DOMContentLoaded', function () {
    addCopyButtons(document);
    var toggle = document.querySelector('.nav-toggle');
    var links = document.querySelector('.nav-links');
    if (toggle && links) {
      toggle.addEventListener('click', function () { links.classList.toggle('open'); });
      links.addEventListener('click', function (e) {
        if (e.target.tagName === 'A') links.classList.remove('open');
      });
    }

    // Fullscreen screenshot lightbox
    var lb = document.getElementById('lightbox');
    if (lb) {
      var lbImg = document.getElementById('lightboxImg');
      var closeBtn = document.getElementById('lightboxClose');

      function openLb(img) {
        lbImg.src = img.currentSrc || img.src;
        lbImg.alt = img.alt || '';
        lb.classList.add('open');
        lb.setAttribute('aria-hidden', 'false');
        document.body.style.overflow = 'hidden';
      }
      function closeLb() {
        lb.classList.remove('open');
        lb.setAttribute('aria-hidden', 'true');
        lbImg.removeAttribute('src');
        document.body.style.overflow = '';
      }

      document.querySelectorAll('.shots img').forEach(function (img) {
        img.addEventListener('click', function () { openLb(img); });
      });
      // Click outside the image (on the backdrop) closes it; clicking the
      // image itself does not.
      lb.addEventListener('click', function (e) {
        if (e.target !== lbImg) closeLb();
      });
      if (closeBtn) closeBtn.addEventListener('click', closeLb);
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && lb.classList.contains('open')) closeLb();
      });
    }
  });
})();
