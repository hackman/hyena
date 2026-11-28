/* Hyena website - minimal Markdown renderer + doc loader | VERSION 1.0.0
 * No external dependencies. Renders the project docs (overview/install/
 * domain-setup) from Markdown into the dark-themed doc pages, and builds the
 * in-page table of contents.
 */
(function (global) {
  'use strict';

  function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function slug(t) {
    return String(t).toLowerCase()
      .replace(/<[^>]+>/g, '')
      .replace(/[^\w\s-]/g, '')
      .replace(/\s/g, '-');
  }

  // Rewrite inter-doc Markdown links to the website's page names.
  function rewriteLink(u) {
    return u
      .replace(/^README\.md/i, 'overview.html')
      .replace(/^INSTALL\.md/i, 'install.html')
      .replace(/^DOMAIN_SETUP\.md/i, 'domain-setup.html')
      .replace(/^\.\//, '');
  }

  function renderInline(s) {
    var codes = [];
    s = s.replace(/`([^`]+)`/g, function (m, c) { codes.push(c); return '\u0001' + (codes.length - 1) + '\u0001'; });
    s = escapeHtml(s);
    // images ![alt](src)  (rare) -> skip to links below if any; handle simply
    s = s.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, function (m, alt, src) {
      return '<img src="' + rewriteLink(src) + '" alt="' + alt + '">';
    });
    // links [text](url)
    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, function (m, t, u) {
      var ext = /^https?:/i.test(u);
      return '<a href="' + rewriteLink(u) + '"' + (ext ? ' target="_blank" rel="noopener"' : '') + '>' + t + '</a>';
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/(^|[^*])\*([^*\s][^*]*?)\*(?!\*)/g, '$1<em>$2</em>');
    // bare URLs
    s = s.replace(/(^|[\s(])((?:https?):\/\/[^\s<)]+)/g, function (m, pre, url) {
      return pre + '<a href="' + url + '" target="_blank" rel="noopener">' + url + '</a>';
    });
    s = s.replace(/\u0001(\d+)\u0001/g, function (m, i) { return '<code>' + escapeHtml(codes[+i]) + '</code>'; });
    return s;
  }

  function splitRow(line) {
    var s = line.trim().replace(/^\|/, '').replace(/\|$/, '');
    return s.split('|').map(function (c) { return c.trim(); });
  }

  function renderTable(header, rows) {
    var h = '<div class="table-wrap"><table><thead><tr>';
    header.forEach(function (c) { h += '<th>' + renderInline(c) + '</th>'; });
    h += '</tr></thead><tbody>';
    rows.forEach(function (r) {
      h += '<tr>';
      for (var k = 0; k < header.length; k++) h += '<td>' + renderInline(r[k] || '') + '</td>';
      h += '</tr>';
    });
    return h + '</tbody></table></div>\n';
  }

  function isListItem(l) { return /^(\s*)([-*+]|\d+\.)\s+/.test(l); }
  function indentOf(l) { return l.match(/^(\s*)/)[1].length; }

  function parseList(lines, start) {
    var i = start;
    var baseIndent = indentOf(lines[i]);
    var ordered = /^\s*\d+\.\s+/.test(lines[i]);
    var items = [];
    while (i < lines.length) {
      var l = lines[i];
      if (/^\s*$/.test(l)) {
        if (i + 1 < lines.length && isListItem(lines[i + 1]) && indentOf(lines[i + 1]) >= baseIndent) { i++; continue; }
        break;
      }
      if (!isListItem(l)) {
        // code block belonging to the previous item
        var cmi = l.match(/^\s*\u0000CODE(\d+)\u0000\s*$/);
        if (items.length && cmi) {
          items[items.length - 1].sub += '<pre><code>' + escapeHtml(CODE[+cmi[1]]) + '</code></pre>\n';
          i++; continue;
        }
        // continuation line (wrapped text) for the previous item
        if (items.length && indentOf(l) >= baseIndent) { items[items.length - 1].content += ' ' + l.trim(); i++; continue; }
        break;
      }
      var ind = indentOf(l);
      if (ind < baseIndent) break;
      if (ind > baseIndent) {
        var nested = parseList(lines, i);
        if (items.length) items[items.length - 1].sub += nested[0];
        i = nested[1];
        continue;
      }
      var m = l.match(/^\s*(?:[-*+]|\d+\.)\s+(.*)$/);
      items.push({ content: m[1], sub: '' });
      i++;
    }
    var tag = ordered ? 'ol' : 'ul';
    var out = '<' + tag + '>\n';
    items.forEach(function (it) {
      var cb = it.content.match(/^\[([ xX])\]\s+(.*)$/);
      var inner;
      if (cb) {
        inner = '<label class="task"><input type="checkbox" disabled' +
          (cb[1].toLowerCase() === 'x' ? ' checked' : '') + '> ' + renderInline(cb[2]) + '</label>';
      } else {
        inner = renderInline(it.content);
      }
      out += '<li>' + inner + (it.sub ? '\n' + it.sub : '') + '</li>\n';
    });
    return [out + '</' + tag + '>\n', i];
  }

  var CODE = [];
  function extractCode(md) {
    return md.replace(/```([^\n]*)\n([\s\S]*?)```/g, function (m, lang, code) {
      CODE.push(code.replace(/\n$/, ''));
      return '\u0000CODE' + (CODE.length - 1) + '\u0000';
    });
  }
  function restoreCode(html) {
    return html.replace(/\u0000CODE(\d+)\u0000/g, function (m, i) {
      return '<pre><code>' + escapeHtml(CODE[+i]) + '</code></pre>';
    });
  }

  function mdToHtml(md) {
    CODE = [];
    md = extractCode(md.replace(/\r\n?/g, '\n'));
    return restoreCode(parseBlocks(md));
  }

  function parseBlocks(md) {
    var lines = md.split('\n');
    var html = '';
    var i = 0;

    function isTableAt(idx) {
      return lines[idx].indexOf('|') !== -1 && idx + 1 < lines.length &&
        /^\s*\|?\s*:?-{2,}.*\|/.test(lines[idx + 1]);
    }
    function isBlockStart(l, idx) {
      return /^\s*\u0000CODE\d+\u0000\s*$/.test(l) || /^(#{1,6})\s+/.test(l) ||
        /^\s*>/.test(l) || /^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(l) ||
        isListItem(l) || isTableAt(idx);
    }

    while (i < lines.length) {
      var line = lines[i];
      var cm = line.match(/^\s*\u0000CODE(\d+)\u0000\s*$/);
      if (cm) { html += '<pre><code>' + escapeHtml(CODE[+cm[1]]) + '</code></pre>\n'; i++; continue; }
      if (/^\s*$/.test(line)) { i++; continue; }

      var h = line.match(/^(#{1,6})\s+(.*)$/);
      if (h) {
        var lvl = h[1].length, text = h[2].replace(/\s+#+\s*$/, '');
        html += '<h' + lvl + ' id="' + slug(text) + '">' + renderInline(text) + '</h' + lvl + '>\n';
        i++; continue;
      }
      if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) { html += '<hr>\n'; i++; continue; }

      if (/^\s*>/.test(line)) {
        var qbuf = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) { qbuf.push(lines[i].replace(/^\s*>\s?/, '')); i++; }
        html += '<blockquote>' + parseBlocks(qbuf.join('\n')) + '</blockquote>\n';
        continue;
      }
      if (isTableAt(i)) {
        var header = splitRow(line);
        i += 2;
        var rows = [];
        while (i < lines.length && lines[i].indexOf('|') !== -1 && lines[i].trim() !== '') { rows.push(splitRow(lines[i])); i++; }
        html += renderTable(header, rows);
        continue;
      }
      if (isListItem(line)) {
        var lst = parseList(lines, i);
        html += lst[0]; i = lst[1]; continue;
      }
      var pbuf = [];
      while (i < lines.length && !/^\s*$/.test(lines[i]) && !isBlockStart(lines[i], i)) { pbuf.push(lines[i]); i++; }
      if (pbuf.length) html += '<p>' + renderInline(pbuf.join(' ')) + '</p>\n';
    }
    return html;
  }

  // Load a markdown file into the given content element + build the TOC.
  function loadDoc(opts) {
    var contentEl = document.getElementById(opts.content);
    var tocEl = document.getElementById(opts.toc);
    fetch(opts.url).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.text();
    }).then(function (md) {
      contentEl.innerHTML = mdToHtml(md);
      if (window.HyenaSite) window.HyenaSite.addCopyButtons(contentEl);
      if (tocEl) buildToc(contentEl, tocEl);
      if (location.hash) {
        var t = document.getElementById(location.hash.slice(1));
        if (t) t.scrollIntoView();
      }
    }).catch(function (e) {
      contentEl.innerHTML = '<p class="doc-loading">Could not load this document (' +
        escapeHtml(e.message) + ').</p>';
    });
  }

  function buildToc(contentEl, tocEl) {
    var heads = contentEl.querySelectorAll('h2');
    if (!heads.length) { tocEl.style.display = 'none'; return; }
    var html = '<h4>On this page</h4>';
    heads.forEach(function (hd) {
      html += '<a href="#' + hd.id + '">' + hd.textContent + '</a>';
    });
    tocEl.innerHTML = html;
    // scroll-spy
    var anchors = tocEl.querySelectorAll('a');
    window.addEventListener('scroll', function () {
      var y = window.scrollY + 100, cur = null;
      heads.forEach(function (hd) { if (hd.offsetTop <= y) cur = hd.id; });
      anchors.forEach(function (a) {
        a.classList.toggle('active', a.getAttribute('href') === '#' + cur);
      });
    }, { passive: true });
  }

  global.HyenaDocs = { mdToHtml: mdToHtml, loadDoc: loadDoc };
})(window);
