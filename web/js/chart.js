/* Hyena DMARC Reporting Suite - lightweight canvas stacked bar chart
 * VERSION 1.0.0
 * Copyright (C) 2025 Marian Marinov <mm@yuhu.biz> | GPLv2 - see LICENSE
 * No external dependencies. Supports hover tooltips and drag-to-zoom.
 */
(function (global) {
  'use strict';

  const SERIES = [
    { key: 'compliant',     label: 'Compliant',     color: '#3fb950' },
    { key: 'forwarded',     label: 'Forwarded',     color: '#58a6ff' },
    { key: 'non-compliant', label: 'Non-compliant', color: '#f85149' },
    { key: 'threat',        label: 'Threat/Unknown', color: '#bc8cff' }
  ];

  function HyenaChart(canvas, opts) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.data = [];
    this.opts = opts || {};
    // Series can be overridden per chart (e.g. TLS = successful/failed).
    this.series = (opts && opts.series) || SERIES;
    this.pad = { top: 16, right: 16, bottom: 44, left: 56 };
    this.dpr = window.devicePixelRatio || 1;
    this.bars = [];          // layout cache for hit testing
    this.drag = null;
    this._bind();
  }

  HyenaChart.prototype.setData = function (series) {
    this.data = series || [];
    this.render();
  };

  HyenaChart.prototype._bind = function () {
    const self = this;
    const c = this.canvas;
    const tip = this.opts.tooltip;

    c.addEventListener('mousemove', function (e) {
      const rect = c.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      if (self.drag) {
        self.drag.cur = x;
        self.render();
        return;
      }
      const hit = self._hit(x);
      if (hit && tip) {
        self._showTip(tip, hit, e.clientX - rect.left, y);
      } else if (tip) {
        tip.classList.add('hidden');
      }
    });
    c.addEventListener('mouseleave', function () {
      if (tip) tip.classList.add('hidden');
    });
    c.addEventListener('mousedown', function (e) {
      const rect = c.getBoundingClientRect();
      self.drag = { start: e.clientX - rect.left, cur: e.clientX - rect.left };
      if (tip) tip.classList.add('hidden');
    });
    window.addEventListener('mouseup', function (e) {
      if (!self.drag) return;
      const rect = c.getBoundingClientRect();
      const end = e.clientX - rect.left;
      const a = Math.min(self.drag.start, end);
      const b = Math.max(self.drag.start, end);
      const d = self.drag;
      self.drag = null;
      self.render();
      if (b - a > 12) {
        const range = self._rangeFromPixels(a, b);
        if (range && self.opts.onZoom) self.opts.onZoom(range.from, range.to);
      }
    });
    window.addEventListener('resize', function () { self.render(); });
  };

  HyenaChart.prototype._rangeFromPixels = function (a, b) {
    if (!this.bars.length) return null;
    let from = null, to = null;
    for (const bar of this.bars) {
      const cx = bar.x + bar.w / 2;
      if (cx >= a && cx <= b) {
        if (from === null) from = bar.date;
        to = bar.date;
      }
    }
    if (!from) return null;
    return { from: from, to: to };
  };

  HyenaChart.prototype._hit = function (x) {
    for (const bar of this.bars) {
      if (x >= bar.x && x <= bar.x + bar.w) return bar;
    }
    return null;
  };

  HyenaChart.prototype._showTip = function (tip, bar, x, y) {
    const SERIES = this.series;
    const d = bar.datum;
    let html = '<div class="t-date">' + d.date + '</div>';
    let total = 0;
    for (const s of SERIES) total += (d[s.key] || 0);
    for (const s of SERIES) {
      const v = d[s.key] || 0;
      html += '<div class="t-row"><span class="k"><span class="swatch" style="background:' +
        s.color + ';display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:5px"></span>' +
        s.label + '</span><span>' + v.toLocaleString() + '</span></div>';
    }
    html += '<div class="t-row" style="margin-top:4px;border-top:1px solid #2c3744;padding-top:4px"><span class="k">Total</span><span>' + total.toLocaleString() + '</span></div>';
    tip.innerHTML = html;
    tip.classList.remove('hidden');
    const tw = tip.offsetWidth;
    let left = x + 14;
    if (left + tw > this.canvas.clientWidth) left = x - tw - 14;
    tip.style.left = Math.max(0, left) + 'px';
    tip.style.top = Math.max(0, y - 10) + 'px';
  };

  HyenaChart.prototype.render = function () {
    const SERIES = this.series;
    const c = this.canvas, ctx = this.ctx;
    // Use the CSS-driven display size (clientWidth/clientHeight). The canvas
    // must have a CSS height (see style.css) - otherwise a high-DPR bitmap
    // would make the element render hundreds of px tall on mobile.
    const cssW = c.clientWidth || 600;
    const cssH = c.clientHeight || parseInt(c.getAttribute('height'), 10) || 320;
    this.dpr = window.devicePixelRatio || 1;
    c.width = cssW * this.dpr;
    c.height = cssH * this.dpr;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const pad = this.pad;
    const plotW = cssW - pad.left - pad.right;
    const plotH = cssH - pad.top - pad.bottom;
    const data = this.data;
    this.bars = [];

    if (!data.length) {
      ctx.fillStyle = '#8b98a8';
      ctx.font = '14px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('No data for this period', cssW / 2, cssH / 2);
      return;
    }

    // Per-series value, on either the left (default) or a secondary right axis
    // (series flagged axis:'right'). Lines overlap; they are not stacked.
    const hasRight = SERIES.some(function (s) { return s.axis === 'right'; });
    let maxL = 0, maxR = 0;
    for (const d of data) {
      for (const s of SERIES) {
        const v = d[s.key] || 0;
        if (s.axis === 'right') { if (v > maxR) maxR = v; }
        else if (v > maxL) maxL = v;
      }
    }
    maxL = niceMax(maxL);
    maxR = niceMax(maxR);
    const maxFor = function (s) { return s.axis === 'right' ? maxR : maxL; };

    // grid + left y axis
    ctx.strokeStyle = '#2c3744';
    ctx.fillStyle = '#8b98a8';
    ctx.font = '11px sans-serif';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    const ticks = 4;
    for (let i = 0; i <= ticks; i++) {
      const yy = pad.top + plotH - (plotH * i / ticks);
      ctx.beginPath();
      ctx.moveTo(pad.left, yy);
      ctx.lineTo(pad.left + plotW, yy);
      ctx.globalAlpha = 0.5;
      ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.fillText(formatNum(maxL * i / ticks), pad.left - 8, yy);
    }
    // right y axis labels (secondary scale)
    if (hasRight) {
      ctx.textAlign = 'left';
      const rc = (SERIES.find(function (s) { return s.axis === 'right'; }) || {}).color || '#8b98a8';
      ctx.fillStyle = rc;
      for (let i = 0; i <= ticks; i++) {
        const yy = pad.top + plotH - (plotH * i / ticks);
        ctx.fillText(formatNum(maxR * i / ticks), pad.left + plotW + 8, yy);
      }
      ctx.fillStyle = '#8b98a8';
    }

    // layout helpers for an area/line chart
    const n = data.length;
    const slot = plotW / n;
    const baseY = pad.top + plotH;
    const cx = (i) => pad.left + slot * (i + 0.5);
    const cyS = (v, s) => baseY - (Math.max(0, v) / maxFor(s)) * plotH;

    // build per-series point lists + hit-test regions
    const pts = SERIES.map(() => []);
    for (let i = 0; i < n; i++) {
      const d = data[i];
      for (let s = 0; s < SERIES.length; s++) {
        pts[s].push({ x: cx(i), y: cyS(d[SERIES[s].key] || 0, SERIES[s]) });
      }
      this.bars.push({ x: pad.left + slot * i, w: slot, date: d.date, datum: d });
    }

    // 1) translucent fill under each line
    for (let s = 0; s < SERIES.length; s++) {
      const p = pts[s];
      if (!p.length) continue;
      ctx.beginPath();
      ctx.moveTo(p[0].x, baseY);
      for (const pt of p) ctx.lineTo(pt.x, pt.y);
      ctx.lineTo(p[p.length - 1].x, baseY);
      ctx.closePath();
      ctx.fillStyle = hexToRgba(SERIES[s].color, 0.15);
      ctx.fill();
    }

    // 2) the lines themselves
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    for (let s = 0; s < SERIES.length; s++) {
      const p = pts[s];
      if (!p.length) continue;
      ctx.beginPath();
      ctx.moveTo(p[0].x, p[0].y);
      for (const pt of p) ctx.lineTo(pt.x, pt.y);
      ctx.strokeStyle = SERIES[s].color;
      ctx.stroke();
    }

    // 3) point markers (only when the series is short enough to be readable)
    if (n <= 45) {
      for (let s = 0; s < SERIES.length; s++) {
        ctx.fillStyle = SERIES[s].color;
        for (const pt of pts[s]) {
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, 2.5, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    // x-axis labels
    ctx.fillStyle = '#8b98a8';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    const labelEvery = Math.ceil(n / 12);
    for (let i = 0; i < n; i++) {
      if (i % labelEvery === 0 || i === n - 1) {
        ctx.fillText(shortDate(data[i].date), cx(i), baseY + 8);
      }
    }

    // drag selection overlay
    if (this.drag) {
      const a = Math.min(this.drag.start, this.drag.cur);
      const b = Math.max(this.drag.start, this.drag.cur);
      ctx.fillStyle = 'rgba(246,166,9,0.18)';
      ctx.fillRect(a, pad.top, b - a, plotH);
      ctx.strokeStyle = 'rgba(246,166,9,0.7)';
      ctx.strokeRect(a, pad.top, b - a, plotH);
    }
  };

  HyenaChart.SERIES = SERIES;

  function niceMax(v) {
    if (v <= 5) return 5;
    const mag = Math.pow(10, Math.floor(Math.log10(v)));
    const n = v / mag;
    let step;
    if (n <= 1) step = 1; else if (n <= 2) step = 2; else if (n <= 5) step = 5; else step = 10;
    return step * mag;
  }
  function formatNum(v) {
    if (v >= 1e6) return (v / 1e6).toFixed(1) + 'M';
    if (v >= 1e3) return (v / 1e3).toFixed(1) + 'k';
    return String(Math.round(v));
  }
  function shortDate(s) {
    const p = (s || '').split('-');
    return p.length === 3 ? p[1] + '/' + p[2] : s;
  }
  function hexToRgba(hex, a) {
    const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex || '');
    if (!m) return hex;
    return 'rgba(' + parseInt(m[1], 16) + ',' + parseInt(m[2], 16) + ',' +
      parseInt(m[3], 16) + ',' + a + ')';
  }

  global.HyenaChart = HyenaChart;
})(window);
