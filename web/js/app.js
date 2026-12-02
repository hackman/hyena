/* Hyena DMARC Reporting Suite - main application | VERSION 1.0.0
 * Copyright (C) 2025 Marian Marinov <mm@yuhu.biz> | GPLv2 - see LICENSE */
(function () {
  'use strict';

  const API = '';   // same origin
  const state = {
    mode: 'dmarc',      // 'dmarc' | 'tls' | 'arf'
    domain: 'all',
    from: null,
    to: null,
    rangeDays: 7,
    autoDefault: true,  // auto-expand the window when the last 7 days are sparse
    classFilter: null,  // DMARC: compliant|forwarded|non-compliant|threat
    arfType: null,      // ARF: feedback-type filter for the reports table
    arfVendor: null     // ARF: reporting-vendor filter for the reports table
  };

  const TLS_SERIES = [
    { key: 'successful', label: 'Successful', color: '#3fb950' },
    { key: 'failed',     label: 'Failed',     color: '#f85149' }
  ];

  // ARF: reports/day on the left axis, distinct vendors/day on the right axis.
  const ARF_SERIES = [
    { key: 'reports', label: 'Reports',  color: '#f6a609', axis: 'left' },
    { key: 'vendors', label: 'Vendors',  color: '#58a6ff', axis: 'right' }
  ];

  let chart, senderTable, ipTable, reportsTable, forensicTable;
  let tlsChart, tlsReportsTable, tlsPoliciesTable, tlsFailuresTable;
  let arfChart, arfTable, arfTypeTable, arfVendorTable;
  let lastSeries = [], lastTotals = {};

  document.addEventListener('DOMContentLoaded', init);

  function init() {
    chart = new HyenaChart(document.getElementById('chart'), {
      tooltip: document.getElementById('tooltip'),
      onZoom: function (from, to) {
        state.from = from; state.to = to;
        state.autoDefault = false;
        clearRangeButtons();
        clearNotice();
        loadDashboard();
      }
    });
    renderLegendEl('chartLegend', HyenaChart.SERIES);

    reportsTable = new SortableTable(document.getElementById('reportsTable'), renderReportRow, {
      onRowClick: function (r) { openReportModal(r.id); }
    });
    senderTable = new SortableTable(document.getElementById('senderTable'), renderSenderRow, {
      onRowClick: function (r) {
        openRecordsModal('Sending domain: ' + r.sender_domain,
          'Records where the From domain is ' + r.sender_domain,
          { header_from: r.sender_domain });
      }
    });
    ipTable = new SortableTable(document.getElementById('ipTable'), renderIpRow, {
      onRowClick: function (r) {
        openRecordsModal('Source IP: ' + r.source_ip,
          'Records sent from ' + r.source_ip,
          { source_ip: r.source_ip });
      }
    });
    forensicTable = new SortableTable(document.getElementById('forensicTable'), renderForensicRow, {
      onRowClick: function (r) { openForensicModal(r.id); }
    });

    // ---- TLS view ----
    tlsChart = new HyenaChart(document.getElementById('tlsChart'), {
      tooltip: document.getElementById('tlsTooltip'),
      series: TLS_SERIES,
      onZoom: function (from, to) {
        state.from = from; state.to = to;
        state.autoDefault = false;
        clearRangeButtons(); clearNotice();
        loadDashboard();
      }
    });
    renderLegendEl('tlsLegend', TLS_SERIES);
    tlsReportsTable = new SortableTable(document.getElementById('tlsReportsTable'), renderTlsReportRow, {
      onRowClick: function (r) { openTlsReportModal(r.id); }
    });
    tlsPoliciesTable = new SortableTable(document.getElementById('tlsPoliciesTable'), renderTlsPolicyRow);
    tlsFailuresTable = new SortableTable(document.getElementById('tlsFailuresTable'), renderTlsFailureRow);

    // ---- ARF view ----
    arfChart = new HyenaChart(document.getElementById('arfChart'), {
      tooltip: document.getElementById('arfTooltip'),
      series: ARF_SERIES,
      onZoom: function (from, to) {
        state.from = from; state.to = to;
        state.autoDefault = false;
        clearRangeButtons(); clearNotice();
        loadDashboard();
      }
    });
    arfChart.pad.right = 48;   // room for the secondary (vendors) axis labels
    renderLegendEl('arfLegend', ARF_SERIES);
    arfTable = new SortableTable(document.getElementById('arfTable'), renderArfRow, {
      onRowClick: function (r) { openArfModal(r.id); }
    });
    arfTypeTable = new SortableTable(document.getElementById('arfTypeTable'), renderArfTypeRow, {
      onRowClick: function (r) { toggleArfFilter('type', r.type); }
    });
    arfVendorTable = new SortableTable(document.getElementById('arfVendorTable'), renderArfVendorRow, {
      onRowClick: function (r) { toggleArfFilter('vendor', r.vendor); }
    });

    // report-type switch (DMARC / TLS)
    document.getElementById('reportSwitch').addEventListener('click', function (e) {
      const b = e.target.closest('button[data-mode]');
      if (b) switchMode(b.getAttribute('data-mode'));
    });

    // summary cards act as classification filters (DMARC view)
    document.getElementById('summaryCards').addEventListener('click', function (e) {
      const btn = e.target.closest('.card');
      if (!btn) return;
      const key = btn.getAttribute('data-class') || null;
      state.classFilter = (key && key === state.classFilter) ? null : key;
      renderCards(lastTotals);
      renderDmarcChart();
      loadDmarcTables();
    });

    // modal close handlers
    document.getElementById('modalClose').addEventListener('click', closeModal);
    document.getElementById('modalBackdrop').addEventListener('click', closeModal);
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') closeModal();
    });

    // range buttons
    document.getElementById('rangeButtons').addEventListener('click', function (e) {
      const btn = e.target.closest('button[data-range]');
      if (!btn) return;
      setActiveRange(btn);
      state.rangeDays = parseInt(btn.getAttribute('data-range'), 10);
      state.autoDefault = false;      // explicit choice overrides auto-expand
      clearNotice();
      applyPresetRange();
      loadDashboard();
    });
    document.getElementById('resetZoom').addEventListener('click', function () {
      // Reset returns to the smart default for the current domain.
      state.rangeDays = 7;
      state.autoDefault = true;
      setActiveRange(document.querySelector('#rangeButtons button[data-range="7"]'));
      applyDefaultForDomain();
    });

    loadVersion();
    applyPresetRange();
    loadDomains().then(applyDefaultForDomain);
  }

  // Switch between the DMARC and TLS reporting interfaces.
  // The selected date range is preserved across the switch.
  function switchMode(mode) {
    if (mode === state.mode) return;
    state.mode = mode;
    state.classFilter = null;
    state.domain = 'all';
    document.querySelectorAll('#reportSwitch .rsw').forEach(function (b) {
      b.classList.toggle('active', b.getAttribute('data-mode') === mode);
    });
    state.arfType = null; state.arfVendor = null;
    document.getElementById('viewDmarc').classList.toggle('hidden', mode !== 'dmarc');
    document.getElementById('viewTls').classList.toggle('hidden', mode !== 'tls');
    document.getElementById('viewArf').classList.toggle('hidden', mode !== 'arf');
    // ARF is global (not per-domain) - hide the domain selector for it.
    document.getElementById('domainSelect').classList.toggle('hidden', mode === 'arf');
    // Keep the current from/to/rangeDays; just reload the domain list and data
    // for the newly selected interface.
    loadDomains().then(loadDashboard);
  }

  // Pick a sensible default window for the selected domain: start from the last
  // 7 days, but auto-expand if that window is sparse. Then load the dashboard.
  function applyDefaultForDomain() {
    state.rangeDays = 7;
    setActiveRange(document.querySelector('#rangeButtons button[data-range="7"]'));
    applyPresetRange();
    clearNotice();
    if (!state.autoDefault) { loadDashboard(); return; }

    const p = new URLSearchParams();
    if (state.domain && state.domain !== 'all') p.set('domain', state.domain);
    const extentEp = state.mode === 'tls' ? '/api/tls-extent?'
                   : state.mode === 'arf' ? '/api/arf-extent?' : '/api/extent?';
    getJSON(extentEp + p.toString()).then(function (ext) {
      const auto = computeAutoRange(ext);
      if (auto) {
        state.from = auto.from;
        state.to = auto.to;
        clearRangeButtons();
        showNotice(auto.reason);
      }
      loadDashboard();
    }).catch(function () { loadDashboard(); });
  }

  // Returns {from, to, reason} if the window should be widened, else null.
  function computeAutoRange(ext) {
    if (!ext || !ext.total) return null;
    const minD = Number(ext.min_date || 0);
    const maxD = Number(ext.max_date || 0);
    if (!minD || !maxD) return null;
    const nowS = Math.floor(Date.now() / 1000);
    const from7 = nowS - 7 * 86400;
    const DAY = 86400;

    // Case A: nothing at all in the last 7 days -> snap to the most recent data.
    if (maxD < from7) {
      const to = maxD;
      const from = Math.max(minD, maxD - 29 * DAY);
      return { from: epochToDate(from), to: epochToDate(to),
        reason: 'No reports in the last 7 days — showing the most recent data instead.' };
    }
    // Case B: some data in the last 7 days, but older data exists and the whole
    // span is modest (<= ~3 months) -> widen to include everything.
    if (minD < from7 && (maxD - minD) <= 92 * DAY) {
      return { from: epochToDate(minD), to: fmtDate(new Date()),
        reason: 'Expanded the range to include all recent reports (the last 7 days held only part of them).' };
    }
    return null;
  }

  function epochToDate(s) {
    return fmtDate(new Date(Number(s) * 1000));
  }

  function showNotice(msg) {
    const el = document.getElementById(state.mode === 'tls' ? 'tlsRangeNotice' : 'rangeNotice');
    el.textContent = msg;
    el.classList.remove('hidden');
  }
  function clearNotice() {
    document.getElementById('rangeNotice').classList.add('hidden');
    document.getElementById('tlsRangeNotice').classList.add('hidden');
  }

  function applyPresetRange() {
    const now = new Date();
    const to = fmtDate(now);
    const fromD = new Date(now.getTime() - (state.rangeDays - 1) * 86400000);
    state.from = fmtDate(fromD);
    state.to = to;
  }

  function setActiveRange(btn) {
    clearRangeButtons();
    if (btn) btn.classList.add('active');
  }
  function clearRangeButtons() {
    document.querySelectorAll('#rangeButtons button').forEach(function (b) {
      b.classList.remove('active');
    });
  }

  function qs() {
    const p = new URLSearchParams();
    if (state.domain && state.domain !== 'all') p.set('domain', state.domain);
    if (state.from) p.set('from', state.from);
    if (state.to) p.set('to', state.to);
    return p.toString();
  }

  function getJSON(path) {
    return fetch(API + path).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function loadVersion() {
    getJSON('/api/version').then(function (v) {
      document.getElementById('versionTag').textContent = 'v' + v.version;
      document.getElementById('footerVersion').textContent = 'v' + v.version;
    }).catch(function () {});
  }

  function loadDomains() {
    const sel = document.getElementById('domainSelect');
    // bind change handler once
    if (!sel.dataset.bound) {
      sel.dataset.bound = '1';
      sel.addEventListener('change', function () {
        state.domain = sel.value;
        state.autoDefault = true;   // re-evaluate the smart default per domain
        setDomainLabels();
        applyDefaultForDomain();
      });
    }
    const ep = state.mode === 'tls' ? '/api/tls-domains' : '/api/domains';
    return getJSON(ep).then(function (res) {
      let html = '<option value="all">All domains</option>';
      (res.domains || []).forEach(function (d) {
        html += '<option value="' + esc(d.domain) + '">' + esc(d.domain) +
          ' (' + Number(d.volume || 0).toLocaleString() + ')</option>';
      });
      sel.innerHTML = html;
      sel.value = state.domain || 'all';
      setDomainLabels();
    }).catch(function () {
      sel.innerHTML = '<option value="all">All domains</option>';
    });
  }

  function setDomainLabels() {
    const t = state.domain === 'all' ? 'All domains' : state.domain;
    document.getElementById('currentDomain').textContent = t;
    document.getElementById('tlsCurrentDomain').textContent = t;
  }

  function loadDashboard() {
    updateRangeLabel();
    if (state.mode === 'tls') loadTls();
    else if (state.mode === 'arf') loadArf();
    else loadDmarc();
  }

  // ---------------------------------------------------------------- DMARC
  function loadDmarc() {
    getJSON('/api/summary?' + qs()).then(function (res) {
      lastSeries = res.series || [];
      lastTotals = res.totals || {};
      renderCards(lastTotals);
      renderDmarcChart();
    }).catch(function () {
      lastSeries = []; lastTotals = {};
      renderCards({}); renderDmarcChart();
    });
    loadDmarcTables();
  }

  function loadDmarcTables() {
    const q = qsClass();
    getJSON('/api/sender-domains?' + q).then(function (r) { senderTable.setData(r.rows || []); })
      .catch(function () { senderTable.setData([]); });
    getJSON('/api/source-ips?' + q).then(function (r) { ipTable.setData(r.rows || []); })
      .catch(function () { ipTable.setData([]); });
    getJSON('/api/reports?' + q).then(function (r) { reportsTable.setData(r.rows || []); })
      .catch(function () { reportsTable.setData([]); });
    getJSON('/api/forensic?' + q).then(function (r) { setForensic(r.rows || []); })
      .catch(function () { setForensic([]); });
  }

  function setForensic(rows) {
    forensicTable.setData(rows);
    const panel = document.getElementById('forensicPanel');
    const count = document.getElementById('forensicCount');
    if (count) count.textContent = rows.length.toLocaleString();
    // Only reveal the panel when forensic samples exist (rarely sent).
    if (panel) panel.hidden = rows.length === 0;
  }

  function renderDmarcChart() {
    const all = HyenaChart.SERIES;
    chart.series = state.classFilter ? all.filter(function (s) { return s.key === state.classFilter; }) : all;
    chart.setData(lastSeries);
  }

  // ---------------------------------------------------------------- TLS
  function loadTls() {
    const q = qs();
    getJSON('/api/tls-summary?' + q).then(function (res) {
      tlsChart.setData(res.series || []);
      renderTlsCards(res.totals || {});
    }).catch(function () { tlsChart.setData([]); renderTlsCards({}); });
    getJSON('/api/tls-reports?' + q).then(function (r) { tlsReportsTable.setData(r.rows || []); })
      .catch(function () { tlsReportsTable.setData([]); });
    getJSON('/api/tls-policies?' + q).then(function (r) { tlsPoliciesTable.setData(r.rows || []); })
      .catch(function () { tlsPoliciesTable.setData([]); });
    getJSON('/api/tls-failures?' + q).then(function (r) { tlsFailuresTable.setData(r.rows || []); })
      .catch(function () { tlsFailuresTable.setData([]); });
  }

  function qsClass() {
    const base = qs();
    return state.classFilter
      ? base + '&classification=' + encodeURIComponent(state.classFilter) : base;
  }

  function updateRangeLabel() {
    const txt = (state.from || '?') + '  →  ' + (state.to || '?');
    document.getElementById('rangeLabel').textContent = txt;
    document.getElementById('tlsRangeLabel').textContent = txt;
    document.getElementById('arfRangeLabel').textContent = txt;
  }

  function renderLegendEl(id, series) {
    document.getElementById(id).innerHTML = series.map(function (s) {
      return '<span class="item"><span class="swatch" style="background:' + s.color +
        '"></span>' + s.label + '</span>';
    }).join('');
  }

  // DMARC summary cards double as classification filters.
  function renderCards(t) {
    const compliant = t.compliant || 0;
    const nonc = t['non-compliant'] || 0;
    const fwd = t.forwarded || 0;
    const threat = t.threat || 0;
    const total = compliant + nonc + fwd + threat;
    function pct(v) { return total ? ((100 * v / total).toFixed(1) + '%') : '0%'; }
    const cards = [
      { key: '',              cls: 'total',        label: 'Total',         value: total,     pct: '' },
      { key: 'compliant',     cls: 'compliant',    label: 'Compliant',     value: compliant, pct: pct(compliant) },
      { key: 'forwarded',     cls: 'forwarded',    label: 'Forwarded',     value: fwd,       pct: pct(fwd) },
      { key: 'non-compliant', cls: 'noncompliant', label: 'Non-compliant', value: nonc,      pct: pct(nonc) },
      { key: 'threat',        cls: 'threat',       label: 'Threat',        value: threat,    pct: pct(threat) }
    ];
    const sel = state.classFilter || '';
    document.getElementById('summaryCards').innerHTML = cards.map(function (c) {
      const active = (c.key === sel) ? ' active' : '';
      return '<button type="button" class="card ' + c.cls + active + '" data-class="' + c.key + '">' +
        '<span class="label">' + c.label + '</span>' +
        '<span class="value">' + Number(c.value).toLocaleString() + '</span>' +
        (c.pct ? '<span class="pct">' + c.pct + '</span>' : '') +
        '</button>';
    }).join('');
  }

  function renderTlsCards(t) {
    const succ = t.successful || 0, fail = t.failed || 0, total = succ + fail;
    function pct(v) { return total ? ((100 * v / total).toFixed(1) + '%') : '0%'; }
    const cards = [
      { cls: 'total',        label: 'Total sessions', value: total, pct: '' },
      { cls: 'compliant',    label: 'Successful',     value: succ,  pct: pct(succ) },
      { cls: 'noncompliant', label: 'Failed',         value: fail,  pct: pct(fail) }
    ];
    document.getElementById('tlsCards').innerHTML = cards.map(function (c) {
      return '<div class="card ' + c.cls + '"><span class="label">' + c.label + '</span>' +
        '<span class="value">' + Number(c.value).toLocaleString() + '</span>' +
        (c.pct ? '<span class="pct">' + c.pct + '</span>' : '') + '</div>';
    }).join('');
  }

  function renderTlsReportRow(r) {
    return '<td>' + esc(r.date) + '</td><td>' + esc(r.org_name) + '</td><td>' + esc(r.domain) + '</td>' +
      '<td class="num">' + Number(r.policy_count || 0).toLocaleString() + '</td>' +
      '<td class="num">' + Number(r.successful || 0).toLocaleString() + '</td>' +
      '<td class="num">' + Number(r.failed || 0).toLocaleString() + '</td>' +
      '<td class="num">' + pctCell(r.success_pct) + '</td>' +
      '<td><code>' + esc(r.report_id) + '</code></td>';
  }
  function renderTlsPolicyRow(r) {
    return '<td>' + esc(r.policy_domain) + '</td><td>' + esc(r.policy_type) + '</td>' +
      '<td class="num">' + Number(r.successful || 0).toLocaleString() + '</td>' +
      '<td class="num">' + Number(r.failed || 0).toLocaleString() + '</td>' +
      '<td class="num">' + pctCell(r.success_pct) + '</td>';
  }
  function renderTlsFailureRow(r) {
    return '<td>' + esc(r.result_type) + '</td><td><code>' + esc(r.sending_mta_ip) + '</code></td>' +
      '<td>' + esc(r.receiving_mx_hostname) + '</td><td><code>' + esc(r.receiving_ip) + '</code></td>' +
      '<td class="num">' + Number(r.failed_sessions || 0).toLocaleString() + '</td>' +
      '<td>' + esc(r.failure_reason_code) + '</td><td>' + esc(r.date) + '</td>';
  }

  function renderForensicRow(r) {
    return '<td>' + esc(r.date) + '</td>' +
      '<td><code>' + esc(r.source_ip) + '</code></td>' +
      '<td>' + esc(r.original_from) + '</td>' +
      '<td>' + esc(r.original_subject) + '</td>' +
      '<td>' + authBadge(r.spf_result) + '</td>' +
      '<td>' + authBadge(r.dkim_result) + '</td>' +
      '<td>' + authBadge(r.dmarc_result) + '</td>' +
      '<td>' + esc(r.delivery_result || '–') + '</td>';
  }

  function renderReportRow(r) {
    return '<td>' + esc(r.date) + '</td>' +
      '<td>' + esc(r.org_name) + '</td>' +
      '<td>' + esc(r.domain) + '</td>' +
      '<td>' + policyBadge(r.policy_p) + '</td>' +
      '<td class="num">' + Number(r.record_count || 0).toLocaleString() + '</td>' +
      '<td class="num">' + Number(r.senders || 0).toLocaleString() + '</td>' +
      '<td class="num">' + Number(r.volume || 0).toLocaleString() + '</td>' +
      '<td class="num">' + pctCell(r.pass_pct) + '</td>' +
      '<td class="num">' + issueCell(r.spf_auth_issues) + '</td>' +
      '<td class="num">' + issueCell(r.spf_align_issues) + '</td>' +
      '<td class="num">' + issueCell(r.dkim_auth_issues) + '</td>' +
      '<td class="num">' + issueCell(r.dkim_align_issues) + '</td>';
  }

  // Issue counters: green zero, yellow for 1-10, red above 10.
  function issueCell(v) {
    v = Number(v || 0);
    var cls = v === 0 ? 'issue-zero' : (v <= 10 ? 'issue-warn' : 'issue-bad');
    return '<span class="' + cls + '">' + v.toLocaleString() + '</span>';
  }

  function renderSenderRow(r) {
    return '<td>' + esc(r.sender_domain) + '</td>' +
      '<td class="num">' + Number(r.volume || 0).toLocaleString() + '</td>' +
      '<td class="num">' + pctCell(r.spf_pass_pct) + '</td>' +
      '<td class="num">' + pctCell(r.dkim_pass_pct, true) + '</td>';
  }

  function renderIpRow(r) {
    return '<td>' + esc(r.source_ip) + '</td>' +
      '<td class="num">' + Number(r.volume || 0).toLocaleString() + '</td>' +
      '<td class="num">' + pctCell(r.dmarc_pass_pct) + '</td>' +
      '<td class="num">' + pctCell(r.spf_pass_pct) + '</td>' +
      '<td class="num">' + pctCell(r.spf_align_pct) + '</td>' +
      '<td class="num">' + pctCell(r.dkim_pass_pct, true) + '</td>' +
      '<td class="num">' + pctCell(r.dkim_align_pct) + '</td>' +
      '<td>' + esc(r.date) + '</td>';
  }

  function pctCell(v, colorText) {
    v = Number(v || 0);
    const cls = v >= 95 ? 'pct-good' : (v >= 70 ? 'pct-mid' : 'pct-bad');
    // Optionally colour the number itself by failure rate (used for DKIM pass).
    let numCls = '';
    if (colorText) {
      const fail = 100 - v;                 // percentage of failures
      if (fail <= 0.0001)      numCls = ' val-good';   // 100% pass
      else if (fail <= 10)     numCls = ' val-warn';   // up to 10% failures -> yellow
      else                     numCls = ' val-bad';    // more failures -> red
    }
    return '<span class="bar-cell"><span class="pct-num' + numCls + '">' +
      v.toFixed(1) + '%</span>' +
      '<span class="mini-bar ' + cls + '"><span style="width:' + Math.min(100, v) + '%"></span></span></span>';
  }

  function fmtDate(d) {
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return y + '-' + m + '-' + day;
  }

  // ---------------------------------------------------------------- ARF
  function qsDate() {
    const p = new URLSearchParams();
    if (state.from) p.set('from', state.from);
    if (state.to) p.set('to', state.to);
    return p.toString();
  }
  function qsArf() {
    let q = qsDate();
    if (state.arfType)   q += '&feedback_type=' + encodeURIComponent(state.arfType);
    if (state.arfVendor) q += '&vendor=' + encodeURIComponent(state.arfVendor);
    return q;
  }

  function loadArf() {
    getJSON('/api/arf-summary?' + qsDate()).then(function (res) {
      renderArfCards(res.total || 0, res.by_feedback_type || [], res.by_vendor || []);
      arfChart.setData(res.series || []);
      const tot = res.total || 0;
      arfTypeTable.setData((res.by_feedback_type || []).map(function (r) {
        return { type: r.type, count: r.count, pct: tot ? 100 * r.count / tot : 0 };
      }));
      arfVendorTable.setData((res.by_vendor || []).map(function (r) {
        return { vendor: r.vendor, count: r.count, pct: tot ? 100 * r.count / tot : 0 };
      }));
    }).catch(function () {
      renderArfCards(0, [], []); arfChart.setData([]);
      arfTypeTable.setData([]); arfVendorTable.setData([]);
    });
    loadArfReports();
  }

  function loadArfReports() {
    getJSON('/api/arf-reports?' + qsArf()).then(function (r) { arfTable.setData(r.rows || []); })
      .catch(function () { arfTable.setData([]); });
    renderArfFilterTag();
  }

  function renderArfCards(total, byType, byVendor) {
    const topT = byType[0], topV = byVendor[0];
    const cards = [
      { cls: 'total', label: 'Total reports', value: total, sub: '' },
      { cls: 'forwarded', label: 'Feedback types', value: byType.length,
        sub: topT ? 'top: ' + topT.type + ' (' + topT.count + ')' : '' },
      { cls: 'threat', label: 'Reporting vendors', value: byVendor.length,
        sub: topV ? 'top: ' + topV.vendor + ' (' + topV.count + ')' : '' }
    ];
    document.getElementById('arfCards').innerHTML = cards.map(function (c) {
      return '<div class="card ' + c.cls + '"><span class="label">' + esc(c.label) + '</span>' +
        '<span class="value">' + Number(c.value).toLocaleString() + '</span>' +
        (c.sub ? '<span class="pct">' + esc(c.sub) + '</span>' : '') + '</div>';
    }).join('');
  }

  function arfBar(pct) {
    return '<span class="bar-cell"><span class="pct-num">' + Number(pct).toFixed(1) + '%</span>' +
      '<span class="mini-bar pct-mid"><span style="width:' + Math.min(100, pct) + '%"></span></span></span>';
  }
  function renderArfTypeRow(r) {
    const on = state.arfType === r.type ? ' class="row-active"' : '';
    return '<td' + on + '>' + esc(r.type) + '</td><td class="num">' +
      Number(r.count).toLocaleString() + '</td><td class="num">' + arfBar(r.pct) + '</td>';
  }
  function renderArfVendorRow(r) {
    const on = state.arfVendor === r.vendor ? ' class="row-active"' : '';
    return '<td' + on + '>' + esc(r.vendor) + '</td><td class="num">' +
      Number(r.count).toLocaleString() + '</td><td class="num">' + arfBar(r.pct) + '</td>';
  }

  function toggleArfFilter(kind, val) {
    if (kind === 'type')   state.arfType   = (state.arfType === val) ? null : val;
    if (kind === 'vendor') state.arfVendor = (state.arfVendor === val) ? null : val;
    loadArfReports();
    // refresh the breakdown tables so the active row highlight updates
    arfTypeTable.setData(arfTypeTable.rows);
    arfVendorTable.setData(arfVendorTable.rows);
  }

  function renderArfFilterTag() {
    const el = document.getElementById('arfFilterTag');
    if (!el) return;
    const parts = [];
    if (state.arfType)   parts.push('type: ' + state.arfType);
    if (state.arfVendor) parts.push('vendor: ' + state.arfVendor);
    if (!parts.length) { el.hidden = true; el.innerHTML = ''; return; }
    el.hidden = false;
    el.innerHTML = esc(parts.join('  ·  ')) + ' <button type="button" id="arfFilterClear" title="Clear filter">&times;</button>';
    const b = document.getElementById('arfFilterClear');
    if (b) b.addEventListener('click', function (e) {
      e.stopPropagation();
      state.arfType = null; state.arfVendor = null;
      loadArfReports();
    arfTypeTable.setData(arfTypeTable.rows);
    arfVendorTable.setData(arfVendorTable.rows);
    });
  }

  function renderArfRow(r) {
    return '<td>' + esc(r.date) + '</td>' +
      '<td>' + esc(r.subject) + '</td>' +
      '<td>' + arfTypeBadge(r.feedback_type) + '</td>' +
      '<td>' + esc(r.original_from) + '</td>' +
      '<td>' + esc(r.original_to) + '</td>' +
      '<td>' + esc(r.arrival || '–') + '</td>';
  }
  function arfTypeBadge(t) {
    t = (t == null ? '' : String(t)).toLowerCase();
    const map = { 'auth-failure': 'noncompliant', 'abuse': 'threat', 'fraud': 'noncompliant',
      'virus': 'noncompliant', 'not-spam': 'compliant', 'login-attack': 'threat' };
    const cls = map[t] || 'forwarded';
    return '<span class="badge ' + cls + '">' + esc(t || '–') + '</span>';
  }

  function openArfModal(id) {
    openModal('<div class="loading-box">Loading report…</div>');
    getJSON('/api/arf-report?id=' + encodeURIComponent(id)).then(function (res) {
      if (!res || res.error) {
        openModal('<div class="loading-box">Could not load report: ' +
          esc(res && res.error || 'unknown') + '</div>');
        return;
      }
      openModal(renderArf(res.report));
    }).catch(function () {
      openModal('<div class="loading-box">Could not load report (API error).</div>');
    });
  }

  function renderArf(r) {
    const meta = [
      ['Format', (r.format || '').toUpperCase()],
      ['Feedback type', r.feedback_type],
      ['Reporting vendor', r.reporting_domain],
      ['Report date', r.date],
      ['Arrival date', r.arrival],
      ['Source IP', r.source_ip],
      ['Reported domain', r.reported_domain],
      ['User agent', r.user_agent]
    ];
    let html = '<h2>Abuse feedback report</h2><div class="sub">' +
      arfTypeBadge(r.feedback_type) + ' &middot; ' + esc(r.reporting_domain || '') +
      ' &middot; ' + esc(r.date || '') + '</div>';
    html += '<div class="meta-grid">' + meta.map(function (m) {
      return '<div class="m"><div class="k">' + esc(m[0]) + '</div><div class="v">' +
        esc(m[1] == null || m[1] === '' ? '–' : m[1]) + '</div></div>';
    }).join('') + '</div>';
    if (r.subject) {
      html += '<div class="section-title">Report subject</div><pre class="policy-pre">' + esc(r.subject) + '</pre>';
    }
    html += '<div class="section-title">Original message</div><div class="meta-grid">' +
      '<div class="m"><div class="k">From</div><div class="v">' + esc(r.original_from || '–') + '</div></div>' +
      '<div class="m"><div class="k">To</div><div class="v">' + esc(r.original_to || '–') + '</div></div>' +
      '<div class="m"><div class="k">Subject</div><div class="v">' + esc(r.original_subject || '–') + '</div></div>' +
      '<div class="m"><div class="k">Envelope from</div><div class="v">' + esc(r.original_mail_from || '–') + '</div></div>' +
      '<div class="m"><div class="k">Envelope to</div><div class="v">' + esc(r.original_rcpt_to || '–') + '</div></div>' +
      '<div class="m"><div class="k">Message-ID</div><div class="v">' + esc(r.original_message_id || '–') + '</div></div>' +
      '</div>';
    if (r.authentication_results) {
      html += '<div class="section-title">Authentication results</div><pre class="policy-pre">' +
        esc(r.authentication_results) + '</pre>';
    }
    if (r.details_json && r.details_json !== '{}') {
      let pretty = r.details_json;
      try { pretty = JSON.stringify(JSON.parse(r.details_json), null, 2); } catch (e) {}
      html += '<div class="section-title">Raw report fields</div><pre class="policy-pre">' + esc(pretty) + '</pre>';
    }
    return html;
  }

  function esc(s) {
    return (s == null ? '' : String(s)).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  // ---------------------------------------------------------------- modal

  function openModal(html) {
    document.getElementById('modalContent').innerHTML = html;
    const m = document.getElementById('modal');
    m.classList.remove('hidden');
    m.setAttribute('aria-hidden', 'false');
    m.querySelector('.modal-box').scrollTop = 0;
  }

  function closeModal() {
    const m = document.getElementById('modal');
    m.classList.add('hidden');
    m.setAttribute('aria-hidden', 'true');
  }

  function authBadge(v) {
    const s = (v == null ? '' : String(v)).toLowerCase();
    if (s === 'pass') return '<span class="badge pass">pass</span>';
    if (s === '') return '<span class="badge neutral">–</span>';
    return '<span class="badge fail">' + esc(s) + '</span>';
  }

  function classBadge(c) {
    const map = { 'compliant': 'compliant', 'forwarded': 'forwarded',
      'non-compliant': 'noncompliant', 'threat': 'threat' };
    const cls = map[c] || 'neutral';
    return '<span class="badge ' + cls + '">' + esc(c || 'unknown') + '</span>';
  }

  function policyBadge(p) {
    p = (p || 'none').toLowerCase();
    const cls = p === 'reject' ? 'fail' : (p === 'quarantine' ? 'neutral' : 'neutral');
    return '<span class="badge ' + cls + '">p=' + esc(p) + '</span>';
  }

  // Single report, human-readable
  function openReportModal(id) {
    openModal('<div class="loading-box">Loading report…</div>');
    getJSON('/api/report?id=' + encodeURIComponent(id)).then(function (res) {
      if (!res || res.error) {
        openModal('<div class="loading-box">Could not load report: ' +
          esc(res && res.error || 'unknown') + '</div>');
        return;
      }
      openModal(renderReport(res.report, res.records || []));
      wireRecordsTable(res.records || [], { showHeaderFrom: true });
    }).catch(function () {
      openModal('<div class="loading-box">Could not load report (API error).</div>');
    });
  }

  function renderReport(rep, records) {
    const meta = [
      ['Reporter', rep.org_name],
      ['Contact', rep.email],
      ['Published domain', rep.domain],
      ['Date range', (rep.date_begin_str || '') + '  →  ' + (rep.date_end_str || '')],
      ['Imported', rep.imported_at_str],
      ['Policy', 'p=' + (rep.policy_p || 'none') +
        (rep.policy_sp ? ', sp=' + rep.policy_sp : '') +
        ', pct=' + (rep.policy_pct == null ? '100' : rep.policy_pct)],
      ['Alignment', 'adkim=' + (rep.policy_adkim || 'r') + ', aspf=' + (rep.policy_aspf || 'r')],
      ['Report ID', rep.report_id]
    ];
    let totalVol = 0;
    for (const rec of records) totalVol += Number(rec.count || 0);

    let html = '<h2>DMARC aggregate report</h2>' +
      '<div class="sub">' + esc(rep.org_name || '') + ' &middot; ' +
      esc(rep.domain || '') + ' &middot; ' + esc(rep.date_begin_str || '') + '</div>';

    html += '<div class="meta-grid">' + meta.map(function (m) {
      return '<div class="m"><div class="k">' + esc(m[0]) + '</div>' +
        '<div class="v">' + esc(m[1] == null || m[1] === '' ? '–' : m[1]) + '</div></div>';
    }).join('') + '</div>';

    html += '<div class="section-title">Records (' + records.length + ' rows, ' +
      totalVol.toLocaleString() + ' messages)</div>';
    html += recordsTableHtml(records, { showHeaderFrom: true });
    return html;
  }

  // Drill-down: records filtered by sender domain or source IP
  function openRecordsModal(title, sub, filter) {
    openModal('<div class="loading-box">Loading…</div>');
    const p = new URLSearchParams();
    if (state.domain && state.domain !== 'all') p.set('domain', state.domain);
    if (state.from) p.set('from', state.from);
    if (state.to) p.set('to', state.to);
    Object.keys(filter).forEach(function (k) { p.set(k, filter[k]); });
    getJSON('/api/records?' + p.toString()).then(function (res) {
      const rows = (res && res.rows) || [];
      let vol = 0; for (const r of rows) vol += Number(r.count || 0);
      let html = '<h2>' + esc(title) + '</h2><div class="sub">' + esc(sub) +
        ' &middot; ' + rows.length + ' record(s), ' + vol.toLocaleString() +
        ' messages &middot; ' + esc(state.from) + ' → ' + esc(state.to) + '</div>';
      html += recordsTableHtml(rows, { showReporter: true });
      openModal(html);
      wireRecordsTable(rows, { showReporter: true });
    }).catch(function () {
      openModal('<div class="loading-box">Could not load details (API error).</div>');
    });
  }

  // Shared records table renderer. Sortable columns carry data-key/data-type;
  // the table is wired to a SortableTable by wireRecordsTable() after it is in
  // the DOM (first click sorts ascending, second descending, with an arrow).
  function recordsHeaderCells(opts) {
    const c = [];
    c.push('<th data-key="source_ip" data-type="str">Source IP</th>');
    if (opts.showHeaderFrom) c.push('<th data-key="header_from" data-type="str">From domain</th>');
    if (opts.showReporter) c.push('<th data-key="org_name" data-type="str">Reporter</th>' +
      '<th data-key="date" data-type="str">Date</th>');
    c.push('<th class="num" data-key="count" data-type="num">Count</th>' +
      '<th>Disposition</th><th>Class</th>' +
      '<th>DMARC</th><th>SPF (auth/align)</th><th>DKIM (auth/align)</th>' +
      '<th data-key="spf_domain" data-type="str">SPF domain</th>' +
      '<th data-key="dkim_domain" data-type="str">DKIM domain</th>');
    return c.join('');
  }

  function renderRecordRow(r, opts) {
    const dmarc = (String(r.spf_result).toLowerCase() === 'pass' ||
                   String(r.dkim_result).toLowerCase() === 'pass');
    let h = '<td><code>' + esc(r.source_ip) + '</code></td>';
    if (opts.showHeaderFrom) h += '<td>' + esc(r.header_from) + '</td>';
    if (opts.showReporter) h += '<td>' + esc(r.org_name) + '</td><td>' + esc(r.date) + '</td>';
    h += '<td class="num">' + Number(r.count || 0).toLocaleString() + '</td>' +
      '<td>' + esc(r.disposition || 'none') + '</td>' +
      '<td>' + classBadge(r.classification) + '</td>' +
      '<td>' + (dmarc ? '<span class="badge pass">pass</span>' : '<span class="badge fail">fail</span>') + '</td>' +
      '<td>' + authBadge(r.spf_auth) + ' / ' + authBadge(r.spf_result) + '</td>' +
      '<td>' + authBadge(r.dkim_auth) + ' / ' + authBadge(r.dkim_result) + '</td>' +
      '<td>' + esc(r.spf_domain || '–') + '</td>' +
      '<td>' + esc(r.dkim_domain || '–') + '</td>';
    return h;
  }

  function recordsTableHtml(records, opts) {
    opts = opts || {};
    if (!records.length) return '<div class="loading-box">No records.</div>';
    return '<div class="table-wrap"><table class="data" id="recordsTable"><thead><tr>' +
      recordsHeaderCells(opts) + '</tr></thead><tbody></tbody></table></div>';
  }

  // Attach sorting once the table is in the DOM (call right after openModal).
  function wireRecordsTable(records, opts) {
    const el = document.getElementById('recordsTable');
    if (!el || !records || !records.length) return;
    const t = new SortableTable(el, function (r) { return renderRecordRow(r, opts || {}); },
      { ascFirst: true });
    t.setData(records);
  }

  // -------------------------------------------- forensic report (modal)
  function openForensicModal(id) {
    openModal('<div class="loading-box">Loading report…</div>');
    getJSON('/api/forensic-report?id=' + encodeURIComponent(id)).then(function (res) {
      if (!res || res.error) {
        openModal('<div class="loading-box">Could not load report: ' +
          esc(res && res.error || 'unknown') + '</div>');
        return;
      }
      openModal(renderForensic(res.report));
    }).catch(function () {
      openModal('<div class="loading-box">Could not load report (API error).</div>');
    });
  }

  function renderForensic(r) {
    const meta = [
      ['Reported domain', r.reported_domain],
      ['Arrival', r.date],
      ['Source IP', r.source_ip],
      ['Auth failure', r.auth_failure],
      ['Disposition', r.delivery_result],
      ['Reported URI', r.reported_uri]
    ];
    let html = '<h2>DMARC forensic (failure) report</h2><div class="sub">' +
      esc(r.reported_domain || '') + ' &middot; ' + esc(r.date || '') + ' &middot; from ' +
      esc(r.source_ip || '') + '</div>';
    html += '<div class="meta-grid">' + meta.map(function (m) {
      return '<div class="m"><div class="k">' + esc(m[0]) + '</div><div class="v">' +
        esc(m[1] == null || m[1] === '' ? '–' : m[1]) + '</div></div>';
    }).join('') + '</div>';

    html += '<div class="section-title">Authentication results</div>' +
      '<div class="meta-grid">' +
      '<div class="m"><div class="k">SPF</div><div class="v">' + authBadge(r.spf_result) + '</div></div>' +
      '<div class="m"><div class="k">DKIM</div><div class="v">' + authBadge(r.dkim_result) + '</div></div>' +
      '<div class="m"><div class="k">DMARC</div><div class="v">' + authBadge(r.dmarc_result) + '</div></div>' +
      '</div>';
    if (r.auth_results) {
      html += '<pre class="policy-pre">' + esc(r.auth_results) + '</pre>';
    }

    html += '<div class="section-title">Original message</div>' +
      '<div class="meta-grid">' +
      '<div class="m"><div class="k">From</div><div class="v">' + esc(r.original_from || '–') + '</div></div>' +
      '<div class="m"><div class="k">To</div><div class="v">' + esc(r.original_to || '–') + '</div></div>' +
      '<div class="m"><div class="k">Subject</div><div class="v">' + esc(r.original_subject || '–') + '</div></div>' +
      '<div class="m"><div class="k">Envelope from</div><div class="v">' + esc(r.original_mail_from || '–') + '</div></div>' +
      '<div class="m"><div class="k">Envelope to</div><div class="v">' + esc(r.original_rcpt_to || '–') + '</div></div>' +
      '<div class="m"><div class="k">Message-ID</div><div class="v">' + esc(r.original_message_id || '–') + '</div></div>' +
      '</div>';
    return html;
  }

  // ------------------------------------------------- TLS report (modal)
  function openTlsReportModal(id) {
    openModal('<div class="loading-box">Loading report…</div>');
    getJSON('/api/tls-report?id=' + encodeURIComponent(id)).then(function (res) {
      if (!res || res.error) {
        openModal('<div class="loading-box">Could not load report: ' +
          esc(res && res.error || 'unknown') + '</div>');
        return;
      }
      openModal(renderTlsReport(res.report, res.policies || []));
    }).catch(function () {
      openModal('<div class="loading-box">Could not load report (API error).</div>');
    });
  }

  function renderTlsReport(rep, policies) {
    const meta = [
      ['Reporter', rep.org_name],
      ['Contact', rep.contact_info],
      ['Policy domain', rep.domain],
      ['Date range', (rep.date_begin_str || '') + '  →  ' + (rep.date_end_str || '')],
      ['Report ID', rep.report_id],
      ['Imported', rep.imported_at_str]
    ];
    let html = '<h2>SMTP TLS report</h2><div class="sub">' +
      esc(rep.org_name || '') + ' &middot; ' + esc(rep.domain || '') + ' &middot; ' +
      esc(rep.date_begin_str || '') + '</div>';
    html += '<div class="meta-grid">' + meta.map(function (m) {
      return '<div class="m"><div class="k">' + esc(m[0]) + '</div><div class="v">' +
        esc(m[1] == null || m[1] === '' ? '–' : m[1]) + '</div></div>';
    }).join('') + '</div>';

    for (const p of policies) {
      const tot = (p.success_count || 0) + (p.failure_count || 0);
      const spct = tot ? (100 * (p.success_count || 0) / tot).toFixed(1) + '%' : '0%';
      html += '<div class="section-title">Policy: ' + esc(p.policy_domain || '') +
        ' (' + esc(p.policy_type || '') + ')</div>';
      html += '<div class="meta-grid">' +
        '<div class="m"><div class="k">MX host</div><div class="v">' + esc(p.mx_host || '–') + '</div></div>' +
        '<div class="m"><div class="k">Successful</div><div class="v">' + Number(p.success_count || 0).toLocaleString() + '</div></div>' +
        '<div class="m"><div class="k">Failed</div><div class="v">' + Number(p.failure_count || 0).toLocaleString() + '</div></div>' +
        '<div class="m"><div class="k">Success rate</div><div class="v">' + spct + '</div></div>' +
        '</div>';
      if (p.policy_string) {
        html += '<div class="section-title">Policy string</div>' +
          '<pre class="policy-pre">' + esc(p.policy_string) + '</pre>';
      }
      const fails = p.failures || [];
      if (fails.length) {
        html += '<div class="section-title">Failure details (' + fails.length + ')</div>';
        html += '<div class="table-wrap"><table class="data"><thead><tr>' +
          '<th>Result type</th><th>Sending MTA IP</th><th>Receiving MX</th>' +
          '<th>Receiving IP</th><th class="num">Failed sessions</th><th>Reason</th></tr></thead><tbody>';
        for (const f of fails) {
          html += '<tr><td>' + esc(f.result_type) + '</td>' +
            '<td><code>' + esc(f.sending_mta_ip) + '</code></td>' +
            '<td>' + esc(f.receiving_mx_hostname) + '</td>' +
            '<td><code>' + esc(f.receiving_ip) + '</code></td>' +
            '<td class="num">' + Number(f.failed_session_count || 0).toLocaleString() + '</td>' +
            '<td>' + esc(f.failure_reason_code) + '</td></tr>';
        }
        html += '</tbody></table></div>';
      }
    }
    return html;
  }
})();
