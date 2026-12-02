/* Hyena DMARC Reporting Suite - sortable table helper | VERSION 1.0.0
 * Copyright (C) 2025 Marian Marinov <mm@yuhu.biz> | GPLv2 - see LICENSE
 * Makes any table.data with <th data-key data-type> sortable per column.
 */
(function (global) {
  'use strict';

  function SortableTable(tableEl, renderRow, opts) {
    this.table = tableEl;
    this.tbody = tableEl.querySelector('tbody');
    this.renderRow = renderRow;
    this.opts = opts || {};
    this.onRowClick = this.opts.onRowClick || null;
    // ascFirst: a column's first click sorts ascending (default: numeric columns
    // start descending).
    this.ascFirst = this.opts.ascFirst || false;
    this.rows = [];
    this.sortKey = null;
    this.sortDir = 1;
    this._bindHeaders();
  }

  SortableTable.prototype._bindHeaders = function () {
    const self = this;
    const ths = this.table.querySelectorAll('thead th');
    ths.forEach(function (th) {
      th.addEventListener('click', function () {
        const key = th.getAttribute('data-key');
        if (!key) return;
        if (self.sortKey === key) {
          self.sortDir = -self.sortDir;
        } else {
          self.sortKey = key;
          self.sortDir = self.ascFirst ? 1
            : ((th.getAttribute('data-type') === 'num') ? -1 : 1);
        }
        self._updateHeaderClasses();
        self._sortAndRender();
      });
    });
  };

  SortableTable.prototype._updateHeaderClasses = function () {
    const self = this;
    this.table.querySelectorAll('thead th').forEach(function (th) {
      th.classList.remove('sorted-asc', 'sorted-desc');
      if (th.getAttribute('data-key') === self.sortKey) {
        th.classList.add(self.sortDir === 1 ? 'sorted-asc' : 'sorted-desc');
      }
    });
  };

  SortableTable.prototype._typeOf = function (key) {
    const th = this.table.querySelector('thead th[data-key="' + key + '"]');
    return th ? th.getAttribute('data-type') : 'str';
  };

  SortableTable.prototype.setData = function (rows) {
    this.rows = rows || [];
    if (this.sortKey) this._sortAndRender(); else this._render();
  };

  SortableTable.prototype._sortAndRender = function () {
    const key = this.sortKey, dir = this.sortDir;
    const type = this._typeOf(key);
    this.rows.sort(function (a, b) {
      let av = a[key], bv = b[key];
      if (type === 'num') {
        av = parseFloat(av) || 0; bv = parseFloat(bv) || 0;
        return (av - bv) * dir;
      }
      av = (av == null ? '' : String(av)).toLowerCase();
      bv = (bv == null ? '' : String(bv)).toLowerCase();
      if (av < bv) return -1 * dir;
      if (av > bv) return 1 * dir;
      return 0;
    });
    this._render();
  };

  SortableTable.prototype._render = function () {
    const tbody = this.tbody;
    tbody.innerHTML = '';
    if (!this.rows.length) {
      const colspan = this.table.querySelectorAll('thead th').length;
      const tr = document.createElement('tr');
      tr.innerHTML = '<td class="empty" colspan="' + colspan + '">No data for this selection</td>';
      tbody.appendChild(tr);
      return;
    }
    const self = this;
    const frag = document.createDocumentFragment();
    for (const row of this.rows) {
      const tr = document.createElement('tr');
      tr.innerHTML = this.renderRow(row);
      if (this.onRowClick) {
        tr.classList.add('clickable');
        (function (r) {
          tr.addEventListener('click', function () { self.onRowClick(r); });
        })(row);
      }
      frag.appendChild(tr);
    }
    tbody.appendChild(frag);
  };

  global.SortableTable = SortableTable;
})(window);
