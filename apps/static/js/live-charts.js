/**
 * Implied Notice — Live Apache ECharts 5.6.0 Visualisations & Interactive UX
 * Backed by real Postgres telemetry from GET /api/charts.json.
 * Palette: Broadsheet Paper & Forest Ink.
 */
(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // 1. Copy-to-clipboard for public keys and verification commands
  // ---------------------------------------------------------------------------
  document.addEventListener('click', (e) => {
    const copyBtn = e.target.closest('[data-copy-text]');
    if (copyBtn) {
      e.preventDefault();
      e.stopPropagation();
      const text = copyBtn.dataset.copyText || '';
      const flashCopied = () => {
        const prev = copyBtn.textContent;
        copyBtn.textContent = 'Copied';
        setTimeout(() => {
          copyBtn.textContent = prev;
        }, 1200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(flashCopied).catch(() => {});
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
          document.execCommand('copy');
          flashCopied();
        } catch (_err) {
          // ignore
        }
        document.body.removeChild(ta);
      }
      return;
    }

  });

  // ---------------------------------------------------------------------------
  // 2. Instant Client-Side Authority Filtering on `/` (Progressive Enhancement)
  // ---------------------------------------------------------------------------
  function initClientFilters() {
    const bar = document.getElementById('authority-filter-bar');
    if (!bar) return;

    let serverFiltered = bar.dataset.serverFiltered === '1';
    const totalSources = parseInt(bar.dataset.totalSources || '0', 10);
    const list = document.getElementById('authority-list');
    const countEl = document.getElementById('authority-filter-count');
    const clearEl = document.getElementById('authority-filter-clear');
    const yamlHintEl = document.getElementById('authority-filter-yaml-hint');
    const emptyEl = document.getElementById('authority-filter-empty');
    const postureGroups = document.getElementById('posture-source-groups');
    const postureEmpty = document.getElementById('posture-source-empty');

    const active = {
      sector: (bar.dataset.activeSector || '').toLowerCase(),
      region: (bar.dataset.activeRegion || '').toLowerCase(),
      role: (bar.dataset.activeRole || '').toLowerCase(),
    };

    function filterUrl(filters) {
      const url = new URL(clearEl.href);
      Object.entries(filters).forEach(([key, value]) => {
        if (value) url.searchParams.set(key, value);
      });
      return url;
    }

    function matchesSource(element) {
      const { sector, region, roles } = element.dataset;
      return (!active.sector || sector === active.sector) &&
        (!active.region || region === active.region) &&
        (!active.role || (roles || '').split(',').includes(active.role));
    }

    function applyFilters() {
      let visibleCount = 0;
      list.querySelectorAll('.source-card[data-sector]').forEach((card) => {
        const match = matchesSource(card);
        card.hidden = !match;
        if (match) visibleCount += 1;
      });

      list.querySelectorAll('section[data-feed-group]').forEach((sec) => {
        const anyVisible = sec.querySelector('.source-card:not([hidden])') !== null;
        sec.hidden = !anyVisible;
      });

      if (emptyEl) {
        emptyEl.hidden = visibleCount > 0;
      }
      if (postureGroups) {
        postureGroups.querySelectorAll('[data-posture-feed]').forEach((group) => {
          group.querySelectorAll('li[data-sector]').forEach((entry) => {
            entry.hidden = !matchesSource(entry);
          });
          group.hidden = !group.querySelector('li:not([hidden])');
        });
        postureEmpty.hidden = visibleCount > 0;
      }

      if (countEl) {
        countEl.textContent = `Showing ${visibleCount} of ${totalSources} live authorities`;
      }

      const hasAny = Boolean(active.sector || active.region || active.role);
      if (clearEl) clearEl.hidden = !hasAny;
      if (yamlHintEl) yamlHintEl.hidden = hasAny;

      bar.querySelectorAll('.filter-pill[data-filter-dim]').forEach((pill) => {
        const dim = pill.dataset.filterDim;
        const val = (pill.dataset.filterVal || '').toLowerCase();
        pill.classList.toggle('is-active', active[dim] === val);
        pill.href = filterUrl({ ...active, [dim]: val });
        if (active[dim] === val) pill.setAttribute('aria-current', 'true');
        else pill.removeAttribute('aria-current');
      });

      window.history.replaceState(null, '', filterUrl(active));
    }

    let loadingList;
    document.addEventListener('click', async (e) => {
      if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      const link = e.target.closest('.filter-pill[data-filter-dim], #authority-filter-clear, [data-reset-filters]');
      if (!link) return;
      e.preventDefault();
      const dim = link.dataset.filterDim;
      if (dim) active[dim] = link.dataset.filterVal;
      else Object.assign(active, { sector: '', region: '', role: '' });

      if (serverFiltered) {
        list.setAttribute('aria-busy', 'true');
        loadingList ??= fetch(clearEl.href).then(async (response) => {
          if (!response.ok) throw new Error('Authority list unavailable');
          const html = new DOMParser().parseFromString(await response.text(), 'text/html');
          const fullList = html.getElementById('authority-list');
          if (!fullList) throw new Error('Authority list unavailable');
          list.replaceChildren(...fullList.children);
          const fullPosture = html.getElementById('posture-source-groups');
          if (postureGroups && fullPosture) postureGroups.replaceChildren(...fullPosture.children);
          serverFiltered = false;
        });
        try {
          await loadingList;
        } catch {
          window.location.assign(filterUrl(active));
          return;
        } finally {
          list.removeAttribute('aria-busy');
        }
      }
      applyFilters();
    });
  }

  initClientFilters();

  // ---------------------------------------------------------------------------
  // 3. Apache ECharts 5.6.0 Live Telemetry Visualisations
  // ---------------------------------------------------------------------------
  if (typeof window.echarts === 'undefined') {
    return;
  }

  const P = {
    bg: '#f7f5f0',
    surface: '#ffffff',
    surfaceAlt: '#f1eee7',
    ink: '#161b22',
    muted: '#57606a',
    border: '#dcd6ca',
    gridLine: 'rgba(22, 27, 34, 0.08)',
    accent: '#1d4e3e',
    ok: '#1b6e42',
    okFill: '#d9eee2',
    l1: '#274c77',
    l1Fill: '#dde7f2',
    warn: '#8f530d',
    warnFill: '#fae5c3',
    err: '#a42323',
    errFill: '#f5d2d2',
    naFill: '#f3f1eb',
    awaitingFill: '#f1eee7',
    awaitingBorder: '#b8b2a5',
    errorCellFill: '#faf5ef',
    errorCellBorder: '#b86b4b',
    tooltipBg: 'rgba(22, 27, 34, 0.94)',
    tooltipText: '#f7f5f0',
    windowFill: 'rgba(39, 76, 119, 0.14)',
  };

  const charts = {};
  let oneCrlState = { payload: null, mode: 'year' };
  const kexState = { payload: null, window: 'hourly' };
  const timelineState = { payload: null, range: null, showAll: false, collapsed: new Set() };

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatShortDate(ms) {
    return new Date(ms).toLocaleDateString('en-GB', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      timeZone: 'UTC',
    });
  }

  function formatShortTime(iso) {
    if (!iso) return '—';
    return String(iso).replace('T', ' ').replace('Z', ' UTC');
  }

  function baseTooltip(extra) {
    return Object.assign(
      {
        backgroundColor: P.tooltipBg,
        borderColor: P.border,
        borderWidth: 1,
        padding: [8, 11],
        textStyle: {
          color: P.tooltipText,
          fontSize: 12,
          fontFamily: 'system-ui, -apple-system, sans-serif',
        },
      },
      extra || {}
    );
  }

  function showEmptyState(el, message, chartKey) {
    if (!el) return;
    if (chartKey && charts[chartKey]) {
      charts[chartKey].dispose();
      delete charts[chartKey];
    }
    el.innerHTML = `<div class="live-empty-state">${escapeHtml(message)}</div>`;
  }

  function initOrGetChart(key, el) {
    if (!el) return null;
    if (charts[key] && !charts[key].isDisposed()) {
      return charts[key];
    }
    el.innerHTML = '';
    const inst = window.echarts.init(el, null, { renderer: 'canvas' });
    charts[key] = inst;
    return inst;
  }

  function downloadChartPng(key, slugName) {
    const inst = charts[key];
    if (!inst || inst.isDisposed()) return;
    const url = inst.getDataURL({
      type: 'png',
      pixelRatio: 2,
      backgroundColor: P.surface,
    });
    const link = document.createElement('a');
    const datePart = new Date().toISOString().slice(0, 10);
    link.href = url;
    link.download = `implied-notice-${slugName || key}-${datePart}.png`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }

  // ---------------------------------------------------------------------------
  // HOMEPAGE FIG 01: Change timeline by independent operator
  // ---------------------------------------------------------------------------
  // Narrow screens stack the operator under the source name, so rows are taller there.
  const TIMELINE_ROW_HEIGHT = { inline: 22, stacked: 34 };
  const TIMELINE_STACKED = window.matchMedia('(max-width: 640px)');
  const TIMELINE_AXIS_HEIGHT = 30;
  const TIMELINE_MIN_WIDTH = { '72h': 520, '14d': 620, '90d': 660 };
  const TIMELINE_BAND_KINDS = ['header', 'untracked', 'gap'];

  function pluralise(count, noun) {
    return `${count} ${noun}${count === 1 ? '' : 's'}`;
  }

  function formatUtcMinute(ms) {
    return formatShortTime(new Date(ms).toISOString().slice(0, 16) + 'Z');
  }

  function timelineHistoryNote(days) {
    return `${pluralise(days, 'day')} of history so far; the timeline fills as checks accumulate`;
  }

  function timelineInView(items, span) {
    return items.filter((item) => (item.time_ms ?? item.end_ms) > span.start);
  }

  // Sources per feed. Operator clusters stay adjacent inside a feed, in payload order.
  function timelineGroups(timeline, span) {
    const members = timeline.clusters.flatMap((cluster, index) => cluster.rows.map((row) => ({
      row,
      operator: cluster.operator,
      cluster: index,
      clusterSize: cluster.rows.length,
      active: [row.changes, row.events, row.gaps].some((items) => timelineInView(items, span).length),
    })));
    return timeline.feeds
      .map((feed) => ({ feed, members: members.filter(({ row }) => row.feed === feed.key) }))
      .filter((group) => group.members.length);
  }

  // One line per feed header and per visible source, in display order.
  function timelineLines(groups) {
    return groups.flatMap(({ feed, members }) => {
      const shown = members.filter(({ active }) => timelineState.showAll || active);
      const open = !timelineState.collapsed.has(feed.key);
      const header = { feed, open, shown: shown.length, total: members.length };
      const rows = shown.map((member, index) => ({
        ...member,
        joinsPrev: shown[index - 1]?.cluster === member.cluster,
        joinsNext: shown[index + 1]?.cluster === member.cluster,
      }));
      return [header, ...(open ? rows : [])];
    });
  }

  function timelineSpan(timeline, rangeKey) {
    const range = timeline.ranges.find(({ key }) => key === rangeKey) || timeline.ranges[0];
    const end = timeline.end_ms;
    const wanted = end - range.hours * 3600000;
    const tracked = timeline.clusters.flatMap(({ rows }) => rows)
      .map(({ tracking_since_ms: since }) => since).filter((since) => since !== null);
    const earliest = tracked.length ? Math.min(...tracked) : end;
    // With less history than the range, start just before the first successful check.
    const start = Math.max(wanted, Math.min(earliest, end - 3600000) - (end - earliest) * 0.04);
    return { range, start, end, short: earliest > wanted };
  }

  function timelineBands(lines, span) {
    const bands = [];
    lines.forEach((line, index) => {
      if (!line.row) {
        bands.push({ value: [span.start, span.end, index], kind: 'header' });
        return;
      }
      const since = line.row.tracking_since_ms;
      if (since === null || since > span.start) {
        bands.push({ value: [span.start, since ?? span.end, index], kind: 'untracked', line });
      }
      line.row.gaps.filter((gap) => gap.end_ms > span.start).forEach((gap) => {
        bands.push({ value: [Math.max(gap.start_ms, span.start), gap.end_ms, index], kind: 'gap', line });
      });
    });
    return bands;
  }

  function timelineMarks(lines, span) {
    const changes = [];
    const events = [];
    lines.forEach((line, index) => {
      if (!line.row) return;
      const withEvent = new Set(line.row.events.map(({ check_id: id }) => id));
      line.row.changes.filter((mark) => mark.time_ms >= span.start && !withEvent.has(mark.check_id))
        .forEach((mark) => changes.push({ value: [mark.time_ms, index], mark, line }));
      line.row.events.filter((mark) => mark.time_ms >= span.start).forEach((mark) => {
        const color = mark.level >= 2 ? P.err : P.warn;
        events.push({
          value: [mark.time_ms, index], mark, line,
          symbol: mark.announced ? 'circle' : 'diamond',
          symbolSize: mark.announced ? 11 : 13,
          itemStyle: mark.announced
            ? { color: P.surface, borderColor: color, borderWidth: 2.5 }
            : { color, borderColor: P.surface, borderWidth: 1 },
        });
      });
    });
    return { changes, events };
  }

  function timelineBandShape(params, api) {
    const kind = TIMELINE_BAND_KINDS[api.value(3)];
    const [left, middle] = api.coord([api.value(0), api.value(2)]);
    const right = api.coord([api.value(1), api.value(2)])[0];
    const height = api.size([0, 1])[1];
    const inset = kind === 'header' ? 0 : 3;
    const shape = window.echarts.graphic.clipRectByRect(
      { x: left, y: middle - height / 2 + inset, width: Math.max(right - left, 2), height: height - inset * 2 },
      params.coordSys
    );
    const styles = {
      header: { fill: P.surfaceAlt },
      untracked: { fill: P.naFill, stroke: P.awaitingBorder, lineWidth: 1, lineDash: [2, 3] },
      gap: { fill: P.errorCellFill, stroke: P.errorCellBorder, lineWidth: 1, lineDash: [3, 2] },
    };
    return shape && { type: 'rect', shape, style: styles[kind], silent: kind === 'header' };
  }

  function timelineTooltip({ seriesId, data }) {
    if (!data?.line) return '';
    const title = `<strong>${escapeHtml(data.line.row.name)}</strong> · ${escapeHtml(data.line.operator)}<br>`;
    if (seriesId === 'bands') {
      const [from, to] = data.value;
      const hours = Math.max(1, Math.round((to - from) / 3600000));
      const what = data.kind === 'gap' ? 'No successful check' : 'Not yet monitored';
      return `${title}${what} for ${hours}h in view<br>` +
        `<span style="opacity:0.8">${escapeHtml(formatUtcMinute(from))} to ${escapeHtml(formatUtcMinute(to))}</span>`;
    }
    const when = `<span style="opacity:0.8">${escapeHtml(formatUtcMinute(data.mark.time_ms))}</span>`;
    if (seriesId === 'changes') {
      return `${title}Confirmed change · check #${escapeHtml(data.mark.check_id)}<br>${when}`;
    }
    const level = data.mark.level >= 2 ? 'Major shift' : 'Notable shift';
    return `${title}${escapeHtml(data.mark.title)}<br>` +
      `${level} · ${data.mark.announced ? 'announced in advance' : 'not announced'}<br>${when}`;
  }

  // A window belongs to one feed, so it shades that feed's lines only.
  function timelineWindows(timeline, lines, span) {
    return timelineInView(timeline.corroboration_windows, span).flatMap((item) => {
      const first = lines.findIndex((line) => line.feed?.key === item.feed);
      if (first < 0) return [];
      const below = lines.slice(first + 1).findIndex((line) => !line.row);
      const last = below < 0 ? lines.length - 1 : first + below;
      return [[
        {
          xAxis: Math.max(item.start_ms, span.start),
          yAxis: first,
          name: `${timeline.corroboration_hours}h window · ` +
            pluralise(item.cluster_count, 'independent operator'),
        },
        { xAxis: Math.min(item.end_ms, span.end), yAxis: last },
      ]];
    });
  }

  function timelineOption(timeline, lines, span) {
    const marks = timelineMarks(lines, span);
    return {
      useUTC: true,
      animation: false,
      grid: { left: 0, right: 14, top: TIMELINE_AXIS_HEIGHT, bottom: 0 },
      tooltip: baseTooltip({ trigger: 'item', confine: true, formatter: timelineTooltip }),
      xAxis: {
        type: 'time', position: 'top', min: span.start, max: span.end,
        axisLine: { lineStyle: { color: P.border } },
        axisLabel: { color: P.muted, fontSize: 10.5, hideOverlap: true },
        splitLine: { show: true, lineStyle: { color: P.gridLine } },
      },
      yAxis: {
        type: 'category', inverse: true, data: lines.map((_line, index) => String(index)),
        axisLine: { show: false }, axisTick: { show: false }, axisLabel: { show: false },
        splitLine: { show: true, lineStyle: { color: P.gridLine } },
      },
      series: [
        {
          id: 'bands', type: 'custom', renderItem: timelineBandShape, encode: { x: [0, 1], y: 2 }, z: 1,
          data: timelineBands(lines, span).map((band) => ({
            ...band, value: [...band.value, TIMELINE_BAND_KINDS.indexOf(band.kind)],
          })),
        },
        {
          // Drawn above the group bands so the window label stays readable.
          id: 'windows', type: 'scatter', data: [], z: 2,
          markArea: {
            silent: true,
            itemStyle: { color: P.windowFill, borderColor: P.l1, borderWidth: 1 },
            label: { position: 'insideTop', color: P.l1, fontSize: 10.5, fontWeight: 600 },
            data: timelineWindows(timeline, lines, span),
          },
        },
        {
          id: 'changes', type: 'scatter', data: marks.changes, symbolSize: 9, cursor: 'pointer',
          itemStyle: { color: P.muted, borderColor: P.surface, borderWidth: 1 }, z: 3,
        },
        { id: 'events', type: 'scatter', data: marks.events, cursor: 'pointer', z: 4 },
      ],
    };
  }

  function timelineHeaderHtml({ feed, open, shown, total }) {
    const count = timelineState.showAll ? pluralise(total, 'source') : `${shown} of ${total} shown`;
    return '<div class="ct-line ct-header"><button type="button" class="ct-toggle" ' +
      `data-timeline-feed="${escapeHtml(feed.key)}" aria-expanded="${open}">` +
      '<span class="ct-caret" aria-hidden="true"></span><span class="ct-text">' +
      `<span class="ct-name">${escapeHtml(feed.label)}</span> ` +
      `<span class="ct-sub">${count}</span></span></button></div>`;
  }

  function timelineRowHtml(line, span) {
    const { row, operator, clusterSize } = line;
    const shares = `One of ${clusterSize} monitored sources sharing this operator or infrastructure`;
    const counts = [
      pluralise(timelineInView(row.changes, span).length, 'confirmed change'),
      pluralise(timelineInView(row.events, span).length, 'published event'),
      pluralise(timelineInView(row.gaps, span).length, 'gap'),
    ].join(', ');
    const joins = `${line.joinsPrev ? ' ct-join-prev' : ''}${line.joinsNext ? ' ct-join-next' : ''}`;
    return `<div class="ct-line${clusterSize > 1 ? ' ct-shared' : ''}${joins}"><span class="ct-text">` +
      `<a class="ct-name" href="/sources/${encodeURIComponent(row.slug)}" ` +
      `title="${escapeHtml(`${row.name} · ${operator}`)}">${escapeHtml(row.name)}</a> ` +
      `<span class="ct-sub" title="${escapeHtml(clusterSize > 1 ? `${operator}. ${shares}` : operator)}">` +
      (clusterSize > 1 ? `<span class="ct-size" aria-hidden="true">×${clusterSize}</span>` : '') +
      `${escapeHtml(operator)}</span></span><span class="visually-hidden">` +
      `${clusterSize > 1 ? `${shares}. ` : ''}${counts} in view.</span></div>`;
  }

  function timelineFilterNote(groups, span) {
    const members = groups.flatMap((group) => group.members);
    const active = members.filter((member) => member.active).length;
    const what = `a change, event or gap in the last ${span.range.label}`;
    if (timelineState.showAll) {
      return `Showing all ${pluralise(members.length, 'source')}. ${active} had ${what}.`;
    }
    const hidden = `${pluralise(members.length - active, 'quiet source')} hidden.`;
    return active
      ? `Showing the ${pluralise(active, 'source')} with ${what}. ${hidden}`
      : `No source had ${what}. ${hidden}`;
  }

  function timelineSummary(timeline, groups, span) {
    const rows = groups.flatMap((group) => group.members).map((member) => member.row);
    const inView = (items) => timelineInView(items, span);
    const changes = rows.reduce((sum, row) => sum + inView(row.changes).length, 0);
    const changed = rows.filter((row) => inView(row.changes).length).length;
    const events = rows.reduce((sum, row) => sum + inView(row.events).length, 0);
    const blind = rows.filter((row) => inView(row.gaps).length).length;
    const windows = inView(timeline.corroboration_windows).length;
    return `Last ${span.range.label}: ${pluralise(changes, 'confirmed change')} at ${changed} of ` +
      `${pluralise(rows.length, 'source')} across ${pluralise(timeline.totals.clusters, 'independent operator')} · ` +
      `${pluralise(events, 'published notable or major event')} · ` +
      `${pluralise(blind, 'source')} with a gap in checks · ` +
      (windows ? pluralise(windows, `${timeline.corroboration_hours}h corroboration window`)
        : `no ${timeline.corroboration_hours}h corroboration window`);
  }

  function showTimelineEmpty(message) {
    const empty = document.getElementById('empty-change-timeline');
    if (charts.timeline) {
      charts.timeline.dispose();
      delete charts.timeline;
    }
    document.getElementById('body-change-timeline').hidden = true;
    document.getElementById('legend-change-timeline').hidden = true;
    document.getElementById('filter-change-timeline').hidden = true;
    empty.hidden = false;
    empty.textContent = message;
    document.getElementById('summary-change-timeline').textContent = message;
    document.getElementById('foot-change-timeline').textContent = 'Awaiting archived checks';
  }

  function syncTimelineControls(timeline) {
    document.querySelectorAll('[data-timeline-range]').forEach((btn) => {
      const selected = btn.dataset.timelineRange === timelineState.range;
      btn.classList.toggle('is-active', selected);
      btn.setAttribute('aria-pressed', String(selected));
    });
    const all = document.getElementById('toggle-change-timeline');
    all.textContent = `Show all ${pluralise(timeline.totals.sources, 'source')}`;
    all.classList.toggle('is-active', timelineState.showAll);
    all.setAttribute('aria-pressed', String(timelineState.showAll));
  }

  function timelineEmptyMessage({ history_days: days, totals }) {
    if (days === null) return 'No successful checks yet. The timeline fills as checks accumulate.';
    if (!totals.changes && !totals.events && days < 14) return `${timelineHistoryNote(days)}.`;
    return null;
  }

  function drawTimeline(timeline, lines, span) {
    const el = document.getElementById('chart-change-timeline');
    const body = document.getElementById('body-change-timeline');
    const labels = document.getElementById('labels-change-timeline');
    const layout = TIMELINE_STACKED.matches ? 'stacked' : 'inline';
    body.hidden = false;
    body.style.setProperty('--ct-row', `${TIMELINE_ROW_HEIGHT[layout]}px`);
    labels.classList.toggle('is-stacked', layout === 'stacked');
    labels.innerHTML = lines
      .map((line) => (line.row ? timelineRowHtml(line, span) : timelineHeaderHtml(line))).join('');
    el.style.height = `${TIMELINE_AXIS_HEIGHT + lines.length * TIMELINE_ROW_HEIGHT[layout]}px`;
    // Wider than a phone screen on purpose: the figure scrolls and the labels stay put.
    body.style.width = `${labels.offsetWidth + (TIMELINE_MIN_WIDTH[timelineState.range] || 620)}px`;

    const chart = initOrGetChart('timeline', el);
    chart.setOption(timelineOption(timeline, lines, span), true);
    chart.resize();
    chart.off('click');
    chart.on('click', ({ seriesId, data }) => {
      if (seriesId === 'changes') window.location.href = `/checks/${encodeURIComponent(data.mark.check_id)}`;
      if (seriesId === 'events') window.location.href = `/events/${encodeURIComponent(data.mark.slug)}`;
    });
  }

  function renderChangeTimeline(timeline, rangeKey) {
    if (!document.getElementById('chart-change-timeline') || !timeline) return;
    timelineState.payload = timeline;
    timelineState.range = rangeKey || timeline.default_range;
    syncTimelineControls(timeline);
    const emptyMessage = timelineEmptyMessage(timeline);
    if (emptyMessage) {
      showTimelineEmpty(emptyMessage);
      return;
    }

    const span = timelineSpan(timeline, timelineState.range);
    const groups = timelineGroups(timeline, span);
    document.getElementById('empty-change-timeline').hidden = true;
    document.getElementById('legend-change-timeline').hidden = false;
    document.getElementById('filter-change-timeline').hidden = false;
    drawTimeline(timeline, timelineLines(groups), span);

    const summary = timelineSummary(timeline, groups, span);
    const note = timelineFilterNote(groups, span);
    document.getElementById('note-change-timeline').textContent = note;
    document.getElementById('summary-change-timeline').textContent = `${summary}. ${note}`;
    document.getElementById('foot-change-timeline').textContent =
      summary + (span.short ? ` · ${timelineHistoryNote(timeline.history_days)}` : '') + ' · UTC';
  }

  function toggleTimelineFeed(key) {
    if (!timelineState.collapsed.delete(key)) timelineState.collapsed.add(key);
    renderChangeTimeline(timelineState.payload, timelineState.range);
    // The labels are rebuilt, so hand keyboard focus back to the same toggle.
    document.querySelector(`[data-timeline-feed="${CSS.escape(key)}"]`)?.focus();
  }

  // ---------------------------------------------------------------------------
  // HOMEPAGE FIG 02: Live Posture Matrix (Clickable Heatmap)
  // ---------------------------------------------------------------------------
  function renderPostureMatrix(matrix, view) {
    const el = document.getElementById('chart-live-posture');
    const foot = document.getElementById('foot-live-posture');
    const inspect = document.getElementById('inspect-live-posture');
    const legend = document.getElementById('legend-live-posture');
    const showStrength = view === 'strength';
    if (!el) return;

    const feeds = (matrix && matrix.feeds) || [];
    const operators = (matrix && matrix.operators) || [];
    const cells = (matrix && matrix.cells) || [];

    if (!feeds.length || !operators.length || !cells.length) {
      showEmptyState(el, 'No enabled monitored authorities found yet.');
      if (foot) foot.textContent = 'Awaiting seeded sources';
      return;
    }

    const cellMap = {};
    cells.forEach((c) => {
      cellMap[`${c.x},${c.y}`] = c;
    });

    const levelFill = {
      '-1': P.naFill,
      0: P.okFill,
      1: P.warnFill,
      2: P.errFill,
    };
    const levelInk = {
      '-1': P.muted,
      0: P.ok,
      1: P.warn,
      2: P.err,
    };
    const coverageLabels = { awaiting: 'Awaiting first check', overdue: 'Check overdue', failing: 'Check failed' };

    if (legend) {
      legend.textContent = showStrength
        ? 'Bits of security · P Published · A Advertised · ! Check issue · ? Unscored'
        : '0 Normal · 1 Notable shift · 2 Major shift';
    }

    const scoreFor = (cell) => (cell?.sources || []).flatMap(({ strength }) => {
      if (!strength) return [];
      return Object.entries(strength)
        .filter(([key]) => key !== 'dnssec_published' || !strength.dnssec_signing)
        .map(([key, score]) => ({ ...score, key }));
    }).sort((a, b) => Number(b.bits < b.benchmark_bits) - Number(a.bits < a.benchmark_bits)
      || a.bits - b.bits)[0];

    const describeScore = (score) => score
      ? `${score.label}: ${score.algorithms.join(', ')} · ${score.bits}-bit tier · ` +
        `${score.bits < score.benchmark_bits ? 'Below' : 'At or above'} ${score.benchmark_bits}-bit benchmark`
      : 'Strength estimate unavailable';

    const seriesData = [];
    for (let y = 0; y < feeds.length; y++) {
      for (let x = 0; x < operators.length; x++) {
        const cell = cellMap[`${x},${y}`] || null;
        const coverage = cell ? cell.collection_status : '';
        const val = !showStrength && cell && (coverage === 'current' || cell.level > 0)
          ? cell.level ?? -1 : -1;
        const score = showStrength ? scoreFor(cell) : null;

        let itemStyle = {
          color: levelFill[String(val)] || P.naFill,
          borderColor: P.surface,
          borderWidth: 3,
          borderRadius: 4,
        };
        let labelStyle = {
          color: levelInk[String(val)] || P.muted,
          fontWeight: val >= 2 ? 700 : 600,
        };

        if (coverage === 'awaiting' && val < 0) {
          itemStyle = {
            color: P.awaitingFill,
            borderColor: P.awaitingBorder,
            borderWidth: 1.5,
            borderType: 'dashed',
            borderRadius: 4,
          };
          labelStyle = {
            color: P.muted,
            fontWeight: 500,
          };
        } else if (coverage && coverage !== 'current' && val < 0) {
          itemStyle = {
            color: P.errorCellFill,
            borderColor: P.errorCellBorder,
            borderWidth: 1.5,
            borderType: 'dashed',
            borderRadius: 4,
          };
          labelStyle = {
            color: P.warn,
            fontWeight: 600,
          };
        }

        if (showStrength && coverage === 'current') {
          const below = score && score.bits < score.benchmark_bits;
          itemStyle.color = score ? (below ? P.warnFill : P.l1Fill) : P.naFill;
          labelStyle.color = score ? (below ? P.warn : P.l1) : P.muted;
        }

        seriesData.push({
          value: [x, y, val],
          cell: cell,
          score,
          itemStyle: itemStyle,
          label: labelStyle,
        });
      }
    }

    const rowHeight = Math.max(240, Math.min(390, feeds.length * 56 + 118));
    const shortFeedLabels = { dnssec: 'DNSSEC', 'secure-connections': 'TLS / SSH', certificates: 'WebPKI', 'sign-ins': 'Sign-ins' };
    const left = 86;
    const right = 18;
    el.style.height = `${rowHeight}px`;
    el.style.minWidth = `${left + right + operators.length * (showStrength ? 34 : 27)}px`;

    const chart = initOrGetChart('posture', el);
    if (!chart) return;

    const wrapOp = (name) => {
      if (name.length <= 12) return name;
      const parts = name.split(' ');
      if (parts.length > 1) {
        const mid = Math.ceil(parts.length / 2);
        return parts.slice(0, mid).join(' ') + '\n' + parts.slice(mid).join(' ');
      }
      return name;
    };

    const manyOps = operators.length > 10;

    chart.setOption({
      animationDuration: 300,
      tooltip: baseTooltip({
        trigger: 'item',
        formatter: function (params) {
          const cell = params.data && params.data.cell;
          const [x, y] = params.value;
          if (!cell) {
            return (
              `<strong>${escapeHtml(operators[x])}</strong> · ${escapeHtml(feeds[y].label)}<br>` +
              `<span style="opacity:0.75">No monitored authority on this feed</span>`
            );
          }
          const coverage = coverageLabels[cell.collection_status];
          const badgeNote = coverage ? `<br><span style="color:#f5c894">${coverage}</span>` : '';
          const baselineNote = cell.baseline_building ? '<br>Building baseline' : '';
          const extra =
            cell.sources && cell.sources.length > 1
              ? `<br><span style="opacity:0.85">${cell.sources.length} authorities in this cell. Click to list.</span>`
              : `<br><span style="color:#a8e6cf">Click cell to open /sources/${escapeHtml(cell.slug)} →</span>`;
          return (
            `<strong>${escapeHtml(cell.name)}</strong> (${escapeHtml(cell.operator)})<br>` +
            (params.value[2] >= 0 ? `Signal: <strong>${escapeHtml(cell.status_label)}</strong><br>` : '') +
            `${escapeHtml(cell.metric)}<br>` +
            (showStrength ? `${escapeHtml(describeScore(params.data.score))}<br>` : '') +
            `<span style="opacity:0.8">Last check: ${escapeHtml(formatShortTime(cell.last_checked))}</span>` +
            badgeNote + baselineNote +
            extra
          );
        },
      }),
      grid: { left, right, top: 14, bottom: manyOps ? 110 : 58 },
      xAxis: {
        type: 'category',
        data: manyOps ? operators : operators.map(wrapOp),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: {
          color: P.ink,
          fontSize: manyOps ? 10 : 11,
          fontWeight: 600,
          interval: 0,
          rotate: manyOps ? 65 : 0,
          ...(manyOps ? { width: 106, overflow: 'truncate' } : {}),
          lineHeight: 13,
        },
      },
      yAxis: {
        type: 'category',
        data: feeds.map(({ key, label }) => shortFeedLabels[key] || label),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: P.ink, fontSize: 11.5, fontWeight: 600 },
      },
      visualMap: { show: false, min: -1, max: 2, dimension: 2, inRange: { color: [P.naFill, P.errFill] } },
      series: [
        {
          name: 'Posture',
          type: 'heatmap',
          data: seriesData,
          cursor: 'pointer',
          label: {
            show: true,
            fontSize: manyOps ? 10.5 : 11.5,
            fontFamily: 'ui-monospace, Menlo, monospace',
            formatter: function (params) {
              const cell = params.data && params.data.cell;
              const val = params.value[2];
              if (!cell) return '—';
              if (showStrength && cell.collection_status === 'current') {
                const score = params.data.score;
                if (!score) return '?';
                const suffix = score.key.endsWith('published') || score.key === 'oidc_keys' ? 'P'
                  : score.key === 'ssh_encryption' ? 'A' : '';
                return `${score.bits}${suffix}`;
              }
              if (showStrength) return cell.collection_status === 'awaiting' ? '…' : '!';
              if (val >= 0) return String(val);
              return cell.collection_status === 'awaiting' ? '…' : '!';
            },
          },
          emphasis: {
            itemStyle: {
              borderColor: P.ink,
              borderWidth: 2,
            },
          },
        },
      ],
    }, true);
    chart.resize();

    function updateInspectStrip(cell) {
      if (!inspect) return;
      if (!cell) {
        inspect.innerHTML =
          '<span class="muted">Click any populated cell to jump straight to that authority\'s evidence &amp; ping log.</span>';
        return;
      }
      const coverage = coverageLabels[cell.collection_status];
      const showSignal = cell.collection_status === 'current' || cell.level > 0;
      const signal = showSignal
        ? `<span class="badge badge-${escapeHtml(cell.status_badge)}">${escapeHtml(cell.status_label)}</span> `
        : '';
      const health = coverage
        ? `<span class="badge badge-coverage-${escapeHtml(cell.collection_status)}">${coverage}</span> `
        : '';
      if (cell.sources && cell.sources.length > 1) {
        const links = cell.sources
          .map(
            (s) =>
              `<a href="/sources/${encodeURIComponent(s.slug)}" style="font-weight:600;">${escapeHtml(s.name)} →</a>`
          )
          .join(' · ');
        inspect.innerHTML =
          `<span><strong>${escapeHtml(cell.operator)} · ${escapeHtml(cell.feed_label)}</strong> ` +
          `${signal}${health}</span>` +
          `<span>${links}</span>`;
      } else {
        inspect.innerHTML =
          `<span><strong>${escapeHtml(cell.name)}</strong> ` +
          signal + health +
          `<span class="mono small muted">${escapeHtml(showStrength ? describeScore(scoreFor(cell)) : cell.metric)}</span></span>` +
          `<a href="/sources/${encodeURIComponent(cell.slug)}" style="font-weight:600;">Open /sources/${escapeHtml(cell.slug)} →</a>`;
      }
    }

    chart.off('mouseover');
    chart.on('mouseover', (params) => {
      if (params.data && params.data.cell) {
        updateInspectStrip(params.data.cell);
      }
    });

    chart.off('click');
    chart.on('click', (params) => {
      const cell = params.data && params.data.cell;
      if (!cell) return;
      if (cell.sources && cell.sources.length > 1) {
        updateInspectStrip(cell);
      } else if (cell.slug) {
        window.location.href = `/sources/${encodeURIComponent(cell.slug)}`;
      }
    });

    if (foot && showStrength) {
      const scored = seriesData.filter((entry) => entry.score);
      const below = scored.filter(({ score }) => score.bits < score.benchmark_bits);
      foot.textContent = `${scored.length} scored cells · ${below.length} below their benchmark`;
    } else if (foot) {
      const elevated = cells.filter((c) => c.level > 0).length;
      const errCells = cells.filter((c) => c.collection_status === 'failing').length;
      const waitCells = cells.filter((c) => c.collection_status === 'awaiting').length;
      const overdueCells = cells.filter((c) => c.collection_status === 'overdue').length;
      const notes = [];
      if (elevated > 0) notes.push(`${elevated} elevated`);
      if (errCells > 0) notes.push(`${errCells} failing`);
      if (overdueCells > 0) notes.push(`${overdueCells} overdue`);
      if (waitCells > 0) notes.push(`${waitCells} awaiting`);
      foot.textContent =
        `${cells.length} monitored combinations · ${feeds.length * operators.length - cells.length} unmonitored · ` +
        (notes.length ? notes.join(' · ') : 'All monitored cells nominal');
    }
  }

  // ---------------------------------------------------------------------------
  // HOMEPAGE FIG 03: Signing-key rotation cadence
  // ---------------------------------------------------------------------------
  function cadenceDuration(seconds) {
    const [scale, unit] = seconds >= 86400 ? [86400, 'd'] : seconds >= 3600 ? [3600, 'h'] : [60, 'm'];
    return `${Number((seconds / scale).toFixed(1))}${unit}`;
  }

  function linkCadenceEvidence(chart) {
    chart.on('click', ({ data }) => {
      if (data?.check_id) window.location.href = `/checks/${encodeURIComponent(data.check_id)}`;
    });
  }

  function renderRotationCadence(history) {
    const intervalEl = document.getElementById('chart-live-rotation-interval');
    const trendEl = document.getElementById('chart-live-rotation-trend');
    if (!history || !intervalEl || !trendEl) return;

    const foot = document.getElementById('foot-live-rotation');
    const coverage = document.getElementById('rotation-provider-coverage');
    const list = document.getElementById('rotation-provider-list');
    const latest = history.sources.flatMap((source) => {
      const last = source.intervals.findLast(({ seconds }) => seconds !== null);
      return last ? [{ value: last.seconds, name: source.name, check_id: last.check_id, time: last.time_ms }] : [];
    }).sort((a, b) => a.value - b.value);
    const comparable = history.sources.filter(({ intervals }) => intervals.some(({ pace }) => pace !== null));
    const withNewKeys = history.sources.filter(({ introductions }) => introductions > 0).length;
    if (foot) foot.textContent = `${withNewKeys} of ${history.sources.length} providers introduced new keys · ` +
      `${latest.length} with a latest interval · ${comparable.length} with a typical pace · Up to ${history.window_days} days`;
    if (coverage && list) {
      coverage.hidden = !history.sources.length;
      list.innerHTML = history.sources.map(({ name, slug, introductions }) =>
        `<li><a href="/sources/${encodeURIComponent(slug)}">${escapeHtml(name)}</a>` +
        ` <span>${introductions} ${introductions === 1 ? 'introduction' : 'introductions'}</span></li>`).join('');
    }

    if (!latest.length) {
      showEmptyState(intervalEl, 'No comparable intervals yet. Each provider needs two observed introductions.', 'rotation-interval');
    } else {
      intervalEl.style.height = `${Math.max(260, latest.length * 24 + 78)}px`;
      const chart = initOrGetChart('rotation-interval', intervalEl);
      const left = Math.min(165, Math.round(intervalEl.clientWidth * 0.4));
      chart.setOption({
        grid: { left, right: 48, top: 12, bottom: 32 },
        xAxis: { type: 'value', min: 0, axisLabel: { color: P.muted, formatter: cadenceDuration } },
        yAxis: { type: 'category', inverse: true, data: latest.map(({ name }) => name),
          axisLabel: { color: P.ink, width: left - 12, overflow: 'truncate' } },
        tooltip: baseTooltip({ trigger: 'item', formatter: ({ data }) =>
          `<strong>${escapeHtml(data.name)} · ${formatShortDate(data.time)}</strong><br>` +
          `${cadenceDuration(data.value)} between introductions` }),
        series: [{ type: 'bar', data: latest, barMaxWidth: 16, itemStyle: { color: P.accent },
          label: { show: true, position: 'right', color: P.ink, formatter: ({ value }) => cadenceDuration(value) } }],
      });
      linkCadenceEvidence(chart);
    }

    if (!comparable.length) {
      showEmptyState(trendEl, `A pace comparison needs ${history.minimum_baseline_intervals} earlier comparable intervals and enough monitoring history.`, 'rotation-trend');
      return;
    }
    const chart = initOrGetChart('rotation-trend', trendEl);
    const dateRange = comparable.flatMap(({ intervals }) => intervals.filter(({ pace }) => pace !== null)
      .map(({ time_ms }) => time_ms));
    const start = Math.min(...dateRange);
    const end = Math.max(...dateRange);
    const pad = start === end ? 86400000 : 0;
    chart.setOption({
      useUTC: true,
      grid: { left: 45, right: 12, top: 43, bottom: 36 },
      legend: { type: 'scroll', top: 5, data: comparable.map(({ name }) => name) },
      tooltip: baseTooltip({ trigger: 'item', formatter: ({ seriesName, data }) => {
        if (!data?.check_id) return '';
        return `<strong>${escapeHtml(seriesName)} · ${formatShortDate(data.value[0])}</strong><br>` +
          `${cadenceDuration(data.seconds)} between introductions · ${cadenceDuration(data.baseline_seconds)} typical<br>` +
          `${Number(data.value[1].toPrecision(3))}× usual pace`;
      } }),
      xAxis: { type: 'time', min: start - pad, max: end + pad,
        axisLabel: { color: P.muted, hideOverlap: true } },
      yAxis: { type: 'log', logBase: 2, axisLabel: { color: P.muted, formatter: '{value}×' } },
      series: [{ name: 'Usual pace', type: 'line', symbol: 'none', silent: true,
        lineStyle: { type: 'dotted', color: P.warn }, data: [[start - pad, 1], [end + pad, 1]] },
        ...comparable.map(({ name, intervals }) => ({
          name, type: 'line', connectNulls: false, symbolSize: 6,
          data: intervals.filter(({ time_ms }) => time_ms >= start).map((point) => ({
            ...point, value: [point.time_ms, point.pace],
          })),
        })),
      ],
    });
    linkCadenceEvidence(chart);
  }

  // ---------------------------------------------------------------------------
  // HOMEPAGE FIG 04: Post-quantum KEX state per endpoint over time
  // ---------------------------------------------------------------------------
  // Shape carries the state as well as colour: a full block, a thin bar or a dashed outline.
  const KEX_STATES = {
    hybrid: { label: 'Post-quantum hybrid', fill: 1, style: () => ({ fill: P.ok }) },
    classical: { label: 'Classical only', fill: 0.3, style: () => ({ fill: P.warn }) },
    not_measured: {
      label: 'Not measured',
      fill: 1,
      style: () => ({ fill: P.naFill, stroke: P.awaitingBorder, lineWidth: 1, lineDash: [2, 2] }),
    },
  };
  const KEX_ROW_HEIGHT = 20;

  function kexCellShape(params, api) {
    const state = KEX_STATES[Object.keys(KEX_STATES)[api.value(2)]];
    const [x, y] = api.coord([api.value(0), api.value(1)]);
    const [width, band] = api.size([1, 1]);
    const height = Math.max(3, (band - 6) * state.fill);
    return {
      type: 'rect',
      shape: { x: x - width / 2, y: y - height / 2, width: Math.max(width - 1, 1), height },
      style: state.style(),
    };
  }

  function kexIntervalLabel(ms, daily) {
    const iso = new Date(ms).toISOString();
    return daily ? iso.slice(5, 10) : `${iso.slice(5, 10)} ${iso.slice(11, 16)}`;
  }

  function renderAlgorithmHistory(history, selectedWindow) {
    const el = document.getElementById('chart-live-algorithms');
    const foot = document.getElementById('foot-live-algorithms');
    if (!el) return;

    kexState.payload = history;
    kexState.window = selectedWindow || kexState.window;
    const daily = kexState.window === 'daily';
    const times = history?.[kexState.window]?.times || [];
    const endpoints = (history?.endpoints || [])
      .filter((endpoint) => endpoint[kexState.window].some((state) => state !== null));
    document.querySelectorAll('[data-kex-window]').forEach((btn) => {
      const selected = btn.dataset.kexWindow === kexState.window;
      btn.classList.toggle('is-active', selected);
      btn.setAttribute('aria-pressed', String(selected));
    });

    if (!endpoints.length) {
      showEmptyState(el, 'No TLS or SSH checks in this window.', 'algorithms');
      if (foot) foot.textContent = 'No observed key exchange in selected window';
      return;
    }

    const cells = endpoints.flatMap((endpoint, y) => endpoint[kexState.window].flatMap((state, x) =>
      state === null ? [] : [{ value: [x, y, Object.keys(KEX_STATES).indexOf(state)], state, endpoint }]));
    el.style.height = `${endpoints.length * KEX_ROW_HEIGHT + 48}px`;
    // Narrow enough to fit a phone, so the labels never scroll away from their strips.
    el.style.minWidth = '300px';
    const chart = initOrGetChart('algorithms', el);
    const left = Math.min(230, Math.round(el.clientWidth * 0.42));
    chart.setOption({
      animation: false,
      grid: { left, right: 12, top: 8, bottom: 40 },
      tooltip: baseTooltip({
        trigger: 'item',
        confine: true,
        formatter: ({ data }) => {
          const basis = data.endpoint.protocol === 'tls' ? 'TLS · negotiated' : 'SSH · offered';
          return `<strong>${escapeHtml(data.endpoint.name)}</strong> · ${basis}<br>` +
            `${KEX_STATES[data.state].label}<br><span style="opacity:0.8">` +
            `${daily ? 'Day' : 'Hour'} starting ${escapeHtml(kexIntervalLabel(times[data.value[0]], daily))} UTC</span>`;
        },
      }),
      xAxis: {
        type: 'category', data: times.map((ms) => kexIntervalLabel(ms, daily)),
        axisTick: { show: false }, axisLine: { lineStyle: { color: P.border } },
        axisLabel: { color: P.muted, fontSize: 10.5, hideOverlap: true },
      },
      yAxis: {
        type: 'category', inverse: true, data: endpoints.map(({ name }) => name),
        axisTick: { show: false }, axisLine: { show: false },
        axisLabel: { color: P.ink, fontSize: 11, width: left - 10, overflow: 'truncate' },
        splitLine: { show: true, lineStyle: { color: P.gridLine } },
      },
      series: [{
        type: 'custom', renderItem: kexCellShape, encode: { x: 0, y: 1 }, data: cells, cursor: 'pointer',
      }],
    }, true);
    chart.resize();
    chart.off('click');
    chart.on('click', ({ data }) => {
      if (data?.endpoint) window.location.href = `/sources/${encodeURIComponent(data.endpoint.slug)}`;
    });

    const latest = endpoints.map((endpoint) => endpoint[kexState.window].findLast((state) => state !== null));
    const summary = document.getElementById('summary-live-algorithms');
    if (summary) {
      summary.textContent = 'Latest check in view. ' + endpoints
        .map(({ name }, index) => `${name}: ${KEX_STATES[latest[index]].label}.`).join(' ');
    }
    if (foot) {
      const count = (wanted) => latest.filter((state) => state === wanted).length;
      foot.textContent = `${pluralise(endpoints.length, 'endpoint')} · latest check in view: ` +
        `${count('hybrid')} post-quantum hybrid, ${count('classical')} classical only, ` +
        `${count('not_measured')} not measured · ${daily ? 'Daily' : 'Hourly'} intervals · UTC`;
    }
  }

  function renderLatestKeyFamilies(posture) {
    const details = document.getElementById('latest-key-families');
    const list = document.getElementById('latest-key-family-list');
    if (!details || !list) return;
    const entries = (posture?.asymmetric_keys || []).filter((entry) => entry.count > 0);
    details.hidden = !entries.length;
    list.innerHTML = entries.map((entry) => {
      const label = entry.label === 'RSA (size unknown)' ? 'RSA (size unavailable in archive)' : entry.label;
      return `<li title="${escapeHtml(entry.names.join(', '))}">${escapeHtml(label)} · ${entry.count} ${entry.count === 1 ? 'source' : 'sources'}</li>`;
    }).join('');
  }

  // ---------------------------------------------------------------------------
  // HOMEPAGE FIG 05: Algorithm family and key-size mix
  // ---------------------------------------------------------------------------
  function renderAlgorithmMix(history, view) {
    const el = document.getElementById('chart-live-algorithm-mix');
    const foot = document.getElementById('foot-live-algorithm-mix');
    const download = document.querySelector('[data-download-chart="algorithmMix"]');
    if (!el) return;
    const first = view.observed.findIndex((count) => count > 0);
    if (download) download.disabled = first < 0;
    if (first < 0) {
      showEmptyState(el, 'No classifiable checks in the last 30 days.', 'algorithmMix');
      if (foot) foot.textContent = view.missing_sizes?.some((sources) => sources.length)
        ? 'Archived RSA sizes are missing for this view' : 'Awaiting archived measurements';
      return;
    }

    const chart = initOrGetChart('algorithmMix', el);
    const timeline = history.days.slice(first).map((day, offset) => ({
      day, index: first + offset, scored: view.observed[first + offset] > 0,
    }));
    const coverageChanges = new Set(timeline.filter(({ index }) => view.coverage_changed?.[index])
      .map(({ day }) => day));
    // Give an isolated measurement enough width to show its stack.
    const samples = timeline.flatMap((point, i) => point.scored &&
      !timeline[i - 1]?.scored && !timeline[i + 1]?.scored
      ? [point, { ...point, day: `${point.day} sample` }]
      : [point]);
    const series = view.series.map(({ name, values }) => ({
      name, type: 'line', stack: 'share', areaStyle: { opacity: 0.55 }, connectNulls: false,
      showAllSymbol: true, symbolSize: 5,
      data: samples.map(({ index }) => values[index]),
    }));
    chart.setOption({
      animation: false,
      grid: { left: 56, right: 20, top: 52, bottom: 38 },
      legend: { type: 'scroll', top: 5, left: 12, right: 12,
        data: view.series.map(({ name }) => name) },
      tooltip: baseTooltip({
        trigger: 'axis',
        confine: true,
        formatter: (params) => {
          const firstPoint = params[0];
          const index = samples[firstPoint?.dataIndex]?.index;
          if (index === undefined) return '';
          const count = view.observed[index];
          const missing = view.missing_sizes?.[index] || [];
          const coverage = missing.length ? `<br>${missing.length} without archived key sizes: ` +
            missing.map(({ name }) => escapeHtml(name)).join(', ') : '';
          const changed = view.coverage_changed?.[index] ? '<br>Endpoints measured changed since the previous day' : '';
          const lines = params.filter(({ value }) => value > 0).map(({ seriesName, value }) =>
            `${escapeHtml(seriesName)} · <strong>${Number(value.toFixed(1))}%</strong>`);
          return `<strong>${escapeHtml(history.days[index])} UTC</strong><br>` +
            `${count} of ${view.monitored} monitored endpoints measured${changed}${coverage}<br>${lines.join('<br>')}`;
        },
      }),
      xAxis: {
        type: 'category', data: samples.map(({ day }) => day), boundaryGap: false,
        axisLabel: { color: P.muted, hideOverlap: true,
          formatter: (day) => day.length === 10 ? day.slice(5) + (coverageChanges.has(day) ? '*' : '') : '' },
      },
      yAxis: {
        type: 'value', min: 0, max: 100, interval: 25,
        axisLabel: { color: P.muted, formatter: '{value}%' },
        splitLine: { lineStyle: { color: P.gridLine } },
      },
      series,
    }, true);
    if (foot) {
      const unavailable = new Set(view.missing_sizes?.flat().map(({ slug }) => slug)).size;
      const notice = unavailable ? ` · ${unavailable} ${unavailable === 1 ? 'source was' : 'sources were'} missing archived RSA sizes on some days` : '';
      const coverageKey = coverageChanges.size ? ' · * Endpoints measured changed' : '';
      foot.textContent = `${timeline.length} days shown · UTC${coverageKey}${notice}`;
    }
  }

  function bootAlgorithmMix(history) {
    const select = document.getElementById('algorithm-mix-view');
    if (!select || !history?.views.length) return;
    select.replaceChildren(...history.views.map(({ key, label }) => new Option(label, key)));
    const initial = history.views.find(({ series }) => series.length) || history.views[0];
    select.value = initial.key;
    select.disabled = false;
    const render = () => renderAlgorithmMix(history,
      history.views.find(({ key }) => key === select.value));
    select.addEventListener('change', render);
    render();
  }

  // ---------------------------------------------------------------------------
  // SOURCE DETAIL (/sources/mozilla-onecrl): Mozilla OneCRL Historical Revocations
  // ---------------------------------------------------------------------------
  function renderOneCrlHistory(onecrl, forcedMode) {
    const el = document.getElementById('chart-live-onecrl');
    const foot = document.getElementById('foot-live-onecrl');
    if (!el) return;

    const byYear = (onecrl && onecrl.by_year) || [];
    const byMonth = (onecrl && onecrl.by_month) || [];
    if (!byYear.length && !byMonth.length) {
      showEmptyState(
        el,
        'No Mozilla OneCRL snapshot archived yet. Historical revocation buckets will appear here after the first fetch.'
      );
      if (foot) foot.textContent = 'Awaiting first OneCRL snapshot';
      return;
    }

    oneCrlState.payload = onecrl;
    const mode = forcedMode || onecrl.granularity || 'year';
    oneCrlState.mode = mode;

    const buckets = mode === 'month' && byMonth.length ? byMonth.slice(-30) : byYear;
    const maxCount = Math.max(...buckets.map((b) => b.count), 1);

    document.querySelectorAll('[data-onecrl-mode]').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.onecrlMode === mode);
    });

    const chart = initOrGetChart('onecrl', el);
    if (!chart) return;

    chart.setOption({
      animationDuration: 300,
      tooltip: baseTooltip({
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        formatter: function (params) {
          const item = params && params[0];
          if (!item) return '';
          return (
            `<strong>${escapeHtml(item.name)}</strong><br>` +
            `OneCRL revocations created: <strong>${item.value}</strong>`
          );
        },
      }),
      grid: { left: 44, right: 18, top: 18, bottom: 42 },
      xAxis: {
        type: 'category',
        data: buckets.map((b) => b.period),
        axisLine: { lineStyle: { color: P.border } },
        axisTick: { show: false },
        axisLabel: {
          color: P.muted,
          fontSize: 10.5,
          rotate: buckets.length > 10 ? 35 : 0,
        },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        axisLabel: { color: P.muted, fontSize: 11 },
        splitLine: { lineStyle: { color: P.gridLine } },
      },
      series: [
        {
          name: 'OneCRL Revocations',
          type: 'bar',
          barMaxWidth: 26,
          data: buckets.map((b) => ({
            value: b.count,
            itemStyle: {
              color: b.count === maxCount && b.count >= 5 ? P.warn : P.accent,
              borderRadius: [3, 3, 0, 0],
            },
          })),
        },
      ],
    });

    if (foot) {
      const shaNote = onecrl.snapshot_sha256 ? ` · snapshot ${onecrl.snapshot_sha256.slice(0, 12)}` : '';
      foot.textContent =
        `${onecrl.total_records} total OneCRL records (${onecrl.enabled_count} enabled · ` +
        `${onecrl.dated_records} dated)${shaNote}`;
    }
  }

  // ---------------------------------------------------------------------------
  // SOURCE DETAIL CHART: Ping Latency & Outcome History
  // ---------------------------------------------------------------------------
  function renderSourceLatency(history) {
    const el = document.getElementById('chart-source-latency');
    const foot = document.getElementById('foot-source-latency');
    const chips = document.getElementById('chips-source-latency');
    if (!el) return;

    const runs = (history && history.runs) || [];
    const bd = (history && history.breakdown) || {};

    if (chips) {
      chips.innerHTML =
        `<span class="live-chip"><span class="live-dot live-dot-200"></span>200: ${bd.http_200 || 0}</span>` +
        `<span class="live-chip"><span class="live-dot live-dot-304"></span>304: ${bd.http_304 || 0}</span>` +
        `<span class="live-chip"><span class="live-dot live-dot-tcp"></span>TCP: ${bd.tcp_ok || 0}</span>` +
        `<span class="live-chip"><span class="live-dot live-dot-err"></span>Err: ${bd.error || 0}</span>`;
    }

    if (!runs.length) {
      showEmptyState(el, 'No checks recorded for this authority yet.');
      if (foot) foot.textContent = 'Awaiting first check';
      return;
    }

    const chart = initOrGetChart('source-latency', el);
    if (!chart) return;

    const outcomeColor = (r) => {
      if (r.outcome === 'error') return P.err;
      if (r.outcome === 'ok_changed') return P.warn;
      if (r.http_status === 304 || r.outcome === 'ok_not_modified') return P.accent;
      return P.ok;
    };

    const labels = runs.map((r) =>
      r.checked_at ? r.checked_at.slice(5, 16).replace('T', ' ') : `#${r.id}`
    );
    const markLines = [];
    if (history.avg_latency_ms != null) {
      markLines.push({
        yAxis: history.avg_latency_ms,
        lineStyle: { color: P.muted, type: 'dashed', width: 1.5 },
        label: {
          formatter: `avg ${history.avg_latency_ms}ms`,
          color: P.muted,
          fontSize: 10.5,
          fontFamily: 'ui-monospace, Menlo, monospace',
        },
      });
    }

    chart.setOption({
      animationDuration: 300,
      tooltip: baseTooltip({
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        formatter: function (params) {
          const item = params && params[0];
          if (!item) return '';
          const r = runs[item.dataIndex];
          const httpLabel = r.http_status ? `HTTP ${r.http_status}` : 'TCP / Probe';
          const snapLabel = r.snapshot_sha256
            ? `<br>Snapshot: <code>${escapeHtml(r.snapshot_sha256)}</code>`
            : '';
          return (
            `<strong>Check #${r.id}</strong> · ${escapeHtml(formatShortTime(r.checked_at))}<br>` +
            `Outcome: <strong>${escapeHtml(r.outcome)}</strong> (${escapeHtml(httpLabel)})<br>` +
            `Latency: <strong>${r.latency_ms ?? '—'} ms</strong>` +
            snapLabel +
            `<br><span style="color:#a8e6cf">Click bar to inspect /checks/${r.id} →</span>`
          );
        },
      }),
      grid: { left: 48, right: 24, top: 20, bottom: 42 },
      xAxis: {
        type: 'category',
        data: labels,
        axisLine: { lineStyle: { color: P.border } },
        axisTick: { show: false },
        axisLabel: { color: P.muted, fontSize: 10, rotate: runs.length > 10 ? 30 : 0 },
      },
      yAxis: {
        type: 'value',
        name: 'ms',
        nameTextStyle: { color: P.muted, fontSize: 11 },
        axisLabel: { color: P.muted, fontSize: 11 },
        splitLine: { lineStyle: { color: P.gridLine } },
      },
      series: [
        {
          name: 'Check Latency',
          type: 'bar',
          barMaxWidth: 20,
          cursor: 'pointer',
          data: runs.map((r) => ({
            value: r.latency_ms != null ? r.latency_ms : 0,
            runId: r.id,
            itemStyle: {
              color: outcomeColor(r),
              borderRadius: [3, 3, 0, 0],
            },
          })),
          markLine: {
            symbol: ['none', 'none'],
            silent: true,
            data: markLines,
          },
        },
      ],
    });

    chart.off('click');
    chart.on('click', (params) => {
      if (params.data && params.data.runId) {
        window.location.href = `/checks/${encodeURIComponent(params.data.runId)}`;
      }
    });

    if (foot) {
      const avgText =
        history.avg_latency_ms != null ? `avg ${history.avg_latency_ms}ms` : 'latency n/a';
      foot.textContent = `Showing last ${runs.length} check(s) · ${avgText} · click any bar for raw check detail`;
    }
  }

  // ---------------------------------------------------------------------------
  // Event Binding & Boot
  // ---------------------------------------------------------------------------
  document.addEventListener('click', (e) => {
    const dlBtn = e.target.closest('[data-download-chart]');
    if (dlBtn) {
      downloadChartPng(dlBtn.dataset.downloadChart, dlBtn.dataset.downloadName);
      return;
    }

    const rangeBtn = e.target.closest('[data-timeline-range]');
    if (rangeBtn && timelineState.payload) {
      renderChangeTimeline(timelineState.payload, rangeBtn.dataset.timelineRange);
      return;
    }

    const feedBtn = e.target.closest('[data-timeline-feed]');
    if (feedBtn && timelineState.payload) {
      toggleTimelineFeed(feedBtn.dataset.timelineFeed);
      return;
    }

    if (e.target.closest('[data-timeline-all]') && timelineState.payload) {
      timelineState.showAll = !timelineState.showAll;
      renderChangeTimeline(timelineState.payload, timelineState.range);
      return;
    }

    const kexBtn = e.target.closest('[data-kex-window]');
    if (kexBtn && kexState.payload) {
      renderAlgorithmHistory(kexState.payload, kexBtn.dataset.kexWindow);
      return;
    }

    const modeBtn = e.target.closest('[data-onecrl-mode]');
    if (modeBtn && oneCrlState.payload) {
      renderOneCrlHistory(oneCrlState.payload, modeBtn.dataset.onecrlMode);
    }
  });

  let resizeTimer = null;
  function handleResize() {
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      Object.values(charts).forEach((inst) => {
        if (!inst.isDisposed() && inst.getDom().clientWidth) inst.resize();
      });
    }, 90);
  }
  window.addEventListener('resize', handleResize);
  TIMELINE_STACKED.addEventListener('change', () => {
    if (timelineState.payload) renderChangeTimeline(timelineState.payload, timelineState.range);
  });

  function bootHome(root) {
    const url = root.dataset.chartsUrl || '/api/charts.json';
    const stamp = document.getElementById('live-charts-updated');
    fetch(url, { headers: { Accept: 'application/json' } })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        if (stamp && data.generated_at) {
          stamp.textContent = `Live Postgres telemetry · updated ${formatShortTime(data.generated_at)}`;
        }
        renderChangeTimeline(data.change_timeline);
        const operatorMatrix = document.getElementById('posture-matrix');
        if (operatorMatrix && data.posture_matrix?.cells.length) {
          operatorMatrix.hidden = false;
          const picker = document.getElementById('posture-matrix-view');
          picker?.addEventListener('change', () => renderPostureMatrix(data.posture_matrix, picker.value));
          renderPostureMatrix(data.posture_matrix, picker?.value);
        }
        renderRotationCadence(data.rotation_cadence);
        renderAlgorithmHistory(data.algorithm_history);
        renderLatestKeyFamilies(data.algorithm_posture);
        bootAlgorithmMix(data.algorithm_mix);
        if (typeof ResizeObserver !== 'undefined') {
          const ro = new ResizeObserver(handleResize);
          ro.observe(root);
        }
      })
      .catch((err) => {
        if (stamp) stamp.textContent = `Telemetry unavailable (${err.message})`;
      });
  }

  function bootSourceDetail(root) {
    const url = root.dataset.chartsUrl;
    if (!url) return;
    fetch(url, { headers: { Accept: 'application/json' } })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        const hist = data.ping_latency && data.ping_latency.source_history;
        renderSourceLatency(hist);
        if (document.getElementById('chart-live-onecrl')) {
          renderOneCrlHistory(data.onecrl_history);
        }
        if (typeof ResizeObserver !== 'undefined') {
          const ro = new ResizeObserver(handleResize);
          ro.observe(root);
        }
      })
      .catch(() => {
        const el = document.getElementById('chart-source-latency');
        showEmptyState(el, 'Live chart telemetry unavailable. The full server-rendered ping log is below.');
      });
  }

  const homeRoot = document.getElementById('live-charts-root');
  if (homeRoot) bootHome(homeRoot);

  const sourceRoot = document.getElementById('source-latency-root');
  if (sourceRoot) bootSourceDetail(sourceRoot);
})();
