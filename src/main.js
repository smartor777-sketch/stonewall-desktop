import { logger } from './utils/logger.js';
import { messages as ruMessages, statusValues as ruStatusValues } from './locales/ru.js';
import { messages as enMessages, statusValues as enStatusValues } from './locales/en.js';

const STONEWALL_LOCALES = Object.freeze({
  ru: { messages: ruMessages, statusValues: ruStatusValues },
  en: { messages: enMessages, statusValues: enStatusValues },
});

const STONEWALL_DEMO_STATUS = Object.freeze({
  appVersion: '0.3.7',
  pythonInstalled: false,
  pythonVersion: '—',
  pythonPath: '—',
  scannerInstalled: false,
  scannerVersion: '—',
  dataDir: '—',
  keysStatus: '—',
  hasVirusTotalKey: false,
  hasAbusechKey: false,
  hasOpentipKey: false,
  basesDate: '—',
});

const STONEWALL_FUTURE_ACTIONS = Object.freeze({
  quarantine: 'Карантин',
});

const STONEWALL_SCAN_BUTTONS = Object.freeze(['scanFast', 'scanFull', 'scanMemory']);
const STONEWALL_VIEWS = Object.freeze(['status', 'scanner', 'about']);
const STONEWALL_LOG_LIMIT = 300;
const STONEWALL_VT_PREFIX = 'https://www.virustotal.com/';
const STONEWALL_FINDING_LEVELS = Object.freeze(['danger', 'warn', 'info']);
const STONEWALL_LEVEL_RANK = Object.freeze({ danger: 0, warn: 1, info: 2 });
const STONEWALL_FINDING_SORTS = Object.freeze(['danger-desc', 'danger-asc', 'path-asc', 'path-desc']);
const STONEWALL_SORT_LABEL_KEYS = Object.freeze({
  'danger-desc': 'sortDangerDesc',
  'danger-asc': 'sortDangerAsc',
  'path-asc': 'sortPathAsc',
  'path-desc': 'sortPathDesc',
});
const STONEWALL_SORT_STORAGE_KEY = 'stonewall-findings-sort';

let stonewallLocale = localStorage.getItem('stonewall-locale') === 'en' ? 'en' : 'ru';
let stonewallTheme = localStorage.getItem('stonewall-theme') === 'light' ? 'light' : 'dark';
let stonewallLogLines = [];
let stonewallHtmlPath = '';
let stonewallBusy = false;
let stonewallLastStatus = null;
let stonewallLastResult = null;
let stonewallFindingsFilter = 'all';
let stonewallFindingsQuery = '';
let stonewallScanStartMs = 0;
let stonewallScanTimerId = 0;
let stonewallScanStatusMsg = '';
let stonewallUpdateInflight = false;
let stonewallFindingsSort = localStorage.getItem(STONEWALL_SORT_STORAGE_KEY);
if (!STONEWALL_FINDING_SORTS.includes(stonewallFindingsSort)) {
  stonewallFindingsSort = 'danger-desc';
}

document.documentElement.dataset.theme = stonewallTheme;

function t(key) {
  return STONEWALL_LOCALES[stonewallLocale].messages[key] ?? key;
}

function localizeValue(text) {
  if (!text) {
    return '';
  }
  if (stonewallLocale === 'ru') {
    return text;
  }
  const dictionary = STONEWALL_LOCALES.en.statusValues;
  if (dictionary[text]) {
    return dictionary[text];
  }
  return String(text)
    .replace(' и ', ' and ')
    .replace(/обновлены (\d{2}\.\d{2}\.\d{4})/, 'updated $1')
    .replace(': есть', ': yes')
    .replace(': нет', ': no')
    .replace(/ есть/g, ' yes')
    .replace(/ нет/g, ' no');
}

function hasTauriBridge() {
  return typeof window !== 'undefined' && Boolean(window.__TAURI__?.core?.invoke);
}

function formatError(error) {
  return error?.message ?? String(error);
}

async function invokeCommand(command, args = {}) {
  return window.__TAURI__.core.invoke(command, args);
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[char]);
}

async function loadStatus() {
  if (!hasTauriBridge()) {
    logger.info('status', 'Tauri bridge unavailable, showing StoneWall demo data');
    return STONEWALL_DEMO_STATUS;
  }
  try {
    return await invokeCommand('scanner_status');
  } catch (error) {
    logger.error('status', `Failed to load scanner status: ${formatError(error)}`);
    return { ...STONEWALL_DEMO_STATUS, keysStatus: 'ошибка запроса к ядру' };
  }
}

function setText(id, value) {
  const element = document.getElementById(id);
  if (element) {
    element.textContent = value;
  }
}

function renderStatus(status) {
  stonewallLastStatus = status;
  setText('app-version', status.appVersion ?? '—');
  setText('python-version', status.pythonInstalled ? status.pythonVersion : localizeValue(t('notFound')));
  setText('python-path', status.pythonPath ?? '—');
  setText('scanner-status', status.scannerInstalled ? t('installed') : t('notInstalled'));
  setText('scanner-version', status.scannerVersion ?? '—');
  setText('data-dir', status.dataDir ?? '—');
  setText('keys-status', localizeValue(status.keysStatus ?? '—'));
  let basesText = localizeValue(status.basesDate ?? '—');
  if (status.bases) {
    const b = status.bases;
    const fmt = new Intl.NumberFormat(stonewallLocale === 'ru' ? 'ru-RU' : 'en-US');
    const counts = (b.hashdbCount || b.rulesCount)
      ? `${fmt.format(b.hashdbCount || 0)} ${t('hashes')}, ${fmt.format(b.rulesCount || 0)} ${t('rules')}`
      : '';
    const when = b.updated ? `${t('basesUpdated')} ${b.updated}` : '';
    basesText = b.ok
      ? [counts, when, t('basesApiOk')].filter(Boolean).join(' · ')
      : (b.detail || t('basesNotReady'));
  }
  setText('bases-date', localizeValue(basesText));
  renderKeyPrompts(status);
}

function renderKeyPrompts(status) {
  document.getElementById('vtKeyBlock')?.classList.toggle('hidden', Boolean(status.hasVirusTotalKey));
  document.getElementById('abuseKeyBlock')?.classList.toggle('hidden', Boolean(status.hasAbusechKey));
  document.getElementById('opentipKeyBlock')?.classList.toggle('hidden', Boolean(status.hasOpentipKey));
}

function showSetupMessage(text, isError) {
  const element = document.getElementById('setup-message');
  if (element) {
    element.textContent = localizeValue(text);
    element.classList.toggle('is-error', Boolean(isError));
  }
}

function formatScanElapsed(totalSeconds) {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const mm = String(m).padStart(2, '0');
  const ss = String(sec).padStart(2, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${m}:${ss}`;
}

function parseProgressLine(text) {
  const m = String(text ?? '').match(/([A-Za-zА-Яа-я][\w .]*?)\s*:\s*([\d.,]+)\s*МБ\s*из\s*([\d.,]+)\s*МБ/i);
  if (!m) {
    return null;
  }
  const current = parseFloat(m[2].replace(',', '.'));
  const total = parseFloat(m[3].replace(',', '.'));
  const percent = total > 0 ? Math.round((current / total) * 100) : 0;
  return { label: `${m[1].trim()}: ${m[2]} МБ из ${m[3]} МБ`, percent };
}

function startScanTimer() {
  stopScanTimer();
  stonewallScanStartMs = Date.now();
  stonewallScanTimerId = setInterval(() => {
    if (!stonewallBusy) {
      stopScanTimer();
      return;
    }
    const base = stonewallScanStatusMsg || t('scanRunning');
    showScanMessage(`${base} · ${formatScanElapsed((Date.now() - stonewallScanStartMs) / 1000)}`, 'info');
  }, 500);
}

function stopScanTimer() {
  if (stonewallScanTimerId) {
    clearInterval(stonewallScanTimerId);
    stonewallScanTimerId = 0;
  }
}

function showScanMessage(text, levelName) {
  const element = document.getElementById('scan-message');
  if (element) {
    element.textContent = localizeValue(text);
    element.dataset.level = levelName ?? '';
  }
}

function renderLog() {
  const element = document.getElementById('scan-log');
  if (element) {
    element.textContent = stonewallLogLines.join('\n');
  }
}

function setScanBusy(busy) {
  stonewallBusy = busy;
  for (const id of STONEWALL_SCAN_BUTTONS) {
    const button = document.getElementById(id);
    if (button) {
      button.disabled = busy || !hasTauriBridge();
    }
  }
  document.getElementById('cancelScan')?.classList.toggle('hidden', !busy);
}

function findingLevelRank(finding) {
  return STONEWALL_LEVEL_RANK[finding.level] ?? STONEWALL_LEVEL_RANK.info;
}

function compareFindingPaths(a, b) {
  return String(a.path ?? '').localeCompare(String(b.path ?? ''), stonewallLocale, { sensitivity: 'base' });
}

function sortFindings(findings) {
  const sorted = [...findings];
  if (stonewallFindingsSort === 'path-asc') {
    sorted.sort(compareFindingPaths);
  } else if (stonewallFindingsSort === 'path-desc') {
    sorted.sort((a, b) => compareFindingPaths(b, a));
  } else if (stonewallFindingsSort === 'danger-asc') {
    sorted.sort(
      (a, b) =>
        findingLevelRank(b) - findingLevelRank(a) ||
        (a.score ?? 0) - (b.score ?? 0) ||
        compareFindingPaths(a, b),
    );
  } else {
    sorted.sort(
      (a, b) =>
        findingLevelRank(a) - findingLevelRank(b) ||
        (b.score ?? 0) - (a.score ?? 0) ||
        compareFindingPaths(a, b),
    );
  }
  return sorted;
}

function filterFindings(findings) {
  const query = stonewallFindingsQuery.trim().toLowerCase();
  return findings.filter((finding) => {
    if (stonewallFindingsFilter !== 'all' && finding.level !== stonewallFindingsFilter) {
      return false;
    }
    if (query && !String(finding.path ?? '').toLowerCase().includes(query)) {
      return false;
    }
    return true;
  });
}

function renderFindingsToolbar(findings) {
  const toolbar = document.getElementById('findingsToolbar');
  toolbar?.classList.toggle('hidden', !findings.length);
  if (!findings.length) {
    return;
  }

  const filterGroup = document.getElementById('findingsFilter');
  if (filterGroup) {
    const chips = [
      { id: 'all', label: t('filterAll'), count: findings.length },
      ...STONEWALL_FINDING_LEVELS.map((level) => ({
        id: level,
        label: t(level),
        count: findings.filter((finding) => finding.level === level).length,
      })),
    ];
    filterGroup.innerHTML = chips
      .map(
        (chip) =>
          `<button type="button" class="chip ${escapeHtml(chip.id)}${chip.id === stonewallFindingsFilter ? ' active' : ''}" data-filter="${escapeHtml(chip.id)}">${escapeHtml(chip.label)} (${chip.count})</button>`,
      )
      .join('');
  }

  const select = document.getElementById('findingsSort');
  if (select) {
    select.value = stonewallFindingsSort;
    for (const option of select.options) {
      option.textContent = t(STONEWALL_SORT_LABEL_KEYS[option.value] ?? option.value);
    }
  }
}

function renderFindings(findings) {
  const container = document.getElementById('scan-findings');
  if (!container) {
    return;
  }
  renderFindingsToolbar(findings);
  if (!findings.length) {
    container.innerHTML = `<p class="hint">${escapeHtml(t('noFindings'))}</p>`;
    document.getElementById('toggleResults')?.classList.add('hidden');
    return;
  }
  const visible = sortFindings(filterFindings(findings));
  if (!visible.length) {
    const message = stonewallFindingsQuery.trim() ? t('noFindingsForQuery') : t('noFindingsForFilter');
    container.innerHTML = `<p class="hint">${escapeHtml(message)}</p>`;
    return;
  }
  container.innerHTML = visible
    .map((finding) => {
      const reasons = (finding.reasons ?? [])
        .map(
          (reason) =>
            `<li><span class="reason-score">+${escapeHtml(reason.score)}</span> ${escapeHtml(reason.text)}</li>`,
        )
        .join('');
      const vtLink = (finding.virusTotalUrl ?? '').startsWith(STONEWALL_VT_PREFIX)
        ? `<a href="${escapeHtml(finding.virusTotalUrl)}" target="_blank" rel="noreferrer">VirusTotal</a>`
        : '';
      const parts = [];
      if (finding.imphash) {
        parts.push(`<p class="hint">${escapeHtml(t('imphash'))}: <code>${escapeHtml(finding.imphash)}</code></p>`);
    }
    return `
        <article class="card ${escapeHtml(finding.level)}">
          <div class="card-head">
            <strong>${escapeHtml(finding.path)}</strong>
            <span class="score">${escapeHtml(finding.score)}</span>
          </div>
          <ul class="reasons">${reasons}</ul>
          <p class="hint">${escapeHtml(t('source'))}: ${escapeHtml((finding.sources ?? []).join(', '))}</p>
          ${parts.join('\n')}
          <p class="hint">${escapeHtml(finding.context)}${finding.signature ? ` · ${escapeHtml(t('signature'))}: ${escapeHtml(finding.signature)}` : ''} ${vtLink}</p>
        </article>`;
    })
    .join('');
  document.getElementById('toggleResults')?.classList.toggle('hidden', !findings.length);
}

function renderSummary(result) {
  const element = document.getElementById('scan-summary');
  if (!element) {
    return;
  }
  const counts = result.counts ?? {};
  const stats = result.stats ?? {};
  element.classList.remove('hidden');
  element.innerHTML = `
    <div class="tile danger"><b>${escapeHtml(counts.danger ?? 0)}</b><span>${escapeHtml(t('danger'))}</span></div>
    <div class="tile warn"><b>${escapeHtml(counts.warn ?? 0)}</b><span>${escapeHtml(t('warn'))}</span></div>
    <div class="tile info"><b>${escapeHtml(counts.info ?? 0)}</b><span>${escapeHtml(t('info'))}</span></div>
    <div class="tile"><b>${escapeHtml(stats.filesScanned ?? 0)}</b><span>${escapeHtml(t('filesScanned'))}</span></div>
    <div class="tile"><b>${escapeHtml(stats.procMemScanned ?? 0)}</b><span>${escapeHtml(t('procMem'))}</span></div>
    <div class="tile"><b>${escapeHtml(stats.vtChecked ?? 0)}</b><span>${escapeHtml(t('vtChecks'))}</span></div>`;

  const notes = result.notes ?? [];
  element.insertAdjacentHTML(
    'beforeend',
    notes.length ? notes.map((note) => `<p class="note">${escapeHtml(sanitizeNote(localizeValue(note)))}</p>`).join('') : '',
  );

  const rc = result.exitCode ?? (result.status === 'cancelled' ? -1 : null);
  if (rc !== null) {
    const rcLabels = { 0: t('scanOk'), 1: t('scanWarn'), 2: t('scanDanger') };
    const rcText = rc === -1 ? t('scanCancelled') : (rcLabels[rc] ?? `${rc}`);
    element.insertAdjacentHTML('beforeend', `<p class="note rc">${escapeHtml(t('exitCode'))}: <b>${rc}</b> — ${escapeHtml(rcText)}</p>`);
  }

  const cov = result.coverage ?? null;
  if (cov && cov.verdict) {
    const badge = { 'полностью': 'ok', 'частично': 'warn', 'не смотрели': 'warn' }[cov.verdict] || 'info';
    const blockLines = (Object.entries(cov.blocks || {}).map(([k, v]) =>
      `${escapeHtml(k)}: ${escapeHtml(v && v.status ? v.status : '')} — ${escapeHtml(v && v.detail ? v.detail : '')}`)).join('<br>');
    element.insertAdjacentHTML('beforeend', `<p class="note ${escapeHtml(badge)}">${escapeHtml(t('coverage'))}: <b>${escapeHtml(cov.verdict)}</b> (${escapeHtml(cov.mode || '')}, admin: ${cov.admin ? t('yes') : t('no')})<br>${blockLines}</p>`);
  }

  const groups = Array.isArray(result.groups) ? result.groups : [];
  if (groups.length) {
    const rows = groups.slice(0, 12).map(g => {
      const name = escapeHtml(g && g.name ? g.name : '?');
      const kind = escapeHtml(g && g.kind ? g.kind : '');
      const score = g && g.score ? Number(g.score) : 0;
      const lvl = { 80: 'danger', 40: 'warn' }[score >= 80 ? 80 : (score >= 40 ? 40 : 0)] || 'info';
      return `<li><b>${name}</b> [${kind}] — max <b>${score}</b> (${lvl}), ${g && g.count ? g.count : 0} шт. — ${escapeHtml(g && g.sample ? g.sample : '')}</li>`;
    }).join('');
    const total = groups.reduce((s, g) => s + (g && g.count ? g.count : 0), 0);
    element.insertAdjacentHTML('beforeend', `<p class="note info">${escapeHtml(t('groups'))}: <b>${groups.length}</b> групп, ${total} шт. всего (max по экземплярам, <b>не сумма</b>)<ul>${rows}</ul></p>`);
  }
}

function sanitizeNote(text) {
  return String(text ?? '')
    .replace(/выполните «stonewall update»/gi, t('updateDb'))
    .replace(/stonewall update/gi, t('updateDb'))
    .replace(/stonewall config/gi, 'настройки StoneWall Desktop')
    .replace(/\(см\. README\)/gi, '')
    .replace(/см\. README/gi, 'настройки StoneWall Desktop')
    .replace(/Glassbox/gi, 'StoneWall Desktop');
}

function renderResultTables(result) {
  // rc11: вкладки агрессивный блок таблиц (`result` camelCase serde ScanResult).
  // Работает когда DOM готов (engine rust full/desktop python fallback json наполняются rc1/rc6/rc9/rc10; headless клик не делаем — граница #6.1 честно, node --check gates syntax).
  const mount = () => {
    let root = document.getElementById('resultTables');
    if (!root) {
      root = document.createElement('section');
      root.id = 'resultTables';
      root.setAttribute('data-rc', '11');
      document.body.appendChild(root);
    }
    root.textContent = '';
    const h = (t) => { const el = document.createElement('h3'); el.textContent = t; return el; };
    const tbl = (head, rows) => {
      const t = document.createElement('table');
      const tr = document.createElement('tr');
      head.forEach((x) => { const th = document.createElement('th'); th.textContent = x; tr.appendChild(th); });
      t.appendChild(tr);
      rows.forEach((r) => { const tr2 = document.createElement('tr'); r.forEach((c) => { const td = document.createElement('td'); td.textContent = c ?? ''; tr2.appendChild(td); }); t.appendChild(tr2); });
      return t;
    };
    const procs = Array.isArray(result.processes) ? result.processes : [];
    if (procs.length) {
      root.appendChild(h('Процессы (' + procs.length + ')'));
      const rows = procs.slice(0, 200).map((p) => [
        p.pid !== undefined && p.pid !== null ? String(p.pid) : '',
        p.path ? (p.path.split(/[\\/]/).pop() || p.path) : '',
        p.path || '',
        p.signature || '',
        Array.isArray(p.remotes) ? String(p.remotes.length) : '0',
        String(p.score ?? 0),
      ]);
      root.appendChild(tbl(['PID', 'Имя', 'Файл', 'Подпись', 'Соед.', 'Балл'], rows));
    }
    const autoruns = Array.isArray(result.autoruns) ? result.autoruns : [];
    if (autoruns.length) {
      root.appendChild(h('Автозагрузка (' + autoruns.length + ')'));
      const rows = autoruns.slice(0, 200).map((r) => {
        if (Array.isArray(r)) return [r[0] || '', r[1] || '', r[2] || '', r[3] || ''];
        if (r && typeof r === 'object') return [r.location || '', r.name || '', r.command || '', r.path || ''];
        return [String(r)];
      });
      root.appendChild(tbl(['Где', 'Имя', 'Команда', 'Путь'], rows));
    }
    const fim = Array.isArray(result.fim) ? result.fim : [];
    if (fim.length) {
      root.appendChild(h('FIM (' + fim.length + ')'));
      const rows = fim.slice(0, 200).map((f) => {
        if (f && typeof f === 'object') return [f.path || '', String(f.present === undefined ? '' : f.present), f.sha256 ? f.sha256.slice(0, 12) : '', String(f.size ?? '')];
        return [String(f)];
      });
      root.appendChild(tbl(['Путь', 'present', 'sha256 (12)', 'size'], rows));
    }
    const bd = result.baselineDiff && typeof result.baselineDiff === 'object' ? result.baselineDiff : null;
    if (bd) {
      root.appendChild(h('Baseline-дельта'));
      const p = document.createElement('p');
      p.textContent = 'has_baseline=' + String(!!bd.has_baseline) + ' added=' + String(Array.isArray(bd.added) ? bd.added.length : 0) +
        ' removed=' + String(Array.isArray(bd.removed) ? bd.removed.length : 0) +
        ' fim_added=' + String(bd.fim && Array.isArray(bd.fim.added) ? bd.fim.added.length : 0);
      root.appendChild(p);
    }
    if (!procs.length && !autoruns.length && !fim.length && !bd) {
      root.textContent = '';
    }
  };
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', mount); } else { mount(); }
}

function renderResult(result) {
  stonewallLastResult = result;
  stonewallHtmlPath = result.htmlPath ?? '';
  const openReport = document.getElementById('openReport');
  if (openReport) {
    openReport.disabled = !stonewallHtmlPath;
  }
  stonewallLogLines = Array.isArray(result.logTail) ? [...result.logTail] : stonewallLogLines;
  renderLog();
  if (result.status !== 'cancelled') {
    renderSummary(result);
  } else {
    document.getElementById('scan-summary')?.classList.add('hidden');
  }
  renderFindings(result.findings ?? []);
  renderResultTables(result);

  const labels = {
    ok: t('scanOk'),
    warn: t('scanWarn'),
    danger: t('scanDanger'),
    cancelled: t('scanCancelled'),
  };
  showScanMessage(labels[result.status] ?? t('scanOk'), result.status);
}

async function refreshStatus() {
  const status = await loadStatus();
  let basesInfo = null;
  if (hasTauriBridge()) {
    try {
      basesInfo = await invokeCommand('check_bases');
    } catch (error) {
      logger.info('status', `Bases availability check skipped: ${formatError(error)}`);
    }
  }
  if (basesInfo) {
    status.bases = basesInfo;
  }
  renderStatus(status);
  const version = status?.appVersion ?? '—';
  document.title = `StoneWall Desktop v${version}`;
  if (typeof window !== 'undefined' && window.__TAURI__?.core?.invoke) {
    try {
      const window = await window.__TAURI__.window.getCurrent();
      if (window) {
        await window.setTitle(`StoneWall Desktop v${version}`);
      }
    } catch (error) {
      logger.info('title', `Window title sync skipped: ${formatError(error)}`);
    }
  }
  return status;
}

async function runScan(options) {
  if (stonewallBusy) {
    return;
  }
  if (!hasTauriBridge()) {
    showScanMessage(t('scanOnlyInApp'), 'warn');
    return;
  }
  const engNode = document.getElementById("scanEngine");
  const opts = Object.assign({ incremental: true, engineBases: (engNode && engNode.value) || "rust" }, options || {});

  stonewallLogLines = [];
  stonewallFindingsFilter = 'all';
  stonewallFindingsQuery = '';
  const searchInput = document.getElementById('findingsSearch');
  if (searchInput) {
    searchInput.value = '';
  }
  renderLog();
  document.getElementById('scan-summary')?.classList.add('hidden');
  document.getElementById('scan-results')?.classList.add('hidden');
  document.getElementById('toggleResults')?.classList.add('hidden');
  const findings = document.getElementById('scan-findings');
  if (findings) {
    findings.innerHTML = '';
  }
  setScanBusy(true);
  stonewallScanStatusMsg = t('scanRunning');
  startScanTimer();
  showScanMessage(stonewallScanStatusMsg, 'info');

  try {
    const result = await invokeCommand('scan', { options });
    renderResult(result);
    logger.info('scan', `Scan finished with status ${result.status}`);
    await refreshStatus();
  } catch (error) {
    logger.error('scan', `Scan failed: ${formatError(error)}`);
    showScanMessage(formatError(error), 'danger');
    stonewallLogLines.push(`[error] ${formatError(error)}`);
    renderLog();
  } finally {
    stonewallScanStatusMsg = '';
    stopScanTimer();
    setScanBusy(false);
  }
}

function listenScanLogs() {
  if (!hasTauriBridge() || !window.__TAURI__.event?.listen) {
    return;
  }
  window.__TAURI__.event
    .listen('scan://log', (event) => {
      const text = event.payload?.text ?? String(event.payload ?? '');
      if (!text) {
        return;
      }
      stonewallLogLines.push(text);
      if (stonewallLogLines.length > STONEWALL_LOG_LIMIT) {
        stonewallLogLines.shift();
      }
      if (stonewallUpdateInflight) {
        const progress = parseProgressLine(text);
        if (progress) {
          showScanMessage(`${t('updateDbBusy')} · ${progress.label} · ${progress.percent}%`, 'info');
        }
      }
      renderLog();
    })
    .catch((error) => logger.error('scan', `Failed to listen logs: ${formatError(error)}`));
}

function switchView(viewName) {
  for (const name of STONEWALL_VIEWS) {
    document.getElementById(`view-${name}`)?.classList.toggle('hidden', name !== viewName);
    const tab = document.getElementById(`tab${name.charAt(0).toUpperCase()}${name.slice(1)}`);
    tab?.classList.toggle('active', name === viewName);
  }
}

function setupTabs() {
  document.querySelectorAll('.tab').forEach((button) => {
    button.addEventListener('click', () => switchView(button.dataset.view));
  });
}

function applyTranslations() {
  document.documentElement.lang = stonewallLocale;
  document.documentElement.dataset.theme = stonewallTheme;
  document.querySelectorAll('[data-i18n]').forEach((element) => {
    element.textContent = t(element.dataset.i18n);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((element) => {
    element.placeholder = t(element.dataset.i18nPlaceholder);
  });
  setText('langToggle', stonewallLocale === 'ru' ? 'EN' : 'RU');
  setText('themeToggle', stonewallTheme === 'dark' ? t('themeToLight') : t('themeToDark'));
  renderBridge();

  if (stonewallLastStatus) {
    renderStatus(stonewallLastStatus);
  }
  if (stonewallLastResult) {
    renderSummary(stonewallLastResult);
    renderFindings(stonewallLastResult.findings ?? []);
    const labels = { ok: t('scanOk'), warn: t('scanWarn'), danger: t('scanDanger'), cancelled: t('scanCancelled') };
    showScanMessage(labels[stonewallLastResult.status] ?? t('scanOk'), stonewallLastResult.status);
  }
}

function setupTranslationsHandlers() {
  document.getElementById('langToggle')?.addEventListener('click', () => {
    stonewallLocale = stonewallLocale === 'ru' ? 'en' : 'ru';
    localStorage.setItem('stonewall-locale', stonewallLocale);
    applyTranslations();
    logger.info('i18n', `Locale switched to ${stonewallLocale}`);
  });
  document.getElementById('themeToggle')?.addEventListener('click', () => {
    stonewallTheme = stonewallTheme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('stonewall-theme', stonewallTheme);
    applyTranslations();
    logger.info('theme', `Theme switched to ${stonewallTheme}`);
  });
}

function renderBridge() {
  const bridge = hasTauriBridge();
  setText('bridge-badge', bridge ? t('bridgeActive') : localizeValue(t('bridgeDemo')));
  document.getElementById('bridge-badge')?.classList.toggle('is-demo', !bridge);

  for (const id of Object.keys(STONEWALL_FUTURE_ACTIONS)) {
    const button = document.getElementById(id);
    if (button) {
      button.disabled = true;
      button.title = t('futureActions');
    }
  }

  document.querySelectorAll('[data-requires-tauri]').forEach((button) => {
    button.disabled = !bridge;
  });
  const openReport = document.getElementById('openReport');
  if (openReport) {
    openReport.disabled = !bridge || !stonewallHtmlPath;
  }
  if (!bridge) {
    showSetupMessage(t('setupOnlyInApp'), false);
  }
}

function setupScanInfoHandlers() {
  const overlay = document.getElementById('scanInfoOverlay');
  document.getElementById('infoScan')?.addEventListener('click', () => {
    overlay?.classList.add('open');
  });
  document.getElementById('scanInfoClose')?.addEventListener('click', () => {
    overlay?.classList.remove('open');
  });
  overlay?.addEventListener('click', (event) => {
    if (event.target === overlay) {
      overlay.classList.remove('open');
    }
  });
}

function setupFindingsControls() {
  const select = document.getElementById('findingsSort');
  if (select) {
    select.innerHTML = STONEWALL_FINDING_SORTS.map((mode) => `<option value="${mode}"></option>`).join('');
    select.value = stonewallFindingsSort;
    select.addEventListener('change', () => {
      stonewallFindingsSort = STONEWALL_FINDING_SORTS.includes(select.value) ? select.value : 'danger-desc';
      localStorage.setItem(STONEWALL_SORT_STORAGE_KEY, stonewallFindingsSort);
      renderFindings(stonewallLastResult?.findings ?? []);
      logger.info('scan', `Findings sort changed to ${stonewallFindingsSort}`);
    });
  }

  document.getElementById('findingsFilter')?.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-filter]');
    if (!button) {
      return;
    }
    stonewallFindingsFilter = button.dataset.filter;
    renderFindings(stonewallLastResult?.findings ?? []);
  });

  document.getElementById('findingsSearch')?.addEventListener('input', (event) => {
    stonewallFindingsQuery = event.target.value;
    renderFindings(stonewallLastResult?.findings ?? []);
  });
}

function setupHandlers() {
  document.querySelectorAll('a.external-link').forEach((link) => {
    link.addEventListener('click', async (event) => {
      event.preventDefault();
      try {
        await invokeCommand('open_external', { url: link.href });
      } catch (error) {
        logger.error('setup', `Failed to open external link: ${formatError(error)}`);
      }
    });
  });

  document.getElementById('installScanner')?.addEventListener('click', async () => {
    showSetupMessage(t('setupBusy'), false);
    try {
      const message = await invokeCommand('install_scanner');
      logger.info('setup', 'Scanner dependencies installed');
      showSetupMessage(message, false);
      await refreshStatus();
    } catch (error) {
      logger.error('setup', `Scanner install failed: ${formatError(error)}`);
      showSetupMessage(formatError(error), true);
    }
  });

  document.getElementById('refreshStatus')?.addEventListener('click', async () => {
    try {
      await refreshStatus();
      showSetupMessage(t('setupRefresh'), false);
    } catch (error) {
      showSetupMessage(formatError(error), true);
    }
  });

  document.getElementById('openPython')?.addEventListener('click', async () => {
    try {
      await invokeCommand('open_python_download');
      showSetupMessage(t('setupPythonPage'), false);
    } catch (error) {
      logger.error('setup', `Failed to open Python page: ${formatError(error)}`);
      showSetupMessage(formatError(error), true);
    }
  });

  document.getElementById('toggleResults')?.addEventListener('click', () => {
    document.getElementById('scan-results')?.classList.toggle('hidden');
  });

  document.getElementById('saveVtKey')?.addEventListener('click', () => saveKey('vt_api_key', 'vtKeyInput', 'keySaved'));
  document.getElementById('saveAbusechKey')?.addEventListener('click', () => saveKey('abusech_auth_key', 'abuseKeyInput', 'keySaved'));
  document.getElementById('saveOpentipKey')?.addEventListener('click', () => saveKey('opentip_api_key', 'opentipKeyInput', 'keySaved'));

  document.getElementById('updateDb')?.addEventListener('click', async () => {
    stonewallUpdateInflight = true;
    stonewallLogLines = [];
    renderLog();
    showScanMessage(t('updateDbBusy'), 'info');
    try {
      const message = await invokeCommand('update_db');
      showScanMessage(localizeValue(message), 'ok');
      stonewallUpdateInflight = false;
      await refreshStatus();
    } catch (error) {
      stonewallUpdateInflight = false;
      logger.error('update', `Database update failed: ${formatError(error)}`);
      showScanMessage(formatError(error), 'danger');
    }
  });

  document.getElementById('cancelScan')?.addEventListener('click', async () => {
    showScanMessage(t('scanCancelling'), 'warn');
    try {
      await invokeCommand('cancel_scan');
    } catch (error) {
      logger.error('scan', `Cancel failed: ${formatError(error)}`);
      showScanMessage(formatError(error), 'danger');
    }
  });

  document.getElementById('scanFast')?.addEventListener('click', () => {
    runScan({ fast: true });
  });
  document.getElementById('scanFull')?.addEventListener('click', () => {
    runScan({ full: true });
  });
  document.getElementById('scanMemory')?.addEventListener('click', () => {
    runScan({ memory: true });
  });
  document.getElementById('openReport')?.addEventListener('click', async () => {
    if (!stonewallHtmlPath) {
      return;
    }
    try {
      await invokeCommand('open_report', { path: stonewallHtmlPath });
    } catch (error) {
      showScanMessage(formatError(error), 'danger');
    }
  });
}

async function saveKey(field, inputId, messageKey) {
  const input = document.getElementById(inputId);
  const value = input?.value ?? '';
  try {
    await invokeCommand('save_key', { field, value });
    if (input) {
      input.value = '';
    }
    await refreshStatus();
    showSetupMessage(t(messageKey), false);
  } catch (error) {
    logger.error('setup', `Save key failed: ${formatError(error)}`);
    showSetupMessage(formatError(error), true);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  applyTranslations();
  showSetupMessage(t('setupIdle'), false);
  showScanMessage(t('scanIdle'), '');
  switchView('status');
  setupTabs();
  setupTranslationsHandlers();
  setupScanInfoHandlers();
  setupFindingsControls();
  renderBridge();
  listenScanLogs();
  setupHandlers();
  refreshStatus().catch((error) => {
    logger.error('status', `Unexpected failure: ${formatError(error)}`);
  });
});
