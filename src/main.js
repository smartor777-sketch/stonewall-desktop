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

const STONEWALL_SCAN_BUTTONS = Object.freeze(['scanFast', 'scanFull']);
const STONEWALL_VIEWS = Object.freeze(['status', 'scanner', 'about']);
const STONEWALL_LOG_LIMIT = 300;
const STONEWALL_VT_PREFIX = 'https://www.virustotal.com/';

let stonewallLocale = localStorage.getItem('stonewall-locale') === 'en' ? 'en' : 'ru';
let stonewallTheme = localStorage.getItem('stonewall-theme') === 'light' ? 'light' : 'dark';
let stonewallLogLines = [];
let stonewallHtmlPath = '';
let stonewallBusy = false;
let stonewallLastStatus = null;
let stonewallLastResult = null;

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
  setText('bases-date', localizeValue(status.basesDate ?? '—'));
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

function renderFindings(findings) {
  const container = document.getElementById('scan-findings');
  if (!container) {
    return;
  }
  if (!findings.length) {
    container.innerHTML = `<p class="hint">${escapeHtml(t('noFindings'))}</p>`;
    document.getElementById('toggleResults')?.classList.add('hidden');
    return;
  }
  container.innerHTML = findings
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
      return `
        <article class="card ${escapeHtml(finding.level)}">
          <div class="card-head">
            <strong>${escapeHtml(finding.path)}</strong>
            <span class="score">${escapeHtml(finding.score)}</span>
          </div>
          <ul class="reasons">${reasons}</ul>
          <p class="hint">${escapeHtml(t('source'))}: ${escapeHtml((finding.sources ?? []).join(', '))}</p>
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
}

function sanitizeNote(text) {
  return String(text ?? '')
    .replace(/выполните «glassbox update»/gi, t('updateDb'))
    .replace(/glassbox update/gi, t('updateDb'))
    .replace(/glassbox config/gi, 'настройки StoneWall Desktop')
    .replace(/\(см\. README\)/gi, '')
    .replace(/см\. README/gi, 'настройки StoneWall Desktop')
    .replace(/Glassbox/gi, 'StoneWall Desktop');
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
  renderStatus(status);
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

  stonewallLogLines = [];
  renderLog();
  document.getElementById('scan-summary')?.classList.add('hidden');
  document.getElementById('scan-results')?.classList.add('hidden');
  document.getElementById('toggleResults')?.classList.add('hidden');
  const findings = document.getElementById('scan-findings');
  if (findings) {
    findings.innerHTML = '';
  }
  setScanBusy(true);
  showScanMessage(t('scanRunning'), 'info');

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
    showScanMessage(t('updateDbBusy'), 'info');
    try {
      const message = await invokeCommand('update_db');
      showScanMessage(localizeValue(message), 'ok');
      await refreshStatus();
    } catch (error) {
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
  renderBridge();
  listenScanLogs();
  setupHandlers();
  refreshStatus().catch((error) => {
    logger.error('status', `Unexpected failure: ${formatError(error)}`);
  });
});
