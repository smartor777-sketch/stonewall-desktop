import { logger } from './utils/logger.js';

const STONEWALL_DEMO_STATUS = Object.freeze({
  appVersion: '0.1.0',
  pythonInstalled: false,
  pythonVersion: '—',
  pythonPath: '—',
  scannerInstalled: false,
  scannerVersion: '—',
  dataDir: '—',
  keysStatus: '—',
  basesDate: '—',
});

const STONEWALL_ACTIONS = Object.freeze({
  scanFast: 'Быстрая проверка',
  scanFull: 'Полная проверка',
  updateDb: 'Обновить базы',
  quarantine: 'Карантин',
});

function hasTauriBridge() {
  return typeof window !== 'undefined' && Boolean(window.__TAURI__?.core?.invoke);
}

function formatError(error) {
  return error?.message ?? String(error);
}

async function invokeCommand(command, args = {}) {
  return window.__TAURI__.core.invoke(command, args);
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
  setText('app-version', status.appVersion ?? '—');
  setText('python-version', status.pythonInstalled ? status.pythonVersion : 'не найден');
  setText('python-path', status.pythonPath ?? '—');
  setText('scanner-status', status.scannerInstalled ? 'установлен' : 'не установлен');
  setText('scanner-version', status.scannerVersion ?? '—');
  setText('data-dir', status.dataDir ?? '—');
  setText('keys-status', status.keysStatus ?? '—');
  setText('bases-date', status.basesDate ?? '—');
}

function showSetupMessage(text, isError) {
  const element = document.getElementById('setup-message');
  if (element) {
    element.textContent = text;
    element.classList.toggle('is-error', Boolean(isError));
  }
}

async function refreshStatus() {
  const status = await loadStatus();
  renderStatus(status);
  return status;
}

function renderBridge() {
  const bridge = hasTauriBridge();
  setText('bridge-badge', bridge ? 'Tauri-мост активен' : 'демо-режим (без Tauri)');
  document.getElementById('bridge-badge')?.classList.toggle('is-demo', !bridge);

  for (const id of Object.keys(STONEWALL_ACTIONS)) {
    const button = document.getElementById(id);
    if (button) {
      button.disabled = true;
      button.title = 'Будет подключено на этапе 3+';
    }
  }

  document.querySelectorAll('[data-requires-tauri]').forEach((button) => {
    button.disabled = !bridge;
  });
  if (!bridge) {
    showSetupMessage('Настройка доступна в запущенном приложении', false);
  }
}

function setupHandlers() {
  document.getElementById('installScanner')?.addEventListener('click', async () => {
    showSetupMessage('Устанавливаем сканер…', false);
    try {
      const message = await invokeCommand('install_scanner');
      logger.info('setup', 'Scanner installed');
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
      showSetupMessage('Статус обновлён', false);
    } catch (error) {
      showSetupMessage(formatError(error), true);
    }
  });

  document.getElementById('openPython')?.addEventListener('click', async () => {
    try {
      await invokeCommand('open_python_download');
      showSetupMessage('Открыта страница загрузки Python', false);
    } catch (error) {
      logger.error('setup', `Failed to open Python page: ${formatError(error)}`);
      showSetupMessage(formatError(error), true);
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  renderBridge();
  setupHandlers();
  refreshStatus().catch((error) => {
    logger.error('status', `Unexpected failure: ${formatError(error)}`);
  });
});
