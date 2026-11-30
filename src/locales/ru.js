export const messages = {
  subtitle: 'Лёгкий сканер-антивирус: проверка по запросу, без фоновой работы',

  tabStatus: 'Статус',
  tabScanner: 'Сканер',
  tabAbout: 'О проекте',

  statusTitle: 'Статус',
  appVersion: 'Версия приложения',
  python: 'Python',
  pythonPath: 'Путь Python',
  scanner: 'Сканер',
  scannerVersion: 'Версия сканера',
  dataDir: 'Папка данных',
  keys: 'API-ключи',
  bases: 'Обновление баз',
  bridge: 'Tauri-мост',
  bridgeActive: 'активен',
  bridgeDemo: 'демо-режим',

  setupTitle: 'Мастер установки компонентов',
  installScanner: 'Установить сканер',
  refreshStatus: 'Обновить статус',
  openPython: 'Скачать Python',
  setupIdle: '—',
  setupBusy: 'Устанавливаем зависимости сканера…',
  setupRefresh: 'Статус обновлён',
  setupPythonPage: 'Открыта страница загрузки Python',
  setupOnlyInApp: 'Настройка доступна в запущенном приложении',

  scanTitle: 'Проверка',
  scanFast: 'Быстрая проверка',
  scanFull: 'Полная проверка',
  openReport: 'Открыть HTML-отчёт',
  scanIdle: 'Проверка ещё не запускалась',
  scanRunning: 'Идёт проверка…',
  scanOk: 'Проверка завершена: ничего серьёзного не найдено',
  scanWarn: 'Проверка завершена: есть подозрительные находки',
  scanDanger: 'Проверка завершена: найдено опасное',
  scanOnlyInApp: 'Проверка доступна в запущенном приложении',
  noFindings: 'Находок нет.',
  scanLog: 'Журнал проверки',
  signature: 'подпись',

  actionsTitle: 'Действия',
  futureActions: 'Эти кнопки подключаются на следующих этапах.',
  updateDb: 'Обновить базы',
  quarantine: 'Карантин',

  aboutTitle: 'О проекте',
  aboutText:
    'StoneWall Desktop — лёгкий сканер-антивирус. Проверяет компьютер, когда вы его запустили, показывает находки с объяснениями и ничего не удаляет без вашего подтверждения. Не работает в фоне и не отправляет ваши файлы в сеть.',

  installed: 'установлен (локально)',
  notInstalled: 'не установлен',
  notFound: 'не найден',
  danger: 'Опасно',
  warn: 'Подозрительно',
  info: 'Стоит проверить',
  filesScanned: 'Файлов проверено',
  procMem: 'Процессов в памяти',
  vtChecks: 'Запросов к VT',
  themeToLight: '☀ Светлая',
  themeToDark: '☾ Тёмная',
};

// Перевод динамических строк, которые приходят из Rust-команды на русском.
export const statusValues = {};
