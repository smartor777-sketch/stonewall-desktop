// Минимальный логгер с контекстом модуля (см. CONVENTIONS.md).
const LOG_LEVEL = 'info';

const LEVEL_WEIGHT = Object.freeze({
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
});

function emit(level, module, message) {
  if (LEVEL_WEIGHT[level] < LEVEL_WEIGHT[LOG_LEVEL]) {
    return;
  }
  const line = `[${level.toUpperCase()}] [${module}] ${message}`;
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.info(line);
  }
}

export const logger = Object.freeze({
  debug: (module, message) => emit('debug', module, message),
  info: (module, message) => emit('info', module, message),
  warn: (module, message) => emit('warn', module, message),
  error: (module, message) => emit('error', module, message),
});
