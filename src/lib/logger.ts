/**
 * Structured logger for AgentGuard Proxy.
 *
 * Emits one JSON object per line in production (machine-parseable, easy to
 * pipe into any log aggregator).  Falls back to human-readable output when
 * NODE_ENV !== 'production'.
 *
 * This deliberately avoids external logging libraries — a proxy that handles
 * secrets should minimise its dependency surface.
 */

type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVEL_RANK: Record<LogLevel, number> = {
  debug: 0,
  info:  1,
  warn:  2,
  error: 3,
};

const minLevel: LogLevel =
  (process.env.LOG_LEVEL as LogLevel | undefined) || 'info';

interface LogEntry {
  level: LogLevel;
  msg: string;
  ts: string;
  [key: string]: unknown;
}

function emit(level: LogLevel, msg: string, meta?: Record<string, unknown>): void {
  if (LEVEL_RANK[level] < LEVEL_RANK[minLevel]) return;

  const entry: LogEntry = {
    level,
    msg,
    ts: new Date().toISOString(),
    ...meta,
  };

  if (process.env.NODE_ENV === 'production') {
    // One JSON line — no colour, no formatting, machine-parseable.
    const stream = level === 'error' || level === 'warn' ? process.stderr : process.stdout;
    stream.write(JSON.stringify(entry) + '\n');
  } else {
    // Human-friendly output for local dev.
    const tag = `[${level.toUpperCase()}]`.padEnd(7);
    const metaStr = meta ? ' ' + JSON.stringify(meta) : '';
    const stream = level === 'error' || level === 'warn' ? console.error : console.log;
    stream(`${tag} ${msg}${metaStr}`);
  }
}

export const logger = {
  debug: (msg: string, meta?: Record<string, unknown>) => emit('debug', msg, meta),
  info:  (msg: string, meta?: Record<string, unknown>) => emit('info',  msg, meta),
  warn:  (msg: string, meta?: Record<string, unknown>) => emit('warn',  msg, meta),
  error: (msg: string, meta?: Record<string, unknown>) => emit('error', msg, meta),
};
