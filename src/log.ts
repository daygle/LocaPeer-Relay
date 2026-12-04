// Timestamped logging helpers so log lines can be correlated with incidents
// (and so a relay restart is visible in the log stream).
function now(): string {
  return new Date().toISOString();
}

interface Issue {
  timestamp: string;
  level: 'warning' | 'error';
  message: string;
}

const recentIssues: Issue[] = [];
const MAX_ISSUES = 100;
let infoEnabled = true;
let redactClientIps = false;

export function setLogPolicy(info: boolean, redact: boolean): void {
  infoEnabled = info;
  if (redact && !redactClientIps) recentIssues.length = 0;
  redactClientIps = redact;
}

export function clientAddressForLog(ip: string): string {
  return redactClientIps ? '[redacted]' : ip;
}

export function log(...args: unknown[]): void {
  if (infoEnabled) console.log(now(), ...args);
}

function recordIssue(level: Issue['level'], timestamp: string, summary: string): void {
  // Store only a bounded application summary in the panel, with no error
  // objects, stack traces, request payloads, or unbounded console history.
  recentIssues.push({ timestamp, level, message: summary.slice(0, 300) });
  if (recentIssues.length > MAX_ISSUES) recentIssues.shift();
}

export function getRecentIssues(): Issue[] {
  return recentIssues.slice().reverse();
}

export function warn(message: string): void {
  const timestamp = now();
  recordIssue('warning', timestamp, message);
  console.warn(timestamp, message);
}

export function error(summary: string, ...details: unknown[]): void {
  const timestamp = now();
  recordIssue('error', timestamp, summary);
  console.error(timestamp, summary, ...details);
}
