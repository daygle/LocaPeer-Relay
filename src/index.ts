import { createRelay, terminateAllConnections } from './relay';
import { startAdminServer } from './admin';
import { log, error } from './log';

// Number() rather than parseInt(): "7777abc" must be refused, not read as 7777.
const PORT_RAW = process.env.PORT ?? '7777';
const PORT = Number(PORT_RAW.trim() || NaN);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  error(`Invalid PORT "${PORT_RAW}" (expected an integer between 1 and 65535)`);
  process.exit(1);
}

// How long a graceful shutdown may take before the process exits anyway.
const SHUTDOWN_TIMEOUT_MS = 5000;

const server = createRelay(PORT);
const adminServer = startAdminServer();

let shuttingDown = false;

function shutdown(signal: string): void {
  // A second signal while draining means "now".
  if (shuttingDown) {
    log(`${signal} received again, exiting immediately`);
    process.exit(1);
  }
  shuttingDown = true;
  log(`${signal} received, shutting down...`);
  terminateAllConnections();
  // server.close() waits for every open socket to finish. Idle keep-alive and
  // live-stats (SSE) connections would hold it open indefinitely, so close them
  // and bound the wait in case a socket refuses to go.
  adminServer.close();
  adminServer.closeAllConnections();
  server.closeIdleConnections();
  setTimeout(() => {
    error(`[!] shutdown did not finish within ${SHUTDOWN_TIMEOUT_MS} ms; exiting`);
    process.exit(1);
  }, SHUTDOWN_TIMEOUT_MS).unref();
  server.close(() => process.exit(0));
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
