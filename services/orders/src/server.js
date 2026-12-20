import pg from 'pg';
import { pino } from 'pino';

import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createOrderStore } from './db.js';
import { createPaymentGateway } from './payment.js';
import { createProductsClient } from './productsClient.js';

const config = loadConfig();
const logger = pino({
  level: config.logLevel,
  base: { service: 'orders' },
  timestamp: pino.stdTimeFunctions.isoTime,
  formatters: { level: (label) => ({ level: label }) },
});

const pool = new pg.Pool({
  ...config.db,
  application_name: 'orders',
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000,
});
pool.on('error', (err) => logger.error({ err }, 'idle database client error'));

const store = createOrderStore(pool);
await store.migrate();

const app = createApp({
  store,
  products: createProductsClient(config.productsUrl),
  payments: createPaymentGateway(config.paymentApiKey),
  logger,
});

const server = app.listen(config.port, () => {
  logger.info({ port: config.port }, 'orders service started');
});

function shutdown(signal) {
  logger.info({ signal }, 'shutting down');
  server.close(() => {
    pool.end().finally(() => process.exit(0));
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
