import { once } from 'node:events';

import pg from 'pg';
import { pino } from 'pino';

import { createApp } from '../src/app.js';
import { createOrderStore } from '../src/db.js';
import { createPaymentGateway } from '../src/payment.js';
import { ProductsError } from '../src/productsClient.js';

// Tests run against a real PostgreSQL (a service container in CI); settings
// use the same DB_* variables as the service.
export function createTestPool() {
  return new pg.Pool({
    host: process.env.DB_HOST ?? 'localhost',
    port: Number(process.env.DB_PORT ?? 5432),
    database: process.env.DB_NAME ?? 'secureshop_test',
    user: process.env.DB_USER ?? 'secureshop',
    password: process.env.DB_PASSWORD ?? 'test-only-password',
  });
}

/** In-memory stand-in for the products service. */
export function createFakeProducts() {
  const catalogue = new Map([
    [1, { id: 1, sku: 'SS-001', name: 'Hardware Security Key', price_cents: 4999, stock: 5 }],
    [2, { id: 2, sku: 'SS-002', name: 'Privacy Screen Filter', price_cents: 2999, stock: 0 }],
  ]);
  return {
    async reserve(productId, quantity) {
      const product = catalogue.get(productId);
      if (!product) throw new ProductsError(404, 'product not found');
      if (product.stock < quantity) throw new ProductsError(409, 'insufficient stock');
      product.stock -= quantity;
      return { ...product };
    },
  };
}

export async function startTestServer(pool, { rateLimitPerMinute = 1000 } = {}) {
  const store = createOrderStore(pool);
  await store.migrate();
  const app = createApp({
    store,
    products: createFakeProducts(),
    payments: createPaymentGateway('test-payment-key'),
    logger: pino({ level: 'silent' }),
    rateLimitPerMinute,
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { server, baseUrl: `http://127.0.0.1:${server.address().port}` };
}

export function postOrder(baseUrl, body) {
  return fetch(`${baseUrl}/api/orders`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}
