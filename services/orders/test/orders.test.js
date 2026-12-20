import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';

import { createTestPool, postOrder, startTestServer } from './helpers.js';

const pool = createTestPool();
let server;
let baseUrl;

before(async () => {
  ({ server, baseUrl } = await startTestServer(pool));
});

beforeEach(async () => {
  await pool.query('TRUNCATE orders RESTART IDENTITY');
});

after(async () => {
  server.close();
  await pool.end();
});

const validOrder = { productId: 1, quantity: 2, email: 'Alice@Example.com' };

describe('health endpoints', () => {
  it('reports liveness', async () => {
    const res = await fetch(`${baseUrl}/healthz`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: 'ok' });
  });

  it('reports readiness when the database is reachable', async () => {
    const res = await fetch(`${baseUrl}/readyz`);
    assert.equal(res.status, 200);
  });
});

describe('POST /api/orders', () => {
  it('creates an order and computes the total server-side', async () => {
    const res = await postOrder(baseUrl, { ...validOrder, totalCents: 1 });
    assert.equal(res.status, 201);
    const order = await res.json();
    assert.equal(order.totalCents, 4999 * 2, 'client-supplied totals are ignored');
    assert.equal(order.productName, 'Hardware Security Key');
    assert.equal(order.customer, 'a***@example.com', 'email is masked in responses');
    assert.match(order.paymentRef, /^pay_[0-9a-f-]{36}$/);
    assert.equal(res.headers.get('location'), `/api/orders/${order.id}`);
  });

  it('applies default options and allowlists delivery methods', async () => {
    const res = await postOrder(baseUrl, { ...validOrder, options: { delivery: { method: 'teleport' } } });
    const order = await res.json();
    assert.deepEqual(order.options, { giftWrap: false, delivery: { method: 'standard' } });
  });

  for (const [name, options] of [
    ['constructor.prototype', '{"constructor":{"prototype":{"isAdmin":true}}}'],
    ['__proto__', '{"__proto__":{"isAdmin":true}}'],
    ['nested __proto__', '{"delivery":{"__proto__":{"isAdmin":true}}}'],
  ]) {
    it(`rejects prototype pollution payloads (${name})`, async () => {
      const body = `{"productId":1,"quantity":1,"email":"a@example.com","options":${options}}`;
      const res = await fetch(`${baseUrl}/api/orders`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
      });
      assert.equal(res.status, 400);
      assert.equal({}.isAdmin, undefined, 'Object.prototype must stay clean');
    });
  }

  for (const quantity of [0, 11, '2', 1.5, null]) {
    it(`rejects quantity=${JSON.stringify(quantity)}`, async () => {
      const res = await postOrder(baseUrl, { ...validOrder, quantity });
      assert.equal(res.status, 400);
    });
  }

  for (const email of ['not-an-email', 'a@b', 'a b@example.com', `${'x'.repeat(250)}@example.com`]) {
    it(`rejects email ${email.slice(0, 20)}`, async () => {
      const res = await postOrder(baseUrl, { ...validOrder, email });
      assert.equal(res.status, 400);
    });
  }

  it('returns 404 for an unknown product', async () => {
    const res = await postOrder(baseUrl, { ...validOrder, productId: 999 });
    assert.equal(res.status, 404);
  });

  it('returns 409 when stock is insufficient', async () => {
    const res = await postOrder(baseUrl, { ...validOrder, productId: 2, quantity: 1 });
    assert.equal(res.status, 409);
  });

  it('rejects malformed JSON without leaking parser details', async () => {
    const res = await postOrder(baseUrl, '{"productId": ');
    assert.equal(res.status, 400);
    assert.deepEqual(await res.json(), { error: 'malformed JSON' });
  });

  it('rejects oversized bodies', async () => {
    const res = await postOrder(baseUrl, { ...validOrder, padding: 'x'.repeat(20_000) });
    assert.equal(res.status, 413);
  });
});

describe('GET /api/orders', () => {
  it('lists and fetches orders', async () => {
    const created = await (await postOrder(baseUrl, { ...validOrder, quantity: 1 })).json();
    const list = await (await fetch(`${baseUrl}/api/orders`)).json();
    assert.equal(list.length, 1);
    const one = await fetch(`${baseUrl}/api/orders/${created.id}`);
    assert.equal(one.status, 200);
    assert.equal((await one.json()).id, created.id);
  });

  it('validates the id parameter', async () => {
    assert.equal((await fetch(`${baseUrl}/api/orders/abc`)).status, 400);
    assert.equal((await fetch(`${baseUrl}/api/orders/1%20OR%201=1`)).status, 400);
    assert.equal((await fetch(`${baseUrl}/api/orders/424242`)).status, 404);
  });
});

describe('observability', () => {
  it('exposes Prometheus metrics', async () => {
    await postOrder(baseUrl, { ...validOrder, quantity: 1 });
    const body = await (await fetch(`${baseUrl}/metrics`)).text();
    assert.match(body, /secureshop_orders_created_total \d+/);
    assert.match(body, /http_requests_total\{handler="\/api\/orders",method="POST",status="2xx"\}/);
  });
});

describe('hardening', () => {
  it('sends security headers and hides the framework', async () => {
    const res = await fetch(`${baseUrl}/healthz`);
    assert.equal(res.headers.get('x-powered-by'), null);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'self'/);
  });

  it('rate-limits the public API per client', async () => {
    const limited = await startTestServer(pool, { rateLimitPerMinute: 3 });
    try {
      const statuses = [];
      for (let i = 0; i < 4; i += 1) {
        statuses.push((await fetch(`${limited.baseUrl}/api/orders`)).status);
      }
      assert.deepEqual(statuses, [200, 200, 200, 429]);
    } finally {
      limited.server.close();
    }
  });
});
