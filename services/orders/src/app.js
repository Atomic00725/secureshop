import { randomUUID } from 'node:crypto';

import express from 'express';
import { rateLimit } from 'express-rate-limit';
import helmet from 'helmet';
import _ from 'lodash';
import { pinoHttp } from 'pino-http';

import { createMetrics } from './metrics.js';
import { ProductsError } from './productsClient.js';

const MAX_QUANTITY = 10;
const DELIVERY_METHODS = new Set(['standard', 'express']);
const DEFAULT_OPTIONS = Object.freeze({ giftWrap: false, delivery: { method: 'standard' } });
const QUIET_PATHS = new Set(['/healthz', '/readyz', '/metrics']);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function isValidEmail(value) {
  if (typeof value !== 'string' || value.length > 254 || /\s/.test(value)) return false;
  const at = value.indexOf('@');
  if (at < 1 || at !== value.lastIndexOf('@')) return false;
  const domain = value.slice(at + 1);
  return domain.includes('.') && !domain.startsWith('.') && !domain.endsWith('.');
}

function maskEmail(email) {
  const [local, domain] = email.split('@');
  return `${local[0]}***@${domain}`;
}

// Keys that let a deep merge walk into Object.prototype. Rejected before any
// merge as defence in depth on top of a patched lodash (docs/findings.md F-03).
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_OPTIONS_DEPTH = 4;

function assertSafeKeys(value, depth = 0) {
  if (value === null || typeof value !== 'object') {
    return;
  }
  if (depth >= MAX_OPTIONS_DEPTH) {
    throw new HttpError(400, 'options are nested too deeply');
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new HttpError(400, 'options contain a forbidden key');
    }
    assertSafeKeys(value[key], depth + 1);
  }
}

function parseOrderOptions(rawOptions) {
  if (rawOptions !== undefined && (typeof rawOptions !== 'object' || rawOptions === null)) {
    throw new HttpError(400, 'options must be an object');
  }
  assertSafeKeys(rawOptions);
  // Merge client options over defaults (lodash >= 4.17.12 fixes CVE-2019-10744).
  const merged = _.defaultsDeep({}, rawOptions ?? {}, DEFAULT_OPTIONS);
  const method = merged.delivery?.method;
  return {
    giftWrap: merged.giftWrap === true,
    delivery: { method: DELIVERY_METHODS.has(method) ? method : 'standard' },
  };
}

function validateOrder(body) {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new HttpError(400, 'request body must be a JSON object');
  }
  const { productId, quantity, email } = body;
  if (!Number.isInteger(productId) || productId <= 0) {
    throw new HttpError(400, 'productId must be a positive integer');
  }
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > MAX_QUANTITY) {
    throw new HttpError(400, `quantity must be an integer between 1 and ${MAX_QUANTITY}`);
  }
  if (!isValidEmail(email)) {
    throw new HttpError(400, 'email is invalid');
  }
  return { productId, quantity, email: email.toLowerCase(), options: parseOrderOptions(body.options) };
}

function toPublicOrder(row) {
  return {
    id: row.id,
    productId: row.product_id,
    productName: row.product_name,
    quantity: row.quantity,
    unitPriceCents: row.unit_price_cents,
    totalCents: row.total_cents,
    customer: maskEmail(row.customer_email),
    options: row.options,
    status: row.status,
    paymentRef: row.payment_ref,
    createdAt: row.created_at,
  };
}

function parseId(raw) {
  if (!/^\d{1,9}$/.test(raw)) throw new HttpError(400, 'id must be a positive integer');
  const id = Number(raw);
  if (id <= 0) throw new HttpError(400, 'id must be a positive integer');
  return id;
}

export function createApp({ store, products, payments, logger, rateLimitPerMinute = 120 }) {
  const app = express();
  const metrics = createMetrics();

  // Don't advertise the framework; nginx in front is the only proxy hop.
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(helmet());

  app.use(
    pinoHttp({
      logger,
      genReqId: (req) => req.headers['x-request-id'] || randomUUID(),
      autoLogging: { ignore: (req) => QUIET_PATHS.has(req.url) },
      redact: ['req.headers.authorization', 'req.headers.cookie'],
    }),
  );

  app.use((req, res, next) => {
    const stop = metrics.duration.startTimer();
    res.on('finish', () => {
      const handler = req.route ? `${req.baseUrl}${req.route.path}` : 'unmatched';
      if (QUIET_PATHS.has(handler)) return;
      stop({ handler, method: req.method });
      metrics.requests.inc({ handler, method: req.method, status: `${String(res.statusCode)[0]}xx` });
    });
    next();
  });

  app.use(express.json({ limit: '10kb' }));

  // Per-client budget for the public API (CodeQL js/missing-rate-limiting).
  // nginx rate-limits at the edge too; this also covers in-cluster callers.
  app.use(
    '/api/orders',
    rateLimit({
      windowMs: 60_000,
      limit: rateLimitPerMinute,
      standardHeaders: 'draft-8',
      legacyHeaders: false,
      message: { error: 'too many requests' },
    }),
  );

  app.get('/healthz', (req, res) => res.json({ status: 'ok' }));

  app.get('/readyz', async (req, res) => {
    try {
      await store.ping();
      res.json({ status: 'ready' });
    } catch {
      req.log.warn('readiness check failed: database unreachable');
      res.status(503).json({ status: 'unavailable' });
    }
  });

  app.get('/metrics', async (req, res) => {
    res.set('content-type', metrics.registry.contentType);
    res.send(await metrics.registry.metrics());
  });

  app.get('/api/orders', async (req, res) => {
    const rows = await store.list(50);
    res.json(rows.map(toPublicOrder));
  });

  app.get('/api/orders/:id', async (req, res) => {
    const row = await store.get(parseId(req.params.id));
    if (!row) throw new HttpError(404, 'order not found');
    res.json(toPublicOrder(row));
  });

  app.post('/api/orders', async (req, res) => {
    let order;
    try {
      order = validateOrder(req.body);
    } catch (err) {
      metrics.ordersRejected.inc({ reason: 'validation' });
      throw err;
    }

    let product;
    try {
      product = await products.reserve(order.productId, order.quantity, req.id);
    } catch (err) {
      if (err instanceof ProductsError) {
        metrics.ordersRejected.inc({ reason: err.status === 409 ? 'stock' : 'product' });
        throw new HttpError(err.status, err.message);
      }
      throw err;
    }

    const totalCents = product.price_cents * order.quantity;
    const payment = await payments.authorize({ amountCents: totalCents });
    const row = await store.insert({
      productId: product.id,
      productName: product.name,
      quantity: order.quantity,
      unitPriceCents: product.price_cents,
      totalCents,
      customerEmail: order.email,
      options: order.options,
      paymentRef: payment.reference,
    });
    metrics.ordersCreated.inc();
    req.log.info({ orderId: row.id, totalCents }, 'order created');
    res.status(201).location(`/api/orders/${row.id}`).json(toPublicOrder(row));
  });

  app.use((req, res) => res.status(404).json({ error: 'not found' }));

  // Central error handler: never leak stack traces or internals to clients.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err instanceof HttpError) {
      return res.status(err.status).json({ error: err.message });
    }
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'malformed JSON' });
    }
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'payload too large' });
    }
    req.log.error({ err }, 'unhandled error');
    return res.status(500).json({ error: 'internal error' });
  });

  return app;
}
