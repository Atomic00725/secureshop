import client from 'prom-client';

// Metric names/labels mirror the Python service (prometheus-fastapi-instrumentator)
// so one Grafana dashboard covers both APIs.
export function createMetrics() {
  const registry = new client.Registry();
  client.collectDefaultMetrics({ register: registry });

  const requests = new client.Counter({
    name: 'http_requests_total',
    help: 'Total HTTP requests',
    labelNames: ['handler', 'method', 'status'],
    registers: [registry],
  });
  const duration = new client.Histogram({
    name: 'http_request_duration_seconds',
    help: 'HTTP request latency',
    labelNames: ['handler', 'method'],
    buckets: [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
    registers: [registry],
  });
  const ordersCreated = new client.Counter({
    name: 'secureshop_orders_created_total',
    help: 'Orders successfully created',
    registers: [registry],
  });
  const ordersRejected = new client.Counter({
    name: 'secureshop_orders_rejected_total',
    help: 'Orders rejected, by reason',
    labelNames: ['reason'],
    registers: [registry],
  });

  return { registry, requests, duration, ordersCreated, ordersRejected };
}
