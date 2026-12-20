import fs from 'node:fs';

/**
 * Read a secret from NAME_FILE (a Vault Agent template or a mounted
 * Kubernetes Secret) or, for local development only, from NAME.
 */
export function readSecret(name, env = process.env) {
  const file = env[`${name}_FILE`];
  if (file) {
    return fs.readFileSync(file, 'utf8').trim();
  }
  return env[name];
}

export function loadConfig(env = process.env) {
  const dbPassword = readSecret('DB_PASSWORD', env);
  if (!dbPassword) {
    throw new Error('DB_PASSWORD or DB_PASSWORD_FILE must be set');
  }
  // No fallback: a missing secret must stop the service, never fall back to a
  // default baked into the code (docs/findings.md F-02).
  const paymentApiKey = readSecret('PAYMENT_API_KEY', env);
  if (!paymentApiKey) {
    throw new Error('PAYMENT_API_KEY or PAYMENT_API_KEY_FILE must be set');
  }

  return {
    port: Number(env.PORT ?? 3000),
    logLevel: env.LOG_LEVEL ?? 'info',
    productsUrl: env.PRODUCTS_URL ?? 'http://products:8000',
    db: {
      host: env.DB_HOST ?? 'localhost',
      port: Number(env.DB_PORT ?? 5432),
      database: env.DB_NAME ?? 'secureshop',
      user: env.DB_USER ?? 'secureshop',
      password: dbPassword,
      max: Number(env.DB_POOL_MAX ?? 10),
    },
    paymentApiKey,
  };
}
