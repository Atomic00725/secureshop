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
    // DELIBERATE FLAW (hardcoded secret) for the pipeline demo -- see docs/findings.md.
    // A "temporary" fallback key that ends up in git history forever.
    paymentApiKey: readSecret('PAYMENT_API_KEY', env) ?? 'ssp_live_7d3f9a1c5e8b2d4f6a0c9e1b3d5f7a92',
  };
}
