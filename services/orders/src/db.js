const SCHEMA = `
CREATE TABLE IF NOT EXISTS orders (
  id                SERIAL PRIMARY KEY,
  product_id        INTEGER NOT NULL,
  product_name      TEXT NOT NULL,
  quantity          INTEGER NOT NULL CHECK (quantity > 0),
  unit_price_cents  INTEGER NOT NULL CHECK (unit_price_cents >= 0),
  total_cents       INTEGER NOT NULL CHECK (total_cents >= 0),
  customer_email    TEXT NOT NULL,
  options           JSONB NOT NULL DEFAULT '{}'::jsonb,
  payment_ref       TEXT NOT NULL,
  status            TEXT NOT NULL DEFAULT 'confirmed',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
)`;

const MIGRATION_LOCK_ID = 7315002;

const COLUMNS = `id, product_id, product_name, quantity, unit_price_cents, total_cents,
  customer_email, options, payment_ref, status, created_at`;

// All queries use positional parameters ($1, $2, ...); no string-built SQL.
export function createOrderStore(pool) {
  return {
    async migrate() {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock($1)', [MIGRATION_LOCK_ID]);
        await client.query(SCHEMA);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async ping() {
      await pool.query('SELECT 1');
    },

    async insert(order) {
      const { rows } = await pool.query(
        `INSERT INTO orders (product_id, product_name, quantity, unit_price_cents, total_cents,
                             customer_email, options, payment_ref)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING ${COLUMNS}`,
        [
          order.productId,
          order.productName,
          order.quantity,
          order.unitPriceCents,
          order.totalCents,
          order.customerEmail,
          JSON.stringify(order.options),
          order.paymentRef,
        ],
      );
      return rows[0];
    },

    async get(id) {
      const { rows } = await pool.query(`SELECT ${COLUMNS} FROM orders WHERE id = $1`, [id]);
      return rows[0] ?? null;
    },

    async list(limit) {
      const { rows } = await pool.query(
        `SELECT ${COLUMNS} FROM orders ORDER BY id DESC LIMIT $1`,
        [limit],
      );
      return rows;
    },
  };
}
