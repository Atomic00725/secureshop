'use strict';

// All API data is rendered with textContent / DOM APIs, never innerHTML,
// so product names or order data cannot inject markup (no DOM XSS sinks).

const money = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { accept: 'application/json', ...(options.headers || {}) },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = typeof body.error === 'string' ? body.error : body.detail;
    throw new Error(typeof message === 'string' ? message : `request failed (${response.status})`);
  }
  return body;
}

function renderProducts(products) {
  const list = document.getElementById('product-list');
  const select = document.getElementById('order-product');
  list.replaceChildren();
  for (const product of products) {
    const card = el('li', { class: 'product-card' });
    card.append(
      el('h3', {}, product.name),
      el('p', { class: 'description' }, product.description),
      el('p', { class: 'price' }, money.format(product.price_cents / 100)),
      el('p', { class: 'stock' }, product.stock > 0 ? `${product.stock} in stock` : 'Out of stock'),
    );
    list.append(card);
  }
  if (select.options.length === 0) {
    for (const product of products) {
      select.append(el('option', { value: String(product.id) }, product.name));
    }
  }
  document.getElementById('catalogue-status').textContent =
    products.length === 0 ? 'No products found.' : '';
}

async function loadProducts(query) {
  const status = document.getElementById('catalogue-status');
  try {
    const path = query
      ? `/api/products/search?q=${encodeURIComponent(query)}`
      : '/api/products';
    renderProducts(await api(path));
  } catch (err) {
    status.textContent = `Could not load products: ${err.message}`;
  }
}

async function loadOrders() {
  const list = document.getElementById('order-list');
  try {
    const orders = await api('/api/orders');
    list.replaceChildren(
      ...orders.slice(0, 10).map((order) =>
        el(
          'li',
          {},
          `#${order.id} - ${order.quantity} x ${order.productName} - ${money.format(order.totalCents / 100)} (${order.customer})`,
        ),
      ),
    );
  } catch {
    list.replaceChildren(el('li', {}, 'Orders are unavailable right now.'));
  }
}

async function submitOrder(event) {
  event.preventDefault();
  const status = document.getElementById('order-status');
  status.textContent = 'Placing order...';
  const payload = {
    productId: Number(document.getElementById('order-product').value),
    quantity: Number(document.getElementById('order-quantity').value),
    email: document.getElementById('order-email').value,
    options: { giftWrap: document.getElementById('order-giftwrap').checked },
  };
  try {
    const order = await api('/api/orders', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    status.textContent = `Order #${order.id} confirmed: ${money.format(order.totalCents / 100)}.`;
    await Promise.all([loadProducts(), loadOrders()]);
  } catch (err) {
    status.textContent = `Order failed: ${err.message}`;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('search-form').addEventListener('submit', (event) => {
    event.preventDefault();
    loadProducts(document.getElementById('search-input').value.trim());
  });
  document.getElementById('search-reset').addEventListener('click', () => {
    document.getElementById('search-input').value = '';
    loadProducts();
  });
  document.getElementById('order-form').addEventListener('submit', submitOrder);
  loadProducts();
  loadOrders();
});
