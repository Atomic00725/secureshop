export class ProductsError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** Client for the products service's internal reservation endpoint. */
export function createProductsClient(baseUrl, { timeoutMs = 3000 } = {}) {
  return {
    async reserve(productId, quantity, requestId) {
      let response;
      try {
        response = await fetch(`${baseUrl}/internal/products/${productId}/reserve`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-request-id': requestId ?? '' },
          body: JSON.stringify({ quantity }),
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch {
        throw new ProductsError(503, 'products service unavailable');
      }
      if (response.status === 404) throw new ProductsError(404, 'product not found');
      if (response.status === 409) throw new ProductsError(409, 'insufficient stock');
      if (!response.ok) throw new ProductsError(502, 'products service error');
      const body = await response.json();
      return body.product;
    },
  };
}
