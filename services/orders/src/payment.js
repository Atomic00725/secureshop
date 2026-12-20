import { randomUUID } from 'node:crypto';

/**
 * Stand-in for a payment provider SDK. It only checks that a credential is
 * configured; nothing leaves the cluster. The key itself is never logged.
 */
export function createPaymentGateway(apiKey) {
  return {
    async authorize({ amountCents }) {
      if (!apiKey) {
        throw new Error('payment provider is not configured');
      }
      if (!Number.isInteger(amountCents) || amountCents <= 0) {
        throw new Error('invalid amount');
      }
      return { status: 'authorized', reference: `pay_${randomUUID()}` };
    },
  };
}
