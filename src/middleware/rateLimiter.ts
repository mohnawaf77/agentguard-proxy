// NOTE: This is an in-memory limiter and resets per instance.
// For multi-instance deployments, replace with Redis or Firestore-backed limiting.

const rateLimits = new Map<string, number[]>();

export function rateLimiter(hashedToken: string): boolean {
  const now = Date.now();
  const windowStart = now - 60000; // 60 seconds ago

  let timestamps = rateLimits.get(hashedToken) || [];
  
  // Filter timestamps to only those within the last 60 seconds
  timestamps = timestamps.filter(ts => ts > windowStart);

  if (timestamps.length >= 100) {
    rateLimits.set(hashedToken, timestamps);
    return false; // Rate limited
  }

  timestamps.push(now);
  rateLimits.set(hashedToken, timestamps);
  return true; // Allowed
}
