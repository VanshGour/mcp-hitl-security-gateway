import { Redis } from 'ioredis';
import { config } from '../config.js';

export class RateLimiter {
  public readonly limit: number;
  private redisClient: Redis | null = null;
  private buckets = new Map<string, { window: number; count: number }>();

  constructor(redisUrl = config.redisUrl, limitPerMinute = 240) {
    this.limit = limitPerMinute;
    if (redisUrl) {
      try {
        this.redisClient = new Redis(redisUrl, {
          lazyConnect: true,
          maxRetriesPerRequest: 1,
          connectTimeout: 1000,
        });
        this.redisClient.on('error', () => {
          // Graceful fallback to in-memory sliding bucket if Redis is unreachable
        });
      } catch {
        this.redisClient = null;
      }
    }
  }

  get backendName(): 'redis' | 'in_memory' {
    return this.redisClient && this.redisClient.status === 'ready' ? 'redis' : 'in_memory';
  }

  async allow(clientKey: string): Promise<{ allowed: boolean; remaining: number }> {
    const window = Math.floor(Date.now() / 60_000);
    if (this.redisClient && this.redisClient.status === 'ready') {
      try {
        const key = `hitl:rl:${clientKey}:${window}`;
        const count = await this.redisClient.incr(key);
        if (count === 1) {
          await this.redisClient.expire(key, 65);
        }
        return { allowed: count <= this.limit, remaining: Math.max(0, this.limit - count) };
      } catch {
        // Fall through to in-memory limiter
      }
    }

    const curr = this.buckets.get(clientKey);
    const nextCount = curr && curr.window === window ? curr.count + 1 : 1;
    this.buckets.set(clientKey, { window, count: nextCount });
    return { allowed: nextCount <= this.limit, remaining: Math.max(0, this.limit - nextCount) };
  }

  async close(): Promise<void> {
    if (this.redisClient) {
      await this.redisClient.quit().catch(() => undefined);
    }
  }
}

export const rateLimiter = new RateLimiter();
