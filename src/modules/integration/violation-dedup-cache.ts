import { envConfig } from "../../config/env.config";
import { incidentDedupCacheTotal } from "../../common/observability";
import { getSharedRateLimitRedisClient } from "../../middlewares/rate-limit.middleware";

export const VIOLATION_DEDUP_KEY_PREFIX = "ppe:dedup:violation:";
export const VIOLATION_DEDUP_PENDING_VALUE = "PENDING";

export interface ViolationDedupRedisLike {
  set(
    key: string,
    value: string,
    expiryMode: "EX",
    ttlSeconds: number,
    condition?: "NX",
  ): Promise<string | null>;
  get(key: string): Promise<string | null>;
  del(key: string): Promise<number>;
}

export type ViolationDedupRedisProvider = () => ViolationDedupRedisLike | null;

export interface CachedDedupIncidentSummary {
  id: string;
  violationId: string;
  siteId: string;
  cameraId: string;
  violationType: string;
  severity: string;
  status: string;
  detectedAt: string;
  deduplicated: true;
  inFlight?: boolean;
}

export type DedupClaimResult =
  | { status: "claimed"; key: string }
  | { status: "hit_cached"; incident: CachedDedupIncidentSummary }
  | { status: "hit_inflight" }
  | { status: "bypass" };

export interface ViolationDedupCacheOptions {
  dedupTtlSeconds?: number;
  inflightTtlSeconds?: number;
}

/**
 * Redis `SET NX EX` fast-path deduplication cache for AI vision ingestion.
 *
 * - First request for a `violationId` atomically claims `ppe:dedup:violation:<id>` with `"PENDING"` and a short inflight TTL.
 * - Concurrent duplicates hitting the key immediately return `hit_inflight` without opening a PostgreSQL transaction.
 * - Once PostgreSQL commits, the winner overwrites the key with the serialized incident summary (`dedupTtlSeconds`).
 * - If PostgreSQL fails, the winner releases the key (`DEL`) so retries can proceed.
 * - If Redis is unavailable or errors, every method fails open so PostgreSQL `UNIQUE(violation_id)` remains the source of truth.
 */
export class ViolationDedupCache {
  private readonly dedupTtlSeconds: number;
  private readonly inflightTtlSeconds: number;

  constructor(
    private readonly redisProvider: ViolationDedupRedisProvider = () =>
      getSharedRateLimitRedisClient(),
    options?: ViolationDedupCacheOptions,
  ) {
    this.dedupTtlSeconds =
      options?.dedupTtlSeconds ?? envConfig.incident.dedupCacheTtlSeconds;
    this.inflightTtlSeconds =
      options?.inflightTtlSeconds ?? envConfig.incident.dedupInflightTtlSeconds;
  }

  buildKey(violationId: string): string {
    return `${VIOLATION_DEDUP_KEY_PREFIX}${violationId}`;
  }

  async tryClaimOrGet(violationId: string): Promise<DedupClaimResult> {
    const redis = this.redisProvider();
    if (!redis) {
      incidentDedupCacheTotal.inc({ outcome: "bypass" });
      return { status: "bypass" };
    }

    const key = this.buildKey(violationId);
    try {
      const claimed = await redis.set(
        key,
        VIOLATION_DEDUP_PENDING_VALUE,
        "EX",
        this.inflightTtlSeconds,
        "NX",
      );
      if (claimed === "OK") {
        incidentDedupCacheTotal.inc({ outcome: "miss_claimed" });
        return { status: "claimed", key };
      }

      const existing = await redis.get(key);
      if (existing === VIOLATION_DEDUP_PENDING_VALUE) {
        incidentDedupCacheTotal.inc({ outcome: "hit_inflight" });
        return { status: "hit_inflight" };
      }

      if (existing) {
        try {
          const parsed = JSON.parse(existing) as Partial<CachedDedupIncidentSummary>;
          if (
            parsed &&
            typeof parsed === "object" &&
            typeof parsed.id === "string" &&
            typeof parsed.violationId === "string"
          ) {
            incidentDedupCacheTotal.inc({ outcome: "hit_cached" });
            return {
              status: "hit_cached",
              incident: {
                ...(parsed as CachedDedupIncidentSummary),
                deduplicated: true,
              },
            };
          }
        } catch {
          // Malformed payload: fail-open to PostgreSQL unique constraint
        }
      }

      incidentDedupCacheTotal.inc({ outcome: "bypass" });
      return { status: "bypass" };
    } catch (err: any) {
      console.warn(
        "[AiVision] Redis dedup fast-path failed (fail-open):",
        err?.message || err,
      );
      incidentDedupCacheTotal.inc({ outcome: "error" });
      return { status: "bypass" };
    }
  }

  async markCompleted(
    violationId: string,
    summary: Omit<CachedDedupIncidentSummary, "deduplicated" | "inFlight">,
  ): Promise<void> {
    const redis = this.redisProvider();
    if (!redis) return;
    const key = this.buildKey(violationId);
    try {
      await redis.set(
        key,
        JSON.stringify({ ...summary, deduplicated: true }),
        "EX",
        this.dedupTtlSeconds,
      );
    } catch (err: any) {
      console.warn(
        "[AiVision] Redis dedup markCompleted failed (non-blocking):",
        err?.message || err,
      );
    }
  }

  async releaseClaim(violationId: string): Promise<void> {
    const redis = this.redisProvider();
    if (!redis) return;
    const key = this.buildKey(violationId);
    try {
      await redis.del(key);
    } catch (err: any) {
      console.warn(
        "[AiVision] Redis dedup releaseClaim failed (non-blocking):",
        err?.message || err,
      );
    }
  }
}

export const violationDedupCache = new ViolationDedupCache();
