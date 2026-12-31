import {
  DEFAULT_SEED_RULE_CATALOG,
  RULE_CATALOG_REDIS_CHANNELS,
  SafetyRuleCatalogItem,
} from "../../common/constants/rule-catalog.constant";
import { GATEWAY_HEADERS } from "../../common/constants/gateway.constant";
import { buildTraceHeaders } from "../../common/helpers/trace-context.helper";
import { envConfig } from "../../config/env.config";

const CACHE_TTL_MS = 5 * 60_000;

export class RuleCatalogClient {
  private cache: { items: SafetyRuleCatalogItem[]; expiresAt: number } | null = null;
  private subscriber: any = null;

  public clearCache(): void {
    this.cache = null;
  }

  public initSubscriber(subscriber: any): void {
    this.subscriber = subscriber;
    if (!subscriber || typeof subscriber.subscribe !== "function") return;
    try {
      const p = subscriber.subscribe(RULE_CATALOG_REDIS_CHANNELS.CATALOG_UPDATED);
      if (p && typeof p.catch === "function") p.catch(() => {});
      if (typeof subscriber.on === "function") {
        subscriber.on("message", (channel: string) => {
          if (channel === RULE_CATALOG_REDIS_CHANNELS.CATALOG_UPDATED) {
            this.clearCache();
          }
        });
      }
    } catch {
      // Optional Redis Pub/Sub
    }
  }

  public async closeSubscriber(): Promise<void> {
    if (!this.subscriber) return;
    try {
      if (typeof this.subscriber.quit === "function") {
        await this.subscriber.quit();
      }
    } catch {
      // Ignore close error
    }
    this.subscriber = null;
  }

  async getCatalogMap(forceRefresh = false): Promise<Map<string, SafetyRuleCatalogItem>> {
    const items = await this.getCatalog(forceRefresh);
    return new Map(items.map((item) => [item.code.toUpperCase(), item]));
  }

  async getCatalog(forceRefresh = false): Promise<SafetyRuleCatalogItem[]> {
    if (!forceRefresh && this.cache && Date.now() < this.cache.expiresAt) {
      return this.cache.items;
    }

    const token = envConfig.internalService?.token?.trim();
    const baseUrl = (envConfig.site?.serviceUrl || "").replace(/\/+$/, "");

    if (baseUrl && token) {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 3000);
      try {
        const res = await fetch(
          `${baseUrl}/api/v1/safety-rules/internal/catalog?includeArchived=true`,
          {
            method: "GET",
            headers: buildTraceHeaders({
              [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: token,
            }),
            signal: controller.signal,
          },
        );
        if (res.ok) {
          const json = (await res.json()) as any;
          const rows = Array.isArray(json)
            ? json
            : Array.isArray(json?.data)
              ? json.data
              : null;
          const validRows = rows?.filter(
            (item: any) =>
              item &&
              typeof item.code === "string" &&
              typeof item.displayNameVi === "string",
          );
          if (validRows && validRows.length > 0) {
            this.cache = {
              items: validRows as SafetyRuleCatalogItem[],
              expiresAt: Date.now() + CACHE_TTL_MS,
            };
            return this.cache.items;
          }
        }
      } catch {
        // Fallback below
      } finally {
        clearTimeout(timeout);
      }
    }

    if (this.cache?.items?.length) {
      return this.cache.items;
    }

    const fallback = DEFAULT_SEED_RULE_CATALOG.map((item) => ({ ...item }));
    this.cache = {
      items: fallback,
      expiresAt: Date.now() + 30_000,
    };
    return fallback;
  }
}

export const ruleCatalogClient = new RuleCatalogClient();
