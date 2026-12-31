import { Kafka, Producer, logLevel } from "kafkajs";
import { envConfig } from "../../config/env.config";
import { incidentPrisma } from "../../database/incident.client";
import {
  extractTraceIdFromPayload,
  runWithTraceContext,
  buildTraceHeaders,
} from "../../common/helpers/trace-context.helper";
import {
  outboxEventsPublishedTotal,
  serviceLogger,
} from "../../common/observability";

export interface OutboxEventRecord {
  id: string;
  eventType: string;
  payload: unknown;
  aggregateId: string | null;
  status: string;
  attempts: number;
  lastError: string | null;
  publishedAt: Date | null;
  createdAt: Date;
}

export interface OutboxRepositoryPort {
  findPendingEvents(
    batchSize: number,
    maxAttempts: number,
  ): Promise<OutboxEventRecord[]>;
  markPublished(id: string, nextAttempts: number): Promise<void>;
  markFailedAttempt(
    id: string,
    nextAttempts: number,
    maxAttempts: number,
    errorMessage: string,
  ): Promise<void>;
}

export interface OutboxPublisher {
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  publish(
    topic: string,
    key: string,
    value: string,
    headers?: Record<string, string>,
  ): Promise<void>;
}

export interface OutboxRelayStats {
  fetched: number;
  published: number;
  failed: number;
}

/**
 * Prisma-backed repository port for reading and updating `outbox_events`.
 */
export class PrismaOutboxRepository implements OutboxRepositoryPort {
  constructor(private readonly db: any = incidentPrisma) {}

  async findPendingEvents(
    batchSize: number,
    maxAttempts: number,
  ): Promise<OutboxEventRecord[]> {
    if (typeof this.db.$queryRaw === "function") {
      type RawOutboxRow = {
        id: string;
        event_type: string;
        payload: unknown;
        aggregate_id: string | null;
        status: string;
        attempts: number;
        last_error: string | null;
        published_at: Date | null;
        created_at: Date;
      };
      const rows = (await this.db.$queryRaw<RawOutboxRow[]>`
        UPDATE outbox_events
        SET
          status = CASE
            WHEN status = 'PROCESSING' AND attempts + 1 >= ${maxAttempts} THEN 'FAILED'
            ELSE 'PROCESSING'
          END,
          attempts = CASE
            WHEN status = 'PROCESSING' THEN attempts + 1
            ELSE attempts
          END,
          last_error = CASE
            WHEN status = 'PROCESSING' THEN COALESCE(last_error, 'Reclaimed after stale PROCESSING timeout')
            ELSE last_error
          END,
          updated_at = NOW()
        WHERE id IN (
          SELECT id FROM outbox_events
          WHERE (
            status = 'PENDING'
            OR (status = 'PROCESSING' AND updated_at < NOW() - INTERVAL '5 minutes')
          )
          AND attempts < ${maxAttempts}
          AND (
            attempts = 0
            OR updated_at <= NOW() - (LEAST(300000, 5000 * POWER(2, GREATEST(attempts - 1, 0))) * INTERVAL '1 millisecond')
          )
          ORDER BY created_at ASC
          LIMIT ${batchSize}
          FOR UPDATE SKIP LOCKED
        )
        RETURNING
          id,
          event_type,
          payload,
          aggregate_id,
          status,
          attempts,
          last_error,
          published_at,
          created_at;
      `) as RawOutboxRow[];

      return rows
        .filter((r) => r.status === "PROCESSING")
        .map((r) => ({
          id: r.id,
          eventType: r.event_type,
          payload: r.payload,
          aggregateId: r.aggregate_id,
          status: r.status,
          attempts: r.attempts,
          lastError: r.last_error,
          publishedAt: r.published_at,
          createdAt: r.created_at,
        }));
    }

    const events: OutboxEventRecord[] = await this.db.outboxEvent.findMany({
      where: {
        status: "PENDING",
        attempts: { lt: maxAttempts },
      },
      orderBy: { createdAt: "asc" },
      take: batchSize * 2,
    });
    const now = Date.now();
    // Exponential backoff theo updatedAt + attempts để tránh đốt hết 5 lần retry trong 25s khi Kafka gián đoạn
    return events
      .filter((ev: any) => {
        const attempts = ev?.attempts ?? 0;
        if (attempts <= 0) return true;
        const baseMs = Math.min(300_000, 5_000 * Math.pow(2, attempts - 1));
        const updatedMs =
          ev?.updatedAt instanceof Date
            ? ev.updatedAt.getTime()
            : ev?.updatedAt
              ? Date.parse(ev.updatedAt)
              : 0;
        return !Number.isFinite(updatedMs) || now - updatedMs >= baseMs;
      })
      .slice(0, batchSize);
  }

  async cleanupPublishedEvents(retentionDays = 14): Promise<number> {
    if (typeof this.db.outboxEvent?.deleteMany !== "function") {
      return 0;
    }
    const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);
    const res = await this.db.outboxEvent.deleteMany({
      where: {
        status: "PUBLISHED",
        publishedAt: { lt: cutoff },
      },
    });
    return Number(res?.count ?? 0);
  }

  async markPublished(id: string, nextAttempts: number): Promise<void> {
    await this.db.outboxEvent.update({
      where: { id },
      data: {
        status: "PUBLISHED",
        attempts: nextAttempts,
        lastError: null,
        publishedAt: new Date(),
      },
    });
  }

  async markFailedAttempt(
    id: string,
    nextAttempts: number,
    maxAttempts: number,
    errorMessage: string,
  ): Promise<void> {
    await this.db.outboxEvent.update({
      where: { id },
      data: {
        status: nextAttempts >= maxAttempts ? "FAILED" : "PENDING",
        attempts: nextAttempts,
        lastError: errorMessage.slice(0, 1000),
      },
    });
  }
}

/**
 * KafkaJS producer adapter for publishing Incident outbox events.
 */
export class KafkaOutboxPublisher implements OutboxPublisher {
  private producer: Producer | null = null;
  private connected = false;

  constructor(private readonly brokers: string[] = envConfig.kafka.brokers) {}

  async connect(): Promise<void> {
    if (this.connected && this.producer) return;
    if (!this.brokers || this.brokers.length === 0) {
      throw new Error("PPE_KAFKA_BROKERS is empty");
    }

    const kafka = new Kafka({
      clientId: "smart-ppe-incident-outbox-producer",
      brokers: this.brokers,
      logLevel: logLevel.WARN,
      retry: { retries: 3 },
    });
    this.producer = kafka.producer({
      allowAutoTopicCreation: false,
    });
    await this.producer.connect();
    this.connected = true;
  }

  async disconnect(): Promise<void> {
    if (!this.producer) {
      this.connected = false;
      return;
    }
    try {
      await this.producer.disconnect();
    } finally {
      this.producer = null;
      this.connected = false;
    }
  }

  async publish(
    topic: string,
    key: string,
    value: string,
    headers?: Record<string, string>,
  ): Promise<void> {
    if (!this.connected || !this.producer) {
      await this.connect();
    }
    try {
      await this.producer!.send({
        topic,
        messages: [{ key, value, headers }],
      });
    } catch (err) {
      await this.disconnect().catch(() => {});
      throw err;
    }
  }
}

/**
 * IncidentOutboxWorker: Polls `outbox_events` (`PENDING`) and relays them to Kafka
 * using the canonical Kafka event envelope (`eventId`, `topic`, `traceId`, `timestamp`, `producer`, `payload`).
 */
export class IncidentOutboxWorker {
  private timer: ReturnType<typeof setInterval> | null = null;
  private isRunning = false;
  private isFlushing = false;
  private readonly batchSize: number;
  private readonly intervalMs: number;
  private readonly maxAttempts: number;

  constructor(
    private readonly repository: OutboxRepositoryPort = new PrismaOutboxRepository(),
    private readonly publisher: OutboxPublisher = new KafkaOutboxPublisher(),
    options?: {
      batchSize?: number;
      intervalMs?: number;
      maxAttempts?: number;
    },
  ) {
    this.batchSize = options?.batchSize ?? envConfig.outbox.batchSize;
    this.intervalMs = options?.intervalMs ?? envConfig.outbox.intervalMs;
    this.maxAttempts = options?.maxAttempts ?? envConfig.outbox.maxAttempts;
  }

  get status() {
    return {
      isRunning: this.isRunning,
      isFlushing: this.isFlushing,
      intervalMs: this.intervalMs,
      batchSize: this.batchSize,
      maxAttempts: this.maxAttempts,
    };
  }

  private flushPromise: Promise<OutboxRelayStats> | null = null;
  private cycleCount = 0;

  async relayPendingEvents(
    batchSize: number = this.batchSize,
  ): Promise<OutboxRelayStats> {
    if (this.isFlushing) {
      return { fetched: 0, published: 0, failed: 0 };
    }

    this.isFlushing = true;
    const run = (async () => {
      let fetched = 0;
      let published = 0;
      let failed = 0;

      try {
        this.cycleCount += 1;
        if (
          this.cycleCount % 120 === 0 &&
          typeof (this.repository as any).cleanupPublishedEvents === "function"
        ) {
          await (this.repository as any).cleanupPublishedEvents(14).catch(() => {});
        }
        const events = await this.repository.findPendingEvents(
          batchSize,
          this.maxAttempts,
        );
        fetched = events.length;

        for (const event of events) {
          const nextAttempts = (event.attempts ?? 0) + 1;
          const traceId = extractTraceIdFromPayload(event.payload) || event.id;
          const envelope = {
            eventId: event.id,
            topic: event.eventType,
            traceId,
            timestamp: Date.now(),
            producer: "ppe-incident-service",
            payload: event.payload,
          };

          await runWithTraceContext(
            { traceId, requestId: traceId, service: "incident-service", source: "outbox" },
            async () => {
              try {
                await this.publisher.publish(
                  event.eventType,
                  event.aggregateId || event.id,
                  JSON.stringify(envelope),
                  buildTraceHeaders(
                    {
                      "event-id": event.id,
                      "event-type": event.eventType,
                    },
                    traceId,
                  ),
                );
                await this.repository.markPublished(event.id, nextAttempts);
                outboxEventsPublishedTotal.inc({
                  event_type: event.eventType,
                  status: "published",
                });
                published += 1;
              } catch (err: any) {
                failed += 1;
                outboxEventsPublishedTotal.inc({
                  event_type: event.eventType,
                  status: "failed",
                });
                const errMsg = err?.message || String(err);
                serviceLogger.warn("outbox_publish_failed", {
                  eventId: event.id,
                  eventType: event.eventType,
                  attempt: nextAttempts,
                  error: errMsg,
                });
                await this.repository
                  .markFailedAttempt(event.id, nextAttempts, this.maxAttempts, errMsg)
                  .catch((markErr: unknown) => {
                    serviceLogger.warn("outbox_mark_failed_error", {
                      eventId: event.id,
                      error: (markErr as Error)?.message || String(markErr),
                    });
                  });
              }
            },
          );
        }

        return { fetched, published, failed };
      } finally {
        this.isFlushing = false;
        this.flushPromise = null;
      }
    })();

    this.flushPromise = run;
    return run;
  }

  async start(): Promise<void> {
    if (
      !envConfig.kafka.enabled ||
      !envConfig.outbox.enabled ||
      envConfig.kafka.brokers.length === 0
    ) {
      return;
    }
    if (this.isRunning) return;
    this.isRunning = true;

    try {
      await this.publisher.connect();
      console.log(
        `[Incident Service] ✅ OutboxWorker connected to Kafka (${envConfig.kafka.brokers.join(",")})`,
      );
    } catch (err: any) {
      console.warn(
        `[Incident Service] ⚠️ OutboxWorker Kafka connect failed (${err?.message || err}). Will retry on poll interval.`,
      );
    }

    this.timer = setInterval(() => {
      void this.relayPendingEvents().catch((err: unknown) => {
        console.warn(
          "[Incident Service] OutboxWorker poll error:",
          (err as Error)?.message || err,
        );
      });
    }, this.intervalMs);
    this.timer.unref?.();
  }

  async stop(): Promise<void> {
    this.isRunning = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.flushPromise) {
      await Promise.race([
        this.flushPromise.catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 3000)),
      ]);
    }
    await this.publisher.disconnect().catch(() => {});
  }
}

export const defaultIncidentOutboxWorker = new IncidentOutboxWorker();
