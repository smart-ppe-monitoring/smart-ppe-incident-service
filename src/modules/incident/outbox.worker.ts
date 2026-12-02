import { Kafka, Producer, logLevel } from "kafkajs";
import { envConfig } from "../../config/env.config";
import { incidentPrisma } from "../../database/incident.client";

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
    return this.db.outboxEvent.findMany({
      where: {
        status: "PENDING",
        attempts: { lt: maxAttempts },
      },
      orderBy: { createdAt: "asc" },
      take: batchSize,
    });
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
      this.connected = false;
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

  async relayPendingEvents(
    batchSize: number = this.batchSize,
  ): Promise<OutboxRelayStats> {
    if (this.isFlushing) {
      return { fetched: 0, published: 0, failed: 0 };
    }

    this.isFlushing = true;
    let fetched = 0;
    let published = 0;
    let failed = 0;

    try {
      const events = await this.repository.findPendingEvents(
        batchSize,
        this.maxAttempts,
      );
      fetched = events.length;

      for (const event of events) {
        const nextAttempts = (event.attempts ?? 0) + 1;
        const envelope = {
          eventId: event.id,
          topic: event.eventType,
          traceId: event.id,
          timestamp: Date.now(),
          producer: "ppe-incident-service",
          payload: event.payload,
        };

        try {
          await this.publisher.publish(
            event.eventType,
            event.aggregateId || event.id,
            JSON.stringify(envelope),
            {
              "event-id": event.id,
              "event-type": event.eventType,
            },
          );
          await this.repository.markPublished(event.id, nextAttempts);
          published += 1;
        } catch (err: any) {
          failed += 1;
          const errMsg = err?.message || String(err);
          await this.repository
            .markFailedAttempt(event.id, nextAttempts, this.maxAttempts, errMsg)
            .catch((markErr: unknown) => {
              console.warn(
                `[Incident OutboxWorker] Failed to record retry state for ${event.id}:`,
                (markErr as Error)?.message || markErr,
              );
            });
        }
      }

      return { fetched, published, failed };
    } finally {
      this.isFlushing = false;
    }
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
    await this.publisher.disconnect().catch(() => {});
  }
}

export const defaultIncidentOutboxWorker = new IncidentOutboxWorker();
