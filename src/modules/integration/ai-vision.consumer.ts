import { Consumer, Kafka, Producer, logLevel } from "kafkajs";
import { envConfig } from "../../config/env.config";
import { AppError } from "../../common/errors/app-error";
import {
  KAFKA_CONSUMER_GROUPS,
  KAFKA_TOPICS,
} from "../../common/constants/kafka.constant";
import {
  extractTraceIdFromHeaders,
  extractTraceIdFromPayload,
  runWithTraceContext,
  buildTraceHeaders,
  getOrCreateTraceId,
} from "../../common/helpers/trace-context.helper";
import {
  kafkaMessagesTotal,
  serviceLogger,
} from "../../common/observability";
import {
  AiVisionIntegrationService,
  aiVisionIntegrationService,
} from "./ai-vision.service";
import { aiVisionEventInputSchema } from "./ai-vision.validation";

export interface KafkaIngestResult {
  success: boolean;
  topic: string;
  incidentId?: string;
  error?: string;
  retryable?: boolean;
}

export type DlqPublisherFn = (record: {
  topic: string;
  originalTopic: string;
  error: string;
  rawValue: string;
  failedAt: string;
  consumerGroup: string;
  traceId?: string;
}) => Promise<void>;

const KAFKA_RECONNECT_DELAY_MS = 15_000;

export class AiVisionKafkaConsumer {
  private consumer: Consumer | null = null;
  private dlqProducer: Producer | null = null;
  private isRunning = false;
  private isStopped = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly integrationService: Pick<
      AiVisionIntegrationService,
      "ingestEvent"
    > = aiVisionIntegrationService,
    private readonly dlqPublisher?: DlqPublisherFn,
  ) {}

  get status() {
    return {
      isRunning: this.isRunning,
      group: KAFKA_CONSUMER_GROUPS.INCIDENT_SERVICE,
      topic: envConfig.kafka.violationTopic || KAFKA_TOPICS.PPE_VIOLATION_DETECTED,
    };
  }

  async processRawMessage(rawInput: unknown): Promise<KafkaIngestResult> {
    const topic =
      envConfig.kafka.violationTopic || KAFKA_TOPICS.PPE_VIOLATION_DETECTED;

    let parsedJson: unknown = rawInput;
    if (typeof rawInput === "string") {
      try {
        parsedJson = JSON.parse(rawInput);
      } catch (err: any) {
        return {
          success: false,
          topic,
          error: `Invalid JSON payload: ${err?.message || "parse error"}`,
          retryable: false,
        };
      }
    }

    const validated = aiVisionEventInputSchema.safeParse(parsedJson);
    if (!validated.success) {
      const msg = validated.error.issues
        .map((i) => `${i.path.join(".")}: ${i.message}`)
        .join("; ");
      return {
        success: false,
        topic,
        error: `Validation failed: ${msg}`,
        retryable: false,
      };
    }

    try {
      const res = await this.integrationService.ingestEvent(validated.data);
      return {
        success: true,
        topic,
        incidentId: res.incident.id,
      };
    } catch (err: any) {
      const isClientError =
        err instanceof AppError &&
        err.statusCode >= 400 &&
        err.statusCode < 500;
      return {
        success: false,
        topic,
        error: err?.message || "Incident ingestion failed",
        retryable: !isClientError,
      };
    }
  }

  private async publishToDeadLetterQueue(
    originalTopic: string,
    rawValue: string,
    errorMessage: string,
    traceId?: string,
  ): Promise<void> {
    const resolvedTraceId = traceId || getOrCreateTraceId();
    const dlqRecord = {
      topic: KAFKA_TOPICS.PPE_DEAD_LETTER_QUEUE,
      originalTopic,
      error: errorMessage,
      rawValue,
      failedAt: new Date().toISOString(),
      consumerGroup: KAFKA_CONSUMER_GROUPS.INCIDENT_SERVICE,
      traceId: resolvedTraceId,
    };

    try {
      if (this.dlqPublisher) {
        await this.dlqPublisher(dlqRecord);
        return;
      }
      if (!this.dlqProducer) {
        return;
      }
      await this.dlqProducer.send({
        topic: KAFKA_TOPICS.PPE_DEAD_LETTER_QUEUE,
        messages: [
          {
            value: JSON.stringify(dlqRecord),
            headers: buildTraceHeaders({}, resolvedTraceId),
          },
        ],
      });
    } catch (dlqErr: any) {
      serviceLogger.error("kafka_dlq_publish_failed", {
        topic: KAFKA_TOPICS.PPE_DEAD_LETTER_QUEUE,
        error: dlqErr?.message || String(dlqErr),
      });
      throw dlqErr;
    }
  }

  async handleMessageValue(
    rawValue: string,
    headers?: Record<string, unknown>,
  ): Promise<KafkaIngestResult> {
    const topic =
      envConfig.kafka.violationTopic || KAFKA_TOPICS.PPE_VIOLATION_DETECTED;

    let traceId = extractTraceIdFromHeaders(headers);
    if (!traceId) {
      try {
        const parsed = JSON.parse(rawValue);
        traceId = extractTraceIdFromPayload(parsed);
      } catch {
        // invalid JSON handled inside processRawMessage
      }
    }
    const resolvedTraceId = traceId || getOrCreateTraceId();

    return runWithTraceContext(
      {
        traceId: resolvedTraceId,
        requestId: resolvedTraceId,
        service: "incident-service",
        source: "kafka",
      },
      async () => {
        const result = await this.processRawMessage(rawValue);
        if (!result.success) {
          if (result.retryable) {
            kafkaMessagesTotal.inc({ topic, status: "retry_error" });
            throw new Error(
              `[Incident Kafka Consumer] Transient error processing message on ${topic}: ${result.error}`,
            );
          }
          kafkaMessagesTotal.inc({ topic, status: "dlq" });
          await this.publishToDeadLetterQueue(
            topic,
            rawValue,
            result.error || "Unknown non-retryable ingestion error",
            resolvedTraceId,
          );
          serviceLogger.warn("kafka_message_routed_to_dlq", {
            topic,
            error: result.error,
          });
          return result;
        }
        kafkaMessagesTotal.inc({ topic, status: "processed" });
        return result;
      },
    );
  }

  private scheduleReconnect(): void {
    if (this.isStopped || this.reconnectTimer) {
      return;
    }
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.isStopped && !this.isRunning) {
        void this.start();
      }
    }, KAFKA_RECONNECT_DELAY_MS);
    this.reconnectTimer.unref?.();
  }

  private async cleanupConnections(): Promise<void> {
    const c = this.consumer;
    const p = this.dlqProducer;
    this.consumer = null;
    this.dlqProducer = null;
    this.isRunning = false;
    if (c) {
      try {
        await c.disconnect();
      } catch {
        // Ignore disconnect errors during cleanup
      }
    }
    if (p) {
      try {
        await p.disconnect();
      } catch {
        // Ignore disconnect errors during cleanup
      }
    }
  }

  async start(): Promise<void> {
    if (!envConfig.kafka.enabled || envConfig.kafka.brokers.length === 0) {
      return;
    }
    this.isStopped = false;
    if (this.isRunning) {
      return;
    }

    const topic =
      envConfig.kafka.violationTopic || KAFKA_TOPICS.PPE_VIOLATION_DETECTED;

    try {
      const kafka = new Kafka({
        clientId: "smart-ppe-incident-service",
        brokers: envConfig.kafka.brokers,
        logLevel: logLevel.WARN,
        retry: { retries: 3 },
      });
      this.consumer = kafka.consumer({
        groupId: KAFKA_CONSUMER_GROUPS.INCIDENT_SERVICE,
      });
      this.consumer.on(this.consumer.events.CRASH, async ({ payload }) => {
        console.error(
          `[Incident Kafka Consumer] Consumer CRASH event (${payload?.error?.message || "unknown error"}). Scheduling reconnect.`,
        );
        await this.cleanupConnections();
        if (!this.isStopped) {
          this.scheduleReconnect();
        }
      });
      if (!this.dlqPublisher) {
        this.dlqProducer = kafka.producer();
        await this.dlqProducer.connect();
      }
      await this.consumer.connect();
      await this.consumer.subscribe({ topic, fromBeginning: false });
      await this.consumer.run({
        eachMessage: async ({ message }) => {
          if (!message.value) return;
          await this.handleMessageValue(
            message.value.toString("utf-8"),
            message.headers as Record<string, unknown> | undefined,
          );
        },
      });
      this.isRunning = true;
      console.log(
        `[Incident Service] ✅ Kafka consumer subscribed to '${topic}' (${envConfig.kafka.brokers.join(",")})`,
      );
    } catch (err: any) {
      console.warn(
        `[Incident Service] ⚠️ Kafka consumer unavailable (${err?.message || err}). Scheduling reconnect.`,
      );
      await this.cleanupConnections();
      this.scheduleReconnect();
    }
  }

  async stop(): Promise<void> {
    this.isStopped = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    await this.cleanupConnections();
  }
}

export const defaultAiVisionConsumer = new AiVisionKafkaConsumer();
