import { Consumer, Kafka, Producer, logLevel } from "kafkajs";
import { envConfig } from "../../config/env.config";
import { AppError } from "../../common/errors/app-error";
import {
  KAFKA_CONSUMER_GROUPS,
  KAFKA_TOPICS,
} from "../../common/constants/kafka.constant";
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
  ): Promise<void> {
    const dlqRecord = {
      topic: KAFKA_TOPICS.PPE_DEAD_LETTER_QUEUE,
      originalTopic,
      error: errorMessage,
      rawValue,
      failedAt: new Date().toISOString(),
      consumerGroup: KAFKA_CONSUMER_GROUPS.INCIDENT_SERVICE,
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
          },
        ],
      });
    } catch (dlqErr: any) {
      console.error(
        `[Incident Kafka Consumer] Failed to publish message to DLQ '${KAFKA_TOPICS.PPE_DEAD_LETTER_QUEUE}':`,
        dlqErr?.message || dlqErr,
      );
      throw dlqErr;
    }
  }

  async handleMessageValue(rawValue: string): Promise<KafkaIngestResult> {
    const topic =
      envConfig.kafka.violationTopic || KAFKA_TOPICS.PPE_VIOLATION_DETECTED;
    const result = await this.processRawMessage(rawValue);
    if (!result.success) {
      if (result.retryable) {
        throw new Error(
          `[Incident Kafka Consumer] Transient error processing message on ${topic}: ${result.error}`,
        );
      }
      await this.publishToDeadLetterQueue(
        topic,
        rawValue,
        result.error || "Unknown non-retryable ingestion error",
      );
      console.warn(
        `[Incident Kafka Consumer] Routed non-retryable message on ${topic} to DLQ: ${result.error}`,
      );
    }
    return result;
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
          await this.handleMessageValue(message.value.toString("utf-8"));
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
