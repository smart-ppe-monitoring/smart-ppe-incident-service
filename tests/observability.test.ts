import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import incidentApp from "../src/incident.app";
import { getTraceId } from "../src/common/helpers/trace-context.helper";
import {
  IncidentOutboxWorker,
  OutboxEventRecord,
  OutboxPublisher,
  OutboxRepositoryPort,
} from "../src/modules/incident/outbox.worker";
import { AiVisionKafkaConsumer } from "../src/modules/integration/ai-vision.consumer";

function startApp(): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const server = incidentApp.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

describe("Incident Service Observability (Trace ID, Metrics, Outbox, Kafka)", () => {
  it("exposes GET /metrics in Prometheus text format and guards with METRICS_TOKEN when set", async () => {
    const { server, baseUrl } = await startApp();
    const prevToken = process.env.METRICS_TOKEN;
    try {
      delete process.env.METRICS_TOKEN;
      // Trigger one HTTP request so HTTP RED counters increment
      const liveRes = await fetch(`${baseUrl}/health/live`, {
        headers: { "x-trace-id": "trace-obs-live-001" },
      });
      assert.equal(liveRes.status, 200);
      assert.equal(liveRes.headers.get("x-trace-id")?.length! > 0, true);
      assert.equal(
        liveRes.headers.get("x-trace-id"),
        liveRes.headers.get("x-request-id"),
      );

      const metricsRes = await fetch(`${baseUrl}/metrics`);
      assert.equal(metricsRes.status, 200);
      const body = await metricsRes.text();
      assert.match(body, /http_requests_total/);
      assert.match(body, /http_request_duration_seconds/);
      assert.match(body, /service="incident-service"/);

      process.env.METRICS_TOKEN = "metrics-secret-check-123";
      const denied = await fetch(`${baseUrl}/metrics`);
      assert.equal(denied.status, 403);
      const allowed = await fetch(`${baseUrl}/metrics`, {
        headers: { Authorization: "Bearer metrics-secret-check-123" },
      });
      assert.equal(allowed.status, 200);
    } finally {
      if (prevToken === undefined) delete process.env.METRICS_TOKEN;
      else process.env.METRICS_TOKEN = prevToken;
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("propagates _traceId from OutboxEvent.payload into Kafka envelope and headers", async () => {
    const published: Array<{
      topic: string;
      key: string;
      value: string;
      headers?: Record<string, string>;
    }> = [];
    const expectedTraceId = "01950000-0000-7000-8000-00000000cafe";
    const events: OutboxEventRecord[] = [
      {
        id: "018f28a3-9b81-7000-8000-111111111111",
        eventType: "ppe.incident.created",
        aggregateId: "018f28a3-9b81-7000-8000-222222222222",
        payload: {
          incidentId: "018f28a3-9b81-7000-8000-222222222222",
          _traceId: expectedTraceId,
        },
        status: "PENDING",
        attempts: 0,
        lastError: null,
        publishedAt: null,
        createdAt: new Date(),
      },
    ];
    const repo: OutboxRepositoryPort = {
      findPendingEvents: async () => events,
      markPublished: async () => {},
      markFailedAttempt: async () => {},
    };
    const publisher: OutboxPublisher = {
      connect: async () => {},
      disconnect: async () => {},
      publish: async (topic, key, value, headers) => {
        published.push({ topic, key, value, headers });
      },
    };
    const worker = new IncidentOutboxWorker(repo, publisher, {
      batchSize: 5,
      maxAttempts: 3,
    });
    const stats = await worker.relayPendingEvents();
    assert.deepEqual(stats, { fetched: 1, published: 1, failed: 0 });
    const envelope = JSON.parse(published[0].value);
    assert.equal(envelope.traceId, expectedTraceId);
    assert.equal(published[0].headers?.["x-trace-id"], expectedTraceId);
    assert.equal(published[0].headers?.["x-request-id"], expectedTraceId);
  });

  it("propagates x-trace-id from Kafka headers into ingestEvent AsyncLocalStorage and DLQ records", async () => {
    let observedTraceId: string | undefined;
    const dlqRecords: Array<{ traceId?: string; error: string }> = [];

    const consumer = new AiVisionKafkaConsumer(
      {
        ingestEvent: async () => {
          observedTraceId = getTraceId();
          return {
            incident: { id: "01950000-0000-7000-8000-333333333333" },
          } as any;
        },
      },
      async (record) => {
        dlqRecords.push(record);
      },
    );

    const validMsg = JSON.stringify({
      cameraCode: "CAM-01",
      timestamp: "2026-10-13T08:30:00.000Z",
      evidence: { snapshotUrl: "http://minio:9000/ppe-evidences/snap.jpg" },
      violations: [
        { violationType: "NO_HELMET", severity: "HIGH", confidence: 0.92 },
      ],
    });

    const okRes = await consumer.handleMessageValue(validMsg, {
      "x-trace-id": Buffer.from("kafka-trace-xyz-001"),
    });
    assert.equal(okRes.success, true);
    assert.equal(observedTraceId, "kafka-trace-xyz-001");

    const badRes = await consumer.handleMessageValue("{bad-json", {
      "x-trace-id": Buffer.from("kafka-trace-dlq-002"),
    });
    assert.equal(badRes.success, false);
    assert.equal(dlqRecords.length, 1);
    assert.equal(dlqRecords[0].traceId, "kafka-trace-dlq-002");
  });
});
