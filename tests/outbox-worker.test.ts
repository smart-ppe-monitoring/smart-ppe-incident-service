import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { envSchema } from "../src/config/env.config";
import {
  IncidentOutboxWorker,
  OutboxEventRecord,
  OutboxPublisher,
  OutboxRepositoryPort,
} from "../src/modules/incident/outbox.worker";
import { IncidentRepository } from "../src/modules/incident/incident.repository";
import { INCIDENT_STATUS } from "../src/common/constants/incident.constant";

describe("GRP-P0-01 & GRP-P0-04: Incident production env, OutboxWorker & canonical resolved payload", () => {
  it("validates satellite production env without JWT_PRIVATE_KEY or OAuth secrets", () => {
    const parsed = envSchema.safeParse({
      NODE_ENV: "production",
      INCIDENT_DATABASE_URL:
        "postgresql://ppe_incident_user:pass@ppe-postgres:5432/ppe_incident_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
    });

    assert.equal(parsed.success, true);
    if (parsed.success) {
      assert.equal(parsed.data.REDIS_PORT, 6379);
    }
  });

  it("relays PENDING outbox events to Kafka envelope and marks PUBLISHED", async () => {
    const publishedMessages: Array<{
      topic: string;
      key: string;
      value: string;
      headers?: Record<string, string>;
    }> = [];
    const markedPublished: Array<{ id: string; nextAttempts: number }> = [];

    const events: OutboxEventRecord[] = [
      {
        id: "018f28a3-9b81-7000-8000-aaaaaaaaaaaa",
        eventType: "ppe.incident.resolved",
        aggregateId: "018f28a3-9b81-7000-8000-bbbbbbbbbbbb",
        payload: { incidentId: "018f28a3-9b81-7000-8000-bbbbbbbbbbbb" },
        status: "PENDING",
        attempts: 0,
        lastError: null,
        publishedAt: null,
        createdAt: new Date(),
      },
    ];

    const repo: OutboxRepositoryPort = {
      findPendingEvents: async () => events,
      markPublished: async (id, nextAttempts) => {
        markedPublished.push({ id, nextAttempts });
      },
      markFailedAttempt: async () => {
        throw new Error("Should not fail");
      },
    };

    const publisher: OutboxPublisher = {
      connect: async () => {},
      disconnect: async () => {},
      publish: async (topic, key, value, headers) => {
        publishedMessages.push({ topic, key, value, headers });
      },
    };

    const worker = new IncidentOutboxWorker(repo, publisher, {
      batchSize: 10,
      maxAttempts: 3,
    });

    const stats = await worker.relayPendingEvents();
    assert.deepEqual(stats, { fetched: 1, published: 1, failed: 0 });
    assert.equal(publishedMessages.length, 1);
    assert.equal(publishedMessages[0].topic, "ppe.incident.resolved");
    assert.equal(
      publishedMessages[0].key,
      "018f28a3-9b81-7000-8000-bbbbbbbbbbbb",
    );

    const envelope = JSON.parse(publishedMessages[0].value);
    assert.equal(envelope.eventId, events[0].id);
    assert.equal(envelope.topic, "ppe.incident.resolved");
    assert.equal(envelope.producer, "ppe-incident-service");
    assert.deepEqual(envelope.payload, events[0].payload);
    assert.deepEqual(markedPublished, [
      { id: events[0].id, nextAttempts: 1 },
    ]);
  });

  it("increments attempts on failure and marks FAILED once maxAttempts is reached", async () => {
    const failUpdates: Array<{
      id: string;
      nextAttempts: number;
      maxAttempts: number;
      errorMessage: string;
    }> = [];

    const repo: OutboxRepositoryPort = {
      findPendingEvents: async () => [
        {
          id: "018f28a3-9b81-7000-8000-cccccccccccc",
          eventType: "ppe.incident.created",
          aggregateId: "018f28a3-9b81-7000-8000-dddddddddddd",
          payload: { incidentId: "018f28a3-9b81-7000-8000-dddddddddddd" },
          status: "PENDING",
          attempts: 2,
          lastError: "previous timeout",
          publishedAt: null,
          createdAt: new Date(),
        },
      ],
      markPublished: async () => {},
      markFailedAttempt: async (id, nextAttempts, maxAttempts, errorMessage) => {
        failUpdates.push({ id, nextAttempts, maxAttempts, errorMessage });
      },
    };

    const publisher: OutboxPublisher = {
      connect: async () => {},
      disconnect: async () => {},
      publish: async () => {
        throw new Error("Kafka broker unreachable");
      },
    };

    const worker = new IncidentOutboxWorker(repo, publisher, {
      maxAttempts: 3,
    });
    const stats = await worker.relayPendingEvents();

    assert.deepEqual(stats, { fetched: 1, published: 0, failed: 1 });
    assert.equal(failUpdates.length, 1);
    assert.equal(failUpdates[0].nextAttempts, 3);
    assert.equal(failUpdates[0].maxAttempts, 3);
    assert.ok(failUpdates[0].errorMessage.includes("Kafka broker unreachable"));
  });

  it("skips concurrent relayPendingEvents when a flush is already in progress", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let fetchCalls = 0;

    const repo: OutboxRepositoryPort = {
      findPendingEvents: async () => {
        fetchCalls += 1;
        await gate;
        return [];
      },
      markPublished: async () => {},
      markFailedAttempt: async () => {},
    };
    const publisher: OutboxPublisher = {
      connect: async () => {},
      disconnect: async () => {},
      publish: async () => {},
    };

    const worker = new IncidentOutboxWorker(repo, publisher);
    const first = worker.relayPendingEvents();
    const second = await worker.relayPendingEvents();
    assert.deepEqual(second, { fetched: 0, published: 0, failed: 0 });
    release();
    await first;
    assert.equal(fetchCalls, 1);
  });

  it("transitionStatus and batchResolveIncidents emit canonical ppe.incident.resolved payload", async () => {
    const incidentId = "018f28a3-9b81-7000-8000-111111111111";
    const violationId = "018f28a3-9b81-7000-8000-222222222222";
    const siteId = "018f28a3-9b81-7000-8000-333333333333";
    const actorId = "018f28a3-9b81-7000-8000-444444444444";

    let singleOutbox: any = null;
    let batchOutbox: any[] = [];

    const mockDb: any = {
      $transaction: async (cb: (tx: any) => Promise<any>) => {
        const tx = {
          incident: {
            updateMany: async () => ({ count: 1 }),
            update: async () => ({
              id: incidentId,
              siteId,
              violationId,
              status: INCIDENT_STATUS.RESOLVED,
            }),
            findMany: async () => [
              {
                id: incidentId,
                siteId,
                cameraId: "018f28a3-9b81-7000-8000-555555555555",
                violationId,
                status: INCIDENT_STATUS.CONFIRMED,
              },
            ],
            findUnique: async () => ({
              id: incidentId,
              siteId,
              violationId,
              status: INCIDENT_STATUS.RESOLVED,
              evidences: [],
              statusHistory: [],
              assignments: [],
              comments: [],
            }),
          },
          incidentStatusHistory: {
            create: async () => ({}),
            createMany: async () => ({ count: 1 }),
          },
          outboxEvent: {
            create: async (args: any) => {
              singleOutbox = args.data;
              return args.data;
            },
            createMany: async (args: any) => {
              batchOutbox = args.data;
              return { count: args.data.length };
            },
          },
        };
        return cb(tx);
      },
    };

    const repo = new IncidentRepository(mockDb);

    await repo.transitionStatus({
      incidentId,
      oldStatus: INCIDENT_STATUS.CONFIRMED,
      newStatus: INCIDENT_STATUS.RESOLVED,
      changedBy: actorId,
      reason: "Issued new helmet",
      resolvedAt: new Date("2026-12-02T10:00:00.000Z"),
      resolvedByName: "safety@example.com",
      resolvedByRole: "SAFETY_OFFICER",
      resolutionAction: "EQUIPMENT_PROVIDED",
    });

    assert.equal(singleOutbox.eventType, "ppe.incident.resolved");
    assert.equal(singleOutbox.payload.violationId, violationId);
    assert.equal(singleOutbox.payload.resolutionAction, "EQUIPMENT_PROVIDED");
    assert.deepEqual(singleOutbox.payload.resolvedBy, {
      userId: actorId,
      fullName: "safety@example.com",
      role: "SAFETY_OFFICER",
    });

    await repo.batchResolveIncidents({
      incidentIds: [incidentId],
      changedBy: actorId,
      resolutionNote: "Batch resolved",
      resolutionAction: "WARNING_ISSUED",
      resolvedByName: "manager@example.com",
      resolvedByRole: "SAFETY_MANAGER",
    });

    assert.equal(batchOutbox.length, 1);
    assert.equal(batchOutbox[0].eventType, "ppe.incident.resolved");
    assert.equal(batchOutbox[0].payload.violationId, violationId);
    assert.equal(batchOutbox[0].payload.resolutionAction, "WARNING_ISSUED");
    assert.deepEqual(batchOutbox[0].payload.resolvedBy, {
      userId: actorId,
      fullName: "manager@example.com",
      role: "SAFETY_MANAGER",
    });
  });
});
