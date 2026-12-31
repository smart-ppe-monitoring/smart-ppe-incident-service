import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { AiVisionIntegrationService } from "../src/modules/integration/ai-vision.service";
import {
  VIOLATION_DEDUP_KEY_PREFIX,
  VIOLATION_DEDUP_PENDING_VALUE,
  ViolationDedupCache,
  ViolationDedupRedisLike,
} from "../src/modules/integration/violation-dedup-cache";
import {
  INCIDENT_SEVERITY,
  INCIDENT_STATUS,
  VIOLATION_TYPE,
} from "../src/common/constants/incident.constant";
import type { AiVisionEventInput } from "../src/modules/integration/ai-vision.validation";

interface StoreEntry {
  value: string;
  ttlSeconds: number;
}

function createFakeRedis() {
  const store = new Map<string, StoreEntry>();
  const calls = {
    set: 0,
    get: 0,
    del: 0,
    lastDelKey: null as string | null,
    lastSetTtl: null as number | null,
  };

  const client: ViolationDedupRedisLike = {
    async set(key, value, _expiryMode, ttlSeconds, condition) {
      calls.set += 1;
      calls.lastSetTtl = ttlSeconds;
      if (condition === "NX" && store.has(key)) {
        return null;
      }
      store.set(key, { value, ttlSeconds });
      return "OK";
    },
    async get(key) {
      calls.get += 1;
      return store.get(key)?.value ?? null;
    },
    async del(key) {
      calls.del += 1;
      calls.lastDelKey = key;
      return store.delete(key) ? 1 : 0;
    },
  };

  return { store, calls, client };
}

const TEST_SITE_ID = "0199a001-0000-7000-8000-0000000000aa";
const TEST_CAMERA_ID = "0199a001-0000-7000-8000-0000000000bb";
const TEST_INCIDENT_ID = "0199a001-0000-7000-8000-0000000000cc";

function buildEvent(eventId: string): AiVisionEventInput {
  return {
    eventId,
    cameraId: TEST_CAMERA_ID,
    cameraCode: "CAM-01",
    siteId: TEST_SITE_ID,
    timestamp: "2026-12-31T10:00:00.000Z",
    evidence: {
      snapshotUrl: `http://ppe-minio:9000/ppe-evidences/evidences/${TEST_SITE_ID}/CAM-01/${eventId}.jpg`,
      objectKey: `evidences/${TEST_SITE_ID}/CAM-01/${eventId}.jpg`,
      frameResolution: { width: 1280, height: 720 },
    },
    violations: [
      {
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: INCIDENT_SEVERITY.HIGH,
        description: "Test no helmet",
        confidence: 0.92,
      },
    ],
  };
}

function createFakeCameraClient() {
  return {
    async lookupCamera() {
      return {
        id: TEST_CAMERA_ID,
        siteId: TEST_SITE_ID,
        code: "CAM-01",
      };
    },
  };
}

function buildCreatedIncident(violationId: string) {
  return {
    id: TEST_INCIDENT_ID,
    violationId,
    siteId: TEST_SITE_ID,
    cameraId: TEST_CAMERA_ID,
    violationType: VIOLATION_TYPE.NO_HELMET,
    severity: INCIDENT_SEVERITY.HIGH,
    status: INCIDENT_STATUS.PENDING_REVIEW,
    detectedAt: new Date("2026-12-31T10:00:00.000Z"),
  };
}

describe("Redis SET NX EX fast-path deduplication", () => {
  it("should claim key with SET NX EX, persist once, cache summary, and serve repeat from Redis", async () => {
    const fake = createFakeRedis();
    const cache = new ViolationDedupCache(() => fake.client, {
      dedupTtlSeconds: 300,
      inflightTtlSeconds: 30,
    });

    let createCalls = 0;
    const service = new AiVisionIntegrationService(
      {
        async createIncident(dto: any) {
          createCalls += 1;
          return buildCreatedIncident(dto.violationId);
        },
      } as any,
      createFakeCameraClient(),
      cache,
    );

    const first = await service.ingestEvent(buildEvent("evt-unique-01"));
    assert.equal(createCalls, 1);
    assert.equal(first.deduplicated, false);
    assert.equal(first.incident.id, TEST_INCIDENT_ID);

    const key = `${VIOLATION_DEDUP_KEY_PREFIX}${first.violationId}`;
    const cached = fake.store.get(key);
    assert.ok(cached);
    assert.equal(cached.ttlSeconds, 300);
    assert.equal(JSON.parse(cached.value).id, TEST_INCIDENT_ID);

    const second = await service.ingestEvent(buildEvent("evt-unique-01"));
    assert.equal(createCalls, 1, "repeat event must not hit createIncident");
    assert.equal(second.deduplicated, true);
    assert.equal(second.incident.id, TEST_INCIDENT_ID);
    assert.equal((second.incident as any).inFlight, undefined);
  });

  it("should short-circuit concurrent duplicate burst with hit_inflight and cache after winner commits", async () => {
    const fake = createFakeRedis();
    const cache = new ViolationDedupCache(() => fake.client, {
      dedupTtlSeconds: 300,
      inflightTtlSeconds: 30,
    });

    let createCalls = 0;
    let releaseDb!: () => void;
    const dbGate = new Promise<void>((resolve) => {
      releaseDb = resolve;
    });

    const service = new AiVisionIntegrationService(
      {
        async createIncident(dto: any) {
          createCalls += 1;
          await dbGate;
          return buildCreatedIncident(dto.violationId);
        },
      } as any,
      createFakeCameraClient(),
      cache,
    );

    const event = buildEvent("evt-burst-01");
    const pending = Array.from({ length: 10 }, () => service.ingestEvent(event));

    // Give the winner microtasks to claim Redis and pause at dbGate while others hit PENDING
    await new Promise((resolve) => setTimeout(resolve, 15));
    releaseDb();

    const results = await Promise.all(pending);
    assert.equal(createCalls, 1, "only 1 concurrent request should enter DB");

    const winners = results.filter((r) => !r.deduplicated);
    const inFlightHits = results.filter(
      (r) => r.deduplicated && (r.incident as any).inFlight === true,
    );
    assert.equal(winners.length, 1);
    assert.equal(inFlightHits.length, 9);
    assert.equal(winners[0].incident.id, TEST_INCIDENT_ID);

    const afterCommit = await service.ingestEvent(event);
    assert.equal(createCalls, 1);
    assert.equal(afterCommit.deduplicated, true);
    assert.equal(afterCommit.incident.id, TEST_INCIDENT_ID);
    assert.equal((afterCommit.incident as any).inFlight, undefined);
  });

  it("should DEL claimed key when createIncident fails so retry can succeed", async () => {
    const fake = createFakeRedis();
    const cache = new ViolationDedupCache(() => fake.client, {
      dedupTtlSeconds: 300,
      inflightTtlSeconds: 30,
    });

    let createCalls = 0;
    const service = new AiVisionIntegrationService(
      {
        async createIncident(dto: any) {
          createCalls += 1;
          if (createCalls === 1) {
            throw new Error("Transient DB timeout");
          }
          return buildCreatedIncident(dto.violationId);
        },
      } as any,
      createFakeCameraClient(),
      cache,
    );

    const event = buildEvent("evt-rollback-01");
    await assert.rejects(() => service.ingestEvent(event), /Transient DB timeout/);
    assert.equal(fake.calls.del, 1);
    assert.ok(fake.calls.lastDelKey?.startsWith(VIOLATION_DEDUP_KEY_PREFIX));
    assert.equal(fake.store.size, 0);

    const retry = await service.ingestEvent(event);
    assert.equal(createCalls, 2);
    assert.equal(retry.deduplicated, false);
    assert.equal(retry.incident.id, TEST_INCIDENT_ID);
  });

  it("should fail-open when Redis is unavailable or throws", async () => {
    let createCalls = 0;
    const incidentsMock = {
      async createIncident(dto: any) {
        createCalls += 1;
        return buildCreatedIncident(dto.violationId);
      },
    } as any;

    const unavailableCache = new ViolationDedupCache(() => null);
    const svcUnavailable = new AiVisionIntegrationService(
      incidentsMock,
      createFakeCameraClient(),
      unavailableCache,
    );
    const r1 = await svcUnavailable.ingestEvent(buildEvent("evt-failopen-1"));
    assert.equal(r1.deduplicated, false);
    assert.equal(createCalls, 1);

    const throwingRedis: ViolationDedupRedisLike = {
      async set() {
        throw new Error("ECONNREFUSED");
      },
      async get() {
        throw new Error("ECONNREFUSED");
      },
      async del() {
        throw new Error("ECONNREFUSED");
      },
    };
    const throwingCache = new ViolationDedupCache(() => throwingRedis);
    const svcThrowing = new AiVisionIntegrationService(
      incidentsMock,
      createFakeCameraClient(),
      throwingCache,
    );
    const r2 = await svcThrowing.ingestEvent(buildEvent("evt-failopen-2"));
    assert.equal(r2.deduplicated, false);
    assert.equal(createCalls, 2);
  });

  it("should fail-open when key expires between SET NX and GET", async () => {
    const expiringRedis: ViolationDedupRedisLike = {
      async set() {
        return null; // pretended key existed during SET NX
      },
      async get() {
        return null; // pretended key expired before GET
      },
      async del() {
        return 0;
      },
    };
    const cache = new ViolationDedupCache(() => expiringRedis);

    let createCalls = 0;
    const service = new AiVisionIntegrationService(
      {
        async createIncident(dto: any) {
          createCalls += 1;
          return buildCreatedIncident(dto.violationId);
        },
      } as any,
      createFakeCameraClient(),
      cache,
    );

    const res = await service.ingestEvent(buildEvent("evt-race-expiry"));
    assert.equal(createCalls, 1);
    assert.equal(res.deduplicated, false);
    assert.equal(res.incident.id, TEST_INCIDENT_ID);

    // Ensure PENDING sentinel constant matches expectation
    assert.equal(VIOLATION_DEDUP_PENDING_VALUE, "PENDING");
  });
});
