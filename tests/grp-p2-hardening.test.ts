import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { IncidentService } from "../src/modules/incident/incident.service";
import { AiVisionIntegrationService } from "../src/modules/integration/ai-vision.service";
import { AiVisionKafkaConsumer } from "../src/modules/integration/ai-vision.consumer";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { KAFKA_TOPICS } from "../src/common/constants/kafka.constant";

describe("GRP-P2-02 Incident Service Hardening", () => {
  const siteA = "018f0000-0000-7000-8000-000000000001";
  const incId = "018f0000-0000-7000-8000-000000000099";

  it("rejects non-UUID or malformed evidences/<prefix>/... storageKey in createIncident and addEvidence (fail-closed)", async () => {
    const service = new IncidentService(
      {
        findIncidentById: async () => ({
          id: incId,
          siteId: siteA,
          status: "OPEN",
        }),
      } as any,
    );

    await assert.rejects(
      () =>
        service.createIncident(
          {
            siteId: siteA,
            cameraId: "018f0000-0000-7000-8000-000000000002",
            violationType: "NO_HELMET",
            severity: "HIGH",
            initialEvidence: {
              evidenceType: "SNAPSHOT",
              storageKey: "evidences/non-uuid-prefix/leak.jpg",
              bucket: "ppe-evidences",
            } as any,
          } as any,
          "actor-1",
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    await assert.rejects(
      () =>
        service.addEvidence(
          incId,
          {
            evidenceType: "SNAPSHOT",
            storageKey: "evidences/short.jpg",
          } as any,
          { id: "actor-1", role: "ADMIN" } as any,
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );
  });

  it("deleteIncident deletes DB record BEFORE removing MinIO objects (prevents data loss on DB failure)", async () => {
    const callOrder: string[] = [];
    const service = new IncidentService(
      {
        findIncidentById: async () => ({
          id: incId,
          siteId: siteA,
          status: "OPEN",
          evidences: [{ id: "ev-1", storageKey: `evidences/${siteA}/cam/snap.jpg` }],
        }),
        countEvidencesByStorageKey: async () => 0,
        deleteIncident: async () => {
          callOrder.push("db.delete");
          return { id: incId };
        },
      } as any,
      {
        deleteObject: async () => {
          callOrder.push("minio.delete");
        },
      } as any,
    );

    await service.deleteIncident(incId);
    assert.deepStrictEqual(callOrder, ["db.delete", "minio.delete"]);

    // When DB delete throws, MinIO must NEVER be touched
    const abortedCalls: string[] = [];
    const failingService = new IncidentService(
      {
        findIncidentById: async () => ({
          id: incId,
          siteId: siteA,
          status: "OPEN",
          evidences: [{ id: "ev-1", storageKey: `evidences/${siteA}/cam/snap.jpg` }],
        }),
        deleteIncident: async () => {
          abortedCalls.push("db.delete.fail");
          throw new Error("DB constraint failure");
        },
      } as any,
      {
        deleteObject: async () => {
          abortedCalls.push("minio.delete");
        },
      } as any,
    );

    await assert.rejects(() => failingService.deleteIncident(incId), /DB constraint failure/);
    assert.deepStrictEqual(abortedCalls, ["db.delete.fail"]);
  });

  it("mapViolationType throws 422 on unknown AI violation type instead of misclassifying as NO_HELMET", async () => {
    const aiSvc = new AiVisionIntegrationService(
      {} as any,
      {
        lookupCamera: async () => ({
          id: "cam-1",
          code: "CAM-01",
          siteId: siteA,
          name: "Cam 01",
        }),
      } as any,
    );

    await assert.rejects(
      () =>
        aiSvc.ingestEvent({
          cameraCode: "CAM-01",
          timestamp: new Date().toISOString(),
          evidence: {
            snapshotUrl: "https://cdn.example.com/snap.jpg",
          },
          detections: [],
          violations: [
            {
              violationType: "NO_HARNESS",
              severity: "HIGH",
              confidence: 0.9,
            },
          ],
        } as any),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 422 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );
  });

  it("AiVisionKafkaConsumer routes non-retryable poison pills to DLQ and wires CRASH reconnect", async () => {
    const dlqRecords: any[] = [];
    const consumer = new AiVisionKafkaConsumer(
      { ingestEvent: async () => ({} as any) },
      async (rec) => {
        dlqRecords.push(rec);
      },
    );

    const res = await consumer.handleMessageValue("{not valid json");
    assert.equal(res.success, false);
    assert.equal(res.retryable, false);
    assert.equal(dlqRecords.length, 1);
    assert.equal(dlqRecords[0].topic, KAFKA_TOPICS.PPE_DEAD_LETTER_QUEUE);

    const repoSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/modules/incident/incident.repository.ts"),
      "utf8",
    );
    assert.match(repoSrc, /orderBy:\s*\[\{\s*capturedAt:\s*"asc"/);

    const consumerSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/modules/integration/ai-vision.consumer.ts"),
      "utf8",
    );
    assert.match(consumerSrc, /this\.consumer\.events\.CRASH/);
  });
});
