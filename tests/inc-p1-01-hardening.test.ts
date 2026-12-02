import { describe, it } from "node:test";
import assert from "node:assert/strict";
import sharp from "sharp";
import { uuidv7 } from "uuidv7";
import { IncidentService } from "../src/modules/incident/incident.service";
import { IncidentRepository } from "../src/modules/incident/incident.repository";
import { incidentPrisma } from "../src/database/incident.client";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";
import {
  INCIDENT_STATUS,
  INCIDENT_SEVERITY,
  VIOLATION_TYPE,
  EVIDENCE_TYPE,
} from "../src/common/constants/incident.constant";
import { ROLES } from "../src/common/constants/role.constant";

describe("INC-P1-01: Upload Validation, Optimistic Transition Locking & Analytics Summary", () => {
  const siteId = "01950000-0000-7000-8000-000000000101";
  const cameraId = "01950000-0000-7000-8000-000000000102";
  const incidentId = "01950000-0000-7000-8000-000000000103";
  const actorId = "01950000-0000-7000-8000-000000000104";

  it("uploadEvidenceDirect rejects spoofed HTML/text with image/jpeg BEFORE uploading to storage", async () => {
    let storageUploadCount = 0;
    let createEvidenceCount = 0;

    const mockRepo: any = {
      findIncidentById: async () => ({
        id: incidentId,
        siteId,
        cameraId,
        status: INCIDENT_STATUS.CONFIRMED,
      }),
      createEvidence: async (data: any) => {
        createEvidenceCount++;
        return { id: "ev-1", ...data };
      },
    };
    const mockStorage: any = {
      generateStorageKey: () => `evidences/${siteId}/snap.jpg`,
      uploadBuffer: async () => {
        storageUploadCount++;
        return { fileSize: 10, checksum: "abc" };
      },
    };

    const service = new IncidentService(mockRepo, mockStorage);
    const adminUser = { id: actorId, role: ROLES.ADMIN };

    await assert.rejects(
      () =>
        service.uploadEvidenceDirect(
          {
            incidentId,
            cameraId,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
          },
          {
            buffer: Buffer.from("<html><script>alert(1)</script></html>"),
            originalname: "evil.jpg",
            mimetype: "image/jpeg",
            size: 38,
          },
          actorId,
          adminUser,
        ),
      (err: any) => {
        assert.ok(err instanceof AppError);
        assert.equal(err.statusCode, 400);
        assert.equal(err.code, ERROR_CODE.VALIDATION_ERROR);
        return true;
      },
    );

    assert.equal(storageUploadCount, 0, "Storage uploadBuffer must NOT be called for invalid image payload");
    assert.equal(createEvidenceCount, 0);
  });

  it("uploadEvidenceDirect rejects filenames exceeding 255 chars and accepts valid raster image", async () => {
    let uploadedPayload: any = null;
    let savedEvidence: any = null;

    const mockRepo: any = {
      findIncidentById: async () => ({
        id: incidentId,
        siteId,
        cameraId,
        status: INCIDENT_STATUS.CONFIRMED,
      }),
      createEvidence: async (data: any) => {
        savedEvidence = data;
        return { id: "ev-valid-1", ...data };
      },
    };
    const mockStorage: any = {
      generateStorageKey: () => `evidences/${siteId}/valid.png`,
      uploadBuffer: async (key: string, buf: Buffer, mime: string) => {
        uploadedPayload = { key, size: buf.length, mime };
        return { fileSize: buf.length, checksum: "sha256-ok" };
      },
    };

    const service = new IncidentService(mockRepo, mockStorage);
    const adminUser = { id: actorId, role: ROLES.ADMIN };

    const validPng = await sharp({
      create: {
        width: 1,
        height: 1,
        channels: 3,
        background: { r: 255, g: 0, b: 0 },
      },
    })
      .png()
      .toBuffer();

    await assert.rejects(
      () =>
        service.uploadEvidenceDirect(
          {
            incidentId,
            cameraId,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
          },
          {
            buffer: validPng,
            originalname: `${"a".repeat(252)}.png`, // 256 chars
            mimetype: "image/png",
            size: validPng.length,
          },
          actorId,
          adminUser,
        ),
      (err: any) => {
        assert.ok(err instanceof AppError);
        assert.equal(err.statusCode, 400);
        assert.equal(err.code, ERROR_CODE.VALIDATION_ERROR);
        return true;
      },
    );
    assert.equal(uploadedPayload, null);

    const created = await service.uploadEvidenceDirect(
      {
        incidentId,
        cameraId,
        evidenceType: EVIDENCE_TYPE.SNAPSHOT,
      },
      {
        buffer: validPng,
        originalname: "snapshot.png",
        mimetype: "image/png",
        size: validPng.length,
      },
      actorId,
      adminUser,
    );

    assert.equal(created.id, "ev-valid-1");
    assert.ok(uploadedPayload);
    assert.equal(savedEvidence.metadata.width, 1);
    assert.equal(savedEvidence.metadata.height, 1);
  });

  it("transitionStatus and batch transitions throw 409 CONFLICT on concurrent state mismatch", async () => {
    const repoConflictTransition = new IncidentRepository({
      $transaction: async (cb: any) =>
        cb({
          incident: {
            updateMany: async () => ({ count: 0 }),
          },
        }),
    } as any);

    await assert.rejects(
      () =>
        repoConflictTransition.transitionStatus({
          incidentId,
          oldStatus: INCIDENT_STATUS.PENDING_REVIEW,
          newStatus: INCIDENT_STATUS.CONFIRMED,
          changedBy: actorId,
        }),
      (err: any) => {
        assert.ok(err instanceof AppError);
        assert.equal(err.statusCode, 409);
        assert.equal(err.code, ERROR_CODE.INVALID_STATUS_TRANSITION);
        return true;
      },
    );

    const repoConflictBatchReview = new IncidentRepository({
      $transaction: async (cb: any) =>
        cb({
          incident: {
            findMany: async () => [{ id: incidentId, siteId, status: INCIDENT_STATUS.PENDING_REVIEW }],
            updateMany: async () => ({ count: 0 }),
          },
        }),
    } as any);

    await assert.rejects(
      () =>
        repoConflictBatchReview.batchTransitionStatus({
          incidentIds: [incidentId],
          action: "CONFIRM",
          changedBy: actorId,
        }),
      (err: any) => err instanceof AppError && err.statusCode === 409 && err.code === ERROR_CODE.INVALID_STATUS_TRANSITION,
    );

    const repoConflictBatchResolve = new IncidentRepository({
      $transaction: async (cb: any) =>
        cb({
          incident: {
            findMany: async () => [
              { id: incidentId, siteId, cameraId, violationId: null, status: INCIDENT_STATUS.CONFIRMED },
            ],
            updateMany: async () => ({ count: 0 }),
          },
        }),
    } as any);

    await assert.rejects(
      () =>
        repoConflictBatchResolve.batchResolveIncidents({
          incidentIds: [incidentId],
          changedBy: actorId,
          resolutionNote: "Done",
        }),
      (err: any) => err instanceof AppError && err.statusCode === 409 && err.code === ERROR_CODE.INVALID_STATUS_TRANSITION,
    );

    const repoConflictBatchClose = new IncidentRepository({
      $transaction: async (cb: any) =>
        cb({
          incident: {
            findMany: async () => [{ id: incidentId, siteId, status: INCIDENT_STATUS.RESOLVED }],
            updateMany: async () => ({ count: 0 }),
          },
        }),
    } as any);

    await assert.rejects(
      () =>
        repoConflictBatchClose.batchCloseIncidents({
          incidentIds: [incidentId],
          changedBy: actorId,
        }),
      (err: any) => err instanceof AppError && err.statusCode === 409 && err.code === ERROR_CODE.INVALID_STATUS_TRANSITION,
    );
  });

  it("live DB concurrency: two concurrent transitionStatus calls on ppe_incident_db allow only 1 winner", async (t) => {
    let dbReady = false;
    try {
      await incidentPrisma.$queryRaw`SELECT 1`;
      dbReady = true;
    } catch {
      t.skip("PostgreSQL ppe_incident_db unavailable in this environment");
      return;
    }
    if (!dbReady) return;

    const repo = new IncidentRepository(incidentPrisma);
    const liveIncidentId = uuidv7();
    const detectedAt = new Date("2026-12-02T10:00:00.000Z");

    await incidentPrisma.incident.create({
      data: {
        id: liveIncidentId,
        siteId,
        cameraId,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: INCIDENT_SEVERITY.HIGH,
        status: INCIDENT_STATUS.PENDING_REVIEW,
        detectedAt,
      },
    });

    try {
      const results = await Promise.allSettled([
        repo.transitionStatus({
          incidentId: liveIncidentId,
          oldStatus: INCIDENT_STATUS.PENDING_REVIEW,
          newStatus: INCIDENT_STATUS.CONFIRMED,
          changedBy: actorId,
          reason: "Race 1",
        }),
        repo.transitionStatus({
          incidentId: liveIncidentId,
          oldStatus: INCIDENT_STATUS.PENDING_REVIEW,
          newStatus: INCIDENT_STATUS.DISMISSED,
          changedBy: actorId,
          reason: "Race 2",
        }),
      ]);

      const fulfilled = results.filter((r) => r.status === "fulfilled");
      const rejected = results.filter((r) => r.status === "rejected");

      assert.equal(fulfilled.length, 1, "Exactly 1 concurrent transition must win");
      assert.equal(rejected.length, 1, "Loser must fail with 409 CONFLICT");
      const err = (rejected[0] as PromiseRejectedResult).reason;
      assert.ok(err instanceof AppError);
      assert.equal(err.statusCode, 409);

      const historyCount = await incidentPrisma.incidentStatusHistory.count({
        where: { incidentId: liveIncidentId },
      });
      assert.equal(historyCount, 1, "Only 1 statusHistory entry may be persisted");
    } finally {
      await incidentPrisma.outboxEvent
        .deleteMany({ where: { aggregateId: liveIncidentId } })
        .catch(() => {});
      await incidentPrisma.incident
        .deleteMany({ where: { id: liveIncidentId } })
        .catch(() => {});
    }
  });

  it("getAnalyticsSummary aggregates > 1,000 incidents accurately without silent truncation", async () => {
    const cam1 = "01950000-0000-7000-8000-000000000201";
    const mockRows = Array.from({ length: 1250 }, (_, i) => ({
      cameraId: cam1,
      violationType: i % 2 === 0 ? VIOLATION_TYPE.NO_HELMET : VIOLATION_TYPE.NO_VEST,
      severity: i % 5 === 0 ? INCIDENT_SEVERITY.CRITICAL : INCIDENT_SEVERITY.HIGH,
      status:
        i % 4 === 0
          ? INCIDENT_STATUS.CONFIRMED
          : i % 4 === 1
            ? INCIDENT_STATUS.DISMISSED
            : INCIDENT_STATUS.PENDING_REVIEW,
      detectedAt: new Date("2026-12-01T08:00:00.000Z"),
      resolvedAt: null,
    }));

    const repo = new IncidentRepository({
      incident: {
        findMany: async () => mockRows,
      },
    } as any);

    const summary = await repo.getAnalyticsSummary({ siteId });
    assert.equal(summary.totalIncidents, 1250);
    assert.equal(summary.byCamera.length, 1);
    assert.equal(summary.byCamera[0].totalViolations, 1250);
    assert.equal(summary.byDate.length, 1);
    assert.equal(summary.byDate[0].totalIncidents, 1250);
  });
});
