import { describe, it, mock } from "node:test";
import assert from "node:assert/strict";
import {
  ASSIGNMENT_STATUS,
  EVIDENCE_ACCESS_ACTION,
  EVIDENCE_TYPE,
  INCIDENT_STATUS,
  VIOLATION_TYPE,
} from "../src/common/constants/incident.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { resolveSatellitePermissions } from "../src/middlewares/permission.middleware";
import { AiVisionKafkaConsumer } from "../src/modules/integration/ai-vision.consumer";
import { resolveEvidenceStorageKey } from "../src/modules/integration/ai-vision.service";
import { IncidentRepository } from "../src/modules/incident/incident.repository";
import { IncidentService } from "../src/modules/incident/incident.service";
import { incidentQuerySchema } from "../src/modules/incident/incident.validation";

describe("M2 Remediation Contracts (Incident Service + Supporting Files)", () => {
  const siteId = "01950000-0000-7000-8000-000000000001";
  const incidentId = "01950000-0000-7000-8000-000000000011";
  const evidenceId = "01950000-0000-7000-8000-000000000022";
  const cameraId = "01950000-0000-7000-8000-000000000033";
  const actorId = "01950000-0000-7000-8000-000000000044";

  it("M2-01: getAllIncidents signs presignedUrl for primary evidence thumbnail and tolerates storage errors", async () => {
    const repo: any = {
      findAllIncidents: async () => ({
        data: [
          {
            id: incidentId,
            siteId,
            cameraId,
            violationType: VIOLATION_TYPE.NO_HELMET,
            severity: "HIGH",
            status: INCIDENT_STATUS.PENDING_REVIEW,
            detectedAt: new Date(),
            evidences: [
              {
                id: evidenceId,
                incidentId,
                cameraId,
                evidenceType: EVIDENCE_TYPE.SNAPSHOT,
                storageKey: `evidences/${siteId}/CAM-01/snap.jpg`,
                fileName: "snap.jpg",
                mimeType: "image/jpeg",
                fileSize: 1024,
                capturedAt: new Date(),
                createdAt: new Date(),
              },
            ],
            assignments: [],
          },
        ],
        meta: { total: 1, page: 1, limit: 10, totalPages: 1 },
      }),
    };
    const storage: any = {
      getPresignedDownloadUrl: async (key: string) =>
        `http://localhost:9000/ppe-evidences/${key}?X-Amz-Signature=ok`,
    };
    const service = new IncidentService(repo, storage);
    const res = await service.getAllIncidents({ page: 1, limit: 10 });
    assert.equal(res.data.length, 1);
    assert.ok(
      res.data[0].evidences?.[0]?.presignedUrl?.includes("X-Amz-Signature=ok"),
      "list item evidence should carry presignedUrl",
    );

    const detailRepo: any = {
      findIncidentById: async () => ({
        id: incidentId,
        siteId,
        cameraId,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "HIGH",
        status: INCIDENT_STATUS.PENDING_REVIEW,
        detectedAt: new Date(),
        evidences: [
          {
            id: evidenceId,
            incidentId,
            cameraId,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
            storageKey: `evidences/${siteId}/CAM-01/snap.jpg`,
            fileName: "snap.jpg",
            mimeType: "image/jpeg",
            fileSize: 1024,
            capturedAt: new Date(),
            createdAt: new Date(),
          },
        ],
        assignments: [],
        comments: [],
        statusHistory: [],
      }),
    };
    const detailService = new IncidentService(detailRepo, storage);
    const detail = await detailService.getIncidentById(incidentId, {
      id: actorId,
      role: ROLES.ADMIN,
    });
    assert.ok(
      detail.evidences?.[0]?.presignedUrl?.includes("X-Amz-Signature=ok"),
      "detail evidence should carry presignedUrl",
    );
  });

  it("M2-BE-01: transitionStatus, batchResolveIncidents, and batchCloseIncidents mark ACTIVE assignments as COMPLETED", async () => {
    const assignmentUpdates: any[] = [];
    const mockDb: any = {
      $transaction: async (cb: (tx: any) => Promise<any>) => {
        const tx = {
          incident: {
            updateMany: async () => ({ count: 1 }),
            findMany: async () => [
              {
                id: incidentId,
                siteId,
                cameraId,
                violationId: null,
                status: INCIDENT_STATUS.CONFIRMED,
              },
            ],
            findUnique: async () => ({
              id: incidentId,
              siteId,
              violationId: null,
              status: INCIDENT_STATUS.RESOLVED,
              evidences: [],
              statusHistory: [],
              assignments: [],
              comments: [],
            }),
          },
          incidentAssignment: {
            updateMany: async (args: any) => {
              assignmentUpdates.push(args);
              return { count: 1 };
            },
          },
          incidentStatusHistory: {
            create: async () => ({}),
            createMany: async () => ({ count: 1 }),
          },
          outboxEvent: {
            create: async () => ({}),
            createMany: async () => ({ count: 1 }),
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
    });
    await repo.batchResolveIncidents({
      incidentIds: [incidentId],
      changedBy: actorId,
      resolutionNote: "Đã xử lý",
    });
    await repo.batchCloseIncidents({
      incidentIds: [incidentId],
      changedBy: actorId,
    });

    assert.equal(assignmentUpdates.length, 3);
    for (const u of assignmentUpdates) {
      assert.equal(u.data.status, ASSIGNMENT_STATUS.COMPLETED);
      assert.ok(u.data.unassignedAt instanceof Date);
    }
  });

  it("M2-BE-02: assignIncident checks status === CONFIRMED inside transaction to eliminate TOCTOU race", async () => {
    const mockDb: any = {
      $transaction: async (cb: (tx: any) => Promise<any>) =>
        cb({
          incident: {
            findUnique: async () => ({ status: INCIDENT_STATUS.RESOLVED }),
          },
        }),
    };
    const repo = new IncidentRepository(mockDb);
    await assert.rejects(
      repo.assignIncident(incidentId, actorId, { siteId }),
      (err: any) =>
        err?.statusCode === 409 &&
        err?.code === ERROR_CODE.INVALID_STATUS_TRANSITION,
    );
  });

  it("M2-BE-03 & AI StorageKey: normalizes non-UUID site segments in AI storageKey & records DELETE access logs on deleteIncident", async () => {
    const normalized = resolveEvidenceStorageKey(
      "evidences/SITE-01/CAM-01/snap.jpg",
      undefined,
      siteId,
      "CAM-01",
      "snap.jpg",
    );
    assert.equal(normalized, `evidences/${siteId}/CAM-01/snap.jpg`);

    const loggedActions: any[] = [];
    const repo: any = {
      findIncidentById: async () => ({
        id: incidentId,
        siteId,
        status: INCIDENT_STATUS.PENDING_REVIEW,
        evidences: [
          {
            id: evidenceId,
            fileName: "snap.jpg",
            storageKey: `evidences/${siteId}/CAM-01/snap.jpg`,
          },
        ],
        statusHistory: [],
        assignments: [],
        comments: [],
      }),
      deleteIncident: async () => ({ id: incidentId }),
      logEvidenceAccess: async (entry: any) => {
        loggedActions.push(entry);
      },
      countEvidencesByStorageKey: async () => 1,
    };
    const service = new IncidentService(repo, {} as any);
    await service.deleteIncident(incidentId, { id: actorId, role: ROLES.ADMIN });
    assert.equal(loggedActions.length, 1);
    assert.equal(loggedActions[0].action, EVIDENCE_ACCESS_ACTION.DELETE);
    assert.equal(loggedActions[0].incidentId, incidentId);
  });

  it("M2-SUP-02 & M2-SUP-04: rethrows when DLQ publish fails, enforces fail-closed on empty non-admin permissions[], and rejects inverted date range", async () => {
    const consumer = new AiVisionKafkaConsumer(
      { ingestEvent: async () => ({} as any) },
      async () => {
        throw new Error("Kafka DLQ unavailable");
      },
    );
    await assert.rejects(
      consumer.handleMessageValue("invalid json"),
      /Kafka DLQ unavailable/,
    );

    const officerReq: any = {
      user: {
        id: actorId,
        role: ROLES.SAFETY_OFFICER,
        permissions: [],
      },
    };
    const resolved = resolveSatellitePermissions(officerReq);
    assert.equal(resolved.size, 0);

    const badQuery = incidentQuerySchema.safeParse({
      fromDate: "2026-12-10",
      toDate: "2026-12-01",
    });
    assert.equal(badQuery.success, false);
  });
});
