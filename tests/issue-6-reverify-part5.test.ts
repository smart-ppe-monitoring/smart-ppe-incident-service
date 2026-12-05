import { describe, it, mock } from "node:test";
import assert from "node:assert/strict";
import sharp from "sharp";
import { uuidv7 } from "uuidv7";
import { incidentPrisma } from "../src/database/incident.client";
import { IncidentRepository } from "../src/modules/incident/incident.repository";
import { IncidentService } from "../src/modules/incident/incident.service";
import { directUploadEvidenceSchema } from "../src/modules/incident/evidence-storage.validation";
import {
  EVIDENCE_ACCESS_ACTION,
  EVIDENCE_TYPE,
  INCIDENT_OUTBOX_EVENT,
  INCIDENT_SEVERITY,
  INCIDENT_STATUS,
  VIOLATION_TYPE,
} from "../src/common/constants/incident.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("Issue #6 ([Re-verify Phần 5]): EvidenceAccessLog preservation, fail-closed sharedEvidence, updateIncident guard & upload verification", () => {
  const siteA = "11111111-1111-4111-8111-111111111111";
  const siteB = "22222222-2222-4222-8222-222222222222";
  const cameraA = "33333333-3333-4333-8333-333333333333";
  const incId1 = "44444444-4444-4444-8444-444444444444";
  const incId2 = "55555555-5555-4555-8555-555555555555";
  const actorManagerA = "66666666-6666-4666-8666-666666666666";
  const actorOfficerA = "77777777-7777-4777-8777-777777777777";
  const actorManagerB = "88888888-8888-4888-8888-888888888888";

  it("1. Live DB (ppe_incident_db): preserves VIEW/VERIFY/DELETE EvidenceAccessLog rows after single & batch evidence deletion with BOLA guard", async (t) => {
    try {
      await incidentPrisma.$queryRaw`SELECT 1`;
    } catch {
      t.skip("PostgreSQL ppe_incident_db unavailable in this environment");
      return;
    }

    const liveIncidentId = uuidv7();
    const liveEvSingleId = uuidv7();
    const liveEvBatchId = uuidv7();
    const keySingle = `evidences/${siteA}/${cameraA}/2026/12/05/${liveIncidentId}/single.jpg`;
    const keyBatch = `evidences/${siteA}/${cameraA}/2026/12/05/${liveIncidentId}/batch.jpg`;

    const repo = new IncidentRepository(incidentPrisma);
    const noopStorage = {
      verifyChecksum: async () => ({
        isValid: true,
        actualChecksum: "abc",
        expectedChecksum: "abc",
      }),
      deleteObject: async () => {},
    } as any;
    const noopIdentity = {
      getSiteUserMap: async () => new Map(),
    } as any;
    const service = new IncidentService(
      repo,
      noopStorage,
      undefined,
      noopIdentity,
    );

    const managerA = {
      id: actorManagerA,
      role: ROLES.SAFETY_MANAGER,
      siteIds: [siteA],
    };
    const managerB = {
      id: actorManagerB,
      role: ROLES.SAFETY_MANAGER,
      siteIds: [siteB],
    };
    const adminUser = {
      id: uuidv7(),
      role: ROLES.ADMIN,
    };

    try {
      await incidentPrisma.incident.create({
        data: {
          id: liveIncidentId,
          siteId: siteA,
          cameraId: cameraA,
          violationType: VIOLATION_TYPE.NO_HELMET,
          severity: INCIDENT_SEVERITY.HIGH,
          status: INCIDENT_STATUS.CONFIRMED,
          detectedAt: new Date("2026-12-05T08:00:00.000Z"),
        },
      });

      await incidentPrisma.evidence.createMany({
        data: [
          {
            id: liveEvSingleId,
            incidentId: liveIncidentId,
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
            storageKey: keySingle,
            fileName: "single.jpg",
            mimeType: "image/jpeg",
            fileSize: BigInt(1024),
            capturedAt: new Date("2026-12-05T08:00:00.000Z"),
          },
          {
            id: liveEvBatchId,
            incidentId: liveIncidentId,
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.REFERENCE_SNAPSHOT,
            storageKey: keyBatch,
            fileName: "batch.jpg",
            mimeType: "image/jpeg",
            fileSize: BigInt(2048),
            capturedAt: new Date("2026-12-05T08:00:05.000Z"),
          },
        ],
      });

      await incidentPrisma.evidenceMetadata.create({
        data: {
          evidenceId: liveEvSingleId,
          checksum: "abc",
        },
      });

      // Log VIEW + VERIFY before deletion
      await service.getEvidenceById(liveEvSingleId, actorOfficerA, managerA);
      await service.verifyEvidenceIntegrity(liveEvSingleId, managerA, actorManagerA);
      await new Promise((r) => setTimeout(r, 30));

      // Delete single evidence & batch delete second evidence
      await service.deleteEvidence(liveEvSingleId, managerA);
      const batchRes = await service.batchDeleteEvidences(
        { ids: [liveEvBatchId] },
        managerA,
      );
      assert.equal(batchRes.deletedCount, 1);

      // Evidences must be removed from evidences table
      const remainingEvidences = await incidentPrisma.evidence.count({
        where: { id: { in: [liveEvSingleId, liveEvBatchId] } },
      });
      assert.equal(remainingEvidences, 0);

      // Access logs for single evidence (VIEW, VERIFY, DELETE) must ALL remain intact with snapshot metadata
      const singleLogs = await incidentPrisma.evidenceAccessLog.findMany({
        where: { evidenceId: liveEvSingleId },
        orderBy: { accessedAt: "asc" },
      });
      assert.ok(singleLogs.length >= 3, `Expected >= 3 preserved logs, got ${singleLogs.length}`);
      const actions = new Set(singleLogs.map((l) => l.action));
      assert.ok(actions.has(EVIDENCE_ACCESS_ACTION.VIEW));
      assert.ok(actions.has(EVIDENCE_ACCESS_ACTION.VERIFY));
      assert.ok(actions.has(EVIDENCE_ACCESS_ACTION.DELETE));
      for (const row of singleLogs) {
        assert.equal(row.incidentId, liveIncidentId);
        assert.equal(row.siteId, siteA);
        assert.equal(row.fileName, "single.jpg");
        assert.equal(row.storageKey, keySingle);
      }

      // Access log for batch-deleted evidence must also be preserved
      const batchLogs = await incidentPrisma.evidenceAccessLog.findMany({
        where: { evidenceId: liveEvBatchId },
      });
      assert.equal(batchLogs.length, 1);
      assert.equal(batchLogs[0].action, EVIDENCE_ACCESS_ACTION.DELETE);
      assert.equal(batchLogs[0].siteId, siteA);
      assert.equal(batchLogs[0].storageKey, keyBatch);

      // Reading access logs after evidence deletion succeeds for authorized siteA manager & ADMIN
      const fetchedByMgr = await service.getEvidenceAccessLogs(
        liveEvSingleId,
        { page: 1, limit: 20 },
        managerA,
      );
      assert.ok(fetchedByMgr.data.length >= 3);

      const fetchedByAdmin = await service.getEvidenceAccessLogs(
        liveEvBatchId,
        { page: 1, limit: 20 },
        adminUser,
      );
      assert.equal(fetchedByAdmin.data.length, 1);

      // Reading access logs of deleted evidence from another site must fail closed 403 FORBIDDEN
      await assert.rejects(
        () => service.getEvidenceAccessLogs(liveEvSingleId, {}, managerB),
        (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      // Truly non-existent evidence without any logs returns 404
      await assert.rejects(
        () => service.getEvidenceAccessLogs(uuidv7(), {}, adminUser),
        (err: any) => err instanceof AppError && err.statusCode === 404 && err.code === ERROR_CODE.EVIDENCE_NOT_FOUND,
      );
    } finally {
      await incidentPrisma.evidenceAccessLog
        .deleteMany({
          where: { evidenceId: { in: [liveEvSingleId, liveEvBatchId] } },
        })
        .catch(() => {});
      await incidentPrisma.incident
        .deleteMany({ where: { id: liveIncidentId } })
        .catch(() => {});
    }
  });

  it("2. batchResolveIncidents fails closed on non-UUID/malformed sharedEvidence.storageKey in both service and repository", async () => {
    const repo = new IncidentRepository({
      $transaction: async (cb: any) =>
        cb({
          incident: {
            findMany: async () => [
              { id: incId1, siteId: siteA, cameraId: cameraA, status: INCIDENT_STATUS.CONFIRMED },
              { id: incId2, siteId: siteA, cameraId: cameraA, status: INCIDENT_STATUS.CONFIRMED },
            ],
            updateMany: async () => ({ count: 2 }),
          },
        }),
    } as any);
    const service = new IncidentService(repo);
    const managerA = {
      id: actorManagerA,
      role: ROLES.SAFETY_MANAGER,
      siteIds: [siteA],
    };

    for (const badKey of [
      "evidences/custom-prefix/file.jpg",
      "evidences/only-two-parts",
      `evidences/${siteA}/`,
    ]) {
      await assert.rejects(
        () =>
          service.batchResolveIncidents(
            {
              ids: [incId1, incId2],
              resolutionNote: "Done",
              sharedEvidence: {
                storageKey: badKey,
                fileName: "file.jpg",
                mimeType: "image/jpeg",
              },
            },
            actorManagerA,
            ROLES.SAFETY_MANAGER,
            managerA,
          ),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 400 &&
          err.code === ERROR_CODE.VALIDATION_ERROR,
        `Service must reject malformed sharedEvidence.storageKey: ${badKey}`,
      );

      await assert.rejects(
        () =>
          repo.batchResolveIncidents({
            incidentIds: [incId1, incId2],
            changedBy: actorManagerA,
            resolutionNote: "Done",
            sharedEvidence: {
              storageKey: badKey,
              fileName: "file.jpg",
              mimeType: "image/jpeg",
            },
          }),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 400 &&
          err.code === ERROR_CODE.VALIDATION_ERROR,
        `Repository must reject malformed sharedEvidence.storageKey: ${badKey}`,
      );
    }

    // Mismatched site in repo (e.g. ADMIN resolving siteA incidents with siteB key) must also fail
    await assert.rejects(
      () =>
        repo.batchResolveIncidents({
          incidentIds: [incId1],
          changedBy: actorManagerA,
          resolutionNote: "Done",
          sharedEvidence: {
            storageKey: `evidences/${siteB}/shared.jpg`,
            fileName: "shared.jpg",
            mimeType: "image/jpeg",
          },
        }),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );
  });

  it("3. updateIncident restricts non-manager to assigned incidents, locks violationType/severity post-resolution, and writes history + outbox", async () => {
    const historyCreated: any[] = [];
    const outboxCreated: any[] = [];
    let currentIncident: any = {
      id: incId1,
      siteId: siteA,
      cameraId: cameraA,
      violationType: VIOLATION_TYPE.NO_HELMET,
      severity: INCIDENT_SEVERITY.HIGH,
      status: INCIDENT_STATUS.CONFIRMED,
      description: "Initial",
      evidences: [],
      statusHistory: [],
    };
    let assignedFlag = false;

    const mockPrisma = {
      incident: {
        findUnique: async () => ({ ...currentIncident }),
      },
      incidentAssignment: {
        findFirst: async () => (assignedFlag ? { id: "asg-1" } : null),
      },
      $transaction: async (cb: any) => {
        const tx = {
          incident: {
            update: async (args: any) => {
              currentIncident = {
                ...currentIncident,
                ...(args.data.violationType !== undefined
                  ? { violationType: args.data.violationType }
                  : {}),
                ...(args.data.severity !== undefined
                  ? { severity: args.data.severity }
                  : {}),
                ...(args.data.description !== undefined
                  ? { description: args.data.description }
                  : {}),
              };
              return { ...currentIncident, statusHistory: [...historyCreated] };
            },
          },
          incidentStatusHistory: {
            create: async (args: any) => {
              const entry = { id: `hist-${historyCreated.length + 1}`, ...args.data };
              historyCreated.push(entry);
              return entry;
            },
          },
          outboxEvent: {
            create: async (args: any) => {
              outboxCreated.push(args.data);
              return { id: `out-${outboxCreated.length}`, ...args.data };
            },
          },
        };
        return cb(tx);
      },
    };

    const repo = new IncidentRepository(mockPrisma);
    const service = new IncidentService(repo);
    const officerA = {
      id: actorOfficerA,
      role: ROLES.SAFETY_OFFICER,
      siteIds: [siteA],
    };
    const managerA = {
      id: actorManagerA,
      role: ROLES.SAFETY_MANAGER,
      siteIds: [siteA],
    };

    // Unassigned SAFETY_OFFICER blocked 403
    await assert.rejects(
      () => service.updateIncident(incId1, { description: "Officer edit" }, officerA),
      (err: any) => err instanceof AppError && err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
    );

    // Assigned SAFETY_OFFICER allowed on CONFIRMED and writes history + outbox
    assignedFlag = true;
    const updatedByOfficer = await service.updateIncident(
      incId1,
      { severity: INCIDENT_SEVERITY.CRITICAL, description: "Confirmed escalation" },
      officerA,
    );
    assert.equal(updatedByOfficer.severity, INCIDENT_SEVERITY.CRITICAL);
    assert.equal(historyCreated.length, 1);
    assert.equal(historyCreated[0].oldStatus, INCIDENT_STATUS.CONFIRMED);
    assert.equal(historyCreated[0].newStatus, INCIDENT_STATUS.CONFIRMED);
    assert.equal(historyCreated[0].changedBy, actorOfficerA);
    assert.ok(historyCreated[0].reason.includes("Cập nhật thông tin sự cố"));
    assert.equal(outboxCreated.length, 1);
    assert.equal(outboxCreated[0].eventType, INCIDENT_OUTBOX_EVENT.STATUS_CHANGED);
    assert.equal(outboxCreated[0].payload.action, "INCIDENT_METADATA_UPDATED");
    assert.deepEqual(outboxCreated[0].payload.changedFields, ["severity", "description"]);

    // Move to RESOLVED: safety officer blocked 403 even if assigned; manager blocked 400 from changing violationType/severity; manager CAN update description
    currentIncident.status = INCIDENT_STATUS.RESOLVED;
    await assert.rejects(
      () => service.updateIncident(incId1, { description: "Post-resolve note" }, officerA),
      (err: any) => err instanceof AppError && err.statusCode === 403,
    );

    await assert.rejects(
      () =>
        service.updateIncident(
          incId1,
          { violationType: VIOLATION_TYPE.NO_VEST },
          managerA,
        ),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.BAD_REQUEST,
    );

    currentIncident.status = INCIDENT_STATUS.DISMISSED;
    await assert.rejects(
      () =>
        service.updateIncident(
          incId1,
          { severity: INCIDENT_SEVERITY.LOW },
          { id: actorManagerA, role: ROLES.ADMIN },
        ),
      (err: any) => err instanceof AppError && err.statusCode === 400 && err.code === ERROR_CODE.BAD_REQUEST,
    );

    const updatedNote = await service.updateIncident(
      incId1,
      { description: "Post-dismissed note" },
      managerA,
    );
    assert.equal(updatedNote.description, "Post-dismissed note");
    assert.equal(historyCreated.length, 2);
    assert.equal(outboxCreated.length, 2);
  });

  it("4. directUploadEvidenceSchema & uploadEvidenceDirect reject VIDEO_CLIP and non-image MIME before Sharp/storage", async () => {
    const parsedVideo = directUploadEvidenceSchema.safeParse({
      incidentId: incId1,
      cameraId: cameraA,
      evidenceType: EVIDENCE_TYPE.VIDEO_CLIP,
    });
    assert.equal(parsedVideo.success, false);

    const parsedSnapshot = directUploadEvidenceSchema.safeParse({
      incidentId: incId1,
      cameraId: cameraA,
      evidenceType: EVIDENCE_TYPE.SNAPSHOT,
    });
    assert.equal(parsedSnapshot.success, true);

    let storageUploads = 0;
    const mockRepo: any = {
      findIncidentById: async () => ({
        id: incId1,
        siteId: siteA,
        cameraId: cameraA,
        status: INCIDENT_STATUS.CONFIRMED,
      }),
      createEvidence: async (data: any) => ({ id: "ev-ok", ...data }),
    };
    const mockStorage: any = {
      generateStorageKey: () => `evidences/${siteA}/${cameraA}/snap.png`,
      uploadBuffer: async () => {
        storageUploads++;
        return { fileSize: 100, checksum: "abc" };
      },
    };
    const service = new IncidentService(mockRepo, mockStorage);
    const validPng = await sharp({
      create: { width: 2, height: 2, channels: 3, background: { r: 1, g: 2, b: 3 } },
    })
      .png()
      .toBuffer();

    await assert.rejects(
      () =>
        service.uploadEvidenceDirect(
          {
            incidentId: incId1,
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.VIDEO_CLIP as any,
          },
          {
            buffer: Buffer.from("ftypmp42"),
            originalname: "clip.mp4",
            mimetype: "video/mp4",
            size: 8,
          },
          actorManagerA,
          { id: actorManagerA, role: ROLES.ADMIN },
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    await assert.rejects(
      () =>
        service.uploadEvidenceDirect(
          {
            incidentId: incId1,
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
          },
          {
            buffer: Buffer.from("%PDF-1.4"),
            originalname: "doc.pdf",
            mimetype: "application/pdf",
            size: 8,
          },
          actorManagerA,
          { id: actorManagerA, role: ROLES.ADMIN },
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    assert.equal(storageUploads, 0);

    const created = await service.uploadEvidenceDirect(
      {
        incidentId: incId1,
        cameraId: cameraA,
        evidenceType: EVIDENCE_TYPE.SNAPSHOT,
      },
      {
        buffer: validPng,
        originalname: "snap.png",
        mimetype: "image/png",
        size: validPng.length,
      },
      actorManagerA,
      { id: actorManagerA, role: ROLES.ADMIN },
    );
    assert.equal(created.id, "ev-ok");
    assert.equal(storageUploads, 1);
  });

  it("5. addEvidence verifies object via HeadObject, rejects missing/empty/mismatched checksum, and overrides spoofed client fileSize", async () => {
    const validKey = `evidences/${siteA}/${cameraA}/2026/12/05/${incId1}/snap.jpg`;
    let headMockResult: any = { exists: false, contentLength: 0 };
    let createdPayload: any = null;

    const mockRepo: any = {
      findIncidentById: async () => ({
        id: incId1,
        siteId: siteA,
        status: INCIDENT_STATUS.CONFIRMED,
      }),
      createEvidence: async (data: any) => {
        createdPayload = data;
        return { id: "ev-head-1", ...data };
      },
    };
    const mockStorage: any = {
      headObject: mock.fn(async () => headMockResult),
    };

    const service = new IncidentService(mockRepo, mockStorage);
    const adminUser = { id: actorManagerA, role: ROLES.ADMIN };

    // Missing object in MinIO/S3 -> 400 FILE_NOT_FOUND
    await assert.rejects(
      () =>
        service.addEvidence(
          incId1,
          {
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
            storageKey: validKey,
            fileName: "snap.jpg",
            mimeType: "image/jpeg",
            fileSize: 1234,
            capturedAt: new Date(),
          },
          adminUser,
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.FILE_NOT_FOUND,
    );

    // Empty 0-byte object -> 400 VALIDATION_ERROR
    headMockResult = { exists: true, contentLength: 0, contentType: "image/jpeg" };
    await assert.rejects(
      () =>
        service.addEvidence(
          incId1,
          {
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
            storageKey: validKey,
            fileName: "snap.jpg",
            mimeType: "image/jpeg",
            fileSize: 999,
            capturedAt: new Date(),
          },
          adminUser,
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // Mismatched checksum against S3 metadata -> 400 VALIDATION_ERROR
    headMockResult = {
      exists: true,
      contentLength: 49152,
      contentType: "image/jpeg",
      sha256Checksum: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    };
    await assert.rejects(
      () =>
        service.addEvidence(
          incId1,
          {
            cameraId: cameraA,
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
            storageKey: validKey,
            fileName: "snap.jpg",
            mimeType: "image/jpeg",
            fileSize: 1,
            capturedAt: new Date(),
            metadata: { checksum: "bbbb" },
          },
          adminUser,
        ),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 400 &&
        err.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // Valid object overrides client spoofed fileSize=1 with actual HeadObject contentLength=49152
    const saved = await service.addEvidence(
      incId1,
      {
        cameraId: cameraA,
        evidenceType: EVIDENCE_TYPE.SNAPSHOT,
        storageKey: validKey,
        fileName: "snap.jpg",
        mimeType: "image/jpeg",
        fileSize: 1,
        capturedAt: new Date(),
      },
      adminUser,
    );
    assert.equal(saved.fileSize, 49152);
    assert.equal(createdPayload.fileSize, 49152);
    assert.equal(
      createdPayload.metadata.checksum,
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
  });
});
