import { describe, it } from "node:test";
import assert from "node:assert/strict";
import zlib from "node:zlib";
import {
  buildYoloClassMap,
  buildYoloDataYaml,
  buildZipArchive,
  convertDetectionsToYoloTxt,
  normalizeYoloClassName,
} from "../src/modules/incident/yolo-dataset.helper";
import { DatasetRetrainingService } from "../src/modules/incident/dataset-retraining.service";
import { IncidentService } from "../src/modules/incident/incident.service";
import { AiVisionIntegrationService } from "../src/modules/integration/ai-vision.service";
import {
  EVIDENCE_TYPE,
  INCIDENT_STATUS,
} from "../src/common/constants/incident.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";

const SITE_A = "01950000-0000-7000-8000-000000000001";
const SITE_B = "01950000-0000-7000-8000-000000000002";
const CAM_A = "01950000-0000-7000-8000-000000000011";
const INC_1 = "01950000-0000-7000-8000-000000000101";
const INC_2 = "01950000-0000-7000-8000-000000000102";
const ACTOR_ID = "01950000-0000-7000-8000-000000000999";

function readZipEntries(zipBuf: Buffer): Map<string, Buffer> {
  const result = new Map<string, Buffer>();
  let offset = 0;
  while (offset + 30 <= zipBuf.length) {
    const sig = zipBuf.readUInt32LE(offset);
    if (sig !== 0x04034b50) break;
    const method = zipBuf.readUInt16LE(offset + 8);
    const compSize = zipBuf.readUInt32LE(offset + 18);
    const nameLen = zipBuf.readUInt16LE(offset + 26);
    const extraLen = zipBuf.readUInt16LE(offset + 28);
    const name = zipBuf.subarray(offset + 30, offset + 30 + nameLen).toString("utf8");
    const dataStart = offset + 30 + nameLen + extraLen;
    const payload = zipBuf.subarray(dataStart, dataStart + compSize);
    result.set(name, method === 8 ? zlib.inflateRawSync(payload) : payload);
    offset = dataStart + compSize;
  }
  return result;
}

describe("YOLO dataset helper", () => {
  it("normalizes core classes, filters negative violation labels, and sorts extra classes deterministically", () => {
    assert.equal(normalizeYoloClassName("PERSON"), "person");
    assert.equal(normalizeYoloClassName("HARD_HAT"), "helmet");
    assert.equal(normalizeYoloClassName("safety-vest"), "safety_vest");
    assert.equal(normalizeYoloClassName("NO_HELMET"), null);
    assert.equal(normalizeYoloClassName("MISSING_VEST"), null);
    assert.equal(normalizeYoloClassName("RESTRICTED_AREA"), null);

    const { classNames, classToId } = buildYoloClassMap([
      {
        allDetections: [
          { class: "PERSON" },
          { class: "SAFETY_GOGGLES" },
          { class: "GLOVES" },
          { class: "NO_HELMET" },
        ],
      },
    ]);

    assert.deepEqual(classNames, [
      "person",
      "helmet",
      "safety_vest",
      "gloves",
      "safety_goggles",
    ]);
    assert.equal(classToId.get("person"), 0);
    assert.equal(classToId.get("helmet"), 1);
    assert.equal(classToId.get("safety_vest"), 2);
    assert.equal(classToId.get("gloves"), 3);
    assert.equal(classToId.get("safety_goggles"), 4);
  });

  it("converts normalized and pixel boxes into YOLO labels and supports empty hard-negative output", () => {
    const { classToId } = buildYoloClassMap([]);
    const txt = convertDetectionsToYoloTxt(
      {
        allDetections: [
          {
            class: "PERSON",
            box: { x: 0.1, y: 0.2, width: 0.4, height: 0.6 },
          },
          {
            class: "HARD_HAT",
            bbox: [640, 72, 768, 144],
          },
          {
            class: "NO_HELMET",
            box: { x: 0.1, y: 0.2, width: 0.1, height: 0.1 },
          },
        ],
      },
      classToId,
      { frameWidth: 1280, frameHeight: 720 },
    );

    const lines = txt.trim().split("\n");
    assert.equal(lines.length, 2);
    assert.equal(lines[0], "0 0.300000 0.500000 0.400000 0.600000");
    assert.equal(lines[1], "1 0.550000 0.150000 0.100000 0.100000");

    const empty = convertDetectionsToYoloTxt(
      { allDetections: [{ class: "PERSON", box: { x: 0.1, y: 0.1, width: 0.2, height: 0.2 } }] },
      classToId,
      { emptyLabel: true },
    );
    assert.equal(empty, "");

    const yaml = buildYoloDataYaml(["person", "helmet", "safety_vest"]);
    assert.match(yaml, /0: person/);
    assert.match(yaml, /2: safety_vest/);
  });

  it("creates a readable ZIP archive using STORE and DEFLATE", () => {
    const fakeJpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9]);
    const yaml = Buffer.from("path: .\ntrain: images\n", "utf8");
    const zip = buildZipArchive([
      { name: "data.yaml", data: yaml },
      { name: "images/false_alarm/sample.jpg", data: fakeJpg },
    ]);

    const entries = readZipEntries(zip);
    assert.equal(entries.size, 2);
    assert.deepEqual(entries.get("data.yaml"), yaml);
    assert.deepEqual(entries.get("images/false_alarm/sample.jpg"), fakeJpg);
  });
});

describe("AI Vision RAW_FRAME ingestion", () => {
  it("persists initialRawEvidence alongside SNAPSHOT and REFERENCE_SNAPSHOT", async () => {
    let capturedDto: any = null;
    const mockIncidentService = {
      createIncident: async (dto: any) => {
        capturedDto = dto;
        return {
          id: INC_1,
          status: INCIDENT_STATUS.PENDING_REVIEW,
          evidences: [],
        };
      },
    };
    const mockCameraClient = {
      lookupCamera: async () => ({
        id: CAM_A,
        siteId: SITE_A,
        code: "CAM-01",
      }),
    };

    const service = new AiVisionIntegrationService(
      mockIncidentService as any,
      mockCameraClient as any,
    );

    await service.ingestEvent({
      cameraId: CAM_A,
      siteId: SITE_A,
      timestamp: "2026-12-31T08:00:00.000Z",
      evidence: {
        snapshotUrl: `http://localhost:9000/ppe-evidences/evidences/${SITE_A}/CAM-01/snap.jpg`,
        objectKey: `evidences/${SITE_A}/CAM-01/snap.jpg`,
        rawSnapshotUrl: `http://localhost:9000/ppe-evidences/evidences/${SITE_A}/CAM-01/raw.jpg`,
        rawObjectKey: `evidences/${SITE_A}/CAM-01/raw.jpg`,
        rawChecksum: "b".repeat(64),
        rawFileSize: 4567,
        frameResolution: { width: 1280, height: 720 },
      },
      detections: [
        {
          class: "PERSON",
          confidence: 0.91,
          box: { x: 100, y: 100, width: 200, height: 400 },
        },
      ],
      violations: [
        {
          violationType: "NO_HELMET",
          severity: "HIGH",
          confidence: 0.91,
        },
      ],
    });

    assert.ok(capturedDto?.initialRawEvidence);
    assert.equal(capturedDto.initialRawEvidence.evidenceType, EVIDENCE_TYPE.RAW_FRAME);
    assert.equal(capturedDto.initialRawEvidence.fileSize, 4567);
    assert.equal(capturedDto.initialRawEvidence.metadata.checksum, "b".repeat(64));
  });
});

describe("RAW_FRAME visibility, RBAC, and MinIO cleanup", () => {
  it("hides RAW_FRAME from getIncidentById by default but exposes hasRawFrame and deletes RAW_FRAME on deleteIncident", async () => {
    const deletedKeys: string[] = [];
    const mockRepo = {
      findIncidentById: async () => ({
        id: INC_1,
        siteId: SITE_A,
        cameraId: CAM_A,
        status: INCIDENT_STATUS.PENDING_REVIEW,
        evidences: [
          { id: "ev-snap", evidenceType: EVIDENCE_TYPE.SNAPSHOT, storageKey: `evidences/${SITE_A}/snap.jpg`, fileName: "snap.jpg" },
          { id: "ev-raw", evidenceType: EVIDENCE_TYPE.RAW_FRAME, storageKey: `evidences/${SITE_A}/raw.jpg`, fileName: "raw.jpg" },
        ],
        comments: [],
        assignments: [],
        statusHistory: [],
      }),
      deleteIncident: async () => ({ id: INC_1 }),
      countEvidencesByStorageKey: async () => 0,
      logEvidenceAccess: async () => undefined,
    };
    const mockStorage = {
      getBucketName: () => "ppe-evidences",
      getDatasetBucketName: () => "ppe-datasets",
      getPresignedDownloadUrl: async (key: string) => `http://minio/${key}`,
      deleteObject: async (key: string) => {
        deletedKeys.push(key);
      },
    };

    const service = new IncidentService(mockRepo as any, mockStorage as any);
    const adminCtx = { id: ACTOR_ID, role: ROLES.ADMIN, permissions: [] };

    const detail = await service.getIncidentById(INC_1, adminCtx);
    assert.equal((detail as any).hasRawFrame, true);
    assert.equal((detail as any).evidences.length, 1);
    assert.equal((detail as any).evidences[0].evidenceType, EVIDENCE_TYPE.SNAPSHOT);

    await service.deleteIncident(INC_1, adminCtx);
    assert.deepEqual(deletedKeys.sort(), [
      `evidences/${SITE_A}/raw.jpg`,
      `evidences/${SITE_A}/snap.jpg`,
    ]);
  });

  it("blocks non-privileged users from querying evidenceType=RAW_FRAME", async () => {
    const mockRepo = {
      findAllEvidences: async () => ({ data: [], meta: { total: 0, page: 1, limit: 20, totalPages: 0 } }),
    };
    const service = new IncidentService(mockRepo as any, {} as any);

    await assert.rejects(
      () =>
        service.getAllEvidences(
          { evidenceType: EVIDENCE_TYPE.RAW_FRAME },
          {
            id: ACTOR_ID,
            role: ROLES.SAFETY_OFFICER,
            siteIds: [SITE_A],
            permissions: [PERMISSIONS.PPE_INCIDENT_READ],
          },
        ),
      (err: any) => err?.statusCode === 403,
    );

    const allowed = await service.getAllEvidences(
      { evidenceType: EVIDENCE_TYPE.RAW_FRAME },
      {
        id: ACTOR_ID,
        role: ROLES.SAFETY_MANAGER,
        siteIds: [SITE_A],
        permissions: [PERMISSIONS.PPE_MODEL_MANAGE],
      },
    );
    assert.equal(allowed.meta.total, 0);
  });
});

describe("DatasetRetrainingService auto-staging and YOLO ZIP export", () => {
  it("stages DISMISSED raw_frame into ppe-datasets/staging/{siteId}/false_alarm/ non-blockingly", async () => {
    const copied: Array<{ src: string; dst: string }> = [];
    const uploaded: Array<{ key: string; body: string }> = [];

    const mockRepo = {
      findIncidentById: async () => ({
        id: INC_1,
        siteId: SITE_A,
        cameraId: CAM_A,
        violationType: "NO_HELMET",
        status: INCIDENT_STATUS.DISMISSED,
        evidences: [
          {
            evidenceType: EVIDENCE_TYPE.RAW_FRAME,
            storageKey: `evidences/${SITE_A}/raw.jpg`,
            metadata: { width: 1000, height: 1000 },
          },
          {
            evidenceType: EVIDENCE_TYPE.SNAPSHOT,
            storageKey: `evidences/${SITE_A}/snap.jpg`,
            metadata: {
              width: 1000,
              height: 1000,
              aiDetections: {
                allDetections: [
                  { class: "PERSON", box: { x: 100, y: 100, width: 200, height: 400 } },
                ],
              },
            },
          },
        ],
      }),
    };
    const mockStorage = {
      getBucketName: () => "ppe-evidences",
      getDatasetBucketName: () => "ppe-datasets",
      copyEvidenceToDatasetBucket: async (src: string, dst: string) => {
        copied.push({ src, dst });
      },
      uploadDatasetBuffer: async (key: string, buf: Buffer) => {
        uploaded.push({ key, body: buf.toString("utf8") });
        return { storageKey: key, fileSize: buf.length, checksum: "c".repeat(64) };
      },
    };

    const retraining = new DatasetRetrainingService(mockRepo as any, mockStorage as any);
    const res = await retraining.stageReviewedIncident(
      INC_1,
      "FALSE_ALARM",
      "Công nhân đang đội mũ trắng",
      ACTOR_ID,
    );

    assert.equal(res.staged, true);
    assert.deepEqual(copied, [
      {
        src: `evidences/${SITE_A}/raw.jpg`,
        dst: `staging/${SITE_A}/false_alarm/${INC_1}.jpg`,
      },
    ]);
    assert.equal(uploaded.length, 2);
    assert.equal(uploaded[0].key, `staging/${SITE_A}/false_alarm/${INC_1}.txt`);
    assert.match(uploaded[0].body, /^0 0\.200000 0\.300000 0\.200000 0\.400000\n$/);
    assert.equal(uploaded[1].key, `staging/${SITE_A}/false_alarm/${INC_1}.json`);
    const meta = JSON.parse(uploaded[1].body);
    assert.equal(meta.needsRelabel, true);
    assert.equal(meta.reviewReason, "Công nhân đang đội mũ trắng");
  });

  it("returns staged=false without throwing when MinIO staging fails", async () => {
    const mockRepo = {
      findIncidentById: async () => ({
        id: INC_1,
        siteId: SITE_A,
        cameraId: CAM_A,
        violationType: "NO_HELMET",
        status: INCIDENT_STATUS.DISMISSED,
        evidences: [
          { evidenceType: EVIDENCE_TYPE.RAW_FRAME, storageKey: "evidences/raw.jpg" },
        ],
      }),
    };
    const mockStorage = {
      getBucketName: () => "ppe-evidences",
      getDatasetBucketName: () => "ppe-datasets",
      copyEvidenceToDatasetBucket: async () => {
        throw new Error("MinIO temporarily down");
      },
    };

    const retraining = new DatasetRetrainingService(mockRepo as any, mockStorage as any);
    const res = await retraining.stageReviewedIncident(INC_1, "FALSE_ALARM");
    assert.equal(res.staged, false);
    assert.match(String(res.reason), /MinIO temporarily down/);
  });

  it("exports YOLO ZIP skipping missing RAW_FRAME by default, and supports emptyFalseAlarmLabels & snapshot fallback", async () => {
    const fakeImg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x11, 0x22, 0xff, 0xd9]);
    let uploadedZip: Buffer | null = null;
    let uploadedKey = "";

    const mockRepo = {
      findFeedbackDatasetForYoloExport: async () => ({
        totalMatched: 2,
        rawFrameAvailableCount: 1,
        items: [
          {
            incidentId: INC_1,
            label: "FALSE_ALARM",
            status: INCIDENT_STATUS.DISMISSED,
            reviewReason: "False positive",
            reviewedBy: ACTOR_ID,
            reviewedAt: new Date("2026-12-31T08:30:00Z"),
            violationType: "NO_HELMET",
            confidence: 0.72,
            trackId: 1,
            cameraId: CAM_A,
            siteId: SITE_A,
            detectedAt: new Date("2026-12-31T08:00:00Z"),
            snapshotStorageKey: `evidences/${SITE_A}/snap1.jpg`,
            rawFrameStorageKey: `evidences/${SITE_A}/raw1.jpg`,
            hasRawFrame: true,
            evidenceWidth: 1280,
            evidenceHeight: 720,
            aiDetections: {
              allDetections: [
                { class: "PERSON", box: { x: 0.2, y: 0.2, width: 0.3, height: 0.5 } },
              ],
            },
          },
          {
            incidentId: INC_2,
            label: "TRUE_VIOLATION",
            status: INCIDENT_STATUS.CONFIRMED,
            reviewReason: "Confirmed",
            reviewedBy: ACTOR_ID,
            reviewedAt: new Date("2026-12-31T08:35:00Z"),
            violationType: "NO_VEST",
            confidence: 0.9,
            trackId: 2,
            cameraId: CAM_A,
            siteId: SITE_A,
            detectedAt: new Date("2026-12-31T08:10:00Z"),
            snapshotStorageKey: `evidences/${SITE_A}/snap2.jpg`,
            rawFrameStorageKey: null,
            hasRawFrame: false,
            evidenceWidth: 1280,
            evidenceHeight: 720,
            aiDetections: {
              allDetections: [
                { class: "PERSON", box: { x: 0.1, y: 0.1, width: 0.2, height: 0.4 } },
              ],
            },
          },
        ],
      }),
    };

    const mockStorage = {
      getDatasetBucketName: () => "ppe-datasets",
      getObjectBuffer: async () => fakeImg,
      uploadDatasetBuffer: async (key: string, buf: Buffer) => {
        uploadedKey = key;
        uploadedZip = buf;
        return { storageKey: key, fileSize: buf.length, checksum: "d".repeat(64) };
      },
      getDatasetPresignedDownloadUrl: async (key: string) =>
        `http://localhost:9000/ppe-datasets/${key}?sig=ok`,
    };

    const retraining = new DatasetRetrainingService(mockRepo as any, mockStorage as any);
    const adminCtx = { id: ACTOR_ID, role: ROLES.ADMIN, permissions: [] };

    // Default: only RAW_FRAME sample included
    const res1 = await retraining.exportYoloDatasetZip(
      { emptyFalseAlarmLabels: true, includeSnapshotFallback: false },
      ACTOR_ID,
      adminCtx,
    );
    assert.equal(res1.includedCount, 1);
    assert.equal(res1.skippedMissingRawCount, 1);
    assert.equal(res1.falseAlarmCount, 1);
    assert.equal(res1.rawFrameCount, 1);
    assert.match(uploadedKey, /^exports\/\d{4}\/\d{2}\/ppe_yolo_dataset_all_/);
    assert.ok(uploadedZip);
    const entries1 = readZipEntries(uploadedZip!);
    assert.equal(entries1.get(`labels/false_alarm/${INC_1}.txt`)?.toString("utf8"), "");
    assert.ok(entries1.has("data.yaml"));
    assert.ok(entries1.has("manifest.json"));

    // With fallback: both samples included
    const res2 = await retraining.exportYoloDatasetZip(
      { emptyFalseAlarmLabels: false, includeSnapshotFallback: true },
      ACTOR_ID,
      adminCtx,
    );
    assert.equal(res2.includedCount, 2);
    assert.equal(res2.snapshotFallbackCount, 1);
    const entries2 = readZipEntries(uploadedZip!);
    assert.match(
      entries2.get(`labels/false_alarm/${INC_1}.txt`)!.toString("utf8"),
      /^0 0\.350000 0\.450000 0\.300000 0\.500000\n$/,
    );
    assert.match(
      entries2.get(`labels/true_violation/${INC_2}.txt`)!.toString("utf8"),
      /^0 0\.200000 0\.300000 0\.200000 0\.400000\n$/,
    );

    // Non-privileged RBAC rejected
    await assert.rejects(
      () =>
        retraining.exportYoloDatasetZip({}, ACTOR_ID, {
          id: ACTOR_ID,
          role: ROLES.SAFETY_OFFICER,
          siteIds: [SITE_B],
          permissions: [PERMISSIONS.PPE_INCIDENT_READ],
        }),
      (err: any) => err?.statusCode === 403,
    );
  });
});
