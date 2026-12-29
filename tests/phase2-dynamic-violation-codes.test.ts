import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createIncidentSchema,
  incidentQuerySchema,
  updateIncidentSchema,
  evidenceQuerySchema,
  feedbackDatasetQuerySchema,
} from "../src/modules/incident/incident.validation";
import { AiVisionIntegrationService } from "../src/modules/integration/ai-vision.service";
import { ruleCatalogClient } from "../src/modules/integration/rule-catalog.client";
import { DEFAULT_SEED_RULE_CATALOG } from "../src/common/constants/rule-catalog.constant";

const SITE_ID = "01950000-0000-7000-8000-000000000001";
const CAM_ID = "01950000-0000-7000-8000-000000000021";
const MODEL_VER_ID = "01950000-0000-7000-8000-000000000099";

describe("Phase 2 — Dynamic Violation Codes & ruleCategory in incident-service", () => {
  it("accepts dynamic PPE/ZONE/HAZARD codes and ruleCategory across all 5 validation schemas", () => {
    const createParsed = createIncidentSchema.safeParse({
      siteId: SITE_ID,
      cameraId: CAM_ID,
      violationType: "no_gloves",
      ruleCategory: "PPE",
      violationCodes: ["NO_GLOVES"],
      detectedAt: "2026-12-29T10:00:00.000Z",
    });
    assert.equal(createParsed.success, true);
    if (createParsed.success) {
      assert.equal(createParsed.data.violationType, "NO_GLOVES");
    }

    assert.equal(
      incidentQuerySchema.safeParse({
        violationType: "NO_GOGGLES",
        ruleCategory: "PPE",
      }).success,
      true,
    );
    assert.equal(
      updateIncidentSchema.safeParse({ violationType: "NO_HARNESS" }).success,
      true,
    );
    assert.equal(
      evidenceQuerySchema.safeParse({ violationType: "NO_BOOTS" }).success,
      true,
    );
    assert.equal(
      feedbackDatasetQuerySchema.safeParse({
        violationType: "FIRE_SMOKE",
        ruleCategory: "HAZARD",
      }).success,
      true,
    );
    assert.equal(
      incidentQuerySchema.safeParse({ violationType: "bad code!" }).success,
      false,
    );
  });

  it("ingests NO_GLOVES and custom RULE_CODE_REGEX events without throwing 422, and preserves violationCodes[] on MULTI_VIOLATION", async () => {
    const origGetCatalogMap = ruleCatalogClient.getCatalogMap.bind(ruleCatalogClient);
    ruleCatalogClient.getCatalogMap = async () =>
      new Map(DEFAULT_SEED_RULE_CATALOG.map((r) => [r.code, { ...r }]));

    const capturedDtos: any[] = [];
    const mockIncidentService: any = {
      async createIncident(dto: any) {
        capturedDtos.push(dto);
        return {
          id: "01950000-0000-7000-8000-000000000100",
          ...dto,
        };
      },
    };
    const mockCameraClient: any = {
      async lookupCamera() {
        return { id: CAM_ID, siteId: SITE_ID, code: "CAM-01", name: "Cam 01" };
      },
    };

    try {
      const svc = new AiVisionIntegrationService(
        mockIncidentService,
        mockCameraClient,
      );

      // 1. Single new PPE rule (NO_GLOVES)
      const single = await svc.ingestEvent({
        cameraId: CAM_ID,
        siteId: SITE_ID,
        timestamp: "2026-12-29T10:00:00.000Z",
        evidence: {
          snapshotUrl: `http://minio/ppe-evidences/evidences/${SITE_ID}/CAM-01/a.jpg`,
        },
        violations: [
          {
            violationType: "NO_GLOVES",
            severity: "MEDIUM",
            description: "Thiếu găng tay",
            confidence: 0.72,
          },
        ],
        metadata: { modelVersionId: MODEL_VER_ID },
      });
      assert.equal(single.incident.violationType, "NO_GLOVES");
      assert.equal(single.incident.ruleCategory, "PPE");
      assert.deepEqual(single.incident.violationCodes, ["NO_GLOVES"]);
      assert.equal(single.incident.modelVersionId, MODEL_VER_ID);

      // 2. Multi-violation preserves exact codes array
      const multi = await svc.ingestEvent({
        cameraId: CAM_ID,
        siteId: SITE_ID,
        timestamp: "2026-12-29T10:01:00.000Z",
        evidence: {
          snapshotUrl: `http://minio/ppe-evidences/evidences/${SITE_ID}/CAM-01/b.jpg`,
        },
        violations: [
          {
            violationType: "NO_HELMET",
            severity: "HIGH",
            description: "Thiếu mũ",
            confidence: 0.9,
          },
          {
            violationType: "NO_GOGGLES",
            severity: "MEDIUM",
            description: "Thiếu kính",
            confidence: 0.65,
          },
        ],
      });
      assert.equal(multi.incident.violationType, "MULTI_VIOLATION");
      assert.deepEqual(multi.incident.violationCodes, [
        "NO_HELMET",
        "NO_GOGGLES",
      ]);

      // 3. Invalid code format still rejected with 422
      await assert.rejects(
        () =>
          svc.ingestEvent({
            cameraId: CAM_ID,
            siteId: SITE_ID,
            timestamp: "2026-12-29T10:02:00.000Z",
            evidence: {
              snapshotUrl: `http://minio/ppe-evidences/evidences/${SITE_ID}/CAM-01/c.jpg`,
            },
            violations: [
              {
                violationType: "invalid code!!",
                severity: "HIGH",
                description: "Bad",
                confidence: 0.8,
              },
            ],
          }),
        (err: any) => err?.statusCode === 422,
      );
    } finally {
      ruleCatalogClient.getCatalogMap = origGetCatalogMap;
    }
  });
});
