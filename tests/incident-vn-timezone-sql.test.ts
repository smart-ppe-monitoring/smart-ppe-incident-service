import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { uuidv7 } from "uuidv7";
import {
  IncidentRepository,
  parseIncidentDateBound,
} from "../src/modules/incident/incident.repository";
import {
  incidentQuerySchema,
  incidentStatusCountsQuerySchema,
} from "../src/modules/incident/incident.validation";
import { incidentPrisma } from "../src/database/incident.client";
import {
  INCIDENT_SEVERITY,
  INCIDENT_STATUS,
  VIOLATION_TYPE,
} from "../src/common/constants/incident.constant";

describe("P1: Incident VN Timezone Date Bounds & $queryRaw UTC Alignment", () => {
  it("normalizes YYYY-MM-DD bounds to Asia/Ho_Chi_Minh (+07:00) and rejects invalid calendar dates", () => {
    const startBound = parseIncidentDateBound("2026-12-06", "start");
    const endBound = parseIncidentDateBound("2026-12-06", "end");
    assert.equal(startBound.toISOString(), "2026-12-05T17:00:00.000Z");
    assert.equal(endBound.toISOString(), "2026-12-06T16:59:59.999Z");

    const isoPass = parseIncidentDateBound("2026-12-05T17:00:00.000Z", "start");
    assert.equal(isoPass.toISOString(), "2026-12-05T17:00:00.000Z");

    const countsValid = incidentStatusCountsQuerySchema.safeParse({
      fromDate: "2026-12-06",
      toDate: "2026-12-06",
    });
    assert.equal(countsValid.success, true);
    if (countsValid.success) {
      assert.equal(countsValid.data.fromDate?.toISOString(), "2026-12-05T17:00:00.000Z");
      assert.equal(countsValid.data.toDate?.toISOString(), "2026-12-06T16:59:59.999Z");
    }

    const queryIso = incidentQuerySchema.safeParse({
      fromDate: "2026-12-05T17:00:00.000Z",
      toDate: "2026-12-06T16:59:59.999Z",
    });
    assert.equal(queryIso.success, true);
    if (queryIso.success) {
      assert.equal(queryIso.data.fromDate?.toISOString(), "2026-12-05T17:00:00.000Z");
      assert.equal(queryIso.data.toDate?.toISOString(), "2026-12-06T16:59:59.999Z");
    }

    const invalidCal = incidentStatusCountsQuerySchema.safeParse({
      fromDate: "2026-02-31",
    });
    assert.equal(invalidCal.success, false);
  });

  it("live DB: counts 00:26 VN (17:26Z) incidents accurately under $queryRaw AT TIME ZONE 'UTC'", async (t) => {
    try {
      await incidentPrisma.$queryRaw`SELECT 1`;
    } catch {
      t.skip("PostgreSQL ppe_incident_db unavailable in this environment");
      return;
    }

    const repo = new IncidentRepository(incidentPrisma);
    const testSiteId = uuidv7();
    const testCameraId = uuidv7();
    const testIncidentId = uuidv7();
    const midnightVnDetectedAt = new Date("2026-12-05T17:26:00.000Z"); // 00:26 VN on 2026-12-06

    await incidentPrisma.incident.create({
      data: {
        id: testIncidentId,
        siteId: testSiteId,
        cameraId: testCameraId,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: INCIDENT_SEVERITY.HIGH,
        status: INCIDENT_STATUS.PENDING_REVIEW,
        detectedAt: midnightVnDetectedAt,
      },
    });

    try {
      const isoCounts = await repo.getStatusCounts({
        siteId: testSiteId,
        fromDate: new Date("2026-12-05T17:00:00.000Z"),
        toDate: new Date("2026-12-06T16:59:59.999Z"),
      });
      assert.equal(isoCounts.total, 1);
      assert.equal(isoCounts.pendingReview, 1);

      const dateStrCounts = await repo.getStatusCounts({
        siteId: testSiteId,
        fromDate: "2026-12-06" as any,
        toDate: "2026-12-06" as any,
      });
      assert.equal(dateStrCounts.total, 1);

      const summary = await repo.getAnalyticsSummary({
        siteId: testSiteId,
        fromDate: "2026-12-06" as any,
        toDate: "2026-12-06" as any,
      });
      assert.equal(summary.totalIncidents, 1);
      assert.equal(summary.byDate.length, 1);
      assert.equal(summary.byDate[0]?.date, "2026-12-06");
      assert.ok(summary.byHour.some((h) => h.hour === 0 && h.count === 1));
    } finally {
      await incidentPrisma.incident
        .deleteMany({ where: { id: testIncidentId } })
        .catch(() => {});
    }
  });
});
