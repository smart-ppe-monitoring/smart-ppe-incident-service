import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { IncidentService } from "../src/modules/incident/incident.service";
import {
  IncidentRepository,
  SYSTEM_ACTOR_UUID,
} from "../src/modules/incident/incident.repository";
import { incidentQuerySchema } from "../src/modules/incident/incident.validation";
import { INCIDENT_STATUS, VIOLATION_TYPE } from "../src/common/constants/incident.constant";
import { ROLES } from "../src/common/constants/role.constant";

const SITE_A = "01950000-0000-7000-8000-000000000a01";
const SITE_B = "01950000-0000-7000-8000-000000000b02";
const CAM_A = "01950000-0000-7000-8000-000000000c01";
const USER_1 = "01950000-0000-7000-8000-000000000u01";
const INC_1 = "01950000-0000-7000-8000-000000000101";
const INC_2 = "01950000-0000-7000-8000-000000000102";
const INC_SITE_B = "01950000-0000-7000-8000-000000000103";
const INC_DELETED = "01950000-0000-7000-8000-000000000199";

describe("Challenger Incident Service Boundary Probes", () => {
  it("validates GET /incidents?ids=... across CSV, repeated array, 100 vs 101 UUIDs, and invalid UUIDs", () => {
    const hundredIds = Array.from({ length: 100 }, (_, i) => {
      const hex = i.toString(16).padStart(4, "0");
      return `01950000-0000-7000-8000-00000000${hex}`;
    });

    const csv100 = incidentQuerySchema.safeParse({ ids: hundredIds.join(",") });
    assert.equal(csv100.success, true);
    if (csv100.success) assert.equal(csv100.data.ids?.length, 100);

    const arr100 = incidentQuerySchema.safeParse({ ids: hundredIds });
    assert.equal(arr100.success, true);
    if (arr100.success) assert.equal(arr100.data.ids?.length, 100);

    const over100Csv = incidentQuerySchema.safeParse({
      ids: [...hundredIds, INC_1].join(","),
    });
    assert.equal(over100Csv.success, false);

    const over100Arr = incidentQuerySchema.safeParse({
      ids: [...hundredIds, INC_1],
    });
    assert.equal(over100Arr.success, false);

    for (const badIds of ["not-a-uuid", `${INC_1},bad-uuid`, [INC_1, "123"]]) {
      const res = incidentQuerySchema.safeParse({ ids: badIds });
      assert.equal(res.success, false, `Expected invalid ids to fail: ${JSON.stringify(badIds)}`);
    }
  });

  it("enforces ids + siteFilter + search (searchFts and non-FTS fallback) without leaking deleted or cross-site incidents", async () => {
    const dbRows = [
      {
        id: INC_1,
        siteId: SITE_A,
        cameraId: CAM_A,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "HIGH",
        status: INCIDENT_STATUS.PENDING_REVIEW,
        description: "Missing helmet near crane",
        detectedAt: new Date("2026-12-05T10:00:00Z"),
        evidences: [],
        assignments: [],
      },
      {
        id: INC_SITE_B,
        siteId: SITE_B,
        cameraId: CAM_A,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "HIGH",
        status: INCIDENT_STATUS.PENDING_REVIEW,
        description: "Missing helmet site B",
        detectedAt: new Date("2026-12-05T10:00:00Z"),
        evidences: [],
        assignments: [],
      },
    ];

    const matchesWhere = (row: any, where: any): boolean => {
      if (!where) return true;
      if (where.id?.in && !where.id.in.includes(row.id)) return false;
      if (typeof where.siteId === "string" && row.siteId !== where.siteId) return false;
      if (where.siteId?.in && !where.siteId.in.includes(row.siteId)) return false;
      if (where.description?.contains) {
        if (!String(row.description || "").toLowerCase().includes(String(where.description.contains).toLowerCase())) {
          return false;
        }
      }
      return true;
    };

    const mockDb: any = {
      incident: {
        count: async ({ where }: any) => dbRows.filter((r) => matchesWhere(r, where)).length,
        findMany: async ({ where }: any) => dbRows.filter((r) => matchesWhere(r, where)),
      },
      $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
        const sql = strings.join(" ");
        const flat = JSON.stringify(values);
        const filtered = dbRows.filter(
          (r) => flat.includes(r.id) && flat.includes(r.siteId),
        );
        if (sql.includes("COUNT(*)")) {
          return [{ count: BigInt(filtered.length) }];
        }
        return filtered.map((r) => ({ id: r.id, rank: 1 }));
      },
    };

    const service = new IncidentService(new IncidentRepository(mockDb));
    const userSiteA = {
      id: USER_1,
      role: ROLES.SAFETY_OFFICER,
      siteId: SITE_A,
      siteIds: [SITE_A],
    };

    // 1. Deleted + cross-site + valid IDs -> only INC_1 returned (200 OK)
    const batchRes = await service.getAllIncidents(
      { ids: [INC_1, INC_DELETED, INC_SITE_B], page: 1, limit: 100 },
      userSiteA,
    );
    assert.deepEqual(
      batchRes.data.map((d) => d.id),
      [INC_1],
    );

    // 2. ids + search ("helmet") routes through searchFts and keeps site + id bounds
    const ftsRes = await service.getAllIncidents(
      { ids: [INC_1, INC_SITE_B], search: "helmet", page: 1, limit: 100 },
      userSiteA,
    );
    assert.deepEqual(
      ftsRes.data.map((d) => d.id),
      [INC_1],
    );

    // 3. ids + punctuation-only search ("!!!") falls back to findAllIncidents cleanly
    const fallbackRes = await service.getAllIncidents(
      { ids: [INC_1, INC_SITE_B], search: "!!!", page: 1, limit: 100 },
      userSiteA,
    );
    assert.equal(fallbackRes.data.length, 0);
  });

  it("enriches SYSTEM_ACTOR_UUID in statusHistory even when comments=[], assignments=[], and getSiteUserMap throws", async () => {
    const mockRepo = {
      findIncidentById: async () => ({
        id: INC_1,
        siteId: SITE_A,
        cameraId: CAM_A,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "HIGH",
        status: INCIDENT_STATUS.CONFIRMED,
        detectedAt: new Date("2026-12-05T10:00:00Z"),
        comments: [],
        assignments: [],
        evidences: [],
        statusHistory: [
          {
            id: "h-2",
            incidentId: INC_1,
            oldStatus: INCIDENT_STATUS.PENDING_REVIEW,
            newStatus: INCIDENT_STATUS.CONFIRMED,
            changedBy: USER_1,
            reason: "Checked",
            changedAt: new Date("2026-12-05T10:05:00Z"),
          },
          {
            id: "h-1",
            incidentId: INC_1,
            oldStatus: "INITIAL",
            newStatus: INCIDENT_STATUS.PENDING_REVIEW,
            changedBy: SYSTEM_ACTOR_UUID,
            reason: "Auto detected",
            changedAt: new Date("2026-12-05T10:00:00Z"),
          },
        ],
      }),
    } as unknown as IncidentRepository;

    const service = new IncidentService(mockRepo, undefined, undefined, {
      getSiteUserMap: async () => {
        throw new Error("Identity directory timeout");
      },
    });

    const res = await service.getIncidentById(INC_1, {
      id: USER_1,
      role: ROLES.SAFETY_MANAGER,
      siteId: SITE_A,
      siteIds: [SITE_A],
    });

    assert.equal(res.statusHistory.length, 2);
    assert.equal(res.statusHistory[1].changedByName, "Hệ thống AI");
    assert.equal(res.statusHistory[1].changedByRole, "SYSTEM");
    assert.equal(res.statusHistory[0].changedByName, undefined);
  });
});
