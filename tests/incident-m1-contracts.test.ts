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

describe("M1 Incident Contracts: Unconditional statusHistory enrichment & ids filtering", () => {
  const siteA = "01950000-0000-7000-8000-000000000a01";
  const incId1 = "01950000-0000-7000-8000-000000000101";
  const incId2 = "01950000-0000-7000-8000-000000000102";
  const userId1 = "01950000-0000-7000-8000-000000000u01";

  it("getIncidentById unconditionally enriches statusHistory (including SYSTEM_ACTOR_UUID) even with empty comments/assignments and empty userMap", async () => {
    const baseIncident = {
      id: incId1,
      siteId: siteA,
      cameraId: "01950000-0000-7000-8000-000000000c01",
      violationType: VIOLATION_TYPE.NO_HELMET,
      severity: "HIGH",
      status: INCIDENT_STATUS.CONFIRMED,
      detectedAt: new Date("2026-12-05T10:00:00Z"),
      comments: [],
      assignments: [],
      evidences: [],
      statusHistory: [
        {
          id: "hist-2",
          incidentId: incId1,
          oldStatus: INCIDENT_STATUS.PENDING_REVIEW,
          newStatus: INCIDENT_STATUS.CONFIRMED,
          changedBy: userId1,
          reason: "Confirmed by officer",
          changedAt: new Date("2026-12-05T10:05:00Z"),
        },
        {
          id: "hist-1",
          incidentId: incId1,
          oldStatus: "INITIAL",
          newStatus: INCIDENT_STATUS.PENDING_REVIEW,
          changedBy: SYSTEM_ACTOR_UUID,
          reason: "Hệ thống ghi nhận sự cố vi phạm PPE mới",
          changedAt: new Date("2026-12-05T10:00:00Z"),
        },
      ],
    };

    const mockRepo = {
      findIncidentById: async () => structuredClone(baseIncident),
    } as unknown as IncidentRepository;

    // Case 1: Empty userMap -> SYSTEM_ACTOR_UUID must STILL be enriched!
    const emptyDirService = new IncidentService(mockRepo, undefined, undefined, {
      getSiteUserMap: async () => new Map(),
    });
    const resEmptyMap = await emptyDirService.getIncidentById(incId1, {
      id: userId1,
      role: ROLES.ADMIN,
    });
    assert.equal(resEmptyMap.statusHistory.length, 2);
    assert.equal(resEmptyMap.statusHistory[1].changedByName, "Hệ thống AI");
    assert.equal(resEmptyMap.statusHistory[1].changedByRole, "SYSTEM");
    assert.equal(resEmptyMap.statusHistory[0].changedByName, undefined);

    // Case 2: Populated userMap with empty comments & assignments -> BOTH human and SYSTEM_ACTOR_UUID enriched
    const populatedDirService = new IncidentService(mockRepo, undefined, undefined, {
      getSiteUserMap: async () =>
        new Map([
          [
            userId1,
            {
              id: userId1,
              email: "officer@smartppe.local",
              fullName: "Nguyễn Văn An",
              role: ROLES.SAFETY_OFFICER,
            },
          ],
        ]),
    });
    const resPopulated = await populatedDirService.getIncidentById(incId1, {
      id: userId1,
      role: ROLES.SAFETY_OFFICER,
      siteId: siteA,
      siteIds: [siteA],
    });
    assert.equal(resPopulated.statusHistory[0].changedByName, "Nguyễn Văn An");
    assert.equal(resPopulated.statusHistory[0].changedByRole, ROLES.SAFETY_OFFICER);
    assert.equal(resPopulated.statusHistory[1].changedByName, "Hệ thống AI");
    assert.equal(resPopulated.statusHistory[1].changedByRole, "SYSTEM");

    // Case 3: Only SYSTEM_ACTOR_UUID in statusHistory & empty comments/assignments
    const systemOnlyRepo = {
      findIncidentById: async () => ({
        ...structuredClone(baseIncident),
        statusHistory: [structuredClone(baseIncident.statusHistory[1])],
      }),
    } as unknown as IncidentRepository;
    const resSystemOnly = await new IncidentService(
      systemOnlyRepo,
      undefined,
      undefined,
      { getSiteUserMap: async () => new Map() },
    ).getIncidentById(incId1, { id: userId1, role: ROLES.ADMIN });
    assert.equal(resSystemOnly.statusHistory[0].changedByName, "Hệ thống AI");
    assert.equal(resSystemOnly.statusHistory[0].changedByRole, "SYSTEM");
  });

  it("incidentQuerySchema validates comma-separated and array ids (max 100 UUIDs)", () => {
    const csvParsed = incidentQuerySchema.safeParse({
      ids: `${incId1}, ${incId2}`,
      limit: "100",
    });
    assert.equal(csvParsed.success, true);
    if (csvParsed.success) {
      assert.deepEqual(csvParsed.data.ids, [incId1, incId2]);
      assert.equal(csvParsed.data.limit, 100);
    }

    const arrParsed = incidentQuerySchema.safeParse({
      ids: [incId1, incId2],
    });
    assert.equal(arrParsed.success, true);
    if (arrParsed.success) {
      assert.deepEqual(arrParsed.data.ids, [incId1, incId2]);
    }

    const invalidUuid = incidentQuerySchema.safeParse({
      ids: `${incId1},not-a-uuid`,
    });
    assert.equal(invalidUuid.success, false);

    const tooMany = incidentQuerySchema.safeParse({
      ids: Array.from({ length: 101 }, () => incId1),
    });
    assert.equal(tooMany.success, false);
  });

  it("IncidentRepository.findAllIncidents and searchFts apply query.ids filter cleanly", async () => {
    let capturedFindAllWhere: any = null;
    const mockDb: any = {
      incident: {
        count: async (args: any) => {
          capturedFindAllWhere = args.where;
          return 1;
        },
        findMany: async () => [
          {
            id: incId1,
            siteId: siteA,
            cameraId: "01950000-0000-7000-8000-000000000c01",
            violationType: VIOLATION_TYPE.NO_HELMET,
            severity: "HIGH",
            status: INCIDENT_STATUS.PENDING_REVIEW,
            detectedAt: new Date(),
            evidences: [],
            assignments: [],
          },
        ],
      },
    };

    const repo = new IncidentRepository(mockDb);
    const res = await repo.findAllIncidents(
      { ids: [incId1, incId2], limit: 100 },
      [siteA],
    );
    assert.deepEqual(capturedFindAllWhere.id, { in: [incId1, incId2] });
    assert.deepEqual(capturedFindAllWhere.siteId, { in: [siteA] });
    assert.equal(res.data.length, 1);
    assert.equal(res.data[0].id, incId1);

    // searchFts also honors ids in raw SQL conditions
    const flattenSql = (node: unknown): string => {
      if (node === null || node === undefined) return "";
      if (typeof node === "string" || typeof node === "number") return String(node);
      if (Array.isArray(node)) return node.map(flattenSql).join(" ");
      if (typeof node === "object") {
        const obj = node as Record<string, unknown>;
        const parts: string[] = [];
        if (Array.isArray(obj.strings)) parts.push(obj.strings.join(" "));
        if (Array.isArray(obj.values)) parts.push(flattenSql(obj.values));
        if (typeof obj.sql === "string") parts.push(obj.sql);
        return parts.join(" ");
      }
      return "";
    };
    const sqlQueries: string[] = [];
    const ftsMockDb: any = {
      $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
        sqlQueries.push(`${strings.join(" ")} ${flattenSql(values)}`);
        if (strings.join("").includes("COUNT(*)")) {
          return [{ count: BigInt(1) }];
        }
        return [{ id: incId1, rank: 1 }];
      },
      incident: {
        findMany: async () => [
          {
            id: incId1,
            siteId: siteA,
            cameraId: "01950000-0000-7000-8000-000000000c01",
            violationType: VIOLATION_TYPE.NO_HELMET,
            severity: "HIGH",
            status: INCIDENT_STATUS.PENDING_REVIEW,
            detectedAt: new Date(),
            evidences: [],
            assignments: [],
          },
        ],
      },
    };
    const ftsRepo = new IncidentRepository(ftsMockDb);
    const ftsRes = await ftsRepo.searchFts(
      { search: "helmet", ids: [incId1, incId2], limit: 100 },
      [siteA],
    );
    assert.equal(ftsRes.data.length, 1);
    assert.ok(sqlQueries.some((q) => q.includes("i.id IN") && q.includes(incId1) && q.includes(incId2)));
  });

  it("M1-01 & M1-18: separates CLOSED with resolvedAt vs without resolvedAt and populates severityBreakdown status counts", async () => {
    const cam1 = "01950000-0000-7000-8000-000000000c01";
    const rows = [
      {
        cameraId: cam1,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "CRITICAL",
        status: INCIDENT_STATUS.PENDING_REVIEW,
        detectedAt: new Date("2026-12-05T08:00:00Z"),
        resolvedAt: null,
      },
      {
        cameraId: cam1,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "HIGH",
        status: INCIDENT_STATUS.CONFIRMED,
        detectedAt: new Date("2026-12-05T08:10:00Z"),
        resolvedAt: null,
      },
      {
        cameraId: cam1,
        violationType: VIOLATION_TYPE.NO_HELMET,
        severity: "HIGH",
        status: INCIDENT_STATUS.RESOLVED,
        detectedAt: new Date("2026-12-05T08:20:00Z"),
        resolvedAt: new Date("2026-12-05T08:40:00Z"),
      },
      {
        cameraId: cam1,
        violationType: VIOLATION_TYPE.NO_VEST,
        severity: "HIGH",
        status: INCIDENT_STATUS.CLOSED,
        detectedAt: new Date("2026-12-05T09:00:00Z"),
        resolvedAt: new Date("2026-12-05T09:30:00Z"), // Closed after RESOLVED
      },
      {
        cameraId: cam1,
        violationType: VIOLATION_TYPE.NO_VEST,
        severity: "LOW",
        status: INCIDENT_STATUS.CLOSED,
        detectedAt: new Date("2026-12-05T10:00:00Z"),
        resolvedAt: null, // Closed after DISMISSED
      },
    ];

    const summaryRepo = new IncidentRepository({
      incident: {
        findMany: async () => rows,
      },
    } as any);

    const summary = await summaryRepo.getAnalyticsSummary({ siteId: siteA }, [siteA]);
    assert.equal(summary.totalIncidents, 5);
    assert.equal(summary.openIncidents, 1);
    assert.equal(summary.resolvedIncidents, 2); // RESOLVED + CLOSED(with resolvedAt)
    assert.equal(summary.trueViolations, 3); // CONFIRMED + RESOLVED + CLOSED(with resolvedAt)
    assert.equal(summary.falseAlarms, 1); // CLOSED(without resolvedAt)
    assert.deepEqual(summary.severityBreakdown.HIGH, {
      count: 3,
      pending: 0,
      confirmed: 1,
      resolved: 2,
      dismissed: 0,
      actualMttrMinutes: 25,
    });
    assert.deepEqual(summary.severityBreakdown.LOW, {
      count: 1,
      pending: 0,
      confirmed: 0,
      resolved: 0,
      dismissed: 1,
      actualMttrMinutes: 0,
    });
    assert.equal(summary.byDate.length, 1);
    assert.equal(summary.byDate[0].trueViolations, 3);
    assert.equal(summary.byDate[0].resolvedCount, 2);
    assert.equal(summary.byDate[0].falseAlarms, 1);
    assert.equal(summary.byCamera[0].confirmedCount, 1);
    assert.equal(summary.byCamera[0].resolvedCount, 2);
    assert.equal(summary.byCamera[0].falseAlarmCount, 1);

    // Verify SQL path includes resolved_at distinction in getStatusCounts & getAnalyticsSummary
    const rawQueries: string[] = [];
    const sqlMockRepo = new IncidentRepository({
      $queryRaw: async (strings: TemplateStringsArray) => {
        rawQueries.push(strings.join(" "));
        if (strings.join("").includes("confirmedUnassigned")) {
          return [
            {
              total: 5,
              pendingReview: 1,
              confirmed: 1,
              confirmedUnassigned: 1,
              confirmedAssigned: 0,
              critical: 1,
              resolved: 2,
              awaitingAcceptance: 1,
              closed: 2,
              dismissed: 1,
            },
          ];
        }
        return [];
      },
    } as any);

    const counts = await sqlMockRepo.getStatusCounts({ siteId: siteA }, [siteA]);
    assert.equal(counts.resolved, 2);
    assert.equal(counts.awaitingAcceptance, 1);
    assert.equal(counts.dismissed, 1);
    assert.ok(rawQueries[0].includes("resolved_at IS NOT NULL"));
    assert.ok(rawQueries[0].includes("resolved_at IS NULL"));
  });
});
