import { describe, it, mock, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { Prisma } from "@prisma/client-incident";
import { incidentPrisma } from "../src/database/incident.client";
import { incidentQuerySchema } from "../src/modules/incident/incident.validation";
import { IncidentRepository } from "../src/modules/incident/incident.repository";
import { IncidentService } from "../src/modules/incident/incident.service";
import {
  ASSIGNMENT_STATUS,
  INCIDENT_OUTBOX_EVENT,
  INCIDENT_STATUS,
  VIOLATION_TYPE,
} from "../src/common/constants/incident.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { buildOpenApiSpec } from "../src/config/openapi/openapi.registry";
import { registerIncidentOpenApi } from "../src/modules/incident/incident.openapi";

describe("Issue #5: hasActiveAssignment, status-counts split, batchId/assignedBy/note & assignment enrichment", () => {
  const siteA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const siteB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const cameraA = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const cameraB = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const incId1 = "11111111-1111-4111-8111-111111111111";
  const incId2 = "22222222-2222-4222-8222-222222222222";
  const batchUuid = "99999999-9999-4999-8999-999999999999";
  const managerA = "55555555-5555-4555-8555-555555555555";
  const officerA = "66666666-6666-4666-8666-666666666666";
  const officerB = "77777777-7777-4777-8777-777777777777";

  const managerContext = {
    id: managerA,
    role: ROLES.SAFETY_MANAGER,
    siteId: siteA,
    siteIds: [siteA],
  };

  describe("1. Zod Validation (incidentQuerySchema)", () => {
    it("accepts hasActiveAssignment ('true'|'false'|boolean) and UUID batchId and rejects invalid values", () => {
      const parsedTrue = incidentQuerySchema.parse({
        status: INCIDENT_STATUS.CONFIRMED,
        hasActiveAssignment: "true",
        batchId: batchUuid,
      });
      assert.strictEqual(parsedTrue.hasActiveAssignment, true);
      assert.strictEqual(parsedTrue.batchId, batchUuid);

      const parsedFalse = incidentQuerySchema.parse({
        hasActiveAssignment: "false",
      });
      assert.strictEqual(parsedFalse.hasActiveAssignment, false);

      const parsedBool = incidentQuerySchema.parse({
        hasActiveAssignment: true,
      });
      assert.strictEqual(parsedBool.hasActiveAssignment, true);

      assert.throws(() =>
        incidentQuerySchema.parse({ hasActiveAssignment: "yes" }),
      );
      assert.throws(() =>
        incidentQuerySchema.parse({ batchId: "not-a-uuid" }),
      );
    });
  });

  describe("2. findAllIncidents & searchFts Filtering (hasActiveAssignment, batchId, siteFilter)", () => {
    it("filters hasActiveAssignment=false and hasActiveAssignment=true identically for findMany and count", async () => {
      const capturedArgs: Array<{ countWhere: any; findWhere: any }> = [];
      let currentCountWhere: any;

      const mockDb = {
        incident: {
          count: async (args: any) => {
            currentCountWhere = args.where;
            return 1;
          },
          findMany: async (args: any) => {
            capturedArgs.push({
              countWhere: currentCountWhere,
              findWhere: args.where,
            });
            return [];
          },
        },
      };

      const repo = new IncidentRepository(mockDb);

      await repo.findAllIncidents(
        { status: INCIDENT_STATUS.CONFIRMED, hasActiveAssignment: false },
        [siteA],
      );
      await repo.findAllIncidents(
        { status: INCIDENT_STATUS.CONFIRMED, hasActiveAssignment: true },
        [siteA],
      );

      assert.deepStrictEqual(capturedArgs[0].findWhere.assignments, {
        none: { status: ASSIGNMENT_STATUS.ACTIVE },
      });
      assert.deepStrictEqual(
        capturedArgs[0].countWhere,
        capturedArgs[0].findWhere,
      );

      assert.deepStrictEqual(capturedArgs[1].findWhere.assignments, {
        some: { status: ASSIGNMENT_STATUS.ACTIVE },
      });
      assert.deepStrictEqual(
        capturedArgs[1].countWhere,
        capturedArgs[1].findWhere,
      );
    });

    it("filters batchId while preserving siteFilter and composes multiple assignment filters via AND", async () => {
      let capturedWhere: any;
      const mockDb = {
        incident: {
          count: async () => 0,
          findMany: async (args: any) => {
            capturedWhere = args.where;
            return [];
          },
        },
      };

      const repo = new IncidentRepository(mockDb);

      await repo.findAllIncidents({ batchId: batchUuid }, [siteA]);
      assert.deepStrictEqual(capturedWhere.siteId, { in: [siteA] });
      assert.deepStrictEqual(capturedWhere.assignments, {
        some: { batchId: batchUuid },
      });

      await repo.findAllIncidents(
        {
          assignedTo: officerA,
          hasActiveAssignment: true,
          batchId: batchUuid,
        },
        [siteA],
      );
      assert.deepStrictEqual(capturedWhere.siteId, { in: [siteA] });
      assert.strictEqual(capturedWhere.assignments, undefined);
      assert.deepStrictEqual(capturedWhere.AND, [
        {
          assignments: {
            some: {
              assignedTo: officerA,
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
          },
        },
        {
          assignments: {
            some: { status: ASSIGNMENT_STATUS.ACTIVE },
          },
        },
        {
          assignments: {
            some: { batchId: batchUuid },
          },
        },
      ]);
    });

    it("applies hasActiveAssignment and batchId SQL filters in searchFts with siteFilter", async () => {
      const capturedSqls: Array<{ sql: string; values: unknown[] }> = [];
      const mockDb = {
        $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
          const sqlObj = Prisma.sql(strings, ...values);
          capturedSqls.push({
            sql: sqlObj.sql,
            values: sqlObj.values,
          });
          if (sqlObj.sql.includes("COUNT(*)")) {
            return [{ count: BigInt(0) }];
          }
          return [];
        },
      };

      const repo = new IncidentRepository(mockDb);
      await repo.searchFts(
        {
          search: "helmet",
          hasActiveAssignment: false,
          batchId: batchUuid,
        },
        [siteA],
      );

      assert.strictEqual(capturedSqls.length, 2);
      for (const q of capturedSqls) {
        assert.ok(q.sql.includes("NOT EXISTS"));
        assert.ok(q.sql.includes("ia.batch_id"));
        assert.ok(q.sql.includes("i.site_id IN"));
        assert.ok(q.values.includes(batchUuid));
        assert.ok(q.values.includes(siteA));
      }
    });
  });

  describe("3. getStatusCounts Split (confirmedUnassigned & confirmedAssigned)", () => {
    it("returns confirmedUnassigned and confirmedAssigned respecting siteFilter and query filters", async () => {
      const capturedWheres: any[] = [];
      const mockDb = {
        incident: {
          count: async (args: any) => {
            capturedWheres.push(args.where);
            if (args.where?.status === INCIDENT_STATUS.PENDING_REVIEW) return 2;
            if (
              args.where?.status === INCIDENT_STATUS.CONFIRMED &&
              args.where?.assignments?.none
            ) {
              return 4;
            }
            if (
              args.where?.status === INCIDENT_STATUS.CONFIRMED &&
              args.where?.assignments?.some
            ) {
              return 3;
            }
            if (args.where?.status === INCIDENT_STATUS.CONFIRMED) return 7;
            if (args.where?.severity === "CRITICAL") return 1;
            if (
              args.where?.status?.in ||
              (Array.isArray(args.where?.OR) &&
                args.where.OR.some((c: any) => c.status === INCIDENT_STATUS.RESOLVED))
            ) {
              return 5;
            }
            if (args.where?.status === INCIDENT_STATUS.CLOSED) return 2;
            if (
              args.where?.status === INCIDENT_STATUS.DISMISSED ||
              (Array.isArray(args.where?.OR) &&
                args.where.OR.some((c: any) => c.status === INCIDENT_STATUS.DISMISSED))
            ) {
              return 1;
            }
            return 15;
          },
        },
      };

      const repo = new IncidentRepository(mockDb);
      const counts = await repo.getStatusCounts({ cameraId: cameraA }, [siteA]);

      assert.deepStrictEqual(counts, {
        total: 15,
        pendingReview: 2,
        confirmed: 7,
        confirmedUnassigned: 4,
        confirmedAssigned: 3,
        critical: 1,
        resolved: 5,
        closed: 2,
        dismissed: 1,
      });
      assert.strictEqual(capturedWheres.length, 9);
      for (const w of capturedWheres) {
        assert.deepStrictEqual(w.siteId, { in: [siteA] });
        assert.strictEqual(w.cameraId, cameraA);
      }
    });
  });

  describe("4. batchAssignIncidents & assignIncident (batchId, assignedBy, note)", () => {
    it("batchAssignIncidents generates shared batchId, stores assignedBy/note/batchId in DB and outbox, and returns batchId", async () => {
      const createdAssignments: any[] = [];
      const createdOutbox: any[] = [];

      const mockPrisma = {
        incident: {
          findMany: async () => [
            {
              id: incId1,
              siteId: siteA,
              cameraId: cameraA,
              violationType: VIOLATION_TYPE.NO_HELMET,
              severity: "HIGH",
              status: INCIDENT_STATUS.CONFIRMED,
              detectedAt: new Date(),
            },
            {
              id: incId2,
              siteId: siteA,
              cameraId: cameraA,
              violationType: VIOLATION_TYPE.NO_VEST,
              severity: "MEDIUM",
              status: INCIDENT_STATUS.CONFIRMED,
              detectedAt: new Date(),
            },
          ],
        },
        $transaction: async (fn: any) => {
          const tx = {
            incidentAssignment: {
              updateMany: async () => ({ count: 0 }),
              createMany: async (args: any) => {
                createdAssignments.push(...args.data);
                return { count: args.data.length };
              },
            },
            outboxEvent: {
              createMany: async (args: any) => {
                createdOutbox.push(...args.data);
                return { count: args.data.length };
              },
            },
          };
          return fn(tx);
        },
      };

      const repo = new IncidentRepository(mockPrisma);
      const directory = {
        getSiteUserMap: async () =>
          new Map([
            [
              officerA,
              {
                id: officerA,
                email: "officer.a@smartppe.local",
                fullName: "Nguyễn An Toàn",
                role: ROLES.SAFETY_OFFICER,
                isActive: true,
              },
            ],
          ]),
      };
      const service = new IncidentService(repo, undefined, undefined, directory);

      const res = await service.batchAssignIncidents(
        {
          ids: [incId1, incId2],
          assignedTo: officerA,
          note: "  Kiểm tra ca chiều  ",
        },
        managerA,
        managerContext,
      );

      assert.ok(res.batchId, "batchAssignIncidents must return batchId");
      assert.strictEqual(createdAssignments.length, 2);
      for (const row of createdAssignments) {
        assert.strictEqual(row.assignedTo, officerA);
        assert.strictEqual(row.assignedBy, managerA);
        assert.strictEqual(row.note, "Kiểm tra ca chiều");
        assert.strictEqual(row.batchId, res.batchId);
        assert.strictEqual(row.status, ASSIGNMENT_STATUS.ACTIVE);
      }

      assert.strictEqual(createdOutbox.length, 2);
      for (const evt of createdOutbox) {
        assert.strictEqual(evt.eventType, INCIDENT_OUTBOX_EVENT.ASSIGNED);
        assert.strictEqual(evt.payload.batchId, res.batchId);
        assert.strictEqual(evt.payload.assignedBy, managerA);
        assert.strictEqual(evt.payload.note, "Kiểm tra ca chiều");
      }
    });

    it("assignIncident persists assignedBy, note, and batchId=null, and enriches assignedToName & assignedByName", async () => {
      let persistedData: any = null;
      const mockPrisma = {
        incident: {
          findUnique: async () => ({
            id: incId1,
            siteId: siteA,
            cameraId: cameraA,
            violationType: VIOLATION_TYPE.NO_HELMET,
            severity: "HIGH",
            status: INCIDENT_STATUS.CONFIRMED,
            detectedAt: new Date(),
            evidences: [],
            statusHistory: [],
            assignments: [],
            comments: [],
          }),
        },
        $transaction: async (fn: any) => {
          const tx = {
            incidentAssignment: {
              updateMany: async () => ({ count: 0 }),
              create: async (args: any) => {
                persistedData = args.data;
                return {
                  id: "asg-single-1",
                  ...args.data,
                  assignedAt: new Date(),
                  unassignedAt: null,
                };
              },
            },
            outboxEvent: {
              createMany: async () => ({ count: 1 }),
            },
          };
          return fn(tx);
        },
      };

      const repo = new IncidentRepository(mockPrisma);
      const directory = {
        getSiteUserMap: async () =>
          new Map([
            [
              officerA,
              {
                id: officerA,
                email: "officer@smartppe.local",
                fullName: "Lê Cán Bộ",
                role: ROLES.SAFETY_OFFICER,
                isActive: true,
              },
            ],
            [
              managerA,
              {
                id: managerA,
                email: "manager@smartppe.local",
                fullName: "Trần Quản Lý",
                role: ROLES.SAFETY_MANAGER,
                isActive: true,
              },
            ],
          ]),
      };
      const service = new IncidentService(repo, undefined, undefined, directory);

      const assignment = await service.assignIncident(
        incId1,
        { assignedTo: officerA, note: "Xử lý đơn lẻ" },
        managerA,
        managerContext,
      );

      assert.strictEqual(persistedData.assignedBy, managerA);
      assert.strictEqual(persistedData.note, "Xử lý đơn lẻ");
      assert.strictEqual(persistedData.batchId, null);
      assert.strictEqual((assignment as any).assignedToName, "Lê Cán Bộ");
      assert.strictEqual((assignment as any).assignedByName, "Trần Quản Lý");
      assert.strictEqual((assignment as any).batchId, null);
    });
  });

  describe("5. Assignment Name Enrichment in getAllIncidents, getIncidentById & getIncidentAssignments", () => {
    it("enriches assignedToName and assignedByName in getAllIncidents once per unique siteId and skips lookup when includeAssignments=false", async () => {
      const directoryCalls: string[] = [];
      const mockRepo = {
        findAllIncidents: async (query: any) => ({
          data:
            query.includeAssignments === false
              ? [
                  {
                    id: incId1,
                    siteId: siteA,
                    cameraId: cameraA,
                    violationType: VIOLATION_TYPE.NO_HELMET,
                    severity: "HIGH",
                    status: INCIDENT_STATUS.CONFIRMED,
                    detectedAt: new Date(),
                    createdAt: new Date(),
                    updatedAt: new Date(),
                  },
                ]
              : [
                  {
                    id: incId1,
                    siteId: siteA,
                    cameraId: cameraA,
                    violationType: VIOLATION_TYPE.NO_HELMET,
                    severity: "HIGH",
                    status: INCIDENT_STATUS.CONFIRMED,
                    detectedAt: new Date(),
                    createdAt: new Date(),
                    updatedAt: new Date(),
                    assignments: [
                      {
                        id: "asg-1",
                        incidentId: incId1,
                        assignedTo: officerA,
                        assignedBy: managerA,
                        note: "Đợt 1",
                        batchId: batchUuid,
                        assignedAt: new Date(),
                        status: ASSIGNMENT_STATUS.ACTIVE,
                      },
                    ],
                  },
                  {
                    id: incId2,
                    siteId: siteA,
                    cameraId: cameraA,
                    violationType: VIOLATION_TYPE.NO_VEST,
                    severity: "HIGH",
                    status: INCIDENT_STATUS.CONFIRMED,
                    detectedAt: new Date(),
                    createdAt: new Date(),
                    updatedAt: new Date(),
                    assignments: [
                      {
                        id: "asg-2",
                        incidentId: incId2,
                        assignedTo: officerA,
                        assignedBy: managerA,
                        note: "Đợt 1",
                        batchId: batchUuid,
                        assignedAt: new Date(),
                        status: ASSIGNMENT_STATUS.ACTIVE,
                      },
                    ],
                  },
                ],
          meta: { total: 2, page: 1, limit: 20, totalPages: 1 },
        }),
      };

      const directory = {
        getSiteUserMap: async (siteId?: string) => {
          directoryCalls.push(siteId || "");
          return new Map([
            [
              officerA,
              {
                id: officerA,
                email: "officer@smartppe.local",
                fullName: "Nguyễn Cán Bộ",
                role: ROLES.SAFETY_OFFICER,
                isActive: true,
              },
            ],
            [
              managerA,
              {
                id: managerA,
                email: "manager@smartppe.local",
                fullName: "Phạm Quản Lý",
                role: ROLES.SAFETY_MANAGER,
                isActive: true,
              },
            ],
          ]);
        },
      };

      const service = new IncidentService(
        mockRepo as any,
        undefined,
        undefined,
        directory,
      );

      const listRes = await service.getAllIncidents(
        { includeAssignments: true },
        managerContext,
      );
      assert.strictEqual(directoryCalls.length, 1);
      assert.strictEqual(
        listRes.data[0].assignments?.[0].assignedToName,
        "Nguyễn Cán Bộ",
      );
      assert.strictEqual(
        listRes.data[0].assignments?.[0].assignedByName,
        "Phạm Quản Lý",
      );
      assert.strictEqual(
        listRes.data[1].assignments?.[0].assignedToName,
        "Nguyễn Cán Bộ",
      );
      assert.strictEqual(
        listRes.data[1].assignments?.[0].assignedByName,
        "Phạm Quản Lý",
      );

      await service.getAllIncidents(
        { includeAssignments: false },
        managerContext,
      );
      assert.strictEqual(
        directoryCalls.length,
        1,
        "Must skip directory lookup when no assignments are present",
      );
    });

    it("enriches assignedByName alongside assignedToName in getIncidentById and getIncidentAssignments", async () => {
      const mockRepo = {
        findIncidentById: async () => ({
          id: incId1,
          siteId: siteA,
          status: INCIDENT_STATUS.CONFIRMED,
          comments: [],
          assignments: [
            {
              id: "asg-1",
              incidentId: incId1,
              assignedTo: officerA,
              assignedBy: managerA,
              note: "Note 1",
              batchId: null,
              assignedAt: new Date(),
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
          ],
        }),
        findAssignmentsByIncidentId: async () => [
          {
            id: "asg-1",
            incidentId: incId1,
            assignedTo: officerA,
            assignedBy: managerA,
            note: "Note 1",
            batchId: null,
            assignedAt: new Date(),
            status: ASSIGNMENT_STATUS.ACTIVE,
          },
        ],
      };

      const directory = {
        getSiteUserMap: async () =>
          new Map([
            [
              officerA,
              {
                id: officerA,
                email: "officer@smartppe.local",
                fullName: "Nguyễn Cán Bộ",
                role: ROLES.SAFETY_OFFICER,
                isActive: true,
              },
            ],
            [
              managerA,
              {
                id: managerA,
                email: "manager@smartppe.local",
                fullName: "Phạm Quản Lý",
                role: ROLES.SAFETY_MANAGER,
                isActive: true,
              },
            ],
          ]),
      };

      const service = new IncidentService(
        mockRepo as any,
        undefined,
        undefined,
        directory,
      );

      const detail = await service.getIncidentById(incId1, managerContext);
      assert.strictEqual(detail.assignments[0].assignedToName, "Nguyễn Cán Bộ");
      assert.strictEqual(detail.assignments[0].assignedByName, "Phạm Quản Lý");

      const assignments = await service.getIncidentAssignments(
        incId1,
        managerContext,
      );
      assert.strictEqual(assignments[0].assignedToName, "Nguyễn Cán Bộ");
      assert.strictEqual(assignments[0].assignedByName, "Phạm Quản Lý");
    });
  });

  describe("6. OpenAPI Specification", () => {
    it("documents hasActiveAssignment, batchId, confirmedUnassigned, confirmedAssigned, and batch-assign batchId", () => {
      registerIncidentOpenApi();
      const spec = buildOpenApiSpec();

      const getIncidents = spec.paths?.["/incidents"]?.get;
      assert.ok(getIncidents);
      const queryParams: any[] = getIncidents.parameters || [];
      assert.ok(queryParams.some((p) => p.name === "hasActiveAssignment"));
      assert.ok(queryParams.some((p) => p.name === "batchId"));

      const countsSchema =
        spec.components?.schemas?.IncidentStatusCountsDto as any;
      assert.ok(countsSchema?.properties?.confirmedUnassigned);
      assert.ok(countsSchema?.properties?.confirmedAssigned);

      const batchAssignSchema =
        spec.paths?.["/incidents/batch-assign"]?.post?.responses?.["200"]
          ?.content?.["application/json"]?.schema as any;
      assert.ok(batchAssignSchema?.properties?.data?.properties?.batchId);
    });
  });

  describe("7. Live PostgreSQL (ppe_incident_db) Integration Tests", () => {
    let dbAvailable = false;
    const liveSiteA = crypto.randomUUID();
    const liveSiteB = crypto.randomUUID();
    const liveCamA = crypto.randomUUID();
    const liveCamB = crypto.randomUUID();
    const createdIncidentIds: string[] = [];

    before(async () => {
      try {
        await incidentPrisma.$queryRaw`SELECT 1`;
        dbAvailable = true;
      } catch {
        dbAvailable = false;
      }
    });

    after(async () => {
      if (dbAvailable && createdIncidentIds.length > 0) {
        await incidentPrisma.outboxEvent
          .deleteMany({ where: { aggregateId: { in: createdIncidentIds } } })
          .catch(() => {});
        await incidentPrisma.incident
          .deleteMany({ where: { id: { in: createdIncidentIds } } })
          .catch(() => {});
      }
      await incidentPrisma.$disconnect().catch(() => {});
    });

    it("supports hasActiveAssignment, status-counts split, batchId/assignedBy/note persistence, and anti-BOLA cross-site isolation", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_incident_db is unavailable");
        return;
      }

      const repo = new IncidentRepository();
      const directory = {
        getSiteUserMap: async (siteId?: string) => {
          if (siteId === liveSiteA) {
            return new Map([
              [
                officerA,
                {
                  id: officerA,
                  email: "officer.a@smartppe.local",
                  fullName: "Cán Bộ Site A",
                  role: ROLES.SAFETY_OFFICER,
                  isActive: true,
                },
              ],
              [
                managerA,
                {
                  id: managerA,
                  email: "manager.a@smartppe.local",
                  fullName: "Quản Lý Site A",
                  role: ROLES.SAFETY_MANAGER,
                  isActive: true,
                },
              ],
            ]);
          }
          return new Map([
            [
              officerB,
              {
                id: officerB,
                email: "officer.b@smartppe.local",
                fullName: "Cán Bộ Site B",
                role: ROLES.SAFETY_OFFICER,
                isActive: true,
              },
            ],
          ]);
        },
      };
      const service = new IncidentService(
        repo,
        undefined,
        { dispatchIncidentNotification: async () => ({}) },
        directory,
      );

      const liveMgrA = {
        id: managerA,
        role: ROLES.SAFETY_MANAGER,
        siteId: liveSiteA,
        siteIds: [liveSiteA],
      };
      const liveMgrB = {
        id: officerB,
        role: ROLES.SAFETY_MANAGER,
        siteId: liveSiteB,
        siteIds: [liveSiteB],
      };

      const incA1 = await repo.createIncident(
        {
          siteId: liveSiteA,
          cameraId: liveCamA,
          violationType: VIOLATION_TYPE.NO_HELMET,
          severity: "HIGH",
          status: INCIDENT_STATUS.CONFIRMED,
          detectedAt: new Date("2026-11-29T08:00:00Z"),
        },
        managerA,
      );
      const incA2 = await repo.createIncident(
        {
          siteId: liveSiteA,
          cameraId: liveCamA,
          violationType: VIOLATION_TYPE.NO_VEST,
          severity: "HIGH",
          status: INCIDENT_STATUS.CONFIRMED,
          detectedAt: new Date("2026-11-29T08:05:00Z"),
        },
        managerA,
      );
      const incB1 = await repo.createIncident(
        {
          siteId: liveSiteB,
          cameraId: liveCamB,
          violationType: VIOLATION_TYPE.NO_HELMET,
          severity: "HIGH",
          status: INCIDENT_STATUS.CONFIRMED,
          detectedAt: new Date("2026-11-29T08:10:00Z"),
        },
        officerB,
      );
      createdIncidentIds.push(incA1.id, incA2.id, incB1.id);

      // 1. Before assignment: 2 confirmedUnassigned, 0 confirmedAssigned in siteA
      const countsBefore = await service.getStatusCounts(
        { siteId: liveSiteA },
        liveMgrA,
      );
      assert.strictEqual(countsBefore.confirmed, 2);
      assert.strictEqual(countsBefore.confirmedUnassigned, 2);
      assert.strictEqual(countsBefore.confirmedAssigned, 0);

      // 2. Batch-assign incA1
      const batchRes = await service.batchAssignIncidents(
        {
          ids: [incA1.id],
          assignedTo: officerA,
          note: "Giao đợt sáng",
        },
        managerA,
        liveMgrA,
      );
      assert.strictEqual(batchRes.assignedCount, 1);
      assert.ok(batchRes.batchId);

      // 3. Status counts reflect split: 1 unassigned, 1 assigned
      const countsAfter = await service.getStatusCounts(
        { siteId: liveSiteA },
        liveMgrA,
      );
      assert.strictEqual(countsAfter.confirmed, 2);
      assert.strictEqual(countsAfter.confirmedUnassigned, 1);
      assert.strictEqual(countsAfter.confirmedAssigned, 1);

      // 4. Filter CONFIRMED with hasActiveAssignment=false / true
      const unassignedList = await service.getAllIncidents(
        {
          siteId: liveSiteA,
          status: INCIDENT_STATUS.CONFIRMED,
          hasActiveAssignment: false,
        },
        liveMgrA,
      );
      assert.strictEqual(unassignedList.meta.total, 1);
      assert.strictEqual(unassignedList.data[0].id, incA2.id);

      const assignedList = await service.getAllIncidents(
        {
          siteId: liveSiteA,
          status: INCIDENT_STATUS.CONFIRMED,
          hasActiveAssignment: true,
          includeAssignments: true,
        },
        liveMgrA,
      );
      assert.strictEqual(assignedList.meta.total, 1);
      assert.strictEqual(assignedList.data[0].id, incA1.id);
      assert.strictEqual(
        assignedList.data[0].assignments?.[0].assignedBy,
        managerA,
      );
      assert.strictEqual(
        assignedList.data[0].assignments?.[0].assignedByName,
        "Quản Lý Site A",
      );
      assert.strictEqual(
        assignedList.data[0].assignments?.[0].assignedToName,
        "Cán Bộ Site A",
      );
      assert.strictEqual(
        assignedList.data[0].assignments?.[0].note,
        "Giao đợt sáng",
      );
      assert.strictEqual(
        assignedList.data[0].assignments?.[0].batchId,
        batchRes.batchId,
      );

      // 5. Filter by batchId with site-scoping (siteA sees incA1; siteB sees 0)
      const batchListA = await service.getAllIncidents(
        { batchId: batchRes.batchId! },
        liveMgrA,
      );
      assert.strictEqual(batchListA.meta.total, 1);
      assert.strictEqual(batchListA.data[0].id, incA1.id);

      const batchListB = await service.getAllIncidents(
        { batchId: batchRes.batchId! },
        liveMgrB,
      );
      assert.strictEqual(batchListB.meta.total, 0);
      assert.strictEqual(batchListB.data.length, 0);

      // 6. Single assignment saves assignedBy, note, batchId=null
      const singleAsg = await service.assignIncident(
        incA2.id,
        { assignedTo: officerA, note: "Giao lẻ" },
        managerA,
        liveMgrA,
      );
      assert.strictEqual((singleAsg as any).assignedBy, managerA);
      assert.strictEqual((singleAsg as any).note, "Giao lẻ");
      assert.strictEqual((singleAsg as any).batchId, null);
      assert.strictEqual((singleAsg as any).assignedToName, "Cán Bộ Site A");
      assert.strictEqual((singleAsg as any).assignedByName, "Quản Lý Site A");
    });
  });
});
