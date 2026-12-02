import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { IncidentRepository } from "../src/modules/incident/incident.repository";

describe("GRP-P3-01 & GRP-P3-02 Incident Hardening", () => {
  const siteA = "018f0000-0000-7000-8000-000000000001";
  const siteB = "018f0000-0000-7000-8000-000000000002";

  it("executes a single $queryRaw FILTER aggregate for getStatusCounts and short-circuits empty siteFilter", async () => {
    let rawCalls = 0;
    let countCalls = 0;
    const mockDb = {
      $queryRaw: async () => {
        rawCalls += 1;
        return [
          {
            total: 12,
            pendingReview: 3,
            confirmed: 5,
            confirmedUnassigned: 2,
            confirmedAssigned: 3,
            critical: 1,
            resolved: 3,
            closed: 1,
            dismissed: 1,
          },
        ];
      },
      incident: {
        count: async () => {
          countCalls += 1;
          return 0;
        },
      },
    } as any;

    const repo = new IncidentRepository(mockDb);
    const counts = await repo.getStatusCounts({ siteId: siteA }, [siteA]);
    assert.equal(rawCalls, 1);
    assert.equal(countCalls, 0);
    assert.deepStrictEqual(counts, {
      total: 12,
      pendingReview: 3,
      confirmed: 5,
      confirmedUnassigned: 2,
      confirmedAssigned: 3,
      critical: 1,
      resolved: 3,
      closed: 1,
      dismissed: 1,
    });

    const denied = await repo.getStatusCounts({ siteId: siteB }, [siteA]);
    assert.equal(rawCalls, 1);
    assert.equal(denied.total, 0);
    assert.equal(denied.confirmedUnassigned, 0);
  });

  it("removes duplicate src/incident.server.ts and tightens Helmet CSP without 'unsafe-inline'", () => {
    assert.equal(
      fs.existsSync(path.join(process.cwd(), "src/incident.server.ts")),
      false,
    );
    const appSource = fs.readFileSync(
      path.join(process.cwd(), "src/incident.app.ts"),
      "utf8",
    );
    assert.equal(appSource.includes("'unsafe-inline'"), false);
    assert.match(appSource, /defaultSrc:\s*\["'none'"\]/);
    assert.match(appSource, /frameAncestors:\s*\["'none'"\]/);
  });
});
