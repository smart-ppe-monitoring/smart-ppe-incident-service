import { describe, it } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { envSchema } from "../src/config/env.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { incidentInternalRouter } from "../src/modules/incident/incident.route";
import { internalRateLimitMiddleware } from "../src/middlewares/rate-limit.middleware";
import { extractTokenFromRequest } from "../src/middlewares/auth.middleware";
import { errorMiddleware } from "../src/middlewares/error.middleware";
import { evidenceAccessLogsQuerySchema } from "../src/modules/incident/incident.validation";
import { KafkaOutboxPublisher } from "../src/modules/incident/outbox.worker";
import { EvidenceStorageService } from "../src/common/services/evidence-storage.service";

describe("M10 Incident Service Backbone Hardening", () => {
  it("extractTokenFromRequest prioritizes Bearer header over cookie", () => {
    assert.equal(
      extractTokenFromRequest({
        headers: { authorization: "Bearer bearer-inc" },
        cookies: { accessToken: "cookie-inc" },
      } as any),
      "bearer-inc",
    );
  });

  it("mounts incidentInternalRouter outside requireGatewayOrigin", async () => {
    const app = express();
    app.use("/api/v1/incidents/internal", internalRateLimitMiddleware, incidentInternalRouter);
    app.use(
      "/api/v1/incidents",
      (req, res, next) => {
        if (req.headers[GATEWAY_HEADERS.INTERNAL_SECRET] !== "gw-secret") {
          res.status(403).json({ success: false, message: "Gateway required" });
          return;
        }
        next();
      },
      (_req, res) => res.status(200).json({ ok: true }),
    );
    app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      res.status(err?.statusCode || 500).json({ success: false, code: err?.code, message: err?.message });
    });

    const server = app.listen(0);
    try {
      const { port } = server.address() as { port: number };
      const m2mRes = await fetch(`http://127.0.0.1:${port}/api/v1/incidents/internal/analytics-summary`);
      assert.notEqual(m2mRes.status, 403);

      const publicRes = await fetch(`http://127.0.0.1:${port}/api/v1/incidents`);
      assert.equal(publicRes.status, 403);
    } finally {
      server.close();
    }
  });

  it("KafkaOutboxPublisher disconnects and clears producer on send failure", async () => {
    const pub = new KafkaOutboxPublisher(["127.0.0.1:9092"]);
    let disconnected = false;
    (pub as any).connected = true;
    (pub as any).producer = {
      send: async () => {
        throw new Error("broker down");
      },
      disconnect: async () => {
        disconnected = true;
      },
    };

    await assert.rejects(() => pub.publish("ppe.incident.created", "k1", "{}"), /broker down/);
    assert.equal(disconnected, true);
    assert.equal((pub as any).producer, null);
    assert.equal((pub as any).connected, false);
  });

  it("EvidenceStorageService passes abortSignal timeout to S3Client.send", async () => {
    let seenSignal: AbortSignal | undefined;
    const fakeS3: any = {
      send: async (_cmd: any, opts?: { abortSignal?: AbortSignal }) => {
        seenSignal = opts?.abortSignal;
        return { ContentLength: 10, ContentType: "image/jpeg" };
      },
    };
    const svc = new EvidenceStorageService(fakeS3, "ppe-evidences");
    const res = await svc.headObject("evidences/test.jpg");
    assert.equal(res.exists, true);
    assert.ok(seenSignal instanceof AbortSignal);
  });

  it("caps evidenceAccessLogsQuerySchema.page at 10000, maps 413, and validates prod DB URL", () => {
    assert.equal(evidenceAccessLogsQuerySchema.safeParse({ page: 10001 }).success, false);

    let statusCode = 0;
    const res: any = {
      headersSent: false,
      status: (c: number) => {
        statusCode = c;
        return res;
      },
      json: () => {},
    };
    errorMiddleware(
      Object.assign(new Error("entity.too.large"), { type: "entity.too.large", status: 413 }),
      { headers: {} } as any,
      res,
      () => {},
    );
    assert.equal(statusCode, 413);

    const valid = {
      NODE_ENV: "production",
      JWT_ALGORITHM: "RS256",
      INCIDENT_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_incident_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
    };
    assert.equal(envSchema.safeParse(valid).success, true);
    assert.equal(
      envSchema.safeParse({ ...valid, JWT_ALGORITHM: "HS256" }).success,
      false,
    );
    assert.equal(
      envSchema.safeParse({
        ...valid,
        INCIDENT_DATABASE_URL: "postgresql://u:p@localhost:5433/ppe_incident_db",
      }).success,
      false,
    );
  });
});

