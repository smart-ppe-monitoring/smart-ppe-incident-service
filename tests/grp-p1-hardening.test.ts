import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import jwt from "jsonwebtoken";
import incidentApp from "../src/incident.app";
import { authMiddleware } from "../src/middlewares/auth.middleware";
import { createRequireGatewayOrigin } from "../src/middlewares/request-id.middleware";
import { defaultJwksResolver } from "../src/common/helpers/jwks.helper";
import { envConfig, envSchema } from "../src/config/env.config";
import { jwtConfig } from "../src/config/jwt.config";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { NOTIFICATION_CHANNEL } from "../src/common/constants/notification.constant";
import { DEFAULT_SAFETY_CONFIG } from "../src/common/constants/site.constant";

describe("GRP-P1-01..04: Incident hardening regression suite", () => {
  it("GRP-P1-01: authMiddleware resolves rotated RSA kid via AUTH_JWKS_URL and rejects missing purpose", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const jwk = crypto.createPublicKey(publicKey).export({ format: "jwk" }) as any;
    jwk.kid = "incident-rotated-kid-1";
    jwk.use = "sig";
    jwk.alg = "RS256";

    const origFetch = globalThis.fetch;
    const origPub = jwtConfig.publicKey;
    const origJwks = (jwtConfig as any).authJwksUrl;

    try {
      defaultJwksResolver.clearCache();
      (jwtConfig as any).publicKey = "";
      (jwtConfig as any).authJwksUrl = "http://identity.local/.well-known/jwks.json";
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as any;

      const userId = "01950000-0000-7000-8000-000000000301";
      const validToken = jwt.sign(
        {
          id: userId,
          email: "inc@example.com",
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [],
        },
        privateKey,
        { algorithm: "RS256", keyid: "incident-rotated-kid-1", expiresIn: "5m" },
      );

      const req: any = { headers: { authorization: `Bearer ${validToken}` }, cookies: {} };
      let err: any;
      await authMiddleware(req, {} as any, (e?: any) => {
        err = e;
      });
      assert.equal(err, undefined);
      assert.equal(req.user?.id, userId);

      const missingPurposeToken = jwt.sign(
        { id: userId, email: "inc@example.com", role: "USER" },
        privateKey,
        { algorithm: "RS256", keyid: "incident-rotated-kid-1", expiresIn: "5m" },
      );
      const req2: any = {
        headers: { authorization: `Bearer ${missingPurposeToken}` },
        cookies: {},
      };
      let err2: any;
      await authMiddleware(req2, {} as any, (e?: any) => {
        err2 = e;
      });
      assert.ok(err2);
      assert.equal(err2.statusCode, 401);
    } finally {
      globalThis.fetch = origFetch;
      (jwtConfig as any).publicKey = origPub;
      (jwtConfig as any).authJwksUrl = origJwks;
      defaultJwksResolver.clearCache();
    }
  });

  it("GRP-P1-02: maintenanceGuard runs post-auth (401 unauth, 503 USER, bypasses ADMIN) and leaves internal AI route exempt", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const origPub = jwtConfig.publicKey;
    const origSecret = envConfig.gateway.internalSecret;
    const origInternalToken = envConfig.internalService.token;
    const origMaint = process.env.MAINTENANCE_MODE;
    const server = incidentApp.listen(0);
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      (jwtConfig as any).publicKey = publicKey;
      (envConfig.gateway as any).internalSecret = "";
      (envConfig.internalService as any).token = "ci_test_internal_service_token_min_32_chars_01";
      process.env.MAINTENANCE_MODE = "true";

      const unauth = await fetch(`${baseUrl}/api/v1/incidents/batch-close`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      assert.equal(unauth.status, 401);

      const userToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000302",
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "5m" },
      );
      const userRes = await fetch(`${baseUrl}/api/v1/incidents/batch-close`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${userToken}`,
        },
        body: "{}",
      });
      assert.equal(userRes.status, 503);

      const adminToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000303",
          role: "ADMIN",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "5m" },
      );
      const adminRes = await fetch(`${baseUrl}/api/v1/incidents/batch-close`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${adminToken}`,
        },
        body: "{}",
      });
      assert.ok([400, 422].includes(adminRes.status));

      const aiRes = await fetch(`${baseUrl}/api/v1/integration/ai-vision/events`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      assert.notEqual(aiRes.status, 503);
    } finally {
      process.env.MAINTENANCE_MODE = origMaint;
      (jwtConfig as any).publicKey = origPub;
      (envConfig.gateway as any).internalSecret = origSecret;
      (envConfig.internalService as any).token = origInternalToken;
      await new Promise((resolve) => server.close(() => resolve(undefined)));
    }
  });

  it("GRP-P1-03 & GRP-P1-04: fail-closed GATEWAY_INTERNAL_SECRET in prod and synced permissions/constants", () => {
    const missing = envSchema.safeParse({
      NODE_ENV: "production",
      INCIDENT_DATABASE_URL: "postgresql://u:p@ppe-postgres:5432/ppe_incident_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
    });
    assert.equal(missing.success, false);

    const origNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      let err: any;
      createRequireGatewayOrigin("")(
        { path: "/api/v1/incidents", headers: {} } as any,
        {} as any,
        (e?: any) => {
          err = e;
        },
      );
      assert.ok(err);
      assert.equal(err.statusCode, 403);
      assert.equal(err.code, ERROR_CODE.GATEWAY_REQUIRED);
    } finally {
      process.env.NODE_ENV = origNodeEnv;
    }

    assert.equal(PERMISSIONS.AUDIT_LOG_EXPORT, "AUDIT_LOG_EXPORT");
    assert.equal(PERMISSIONS.PPE_BROKER_PUBLISH, "PPE_BROKER_PUBLISH");
    assert.equal(PERMISSIONS.PPE_BROKER_MANAGE, "PPE_BROKER_MANAGE");
    assert.equal(PERMISSIONS.PPE_RELIABILITY_READ, "PPE_RELIABILITY_READ");
    assert.equal(PERMISSIONS.PPE_RELIABILITY_MANAGE, "PPE_RELIABILITY_MANAGE");
    assert.equal(NOTIFICATION_CHANNEL.ZALO_BOT, "ZALO_BOT");
    assert.equal(DEFAULT_SAFETY_CONFIG.CONFIRMATION_DURATION, 2);
    assert.equal(DEFAULT_SAFETY_CONFIG.VEST_CONFIRMATION_DURATION, 4);
  });
});
