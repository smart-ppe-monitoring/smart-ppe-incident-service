import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import {
  errorMiddleware,
  notFoundMiddleware,
} from "./middlewares/error.middleware";
import {
  incidentRouter,
  incidentInternalRouter,
  evidenceRouter,
} from "./modules/incident/incident.route";
import { aiVisionRouter } from "./modules/integration/ai-vision.route";
import { defaultAiVisionConsumer } from "./modules/integration/ai-vision.consumer";
import { defaultIncidentOutboxWorker } from "./modules/incident/outbox.worker";
import { incidentRepository } from "./modules/incident/incident.repository";
import {
  rateLimitMiddleware,
  internalRateLimitMiddleware,
} from "./middlewares/rate-limit.middleware";
import {
  requestIdMiddleware,
  requireGatewayOrigin,
} from "./middlewares/request-id.middleware";
import { envConfig } from "./config/env.config";
import { serviceLogger, serviceMetrics } from "./common/observability";
import { buildOpenApiSpec } from "./config/openapi/openapi.registry";
import { registerIncidentOpenApi } from "./modules/incident/incident.openapi";

// Khởi tạo các định nghĩa OpenAPI
registerIncidentOpenApi();

/**
 * Express Application cho Incident Management Microservice (:8893)
 *
 * Đảm nhiệm:
 * - REST API cho sự cố vi phạm PPE (/api/v1/incidents/*)
 * - REST API cho bằng chứng số (/api/v1/evidences/*)
 * - Vòng đời sự cố (Review, Resolve, Close)
 * - Phân công xử lý và trao đổi bình luận
 * - Health check cho Traefik Reverse Proxy load balancer
 */
const incidentApp = express();

incidentApp.set("trust proxy", envConfig.trustProxy);

// 1. Distributed Tracing & Security Headers
incidentApp.use(requestIdMiddleware);
incidentApp.use(serviceMetrics.middleware);
incidentApp.get("/metrics", serviceMetrics.metricsHandler);
incidentApp.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'none'"],
        styleSrc: ["'none'"],
        imgSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  }),
);

// 2. CORS Handling
const corsOptions: cors.CorsOptions = {
  origin: (origin, callback) => {
    const allowed = envConfig.cors.allowedOrigins.map((o) =>
      o.replace(/\/+$/, ""),
    );
    if (!origin) {
      callback(null, true);
      return;
    }
    const cleanOrigin = origin.replace(/\/+$/, "");
    if (allowed.includes("*")) {
      if (envConfig.nodeEnv !== "production") {
        callback(null, true);
        return;
      }
      console.error(
        "[CORS] CORS_ALLOWED_ORIGINS=* is not permitted in production.",
      );
      callback(null, false);
      return;
    }
    if (allowed.includes(cleanOrigin)) {
      callback(null, true);
    } else {
      callback(null, false);
    }
  },
  credentials: true,
};
incidentApp.use(cors(corsOptions));
incidentApp.use((req, res, next) => {
  const startNs = process.hrtime.bigint();
  res.on("finish", () => {
    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    serviceLogger.httpAccess({
      method: req.method,
      url: req.originalUrl || req.url || "/",
      statusCode: res.statusCode,
      durationMs,
      contentLength: res.getHeader("content-length") as string | number | undefined,
      ip: req.ip,
      userAgent: req.headers["user-agent"],
    });
  });
  next();
});
incidentApp.use(express.json({ limit: "2mb" }));
incidentApp.use(express.urlencoded({ extended: true, limit: "2mb" }));
incidentApp.use(cookieParser());

// 3. Health check endpoints cho Traefik Gateway & Monitoring
const HEALTH_CACHE_TTL_MS = 5000;
let cachedHealth: { dbHealthy: boolean; expiresAt: number } | null = null;
let inFlightHealthCheck: Promise<boolean> | null = null;

const healthHandler = async (_req: express.Request, res: express.Response) => {
  const now = Date.now();
  let dbHealthy: boolean;
  if (
    envConfig.nodeEnv !== "test" &&
    cachedHealth &&
    now < cachedHealth.expiresAt
  ) {
    dbHealthy = cachedHealth.dbHealthy;
  } else {
    if (!inFlightHealthCheck) {
      inFlightHealthCheck = incidentRepository
        .checkDatabaseHealth()
        .catch(() => false)
        .finally(() => {
          inFlightHealthCheck = null;
        });
    }
    dbHealthy = await inFlightHealthCheck;
    cachedHealth = { dbHealthy, expiresAt: now + HEALTH_CACHE_TTL_MS };
  }

  res.status(dbHealthy ? 200 : 503).json({
    status: dbHealthy ? "ok" : "degraded",
    service: "incident-service",
    database: dbHealthy ? "up" : "down",
    checks: {
      database: dbHealthy ? "up" : "down",
    },
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
};

incidentApp.get("/health", healthHandler);
incidentApp.get("/health/live", (_req, res) =>
  res.status(200).json({ status: "ok", service: "incident-service" }),
);
incidentApp.get("/api/v1/incidents/health", healthHandler);
incidentApp.get("/incidents/health", healthHandler);

// 3.1 OpenAPI Specification Endpoint (Chỉ mở trên dev/staging, ẩn trên production)
if (envConfig.nodeEnv !== "production") {
  incidentApp.get("/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
  incidentApp.get("/api/v1/incidents/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
}

// 4. Mount Incident & Evidence Routes
// Internal M2M routes bypass requireGatewayOrigin (fail-closed via requireInternalServiceToken + Traefik block)
incidentApp.use(
  "/api/v1/incidents/internal",
  internalRateLimitMiddleware,
  incidentInternalRouter,
);
incidentApp.use(
  "/incidents/internal",
  internalRateLimitMiddleware,
  incidentInternalRouter,
);

// Hỗ trợ dual-mount cả prefix /api/v1/... và /... khi qua Gateway hoặc gọi trực tiếp
incidentApp.use(
  "/api/v1/incidents",
  requireGatewayOrigin,
  rateLimitMiddleware,
  incidentRouter,
);
incidentApp.use(
  "/incidents",
  requireGatewayOrigin,
  rateLimitMiddleware,
  incidentRouter,
);

incidentApp.use(
  "/api/v1/evidences",
  requireGatewayOrigin,
  rateLimitMiddleware,
  evidenceRouter,
);
incidentApp.use(
  "/evidences",
  requireGatewayOrigin,
  rateLimitMiddleware,
  evidenceRouter,
);

incidentApp.use(
  "/api/v1/integration/ai-vision",
  requireGatewayOrigin,
  internalRateLimitMiddleware,
  aiVisionRouter,
);
incidentApp.use(
  "/integration/ai-vision",
  requireGatewayOrigin,
  internalRateLimitMiddleware,
  aiVisionRouter,
);

incidentApp.locals.aiVisionConsumer = defaultAiVisionConsumer;
incidentApp.locals.incidentOutboxWorker = defaultIncidentOutboxWorker;

// 5. Error & 404 Handlers
incidentApp.use(notFoundMiddleware);
incidentApp.use(errorMiddleware);

export { defaultAiVisionConsumer, defaultIncidentOutboxWorker };
export default incidentApp;
