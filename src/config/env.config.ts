import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

function resolveAllowedOriginsRaw(env: {
  CORS_ALLOWED_ORIGINS: string;
  ALLOWED_ORIGINS: string;
}): string {
  return env.CORS_ALLOWED_ORIGINS.trim() || env.ALLOWED_ORIGINS.trim();
}

export const envSchema = z
  .object({
    // ── Core ─────────────────────────────────────────────────────────────────
    NODE_ENV: z
      .enum(["development", "production", "test"])
      .default("development"),
    PORT: z.coerce.number().int().positive().default(9999),

    // ── Database (Database-per-Service Architecture) ─────────────────────────
    IDENTITY_DATABASE_URL: z.string().optional(),
    SITE_DATABASE_URL: z.string().optional(),
    CAMERA_DATABASE_URL: z.string().optional(),
    INCIDENT_DATABASE_URL: z
      .string()
      .min(1, "INCIDENT_DATABASE_URL is required")
      .default(
        process.env.DATABASE_URL ||
          "postgresql://incident_user:incident_password@localhost:5433/incident_db?schema=public",
      ),
    NOTIFICATION_DATABASE_URL: z.string().optional(),
    REPORTING_DATABASE_URL: z.string().optional(),

    // ── JWT ──────────────────────────────────────────────────────────────────
    JWT_ALGORITHM: z.enum(["RS256", "HS256"]).default("RS256"),
    JWT_KEY_ID: z.string().default("template-be-auth-key-1"),
    JWT_PRIVATE_KEY: z.string().default(""),
    JWT_PUBLIC_KEY: z.string().default(""),
    JWT_JWKS_CACHE_TTL_MS: z.coerce.number().int().positive().default(86400000),
    AUTH_JWKS_URL: z.string().default(""),
    JWT_ACCESS_SECRET: z.string().default("default_access_secret"),
    JWT_REFRESH_SECRET: z.string().default("default_refresh_secret"),
    /**
     * Secret riêng biệt dùng để ký 2FA temp token (purpose: "2FA_VERIFICATION").
     * Tách biệt khỏi JWT_ACCESS_SECRET để tránh token confusion attack.
     * Nếu không cấu hình, tự động fallback về JWT_ACCESS_SECRET + suffix "_2FA_TEMP".
     */
    JWT_TEMP_SECRET: z.string().default(""),
    JWT_ACCESS_EXPIRES_IN: z.string().default("15m"),
    JWT_REFRESH_EXPIRES_IN: z.string().default("7d"),

    // ── Trust Proxy ───────────────────────────────────────────────────────────
    TRUST_PROXY: z.string().default("false"),

    // ── API Gateway (Phase 4) ─────────────────────────────────────────────────
    /**
     * Secret nội bộ dùng để xác thực rằng request thực sự đến từ API Gateway (Traefik).
     * Gateway phải inject header `x-gateway-secret` với giá trị này.
     * Để trống trong dev/monolith mode → tắt kiểm tra (backward-compatible).
     * Bắt buộc cấu hình trong production khi deploy đằng sau Traefik.
     */
    GATEWAY_INTERNAL_SECRET: z.string().default(""),
    INTERNAL_SERVICE_TOKEN: z.string().default(""),
    IDENTITY_SERVICE_URL: z.string().default(""),
    KAFKA_ENABLED: z.string().default("false"),
    PPE_KAFKA_BROKERS: z
      .string()
      .default(process.env.KAFKA_BROKERS || "localhost:9092"),
    KAFKA_TOPIC_VIOLATION_DETECTED: z
      .string()
      .default("ppe.violation.detected"),
    OUTBOX_WORKER_ENABLED: z.string().default("true"),
    OUTBOX_WORKER_INTERVAL_MS: z.coerce.number().int().positive().default(5000),
    OUTBOX_WORKER_BATCH_SIZE: z.coerce.number().int().positive().default(50),
    OUTBOX_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),

    // ── CORS ─────────────────────────────────────────────────────────────────
    ALLOWED_ORIGINS: z.string().default("*"),
    CORS_ALLOWED_ORIGINS: z.string().default(""),

    // ── Encryption ───────────────────────────────────────────────────────────
    ENCRYPTION_KEY: z.string().default(""),
    APP_SECRET: z.string().default(""),

    // ── Redis ─────────────────────────────────────────────────────────────────
    REDIS_URL: z.string().default(""),
    REDIS_HOST: z.string().default("localhost"),
    REDIS_PORT: z.coerce.number().int().positive().default(6379),
    REDIS_PASSWORD: z.string().default(""),
    REDIS_ENABLED: z.string().default("true"),

    // ── Rate Limit ────────────────────────────────────────────────────────────
    RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(900000),
    RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().positive().default(1000),
    AUTH_RATE_LIMIT_WINDOW_MS: z.coerce
      .number()
      .int()
      .positive()
      .default(900000),
    AUTH_RATE_LIMIT_MAX_REQUESTS: z.coerce
      .number()
      .int()
      .positive()
      .default(30),

    // ── Cloudflare R2 ────────────────────────────────────────────────────────
    R2_ACCOUNT_ID: z.string().default(""),
    R2_BUCKET_NAME: z.string().default(""),
    R2_ACCESS_KEY_ID: z.string().default(""),
    R2_SECRET_ACCESS_KEY: z.string().default(""),
    R2_PUBLIC_BASE_URL: z.string().default(""),
    R2_PRESIGNED_URL_EXPIRES_IN_SECONDS: z.coerce
      .number()
      .int()
      .positive()
      .default(300),
    R2_AVATAR_MAX_FILE_SIZE_MB: z.coerce.number().positive().default(5),

    // ── MinIO / PPE Evidence Object Storage (BE-07) ──────────────────────────
    PPE_MINIO_ENDPOINT: z.string().default("http://localhost:9000"),
    PPE_MINIO_PUBLIC_ENDPOINT: z.string().default(""),
    MINIO_ENDPOINT: z.string().default(""),
    MINIO_PUBLIC_ENDPOINT: z.string().default(""),
    PPE_MINIO_ROOT_USER: z.string().default("minio_admin"),
    MINIO_ACCESS_KEY_ID: z.string().default(""),
    PPE_MINIO_ROOT_PASSWORD: z.string().default("minio_admin_secret"),
    MINIO_SECRET_ACCESS_KEY: z.string().default(""),
    PPE_MINIO_BUCKET_EVIDENCES: z.string().default("ppe-evidences"),
    MINIO_BUCKET_EVIDENCES: z.string().default(""),
    PPE_MINIO_BUCKET_DATASETS: z.string().default("ppe-datasets"),
    MINIO_BUCKET_DATASETS: z.string().default(""),
    PPE_MINIO_FORCE_PATH_STYLE: z.string().default("true"),
    MINIO_FORCE_PATH_STYLE: z.string().default(""),

    // ── Notification Service & Worker (Phase 5: Satellite Microservice) ──────
    NOTIFICATION_WORKER_ENABLED: z.string().default("true"),
    NOTIFICATION_WORKER_INTERVAL_MS: z.coerce
      .number()
      .int()
      .positive()
      .default(60000),
    NOTIFICATION_PORT: z.coerce.number().int().positive().default(8889),
    NOTIFICATION_SERVICE_STANDALONE: z.string().default("false"),
    NOTIFICATION_SERVICE_URL: z.string().default("http://localhost:8889"),

    // ── Media & File Storage Service (Phase 6: Satellite Microservice) ────────
    MEDIA_PORT: z.coerce.number().int().positive().default(8890),
    MEDIA_SERVICE_STANDALONE: z.string().default("false"),
    MEDIA_SERVICE_URL: z.string().default("http://localhost:8890"),

    // ── Site Management Service (Database-per-Service Architecture :8891) ─────
    SITE_PORT: z.coerce.number().int().positive().default(8891),
    SITE_SERVICE_STANDALONE: z.string().default("false"),
    SITE_SERVICE_URL: z.string().default("http://localhost:8891"),

    // ── Camera Management Service (Database-per-Service Architecture :8892) ───
    CAMERA_PORT: z.coerce.number().int().positive().default(8892),
    CAMERA_SERVICE_STANDALONE: z.string().default("false"),
    CAMERA_SERVICE_URL: z.string().default("http://localhost:8892"),

    // ── Incident Management Service (Database-per-Service Architecture :8893) ─
    INCIDENT_PORT: z.coerce.number().int().positive().default(8893),
    INCIDENT_SERVICE_STANDALONE: z.string().default("false"),
    INCIDENT_SERVICE_URL: z.string().default("http://localhost:8893"),
    INCIDENT_DEDUP_CACHE_TTL_SECONDS: z.coerce.number().int().positive().default(300),
    INCIDENT_DEDUP_INFLIGHT_TTL_SECONDS: z.coerce.number().int().positive().default(30),



    // ── Webhook ───────────────────────────────────────────────────────────────
    WEBHOOK_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),
    WEBHOOK_TIMEOUT_MS: z.coerce.number().int().positive().default(10000),

    // ── Google OAuth2 ─────────────────────────────────────────────────────────
    GOOGLE_CLIENT_ID: z.string().default(""),
    GOOGLE_CLIENT_SECRET: z.string().default(""),
    /**
     * Danh sách Redirect URI được phép dùng trong Google OAuth2 flow.
     * Phân cách bằng dấu phẩy. Ví dụ:
     *   http://localhost:3000/auth/callback,https://myapp.com/auth/callback
     * Bắt buộc khai báo trong môi trường production.
     */
    GOOGLE_OAUTH_ALLOWED_REDIRECT_URIS: z.string().default(""),

    // ── Application Base URL & Cloud Deployment ───────────────────────────────
    APP_URL: z.string().default("http://localhost:7777"),
    /** Domain công khai tự động gán bởi Render (vd: https://my-app.onrender.com) */
    RENDER_EXTERNAL_URL: z.string().default(""),

    // ── Mail Multi-Tier Dispatch Pipeline (Resend / Webhook / SMTP) ───────────
    /** Khóa API Resend HTTPS REST (ưu tiên Tầng 1 - Port 443 không bao giờ bị chặn) */
    RESEND_API_KEY: z.string().default(""),
    /** URL HTTP Webhook relay email (Tầng 2 - Port 443 e.g. Google Apps Script) */
    MAIL_WEBHOOK_URL: z.string().default(""),
    MAIL_HOST: z.string().default("smtp.gmail.com"),
    MAIL_PORT: z.coerce.number().int().positive().default(587),
    MAIL_SECURE: z.string().default("false"),
    MAIL_USER: z.string().default(""),
    MAIL_PASS: z.string().default(""),
    MAIL_FROM: z.string().default("App Template <noreply@gmail.com>"),

    // ── Cloudflare Turnstile Captcha ──────────────────────────────────────────
    TURNSTILE_ENABLED: z.string().default("false"),
    TURNSTILE_SECRET_KEY: z.string().default(""),

    // ── RFC 9116 Security.txt ─────────────────────────────────────────────────
    SECURITY_CONTACT_EMAIL: z.string().default("security@example.com"),
    SECURITY_POLICY_URL: z.string().default(""),
    SECURITY_ACKNOWLEDGMENTS_URL: z.string().default(""),
  })
  // ── Production-only Constraints ───────────────────────────────────────────
  .refine(
    (env) => {
      if (env.NODE_ENV !== "production") return true;
      const rawOrigins = resolveAllowedOriginsRaw(env);
      const origins = rawOrigins
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      return origins.length > 0 && !origins.includes("*");
    },
    {
      message:
        "ALLOWED_ORIGINS / CORS_ALLOWED_ORIGINS must be explicitly set with trusted domains in production (wildcard * is not allowed)",
      path: ["ALLOWED_ORIGINS"],
    },
  )
  .refine(
    (env) => {
      // Satellite microservice chỉ xác thực JWT offline bằng Public Key hoặc JWKS URL, không yêu cầu JWT_PRIVATE_KEY
      if (env.NODE_ENV !== "production") return true;
      if (env.JWT_ALGORITHM === "RS256") {
        const hasPublicKeyEnv =
          typeof env.JWT_PUBLIC_KEY === "string" &&
          env.JWT_PUBLIC_KEY.trim().length > 0;
        const hasJwksUrl =
          typeof env.AUTH_JWKS_URL === "string" &&
          env.AUTH_JWKS_URL.trim().length > 0;
        const hasPublicKeyFile =
          fs.existsSync(path.resolve(process.cwd(), "keys", "public.key.pem")) ||
          fs.existsSync(path.resolve(process.cwd(), "keys", "public.pem"));
        return hasPublicKeyEnv || hasJwksUrl || hasPublicKeyFile;
      }
      return true;
    },
    {
      message:
        "JWT_PUBLIC_KEY, keys/public.key.pem hoặc AUTH_JWKS_URL bắt buộc phải được cấu hình khi JWT_ALGORITHM=RS256 trong môi trường production cho satellite service",
      path: ["JWT_PUBLIC_KEY"],
    },
  )
  .refine(
    (env) => {
      if (env.NODE_ENV !== "production") return true;
      const secret =
        typeof env.GATEWAY_INTERNAL_SECRET === "string"
          ? env.GATEWAY_INTERNAL_SECRET.trim()
          : "";
      const lower = secret.toLowerCase();
      return (
        secret.length >= 32 &&
        !lower.includes("change_me") &&
        !lower.includes("change_in_production")
      );
    },
    {
      message:
        "GATEWAY_INTERNAL_SECRET bắt buộc phải được cấu hình (>= 32 ký tự và không dùng giá trị mẫu) trong môi trường production",
      path: ["GATEWAY_INTERNAL_SECRET"],
    },
  )
  .refine(
    (env) => {
      if (env.NODE_ENV !== "production") return true;
      return env.JWT_ALGORITHM === "RS256";
    },
    {
      message:
        "JWT_ALGORITHM bắt buộc phải là RS256 trong môi trường production cho dịch vụ vệ tinh",
      path: ["JWT_ALGORITHM"],
    },
  )
  .refine(
    (env) => {
      if (env.NODE_ENV !== "production") return true;
      const trimmed =
        typeof env.INTERNAL_SERVICE_TOKEN === "string"
          ? env.INTERNAL_SERVICE_TOKEN.trim()
          : "";
      return (
        trimmed.length >= 32 &&
        !trimmed.toLowerCase().includes("change_me")
      );
    },
    {
      message:
        "INTERNAL_SERVICE_TOKEN phải có độ dài tối thiểu 32 ký tự và không dùng giá trị mẫu trong môi trường production",
      path: ["INTERNAL_SERVICE_TOKEN"],
    },
  )
  .refine(
    (env) => {
      if (env.NODE_ENV !== "production") return true;
      const dbUrl = (env.INCIDENT_DATABASE_URL || "").toLowerCase();
      return !dbUrl.includes("localhost") && !dbUrl.includes("127.0.0.1");
    },
    {
      message:
        "INCIDENT_DATABASE_URL không được trỏ tới localhost/127.0.0.1 trong môi trường production",
      path: ["INCIDENT_DATABASE_URL"],
    },
  );

const _parsed = envSchema.safeParse(process.env);

if (!_parsed.success) {
  const issues = _parsed.error.issues
    .map((i) => `  • ${i.path.join(".")}: ${i.message}`)
    .join("\n");
  const errorMsg = `\n[ENV] ❌ Lỗi cấu hình biến môi trường — server không thể khởi động:\n${issues}\n\n`;
  process.stderr.write(errorMsg);
  throw new Error(errorMsg);
}

const _env = _parsed.data;

/** Phân giải giá trị TRUST_PROXY sang kiểu mà Express chấp nhận */
export function parseTrustProxy(val: string): boolean | number | string | string[] {
  // SEC-08: Khi TRUST_PROXY="true", chỉ tin cậy 1 hop proxy (Traefik Ingress) thay vì true (unlimited hops)
  // để ngăn chặn kẻ tấn công tự gửi header X-Forwarded-For giả mạo để bypass IP rate limiting / whitelist
  if (val === "true") return 1;
  if (val === "false") return false;
  if (/^\d+$/.test(val)) return parseInt(val, 10);
  if (val.includes(",")) return val.split(",").map((s) => s.trim());
  return val;
}

/** Giải quyết encryption key theo thứ tự ưu tiên: ENCRYPTION_KEY > APP_SECRET. Tuyệt đối không fallback sang JWT_ACCESS_SECRET trong production */
function resolveEncryptionKey(): string {
  const key = _env.ENCRYPTION_KEY || _env.APP_SECRET;
  if (key && key.length >= 32) {
    return key;
  }
  if (_env.NODE_ENV === "production") {
    throw new Error(
      "ENCRYPTION_KEY or APP_SECRET must be explicitly configured with at least 32 characters in production",
    );
  }
  return (
    key || _env.JWT_ACCESS_SECRET || "default_32_bytes_secret_key_aes256_gcm!!"
  );
}

/** Phân giải URL của Identity Service cho gọi M2M nội bộ (ưu tiên IDENTITY_SERVICE_URL, sau đó suy từ AUTH_JWKS_URL) */
function resolveIdentityServiceUrl(): string {
  const configured = (_env.IDENTITY_SERVICE_URL || "").trim();
  if (configured) {
    return configured.replace(/\/+$/, "");
  }

  const jwksUrl = (_env.AUTH_JWKS_URL || "").trim();
  if (jwksUrl) {
    try {
      const parsed = new URL(jwksUrl);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.origin;
      }
    } catch {
      // Ignore invalid AUTH_JWKS_URL and fallback to localhost default
    }
  }

  return "http://localhost:9999";
}

/** Phân giải cấu hình Redis: ưu tiên REDIS_URL (DSN) nếu có, fallback sang biến đơn */
function resolveRedisConfig() {
  let host = _env.REDIS_HOST;
  let port = _env.REDIS_PORT;
  let password: string | undefined = _env.REDIS_PASSWORD || undefined;

  if (_env.REDIS_URL) {
    try {
      const parsed = new URL(_env.REDIS_URL);
      host = parsed.hostname || host;
      port = parsed.port
        ? parseInt(parsed.port, 10)
        : parsed.protocol === "rediss:"
          ? 6380
          : 6379;
      if (parsed.password) {
        password = decodeURIComponent(parsed.password);
      }
    } catch {
      // URL không hợp lệ - fallback về biến đơn đã được parse ở trên
    }
  }

  return {
    host,
    port,
    password,
    enabled: _env.REDIS_ENABLED !== "false",
  };
}

export const envConfig = {
  nodeEnv: _env.NODE_ENV,
  port: _env.PORT,
  database: {
    url: _env.INCIDENT_DATABASE_URL || _env.IDENTITY_DATABASE_URL || "",
    siteUrl: _env.SITE_DATABASE_URL,
    cameraUrl: _env.CAMERA_DATABASE_URL,
    incidentUrl: _env.INCIDENT_DATABASE_URL,
    notificationUrl: _env.NOTIFICATION_DATABASE_URL,
    reportingUrl: _env.REPORTING_DATABASE_URL,
  },
  jwt: {
    algorithm: _env.JWT_ALGORITHM,
    keyId: _env.JWT_KEY_ID,
    privateKey: _env.JWT_PRIVATE_KEY,
    publicKey: _env.JWT_PUBLIC_KEY,
    jwksCacheTtlMs: _env.JWT_JWKS_CACHE_TTL_MS,
    authJwksUrl: _env.AUTH_JWKS_URL,
    accessSecret: _env.JWT_ACCESS_SECRET,
    refreshSecret: _env.JWT_REFRESH_SECRET,
    /**
     * Secret dành riêng cho 2FA temp token. Fallback an toàn về accessSecret + "_2FA_TEMP"
     * nếu JWT_TEMP_SECRET chưa được khai báo tường minh.
     */
    tempSecret:
      _env.JWT_TEMP_SECRET && _env.JWT_TEMP_SECRET.length > 0
        ? _env.JWT_TEMP_SECRET
        : _env.JWT_ACCESS_SECRET + "_2FA_TEMP",
    accessExpiresIn: _env.JWT_ACCESS_EXPIRES_IN,
    refreshExpiresIn: _env.JWT_REFRESH_EXPIRES_IN,
  },
  trustProxy: parseTrustProxy(_env.TRUST_PROXY),
  gateway: {
    /**
     * Secret nội bộ để xác thực request từ API Gateway (Traefik).
     * Empty string → kiểm tra bị tắt (monolith / dev mode).
     */
    internalSecret: _env.GATEWAY_INTERNAL_SECRET || "",
  },
  internalService: {
    /** Token M2M dùng để xác thực các tích hợp nội bộ (AI Vision Service). */
    token: _env.INTERNAL_SERVICE_TOKEN || "",
  },
  identity: {
    /** Base URL M2M của Identity Service dùng để tra cứu danh bạ người dùng theo công trường. */
    serviceUrl: resolveIdentityServiceUrl(),
  },
  kafka: {
    enabled: _env.KAFKA_ENABLED === "true",
    brokers: _env.PPE_KAFKA_BROKERS.split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    violationTopic: _env.KAFKA_TOPIC_VIOLATION_DETECTED,
  },
  outbox: {
    enabled: _env.OUTBOX_WORKER_ENABLED !== "false",
    intervalMs: _env.OUTBOX_WORKER_INTERVAL_MS,
    batchSize: _env.OUTBOX_WORKER_BATCH_SIZE,
    maxAttempts: _env.OUTBOX_MAX_ATTEMPTS,
  },
  cors: {
    allowedOrigins: resolveAllowedOriginsRaw(_env)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  },
  r2: {
    accountId: _env.R2_ACCOUNT_ID,
    bucketName: _env.R2_BUCKET_NAME,
    accessKeyId: _env.R2_ACCESS_KEY_ID,
    secretAccessKey: _env.R2_SECRET_ACCESS_KEY,
    publicBaseUrl: _env.R2_PUBLIC_BASE_URL,
    presignedUrlExpiresIn: _env.R2_PRESIGNED_URL_EXPIRES_IN_SECONDS,
    avatarMaxFileSizeMb: _env.R2_AVATAR_MAX_FILE_SIZE_MB,
  },
  notification: {
    workerEnabled: _env.NOTIFICATION_WORKER_ENABLED !== "false",
    workerIntervalMs: _env.NOTIFICATION_WORKER_INTERVAL_MS,
    port: _env.NOTIFICATION_PORT,
    standalone: _env.NOTIFICATION_SERVICE_STANDALONE === "true",
    serviceUrl: _env.NOTIFICATION_SERVICE_URL,
  },
  media: {
    port: _env.MEDIA_PORT,
    standalone: _env.MEDIA_SERVICE_STANDALONE === "true",
    serviceUrl: _env.MEDIA_SERVICE_URL,
  },
  site: {
    port: _env.SITE_PORT,
    standalone: _env.SITE_SERVICE_STANDALONE === "true",
    serviceUrl: _env.SITE_SERVICE_URL,
  },
  camera: {
    port: _env.CAMERA_PORT,
    standalone: _env.CAMERA_SERVICE_STANDALONE === "true",
    serviceUrl: _env.CAMERA_SERVICE_URL,
  },
  incident: {
    port: _env.INCIDENT_PORT,
    standalone: _env.INCIDENT_SERVICE_STANDALONE === "true",
    serviceUrl: _env.INCIDENT_SERVICE_URL,
    dedupCacheTtlSeconds: _env.INCIDENT_DEDUP_CACHE_TTL_SECONDS,
    dedupInflightTtlSeconds: _env.INCIDENT_DEDUP_INFLIGHT_TTL_SECONDS,
  },
  minio: {
    endpoint: _env.MINIO_ENDPOINT.trim() || _env.PPE_MINIO_ENDPOINT,
    publicEndpoint:
      (_env.MINIO_PUBLIC_ENDPOINT || _env.PPE_MINIO_PUBLIC_ENDPOINT || "").trim(),
    accessKeyId: _env.MINIO_ACCESS_KEY_ID.trim() || _env.PPE_MINIO_ROOT_USER,
    secretAccessKey:
      _env.MINIO_SECRET_ACCESS_KEY.trim() || _env.PPE_MINIO_ROOT_PASSWORD,
    bucketEvidences:
      _env.MINIO_BUCKET_EVIDENCES.trim() || _env.PPE_MINIO_BUCKET_EVIDENCES,
    bucketDatasets:
      _env.MINIO_BUCKET_DATASETS.trim() ||
      _env.PPE_MINIO_BUCKET_DATASETS ||
      "ppe-datasets",
    forcePathStyle:
      _env.MINIO_FORCE_PATH_STYLE.trim() !== ""
        ? _env.MINIO_FORCE_PATH_STYLE !== "false"
        : _env.PPE_MINIO_FORCE_PATH_STYLE !== "false",
  },


  rateLimit: {
    windowMs: _env.RATE_LIMIT_WINDOW_MS,
    maxRequests: _env.RATE_LIMIT_MAX_REQUESTS,
    authWindowMs: _env.AUTH_RATE_LIMIT_WINDOW_MS,
    authMaxRequests: _env.AUTH_RATE_LIMIT_MAX_REQUESTS,
  },
  encryption: {
    get key(): string {
      return resolveEncryptionKey();
    },
  },
  redis: resolveRedisConfig(),
  webhook: {
    maxAttempts: _env.WEBHOOK_MAX_ATTEMPTS,
    timeoutMs: _env.WEBHOOK_TIMEOUT_MS,
  },
  google: {
    clientId: _env.GOOGLE_CLIENT_ID,
    clientSecret: _env.GOOGLE_CLIENT_SECRET,
    /**
     * Danh sách Redirect URI được phép dùng trong OAuth flow (exact match).
     * Trống trong development → fallback về localhost an toàn.
     * Production → fail-fast nếu chưa khai báo.
     */
    allowedRedirectUris: _env.GOOGLE_OAUTH_ALLOWED_REDIRECT_URIS
      ? _env.GOOGLE_OAUTH_ALLOWED_REDIRECT_URIS.split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [],
  },
  appUrl: _env.APP_URL,
  renderExternalUrl: _env.RENDER_EXTERNAL_URL,
  mail: {
    host: _env.MAIL_HOST,
    port: _env.MAIL_PORT,
    secure: _env.MAIL_SECURE === "true",
    user: _env.MAIL_USER,
    pass: _env.MAIL_PASS,
    from: _env.MAIL_FROM,
    resendApiKey: _env.RESEND_API_KEY,
    webhookUrl: _env.MAIL_WEBHOOK_URL,
  },
  turnstile: {
    enabled: _env.TURNSTILE_ENABLED === "true",
    secretKey: _env.TURNSTILE_SECRET_KEY,
  },
  securityTxt: {
    contactEmail: _env.SECURITY_CONTACT_EMAIL,
    policyUrl: _env.SECURITY_POLICY_URL,
    acknowledgmentsUrl: _env.SECURITY_ACKNOWLEDGMENTS_URL,
  },
} as const;
