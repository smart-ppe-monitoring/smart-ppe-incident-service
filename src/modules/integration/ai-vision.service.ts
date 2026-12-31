import crypto from "node:crypto";
import path from "node:path";
import {
  IncidentService,
  incidentService,
} from "../incident/incident.service";
import {
  SYSTEM_ACTOR_UUID,
  isDeduplicatedIncident,
} from "../incident/incident.repository";
import { getTraceContext } from "../../common/helpers/trace-context.helper";
import { incidentsIngestedTotal } from "../../common/observability";
import { CreateIncidentDto } from "../incident/incident.dto";
import {
  VIOLATION_TYPE,
  INCIDENT_SEVERITY,
  IncidentSeverity,
  INCIDENT_STATUS,
  EVIDENCE_TYPE,
} from "../../common/constants/incident.constant";
import {
  normalizeRuleCode,
  RULE_CATEGORY,
  RULE_CODE_REGEX,
  RuleCategory,
  SafetyRuleCatalogItem,
} from "../../common/constants/rule-catalog.constant";
import { ruleCatalogClient } from "./rule-catalog.client";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { isUuid } from "../../common/helpers/uuid.helper";
import {
  AiVisionEventInput,
  AiVisionViolationPayload,
} from "./ai-vision.validation";
import {
  CameraIdentity,
  CameraLookupClient,
  cameraLookupClient,
} from "./camera-lookup.client";
import {
  CachedDedupIncidentSummary,
  ViolationDedupCache,
  violationDedupCache,
} from "./violation-dedup-cache";

export interface BatchIngestResult {
  total: number;
  succeeded: number;
  failed: number;
  results: Array<{ index: number; incidentId: string; status: string }>;
  errors: Array<{ index: number; error: string }>;
}

const SEVERITY_RANK: Record<IncidentSeverity, number> = {
  [INCIDENT_SEVERITY.LOW]: 1,
  [INCIDENT_SEVERITY.MEDIUM]: 2,
  [INCIDENT_SEVERITY.HIGH]: 3,
  [INCIDENT_SEVERITY.CRITICAL]: 4,
};

/**
 * Chuyển đổi chuỗi bất kỳ sang UUID v5 tất định để đảm bảo idempotency ở mức CSDL PostgreSQL.
 */
export function deriveDeterministicUuid(raw: string): string {
  if (isUuid(raw)) {
    return raw.toLowerCase();
  }
  const bytes = crypto.createHash("sha256").update(raw).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Trích xuất objectKey hợp lệ (`evidences/...`) từ objectKey tường minh hoặc MinIO URL.
 */
export function resolveEvidenceStorageKey(
  explicitKey: string | null | undefined,
  url: string | null | undefined,
  fallbackSiteId: string,
  fallbackCameraCode: string,
  suffixName: string,
): string {
  const safeCam = fallbackCameraCode.replace(/[^A-Za-z0-9_-]/g, "") || "CAM";
  const normalizeCandidate = (candidate: string): string => {
    const parts = candidate.split("/");
    // Đảm bảo phân đoạn siteId (parts[1]) khớp đúng UUID công trường của camera để tránh lỗi 400
    if (parts.length >= 3 && parts[0] === "evidences" && parts[1] !== fallbackSiteId) {
      if (!isUuid(parts[1])) {
        return `evidences/${fallbackSiteId}/${parts.slice(2).join("/")}`;
      }
    }
    return candidate;
  };

  const cleanExplicit = (explicitKey || "").trim();
  if (
    cleanExplicit.startsWith("evidences/") &&
    !cleanExplicit.includes("..") &&
    !cleanExplicit.includes("//")
  ) {
    return normalizeCandidate(cleanExplicit);
  }

  const rawUrl = (url || "").trim();
  if (rawUrl) {
    let pathname = rawUrl;
    try {
      pathname = decodeURIComponent(new URL(rawUrl).pathname);
    } catch {
      pathname = rawUrl.split("?")[0] || rawUrl;
    }
    const match = pathname.match(/(?:^|\/)(evidences\/.+)$/);
    if (match && match[1]) {
      const candidate = match[1].replace(/^\/+/, "");
      if (!candidate.includes("..") && !candidate.includes("//")) {
        return normalizeCandidate(candidate);
      }
    }
  }

  return `evidences/${fallbackSiteId}/${safeCam}/${suffixName}`;
}

export function normalizeBoundingBox(
  box: { x: number; y: number; width: number; height: number } | null | undefined,
  frameWidth: number,
  frameHeight: number,
) {
  if (!box) return undefined;
  const isNormalized =
    box.x <= 1.0 && box.y <= 1.0 && box.width <= 1.0 && box.height <= 1.0;

  if (isNormalized || frameWidth <= 0 || frameHeight <= 0) {
    return {
      x: Math.max(0, Math.min(1, Number(box.x))),
      y: Math.max(0, Math.min(1, Number(box.y))),
      width: Math.max(0, Math.min(1, Number(box.width))),
      height: Math.max(0, Math.min(1, Number(box.height))),
    };
  }

  return {
    x: Math.max(0, Math.min(1, Number((box.x / frameWidth).toFixed(4)))),
    y: Math.max(0, Math.min(1, Number((box.y / frameHeight).toFixed(4)))),
    width: Math.max(0, Math.min(1, Number((box.width / frameWidth).toFixed(4)))),
    height: Math.max(0, Math.min(1, Number((box.height / frameHeight).toFixed(4)))),
  };
}

function resolveViolationCode(
  rawType: string,
  catalogMap: Map<string, SafetyRuleCatalogItem>,
): { code: string; category: RuleCategory } {
  const normalized = normalizeRuleCode(rawType);
  if (!RULE_CODE_REGEX.test(normalized)) {
    throw new AppError(
      `Loại vi phạm AI Vision không hợp lệ: '${rawType}'`,
      422,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }
  if (normalized === VIOLATION_TYPE.MULTI_VIOLATION) {
    return { code: VIOLATION_TYPE.MULTI_VIOLATION, category: RULE_CATEGORY.PPE };
  }
  const meta = catalogMap.get(normalized);
  if (meta) {
    return { code: normalized, category: meta.category };
  }
  // Fail-open cho các mã đúng chuẩn RULE_CODE_REGEX (hỗ trợ mở rộng động mà không cần redeploy incident-service)
  console.warn(
    `[AiVision] Violation code '${normalized}' not found in local catalog cache; accepting by RULE_CODE_REGEX.`,
  );
  return {
    code: normalized,
    category:
      normalized === VIOLATION_TYPE.RESTRICTED_AREA
        ? RULE_CATEGORY.ZONE
        : RULE_CATEGORY.PPE,
  };
}

function resolveAggregateViolations(
  violations: AiVisionViolationPayload["violations"],
  catalogMap: Map<string, SafetyRuleCatalogItem>,
): {
  violationType: string;
  ruleCategory: RuleCategory;
  violationCodes: string[];
} {
  if (!violations || violations.length === 0) {
    throw new AppError(
      "Sự kiện AI Vision không chứa danh sách vi phạm hợp lệ",
      422,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }
  const resolved = violations.map((v) =>
    resolveViolationCode(v.violationType, catalogMap),
  );
  const distinctCodes = Array.from(new Set(resolved.map((r) => r.code)));
  const primary = resolved[0];
  if (!primary) {
    throw new AppError(
      "Không xác định được loại vi phạm tổng hợp từ AI Vision",
      422,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }
  return {
    violationType:
      distinctCodes.length > 1 ? VIOLATION_TYPE.MULTI_VIOLATION : primary.code,
    ruleCategory: primary.category,
    violationCodes: distinctCodes,
  };
}

function resolveHighestSeverity(
  payload: AiVisionViolationPayload,
): IncidentSeverity {
  if (payload.summary?.highestSeverity) {
    return payload.summary.highestSeverity;
  }
  let highest: IncidentSeverity = INCIDENT_SEVERITY.MEDIUM;
  for (const v of payload.violations) {
    if (SEVERITY_RANK[v.severity] > SEVERITY_RANK[highest]) {
      highest = v.severity;
    }
  }
  return highest;
}

export class AiVisionIntegrationService {
  constructor(
    private readonly incidents: IncidentService = incidentService,
    private readonly cameraClient: Pick<CameraLookupClient, "lookupCamera"> = cameraLookupClient,
    private readonly dedupCache: Pick<
      ViolationDedupCache,
      "tryClaimOrGet" | "markCompleted" | "releaseClaim"
    > = violationDedupCache,
  ) {}

  private unwrapPayload(input: AiVisionEventInput): {
    payload: AiVisionViolationPayload;
    envelopeEventId?: string;
  } {
    if ("payload" in input && input.payload) {
      return {
        payload: input.payload,
        envelopeEventId: input.eventId,
      };
    }
    return {
      payload: input as AiVisionViolationPayload,
    };
  }

  private async resolveCameraIdentity(
    payload: AiVisionViolationPayload,
  ): Promise<CameraIdentity> {
    const meta = (payload.metadata || {}) as Record<string, unknown>;
    const candidateSiteId =
      payload.siteId ||
      payload.site?.id ||
      (typeof meta.siteId === "string" ? meta.siteId : undefined);
    const candidateCameraId =
      payload.cameraId ||
      payload.camera?.id ||
      (typeof meta.cameraId === "string" ? meta.cameraId : undefined);
    const candidateCode =
      payload.cameraCode ||
      payload.camera?.code ||
      (typeof meta.cameraCode === "string" ? meta.cameraCode : undefined);

    let resolved: CameraIdentity | null = null;
    if (candidateCameraId && isUuid(candidateCameraId)) {
      resolved = await this.cameraClient.lookupCamera({ id: candidateCameraId });
    } else if (candidateCode) {
      resolved = await this.cameraClient.lookupCamera({ code: candidateCode });
    }

    if (resolved) {
      if (candidateSiteId && resolved.siteId !== candidateSiteId) {
        throw new AppError(
          "siteId trong sự kiện không khớp với công trường của camera đã đăng ký",
          422,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      if (
        candidateCode &&
        resolved.code &&
        resolved.code.toUpperCase() !== candidateCode.toUpperCase()
      ) {
        throw new AppError(
          "cameraCode trong sự kiện không khớp với camera được tra cứu",
          422,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      return resolved;
    }

    throw new AppError(
      "Không thể xác định siteId và cameraId hợp lệ cho sự kiện AI Vision",
      422,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }

  async ingestEvent(input: AiVisionEventInput) {
    const { payload, envelopeEventId } = this.unwrapPayload(input);
    const camera = await this.resolveCameraIdentity(payload);

    const meta = (payload.metadata || {}) as Record<string, unknown>;
    const catalogMap = await ruleCatalogClient
      .getCatalogMap()
      .catch(() => new Map<string, SafetyRuleCatalogItem>());
    const primaryViolation = payload.violations[0];
    const { violationType, ruleCategory, violationCodes } =
      resolveAggregateViolations(payload.violations, catalogMap);
    const severity = resolveHighestSeverity(payload);
    const rawZoneId =
      (camera as any).zoneId ??
      (typeof meta.zoneId === "string" && isUuid(meta.zoneId)
        ? meta.zoneId
        : null);
    const rawModelVersionId =
      typeof meta.modelVersionId === "string" && isUuid(meta.modelVersionId)
        ? meta.modelVersionId
        : null;

    const rawIdempotencyKey =
      payload.violationId ||
      payload.eventId ||
      envelopeEventId ||
      (typeof meta.violationId === "string" ? meta.violationId : undefined) ||
      (typeof meta.eventId === "string" ? meta.eventId : undefined) ||
      `${payload.timestamp}:${violationType}`;

    const scopedKey = isUuid(rawIdempotencyKey)
      ? rawIdempotencyKey.toLowerCase()
      : `${camera.siteId}:${camera.id}:${rawIdempotencyKey}`;

    const violationId = deriveDeterministicUuid(scopedKey);

    const frameW = payload.evidence.frameResolution?.width || 1280;
    const frameH = payload.evidence.frameResolution?.height || 720;

    const snapFileName =
      path.posix.basename(payload.evidence.snapshotUrl.split("?")[0] || "") ||
      `${violationId}.jpg`;
    const storageKey = resolveEvidenceStorageKey(
      payload.evidence.objectKey,
      payload.evidence.snapshotUrl,
      camera.siteId,
      camera.code,
      snapFileName,
    );

    const ingestSource =
      getTraceContext()?.source === "kafka" ? "kafka" : "http";

    // Redis SET NX EX fast-path: reject concurrent/repeat bursts before opening a PostgreSQL transaction
    const dedupResult = await this.dedupCache.tryClaimOrGet(violationId);
    if (dedupResult.status === "hit_cached") {
      incidentsIngestedTotal.inc({ source: ingestSource, result: "deduplicated" });
      return {
        incident: dedupResult.incident,
        violationId,
        cameraId: camera.id,
        siteId: camera.siteId,
        storageKey,
        deduplicated: true,
      };
    }
    if (dedupResult.status === "hit_inflight") {
      const inFlightIncident: CachedDedupIncidentSummary = {
        id: violationId,
        violationId,
        siteId: camera.siteId,
        cameraId: camera.id,
        violationType,
        severity,
        status: INCIDENT_STATUS.PENDING_REVIEW,
        detectedAt: payload.timestamp,
        deduplicated: true,
        inFlight: true,
      };
      incidentsIngestedTotal.inc({ source: ingestSource, result: "deduplicated" });
      return {
        incident: inFlightIncident,
        violationId,
        cameraId: camera.id,
        siteId: camera.siteId,
        storageKey,
        deduplicated: true,
      };
    }

    const detections = Array.isArray(payload.detections) ? payload.detections : [];

    const primaryBox = normalizeBoundingBox(
      primaryViolation.box ||
        detections.find((d) => d.class.toUpperCase() === "PERSON")?.box,
      frameW,
      frameH,
    );

    const aiDetectionsMeta = {
      model: typeof meta.model === "string" ? meta.model : undefined,
      contractVersion:
        typeof meta.contractVersion === "string" ? meta.contractVersion : undefined,
      annotatedInImage:
        typeof meta.annotatedInImage === "boolean" ? meta.annotatedInImage : true,
      violation: {
        type: violationType,
        confidence: primaryViolation.confidence,
        box: primaryBox,
      },
      allDetections: detections.map((d) => ({
        class: d.class,
        confidence: d.confidence,
        track_id: d.trackId ?? null,
        box: normalizeBoundingBox(d.box, frameW, frameH),
        bbox: [
          Math.round(d.box.x),
          Math.round(d.box.y),
          Math.round(d.box.x + d.box.width),
          Math.round(d.box.y + d.box.height),
        ],
      })),
    };

    const refUrl = payload.evidence.referenceSnapshotUrl || undefined;
    const refObjectKey = payload.evidence.referenceObjectKey || undefined;
    const hasReference = Boolean(refUrl || refObjectKey);

    const rawUrl = payload.evidence.rawSnapshotUrl || undefined;
    const rawObjectKey = payload.evidence.rawObjectKey || undefined;
    const hasRawFrame = Boolean(rawUrl || rawObjectKey);

    const createDto: CreateIncidentDto = {
      siteId: camera.siteId,
      zoneId: rawZoneId,
      cameraId: camera.id,
      violationId,
      violationType,
      ruleCategory,
      violationCodes,
      modelVersionId: rawModelVersionId,
      severity,
      status: INCIDENT_STATUS.PENDING_REVIEW,
      detectedAt: payload.timestamp,
      description:
        primaryViolation.description ||
        payload.violations.map((v) => v.description || v.violationType).filter(Boolean).join("; ") ||
        `AI phát hiện vi phạm ${violationType} tại camera ${camera.code}`,
      initialEvidence: {
        cameraId: camera.id,
        evidenceType: EVIDENCE_TYPE.SNAPSHOT,
        storageKey,
        fileName: path.posix.basename(storageKey),
        mimeType: payload.evidence.mimeType || "image/jpeg",
        fileSize: payload.evidence.fileSize || 0,
        capturedAt: payload.timestamp,
        metadata: {
          width: frameW,
          height: frameH,
          checksum: payload.evidence.checksum || null,
          aiDetections: aiDetectionsMeta,
        },
      },
      ...(hasReference
        ? {
            initialReferenceEvidence: {
              cameraId: camera.id,
              evidenceType: EVIDENCE_TYPE.REFERENCE_SNAPSHOT,
              storageKey: resolveEvidenceStorageKey(
                refObjectKey,
                refUrl,
                camera.siteId,
                camera.code,
                `${violationId}_ref.jpg`,
              ),
              fileName: path.posix.basename(
                refObjectKey || refUrl?.split("?")[0] || `${violationId}_ref.jpg`,
              ),
              mimeType: payload.evidence.mimeType || "image/jpeg",
              fileSize: payload.evidence.referenceFileSize || 0,
              capturedAt: payload.timestamp,
              metadata: {
                width: frameW,
                height: frameH,
                checksum: payload.evidence.referenceChecksum || null,
              },
            },
          }
        : {}),
      ...(hasRawFrame
        ? {
            initialRawEvidence: {
              cameraId: camera.id,
              evidenceType: EVIDENCE_TYPE.RAW_FRAME,
              storageKey: resolveEvidenceStorageKey(
                rawObjectKey,
                rawUrl,
                camera.siteId,
                camera.code,
                `${violationId}_raw.jpg`,
              ),
              fileName: path.posix.basename(
                rawObjectKey || rawUrl?.split("?")[0] || `${violationId}_raw.jpg`,
              ),
              mimeType: payload.evidence.mimeType || "image/jpeg",
              fileSize: payload.evidence.rawFileSize || 0,
              capturedAt: payload.timestamp,
              metadata: {
                width: frameW,
                height: frameH,
                checksum: payload.evidence.rawChecksum || null,
              },
            },
          }
        : {}),
    };

    let created;
    try {
      created = await this.incidents.createIncident(
        createDto,
        SYSTEM_ACTOR_UUID,
        { cameraCode: camera.code },
      );
    } catch (err) {
      if (dedupResult.status === "claimed") {
        await this.dedupCache.releaseClaim(violationId);
      }
      incidentsIngestedTotal.inc({ source: ingestSource, result: "error" });
      throw err;
    }
    if (dedupResult.status === "claimed") {
      await this.dedupCache.markCompleted(violationId, {
        id: created.id,
        violationId,
        siteId: created.siteId,
        cameraId: created.cameraId,
        violationType: created.violationType,
        severity: created.severity,
        status: created.status,
        detectedAt:
          created.detectedAt instanceof Date
            ? created.detectedAt.toISOString()
            : String(created.detectedAt),
      });
    }
    const deduplicated = isDeduplicatedIncident(created);
    incidentsIngestedTotal.inc({
      source: ingestSource,
      result: deduplicated ? "deduplicated" : "created",
    });
    return {
      incident: created,
      violationId,
      cameraId: camera.id,
      siteId: camera.siteId,
      storageKey,
      deduplicated,
    };
  }

  async ingestBatch(events: AiVisionEventInput[]): Promise<BatchIngestResult> {
    const results: BatchIngestResult["results"] = [];
    const errors: BatchIngestResult["errors"] = [];

    for (let i = 0; i < events.length; i++) {
      try {
        const res = await this.ingestEvent(events[i]);
        results.push({
          index: i,
          incidentId: res.incident.id,
          status: res.incident.status,
        });
      } catch (err: any) {
        errors.push({
          index: i,
          error: err?.message || "Failed to ingest AI vision event",
        });
      }
    }

    return {
      total: events.length,
      succeeded: results.length,
      failed: errors.length,
      results,
      errors,
    };
  }
}

export const aiVisionIntegrationService = new AiVisionIntegrationService();
