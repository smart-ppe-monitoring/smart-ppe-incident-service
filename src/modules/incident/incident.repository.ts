import {
  type PrismaClient as IncidentPrismaClient,
  Prisma as IncidentPrisma,
} from "@prisma/client-incident";
import { uuidv7 } from "uuidv7";
import { buildTsQuery } from "../../common/helpers/fts.helper";
import {
  incidentPrisma,
  DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
} from "../../database/incident.client";
import {
  calculatePaginationSkip,
  formatPaginationMeta,
} from "../../common/helpers/pagination.helper";
import {
  CreateIncidentDto,
  UpdateIncidentDto,
  IncidentQueryDto,
  IncidentStatusCountsQueryDto,
  IncidentStatusCountsDto,
  IncidentAnalyticsSummaryDto,
  FeedbackDatasetQueryDto,
  FeedbackDatasetItemDto,
  FeedbackDatasetLabel,
  FeedbackDatasetPaginationMeta,
  ExportYoloDatasetDto,
  CreateEvidenceDto,
  EvidenceQueryDto,
  EvidenceSummaryQueryDto,
  EvidenceSummaryDto,
  CreateEvidenceAccessLogDto,
  EvidenceAccessLogsQueryDto,
  EvidenceAccessLogItemDto,
  PaginatedResultDto,
  IncidentItemDto,
  SharedResolutionEvidenceDto,
  BatchResolveResultDto,
  BatchCloseResultDto,
} from "./incident.dto";
import {
  INCIDENT_STATUS,
  INCIDENT_SEVERITY,
  INCIDENT_OUTBOX_EVENT,
  ASSIGNMENT_STATUS,
  EVIDENCE_TYPE,
  EVIDENCE_LIFECYCLE_FILTER,
  EvidenceType,
} from "../../common/constants/incident.constant";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { isUuid } from "../../common/helpers/uuid.helper";
import { attachTraceIdToPayload } from "../../common/helpers/trace-context.helper";

const ISO_DATE_ONLY_REGEX = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Chuẩn hóa ranh giới ngày `YYYY-MM-DD` theo múi giờ Việt Nam (UTC+7);
 * giữ nguyên đối tượng `Date` hoặc chuỗi ISO đã có offset/UTC.
 */
export function parseIncidentDateBound(
  value: Date | string,
  bound: "start" | "end",
): Date {
  if (value instanceof Date) {
    return value;
  }
  const trimmed = value.trim();
  if (ISO_DATE_ONLY_REGEX.test(trimmed)) {
    const suffix = bound === "start" ? "00:00:00.000+07:00" : "23:59:59.999+07:00";
    return new Date(`${trimmed}T${suffix}`);
  }
  return new Date(value);
}

const COMPACT_INCIDENT_SELECT = {
  id: true,
  siteId: true,
  cameraId: true,
  violationType: true,
  severity: true,
  status: true,
  detectedAt: true,
} as const;

/**
 * Chuyển đổi dữ liệu Evidence an toàn với kiểu BigInt của trường fileSize
 */
export function serializeEvidence<T extends Record<string, unknown>>(evidence: T): T {
  if (!evidence || typeof evidence !== "object") return evidence;
  const clone = { ...evidence };
  if (typeof clone.fileSize === "bigint") {
    (clone as Record<string, unknown>).fileSize = Number(clone.fileSize);
  }
  return clone;
}

function normalizeConfidence(raw: unknown): number | null {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return null;
  if (raw < 0 || raw > 1) return null;
  return Math.round(raw * 10000) / 10000;
}

function normalizeTrackId(raw: unknown): number | null {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0) {
    return null;
  }
  return raw;
}

function matchesViolationClass(detClass: unknown, violationType: unknown): boolean {
  if (typeof detClass !== "string") return false;
  const cls = detClass.trim().toUpperCase();
  const vt = typeof violationType === "string" ? violationType.trim().toUpperCase() : "";
  if (vt === "NO_HELMET" && (cls === "NO_HELMET" || cls === "NO-HELMET" || cls === "NO_HARDHAT")) {
    return true;
  }
  if (vt === "NO_VEST" && (cls === "NO_VEST" || cls === "NO-VEST" || cls === "NO_SAFETY_VEST")) {
    return true;
  }
  if (vt === "RESTRICTED_AREA" && cls === "PERSON") {
    return true;
  }
  return cls === "PERSON";
}

/**
 * Trích xuất chuẩn hóa confidence (0..1) và trackId (int >= 0) từ evidence metadata.aiDetections
 * hoặc fallback _track<N> trong storageKey/fileName (trả về null nếu không có, không hardcode).
 */
export function extractAiTelemetry(incident: Record<string, unknown>): {
  confidence: number | null;
  trackId: number | null;
} {
  let confidence = normalizeConfidence(incident.confidence);
  let trackId = normalizeTrackId(incident.trackId);

  const evidences = Array.isArray(incident.evidences) ? incident.evidences : [];
  const orderedEvidences = [...evidences].sort((a: any, b: any) => {
    const aSnap = a?.evidenceType === EVIDENCE_TYPE.SNAPSHOT ? 0 : 1;
    const bSnap = b?.evidenceType === EVIDENCE_TYPE.SNAPSHOT ? 0 : 1;
    return aSnap - bSnap;
  });

  for (const ev of orderedEvidences) {
    if (!ev || typeof ev !== "object") continue;
    const evObj = ev as Record<string, unknown>;
    const metadata =
      evObj.metadata && typeof evObj.metadata === "object"
        ? (evObj.metadata as Record<string, unknown>)
        : null;
    const aiDetections =
      metadata?.aiDetections && typeof metadata.aiDetections === "object"
        ? (metadata.aiDetections as Record<string, unknown>)
        : null;

    if (aiDetections) {
      const violationMeta =
        aiDetections.violation && typeof aiDetections.violation === "object"
          ? (aiDetections.violation as Record<string, unknown>)
          : null;

      if (confidence === null) {
        confidence =
          normalizeConfidence(violationMeta?.confidence) ??
          normalizeConfidence(aiDetections.confidence);
      }

      if (trackId === null) {
        trackId =
          normalizeTrackId(aiDetections.trackId) ??
          normalizeTrackId(aiDetections.track_id) ??
          normalizeTrackId(violationMeta?.trackId) ??
          normalizeTrackId(violationMeta?.track_id);
      }

      const rawList = Array.isArray(aiDetections.allDetections)
        ? aiDetections.allDetections
        : Array.isArray(aiDetections.detections)
          ? aiDetections.detections
          : [];

      if (rawList.length > 0 && (confidence === null || trackId === null)) {
        const prioritized = rawList.filter((d: any) =>
          matchesViolationClass(d?.class, incident.violationType),
        );
        const candidates = prioritized.length > 0 ? prioritized : rawList;

        if (confidence === null) {
          let bestConf: number | null = null;
          for (const det of candidates) {
            const c = normalizeConfidence((det as any)?.confidence);
            if (c !== null && (bestConf === null || c > bestConf)) {
              bestConf = c;
            }
          }
          confidence = bestConf;
        }

        if (trackId === null) {
          for (const det of candidates) {
            const tid =
              normalizeTrackId((det as any)?.track_id) ??
              normalizeTrackId((det as any)?.trackId);
            if (tid !== null) {
              trackId = tid;
              break;
            }
          }
        }
      }
    }

    if (trackId === null) {
      const pathCandidate =
        (typeof evObj.storageKey === "string" && evObj.storageKey) ||
        (typeof evObj.fileName === "string" && evObj.fileName) ||
        "";
      const match = pathCandidate.match(/(?:^|[_/-])track[_-]?(\d+)(?:$|[_.-])/i);
      if (match) {
        const parsed = Number(match[1]);
        trackId = normalizeTrackId(parsed);
      }
    }

    if (confidence !== null && trackId !== null) {
      break;
    }
  }

  return { confidence, trackId };
}

export function serializeAssignment<T extends Record<string, unknown>>(
  assignment: T,
): T {
  if (!assignment || typeof assignment !== "object") return assignment;
  return {
    ...assignment,
    assignedBy: assignment.assignedBy ?? null,
    note: assignment.note ?? null,
    batchId: assignment.batchId ?? null,
  };
}

export function serializeIncident<T extends Record<string, unknown>>(incident: T): T {
  if (!incident || typeof incident !== "object") return incident;
  const clone: Record<string, unknown> = { ...incident };
  if (Array.isArray(clone.evidences)) {
    clone.hasRawFrame = clone.evidences.some(
      (ev: unknown) =>
        typeof ev === "object" &&
        ev !== null &&
        (ev as Record<string, unknown>).evidenceType === EVIDENCE_TYPE.RAW_FRAME,
    );
    clone.evidences = clone.evidences.map((ev: unknown) =>
      typeof ev === "object" && ev !== null
        ? serializeEvidence(ev as Record<string, unknown>)
        : ev,
    );
  }
  if (Array.isArray(clone.assignments)) {
    clone.assignments = clone.assignments.map((a: unknown) =>
      typeof a === "object" && a !== null
        ? serializeAssignment(a as Record<string, unknown>)
        : a,
    );
  }
  const { confidence, trackId } = extractAiTelemetry(clone);
  clone.confidence = confidence;
  clone.trackId = trackId;
  return clone as T;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const SYSTEM_ACTOR_UUID = "00000000-0000-0000-0000-000000000000";

const INCIDENT_LIST_INCLUDE = {
  evidences: {
    where: { evidenceType: { not: EVIDENCE_TYPE.RAW_FRAME } },
    take: 1,
    orderBy: [{ capturedAt: "asc" as const }, { id: "asc" as const }],
    include: { metadata: true },
  },
  assignments: {
    where: { status: ASSIGNMENT_STATUS.ACTIVE },
    orderBy: { assignedAt: "desc" as const },
  },
  _count: {
    select: {
      evidences: { where: { evidenceType: { not: EVIDENCE_TYPE.RAW_FRAME } } },
      comments: true,
      assignments: true,
    },
  },
};

function buildIncidentListInclude(query: Pick<IncidentQueryDto, "includeAssignments" | "includeAllAssignments">) {
  if (query.includeAllAssignments === true) {
    return {
      evidences: INCIDENT_LIST_INCLUDE.evidences,
      assignments: {
        orderBy: { assignedAt: "desc" as const },
      },
      _count: INCIDENT_LIST_INCLUDE._count,
    };
  }
  if (query.includeAssignments === false) {
    return {
      evidences: INCIDENT_LIST_INCLUDE.evidences,
      _count: INCIDENT_LIST_INCLUDE._count,
    };
  }
  return INCIDENT_LIST_INCLUDE;
}

export function normalizeActorUuid(
  actorId?: string | null,
  allowSystemFallback: boolean = false,
): string {
  if (!actorId) {
    if (allowSystemFallback) {
      return SYSTEM_ACTOR_UUID;
    }
    throw new AppError(
      "ID người thực hiện (actorId) là bắt buộc",
      400,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }
  if (UUID_REGEX.test(actorId)) {
    return actorId;
  }
  throw new AppError(
    "Định dạng actorId không hợp lệ (phải là định dạng UUID)",
    400,
    ERROR_CODE.VALIDATION_ERROR,
  );
}

const deduplicatedIncidents = new WeakSet<object>();

export function markDeduplicatedIncident<T extends object>(incident: T): T {
  deduplicatedIncidents.add(incident);
  return incident;
}

export function isDeduplicatedIncident(incident: unknown): boolean {
  return Boolean(
    incident &&
      typeof incident === "object" &&
      deduplicatedIncidents.has(incident),
  );
}

export class IncidentRepository {
  private readonly db: IncidentPrismaClient;

  constructor(dbClient?: any) {
    this.db = dbClient || incidentPrisma;
  }

  // ── Incident CRUD & Lifecycle ──────────────────────────────────────────────
  async createIncident(data: CreateIncidentDto, actorId: string) {
    try {
      return await this.db.$transaction(
        async (tx: any) => {
          // Phòng thủ cấp CSDL (Task BE-13): Nếu violationId đã tồn tại trong DB, tái sử dụng bản ghi cũ
          if (data.violationId) {
            const existing = await tx.incident.findFirst({
              where: { violationId: data.violationId },
              include: {
                evidences: { include: { metadata: true } },
                statusHistory: { orderBy: { changedAt: "desc" } },
                assignments: true,
                comments: true,
              },
            });
            if (existing) {
              return markDeduplicatedIncident(serializeIncident(existing));
            }
          }

          const initialStatus = data.status || INCIDENT_STATUS.PENDING_REVIEW;

          const incident = await tx.incident.create({
            data: {
              siteId: data.siteId,
              zoneId: data.zoneId ?? null,
              cameraId: data.cameraId,
              violationId: data.violationId || null,
              violationType: data.violationType,
              ruleCategory:
                data.ruleCategory ??
                (data.violationType === "RESTRICTED_AREA" ? "ZONE" : "PPE"),
              violationCodes:
                Array.isArray(data.violationCodes) && data.violationCodes.length > 0
                  ? data.violationCodes
                  : [data.violationType],
              modelVersionId: data.modelVersionId ?? null,
              severity: data.severity || "HIGH",
              status: initialStatus,
              detectedAt: new Date(data.detectedAt),
              description: data.description || null,
            },
          });

          // Ghi lại bản ghi khởi tạo trạng thái đầu tiên (cho phép System actor nếu không có actorId)
          const validActorId = normalizeActorUuid(actorId, true);
          await tx.incidentStatusHistory.create({
            data: {
              incidentId: incident.id,
              oldStatus: "INITIAL",
              newStatus: initialStatus,
              changedBy: validActorId,
              reason: "Hệ thống ghi nhận sự cố vi phạm PPE mới",
            },
          });

          // Nếu có bằng chứng ban đầu (ảnh/video chụp từ camera AI)
          if (data.initialEvidence) {
            const ev = data.initialEvidence;
            const evidence = await tx.evidence.create({
              data: {
                incidentId: incident.id,
                cameraId: ev.cameraId || data.cameraId,
                evidenceType: ev.evidenceType,
                storageKey: ev.storageKey,
                fileName: ev.fileName,
                mimeType: ev.mimeType,
                fileSize: ev.fileSize ? BigInt(ev.fileSize) : BigInt(0),
                capturedAt: new Date(ev.capturedAt),
              },
            });

            if (ev.metadata) {
              await tx.evidenceMetadata.create({
                data: {
                  evidenceId: evidence.id,
                  width: ev.metadata.width ?? null,
                  height: ev.metadata.height ?? null,
                  durationSeconds: ev.metadata.durationSeconds ?? null,
                  frameRate: ev.metadata.frameRate ?? null,
                  checksum: ev.metadata.checksum ?? null,
                  aiDetections: ev.metadata.aiDetections ?? undefined,
                },
              });
            }
          }

          // Nếu có bằng chứng đối chứng ban đầu (ảnh đối chứng trước đó / frame hợp lệ)
          if (data.initialReferenceEvidence) {
            const refEv = data.initialReferenceEvidence;
            const refEvidence = await tx.evidence.create({
              data: {
                incidentId: incident.id,
                cameraId: refEv.cameraId || data.cameraId,
                evidenceType: refEv.evidenceType || EVIDENCE_TYPE.REFERENCE_SNAPSHOT,
                storageKey: refEv.storageKey,
                fileName: refEv.fileName,
                mimeType: refEv.mimeType,
                fileSize: refEv.fileSize ? BigInt(refEv.fileSize) : BigInt(0),
                capturedAt: new Date(refEv.capturedAt),
              },
            });

            if (refEv.metadata) {
              await tx.evidenceMetadata.create({
                data: {
                  evidenceId: refEvidence.id,
                  width: refEv.metadata.width ?? null,
                  height: refEv.metadata.height ?? null,
                  durationSeconds: refEv.metadata.durationSeconds ?? null,
                  frameRate: refEv.metadata.frameRate ?? null,
                  checksum: refEv.metadata.checksum ?? null,
                  aiDetections: refEv.metadata.aiDetections ?? undefined,
                },
              });
            }
          }

          // Nếu có ảnh gốc sạch RAW_FRAME phục vụ vòng lặp tái huấn luyện YOLO (Active Learning)
          if (data.initialRawEvidence) {
            const rawEv = data.initialRawEvidence;
            const rawEvidence = await tx.evidence.create({
              data: {
                incidentId: incident.id,
                cameraId: rawEv.cameraId || data.cameraId,
                evidenceType: EVIDENCE_TYPE.RAW_FRAME,
                storageKey: rawEv.storageKey,
                fileName: rawEv.fileName,
                mimeType: rawEv.mimeType,
                fileSize: rawEv.fileSize ? BigInt(rawEv.fileSize) : BigInt(0),
                capturedAt: new Date(rawEv.capturedAt),
              },
            });

            if (rawEv.metadata) {
              await tx.evidenceMetadata.create({
                data: {
                  evidenceId: rawEvidence.id,
                  width: rawEv.metadata.width ?? null,
                  height: rawEv.metadata.height ?? null,
                  durationSeconds: rawEv.metadata.durationSeconds ?? null,
                  frameRate: rawEv.metadata.frameRate ?? null,
                  checksum: rawEv.metadata.checksum ?? null,
                  aiDetections: rawEv.metadata.aiDetections ?? undefined,
                },
              });
            }
          }

          // SEC-11: Ghi nhận sự kiện ppe.incident.created vào Transactional Outbox
          if (typeof tx.outboxEvent?.create === "function") {
            await tx.outboxEvent.create({
              data: {
                eventType: INCIDENT_OUTBOX_EVENT.CREATED,
                aggregateId: incident.id,
                payload: attachTraceIdToPayload({
                  incidentId: incident.id,
                  siteId: incident.siteId,
                  zoneId: incident.zoneId ?? null,
                  cameraId: incident.cameraId,
                  violationType: incident.violationType,
                  ruleCategory: incident.ruleCategory ?? null,
                  violationCodes: incident.violationCodes ?? [incident.violationType],
                  modelVersionId: incident.modelVersionId ?? null,
                  severity: incident.severity,
                  status: initialStatus,
                  detectedAt: incident.detectedAt.toISOString(),
                  timestamp: new Date().toISOString(),
                }),
                status: "PENDING",
              },
            });
          }

          const created = await tx.incident.findUnique({
            where: { id: incident.id },
            include: {
              evidences: {
                include: { metadata: true },
              },
              statusHistory: {
                orderBy: { changedAt: "desc" },
              },
              assignments: true,
              comments: true,
            },
          });

          return serializeIncident(created);
        },
        DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
      );
    } catch (error: any) {
      // SEC-10: Phòng thủ Race Condition khi 2 luồng đồng thời ghi nhận cùng một violationId
      if (
        data.violationId &&
        (error?.code === "P2002" ||
          error?.message?.includes("violation_id") ||
          error?.message?.includes("violationId"))
      ) {
        const existing = await this.db.incident.findFirst({
          where: { violationId: data.violationId },
          include: {
            evidences: { include: { metadata: true } },
            statusHistory: { orderBy: { changedAt: "desc" } },
            assignments: true,
            comments: true,
          },
        });
        if (existing) {
          return markDeduplicatedIncident(serializeIncident(existing));
        }
      }
      throw error;
    }
  }

  async findIncidentById(id: string) {
    const incident = await this.db.incident.findUnique({
      where: { id },
      include: {
        evidences: {
          include: { metadata: true },
          orderBy: { capturedAt: "desc" },
        },
        statusHistory: {
          orderBy: { changedAt: "desc" },
        },
        assignments: {
          orderBy: { assignedAt: "desc" },
        },
        comments: {
          orderBy: { createdAt: "asc" },
        },
      },
    });

    return incident ? serializeIncident(incident) : null;
  }

  async findIncidentNotificationContext(id: string) {
    const incident = await this.db.incident.findUnique({
      where: { id },
      select: {
        id: true,
        siteId: true,
        cameraId: true,
        violationType: true,
        severity: true,
        description: true,
        detectedAt: true,
        status: true,
        assignments: {
          select: { assignedTo: true, status: true },
        },
        comments: {
          select: { userId: true },
        },
      },
    });
    return incident ?? null;
  }

  async findIncidentByViolationId(violationId: string) {
    if (!violationId || typeof violationId !== "string" || violationId.trim() === "") {
      return null;
    }

    const incident = await this.db.incident.findFirst({
      where: { violationId },
      include: {
        evidences: {
          include: { metadata: true },
          orderBy: { capturedAt: "desc" },
        },
        statusHistory: {
          orderBy: { changedAt: "desc" },
        },
        assignments: {
          orderBy: { assignedAt: "desc" },
        },
        comments: {
          orderBy: { createdAt: "asc" },
        },
      },
    });

    return incident ? serializeIncident(incident) : null;
  }

  async findAllIncidents(
    query: IncidentQueryDto,
    siteFilter?: string[],
  ): Promise<PaginatedResultDto<IncidentItemDto>> {
    const page = query.page || 1;
    const limit = query.limit || 20;
    const pagination = calculatePaginationSkip(page, limit);

    const where: IncidentPrisma.IncidentWhereInput = {};

    if (Array.isArray(query.ids) && query.ids.length > 0) {
      where.id = { in: query.ids };
    }

    if (query.siteId) {
      if (!siteFilter || siteFilter.includes(query.siteId)) {
        where.siteId = query.siteId;
      } else {
        where.siteId = { in: [] };
      }
    } else if (siteFilter) {
      where.siteId = { in: siteFilter };
    }

    if (query.cameraId && Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      where.cameraId = query.cameraIds.includes(query.cameraId)
        ? query.cameraId
        : { in: [] };
    } else if (query.cameraId) {
      where.cameraId = query.cameraId;
    } else if (Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      where.cameraId = { in: query.cameraIds };
    }

    const assignmentFilters: IncidentPrisma.IncidentAssignmentListRelationFilter[] =
      [];

    if (query.assignedTo) {
      assignmentFilters.push({
        some: {
          assignedTo: query.assignedTo,
          ...(query.includeAllAssignments === true
            ? {}
            : { status: ASSIGNMENT_STATUS.ACTIVE }),
        },
      });
    }
    if (query.hasActiveAssignment === true) {
      assignmentFilters.push({
        some: { status: ASSIGNMENT_STATUS.ACTIVE },
      });
    } else if (query.hasActiveAssignment === false) {
      assignmentFilters.push({
        none: { status: ASSIGNMENT_STATUS.ACTIVE },
      });
    }
    if (query.batchId) {
      assignmentFilters.push({
        some: { batchId: query.batchId },
      });
    }
    if (assignmentFilters.length === 1) {
      where.assignments = assignmentFilters[0];
    } else if (assignmentFilters.length > 1) {
      where.AND = assignmentFilters.map((assignments) => ({ assignments }));
    }
    if (query.violationType) {
      where.violationType = query.violationType;
    }
    if (query.ruleCategory) {
      where.ruleCategory = query.ruleCategory;
    }
    if (query.severity) {
      where.severity = query.severity;
    }
    if (query.status) {
      where.status = query.status;
    }
    if (query.search) {
      where.description = { contains: query.search, mode: "insensitive" };
    }
    const fromDate = query.startDate || query.fromDate;
    const toDate = query.endDate || query.toDate;
    if (fromDate || toDate) {
      where.detectedAt = {};
      if (fromDate) {
        where.detectedAt.gte = parseIncidentDateBound(fromDate, "start");
      }
      if (toDate) {
        where.detectedAt.lte = parseIncidentDateBound(toDate, "end");
      }
    }

    const sortOrder: IncidentPrisma.SortOrder = query.sortOrder || "desc";
    const orderBy: IncidentPrisma.IncidentOrderByWithRelationInput = query.sortBy
      ? { [query.sortBy]: sortOrder }
      : { detectedAt: "desc" };

    const [total, items] = await Promise.all([
      this.db.incident.count({ where }),
      this.db.incident.findMany({
        where,
        skip: pagination.skip,
        take: pagination.take,
        orderBy,
        include: buildIncidentListInclude(query),
      }),
    ]);

    return {
      data: items.map((item) => serializeIncident(item) as unknown as IncidentItemDto),
      meta: formatPaginationMeta(pagination.page, pagination.limit, total),
    };
  }

  private buildStatusCountsWhere(
    query: IncidentStatusCountsQueryDto,
    siteFilter?: string[],
  ): IncidentPrisma.IncidentWhereInput {
    const where: IncidentPrisma.IncidentWhereInput = {};

    if (query.siteId) {
      if (!siteFilter || siteFilter.includes(query.siteId)) {
        where.siteId = query.siteId;
      } else {
        where.siteId = { in: [] };
      }
    } else if (siteFilter) {
      where.siteId = { in: siteFilter };
    }

    if (query.cameraId && Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      where.cameraId = query.cameraIds.includes(query.cameraId)
        ? query.cameraId
        : { in: [] };
    } else if (query.cameraId) {
      where.cameraId = query.cameraId;
    } else if (Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      where.cameraId = { in: query.cameraIds };
    }

    const fromDate = query.startDate || query.fromDate;
    const toDate = query.endDate || query.toDate;
    if (fromDate || toDate) {
      where.detectedAt = {};
      if (fromDate) {
        where.detectedAt.gte = parseIncidentDateBound(fromDate, "start");
      }
      if (toDate) {
        where.detectedAt.lte = parseIncidentDateBound(toDate, "end");
      }
    }

    return where;
  }

  private buildIncidentSqlWhere(
    query: IncidentStatusCountsQueryDto,
    where: IncidentPrisma.IncidentWhereInput,
  ): { empty: boolean; sqlWhere?: IncidentPrisma.Sql } {
    if (
      (where.siteId &&
        typeof where.siteId === "object" &&
        Array.isArray((where.siteId as any).in) &&
        (where.siteId as any).in.length === 0) ||
      (where.cameraId &&
        typeof where.cameraId === "object" &&
        Array.isArray((where.cameraId as any).in) &&
        (where.cameraId as any).in.length === 0)
    ) {
      return { empty: true };
    }

    const sqlConditions: IncidentPrisma.Sql[] = [IncidentPrisma.sql`1 = 1`];
    if (typeof where.siteId === "string" && isUuid(where.siteId)) {
      sqlConditions.push(IncidentPrisma.sql`site_id = ${where.siteId}::uuid`);
    } else if (
      where.siteId &&
      typeof where.siteId === "object" &&
      Array.isArray((where.siteId as any).in)
    ) {
      const validSiteIds = ((where.siteId as any).in as string[]).filter((s) =>
        isUuid(s),
      );
      if (validSiteIds.length === 0) return { empty: true };
      sqlConditions.push(
        IncidentPrisma.sql`site_id IN (${IncidentPrisma.join(validSiteIds.map((s) => IncidentPrisma.sql`${s}::uuid`))})`,
      );
    }

    if (typeof where.cameraId === "string" && isUuid(where.cameraId)) {
      sqlConditions.push(IncidentPrisma.sql`camera_id = ${where.cameraId}::uuid`);
    } else if (
      where.cameraId &&
      typeof where.cameraId === "object" &&
      Array.isArray((where.cameraId as any).in)
    ) {
      const validCamIds = ((where.cameraId as any).in as string[]).filter((s) =>
        isUuid(s),
      );
      if (validCamIds.length === 0) return { empty: true };
      sqlConditions.push(
        IncidentPrisma.sql`camera_id IN (${IncidentPrisma.join(validCamIds.map((s) => IncidentPrisma.sql`${s}::uuid`))})`,
      );
    }

    const fromDate = query.startDate || query.fromDate;
    const toDate = query.endDate || query.toDate;
    if (fromDate) {
      const startBound = parseIncidentDateBound(fromDate, "start");
      sqlConditions.push(
        IncidentPrisma.sql`detected_at >= (${startBound}::timestamptz AT TIME ZONE 'UTC')`,
      );
    }
    if (toDate) {
      const endBound = parseIncidentDateBound(toDate, "end");
      sqlConditions.push(
        IncidentPrisma.sql`detected_at <= (${endBound}::timestamptz AT TIME ZONE 'UTC')`,
      );
    }

    return {
      empty: false,
      sqlWhere: IncidentPrisma.sql`WHERE ${IncidentPrisma.join(sqlConditions, " AND ")}`,
    };
  }

  /**
   * Đếm số lượng sự cố vi phạm theo trạng thái và mức độ nghiêm trọng (Dashboard KPI cards)
   * Tối ưu bằng 1 truy vấn SQL FILTER aggregate thay vì 9 count() tuần tự/song song.
   */
  async getStatusCounts(
    query: IncidentStatusCountsQueryDto,
    siteFilter?: string[],
  ): Promise<IncidentStatusCountsDto> {
    const where = this.buildStatusCountsWhere(query, siteFilter);
    const emptyCounts: IncidentStatusCountsDto = {
      total: 0,
      pendingReview: 0,
      confirmed: 0,
      confirmedUnassigned: 0,
      confirmedAssigned: 0,
      critical: 0,
      resolved: 0,
      closed: 0,
      dismissed: 0,
    };

    if (typeof (this.db as any).$queryRaw === "function") {
      const sqlFilter = this.buildIncidentSqlWhere(query, where);
      if (sqlFilter.empty || !sqlFilter.sqlWhere) {
        return emptyCounts;
      }
      const rows = await (this.db as any).$queryRaw`
        SELECT
          COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE i.status::text = ${INCIDENT_STATUS.PENDING_REVIEW})::int AS "pendingReview",
          COUNT(*) FILTER (WHERE i.status::text = ${INCIDENT_STATUS.CONFIRMED})::int AS confirmed,
          COUNT(*) FILTER (
            WHERE i.status::text = ${INCIDENT_STATUS.CONFIRMED}
              AND NOT EXISTS (
                SELECT 1 FROM "incident_assignments" ia
                WHERE ia.incident_id = i.id AND ia.status::text = ${ASSIGNMENT_STATUS.ACTIVE}
              )
          )::int AS "confirmedUnassigned",
          COUNT(*) FILTER (
            WHERE i.status::text = ${INCIDENT_STATUS.CONFIRMED}
              AND EXISTS (
                SELECT 1 FROM "incident_assignments" ia
                WHERE ia.incident_id = i.id AND ia.status::text = ${ASSIGNMENT_STATUS.ACTIVE}
              )
          )::int AS "confirmedAssigned",
          COUNT(*) FILTER (WHERE i.severity::text = ${INCIDENT_SEVERITY.CRITICAL})::int AS critical,
          COUNT(*) FILTER (WHERE i.status::text = ${INCIDENT_STATUS.RESOLVED} OR (i.status::text = ${INCIDENT_STATUS.CLOSED} AND i.resolved_at IS NOT NULL))::int AS resolved,
          COUNT(*) FILTER (WHERE i.status::text = ${INCIDENT_STATUS.RESOLVED})::int AS "awaitingAcceptance",
          COUNT(*) FILTER (WHERE i.status::text = ${INCIDENT_STATUS.CLOSED})::int AS closed,
          COUNT(*) FILTER (WHERE i.status::text = ${INCIDENT_STATUS.DISMISSED} OR (i.status::text = ${INCIDENT_STATUS.CLOSED} AND i.resolved_at IS NULL))::int AS dismissed
        FROM "incidents" i
        ${sqlFilter.sqlWhere}
      `;
      const row = Array.isArray(rows) ? rows[0] : undefined;
      return {
        total: Number(row?.total ?? 0),
        pendingReview: Number(row?.pendingReview ?? 0),
        confirmed: Number(row?.confirmed ?? 0),
        confirmedUnassigned: Number(row?.confirmedUnassigned ?? 0),
        confirmedAssigned: Number(row?.confirmedAssigned ?? 0),
        critical: Number(row?.critical ?? 0),
        resolved: Number(row?.resolved ?? 0),
        ...(typeof row?.awaitingAcceptance === "number"
          ? { awaitingAcceptance: Number(row.awaitingAcceptance) }
          : {}),
        closed: Number(row?.closed ?? 0),
        dismissed: Number(row?.dismissed ?? 0),
      };
    }

    const [
      total,
      pendingReview,
      confirmed,
      confirmedUnassigned,
      confirmedAssigned,
      critical,
      resolved,
      closed,
      dismissed,
    ] = await Promise.all([
      this.db.incident.count({ where }),
      this.db.incident.count({
        where: {
          ...where,
          status: INCIDENT_STATUS.PENDING_REVIEW,
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          status: INCIDENT_STATUS.CONFIRMED,
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          status: INCIDENT_STATUS.CONFIRMED,
          assignments: {
            none: { status: ASSIGNMENT_STATUS.ACTIVE },
          },
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          status: INCIDENT_STATUS.CONFIRMED,
          assignments: {
            some: { status: ASSIGNMENT_STATUS.ACTIVE },
          },
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          severity: INCIDENT_SEVERITY.CRITICAL,
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          OR: [
            { status: INCIDENT_STATUS.RESOLVED },
            { status: INCIDENT_STATUS.CLOSED, resolvedAt: { not: null } },
          ],
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          status: INCIDENT_STATUS.CLOSED,
        },
      }),
      this.db.incident.count({
        where: {
          ...where,
          OR: [
            { status: INCIDENT_STATUS.DISMISSED },
            { status: INCIDENT_STATUS.CLOSED, resolvedAt: null },
          ],
        },
      }),
    ]);

    return {
      total,
      pendingReview,
      confirmed,
      confirmedUnassigned,
      confirmedAssigned,
      critical,
      resolved,
      closed,
      dismissed,
    };
  }

  /**
   * Tổng hợp thống kê toàn bộ dữ liệu sự cố phía server (không bị giới hạn cắt cụt ở 1.000 bản ghi)
   * phục vụ Reporting Service khi chưa có dữ liệu rollup hoặc thực hiện rollup hàng ngày.
   */
  async getAnalyticsSummary(
    query: IncidentStatusCountsQueryDto,
    siteFilter?: string[],
  ): Promise<IncidentAnalyticsSummaryDto> {
    const where = this.buildStatusCountsWhere(query, siteFilter);
    const emptyResult: IncidentAnalyticsSummaryDto = {
      totalIncidents: 0,
      openIncidents: 0,
      resolvedIncidents: 0,
      trueViolations: 0,
      falseAlarms: 0,
      meanTimeToResolveHours: 0,
      severityBreakdown: {
        CRITICAL: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, actualMttrMinutes: 0 },
        HIGH: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, actualMttrMinutes: 0 },
        MEDIUM: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, actualMttrMinutes: 0 },
        LOW: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, actualMttrMinutes: 0 },
      },
      byViolationType: [],
      byCamera: [],
      byDate: [],
      byHour: [],
      dailyRollupRows: [],
    };

    const sqlFilter = this.buildIncidentSqlWhere(query, where);
    if (sqlFilter.empty) {
      return emptyResult;
    }

    if (typeof this.db.$queryRaw === "function" && sqlFilter.sqlWhere) {
      const sqlWhere = sqlFilter.sqlWhere;
      const [
        summaryRows,
        severityRows,
        violationRows,
        cameraRows,
        dateRows,
        hourRows,
        rollupRows,
      ] = await Promise.all([
        this.db.$queryRaw<
          Array<{
            total_incidents: bigint | number;
            open_incidents: bigint | number;
            resolved_incidents: bigint | number;
            true_violations: bigint | number;
            false_alarms: bigint | number;
            avg_mttr_hours: number | null;
          }>
        >`
          SELECT
            COUNT(*)::bigint AS total_incidents,
            COUNT(*) FILTER (WHERE status = 'PENDING_REVIEW')::bigint AS open_incidents,
            COUNT(*) FILTER (WHERE status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS resolved_incidents,
            COUNT(*) FILTER (WHERE status IN ('CONFIRMED', 'RESOLVED') OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS true_violations,
            COUNT(*) FILTER (WHERE status = 'DISMISSED' OR (status = 'CLOSED' AND resolved_at IS NULL))::bigint AS false_alarms,
            AVG(EXTRACT(EPOCH FROM (resolved_at - detected_at)) / 3600.0)
              FILTER (WHERE (status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL)) AND resolved_at IS NOT NULL AND resolved_at >= detected_at) AS avg_mttr_hours
          FROM incidents
          ${sqlWhere}
        `,
        this.db.$queryRaw<
          Array<{
            severity: string;
            total_count: bigint | number;
            pending_count: bigint | number;
            confirmed_count: bigint | number;
            resolved_count: bigint | number;
            dismissed_count: bigint | number;
            avg_mttr_minutes: number | null;
          }>
        >`
          SELECT
            UPPER(severity) AS severity,
            COUNT(*)::bigint AS total_count,
            COUNT(*) FILTER (WHERE status = 'PENDING_REVIEW')::bigint AS pending_count,
            COUNT(*) FILTER (WHERE status = 'CONFIRMED')::bigint AS confirmed_count,
            COUNT(*) FILTER (WHERE status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS resolved_count,
            COUNT(*) FILTER (WHERE status = 'DISMISSED' OR (status = 'CLOSED' AND resolved_at IS NULL))::bigint AS dismissed_count,
            AVG(EXTRACT(EPOCH FROM (resolved_at - detected_at)) / 60.0)
              FILTER (WHERE (status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL)) AND resolved_at IS NOT NULL AND resolved_at >= detected_at) AS avg_mttr_minutes
          FROM incidents
          ${sqlWhere}
          GROUP BY UPPER(severity)
        `,
        this.db.$queryRaw<
          Array<{
            violation_type: string;
            severity: string;
            total_count: bigint | number;
          }>
        >`
          SELECT
            violation_type,
            UPPER(severity) AS severity,
            COUNT(*)::bigint AS total_count
          FROM incidents
          ${sqlWhere}
          GROUP BY violation_type, UPPER(severity)
        `,
        this.db.$queryRaw<
          Array<{
            camera_id: string | null;
            total_violations: bigint | number;
            confirmed_count: bigint | number;
            false_alarm_count: bigint | number;
            resolved_count: bigint | number;
          }>
        >`
          SELECT
            camera_id::text AS camera_id,
            COUNT(*)::bigint AS total_violations,
            COUNT(*) FILTER (WHERE status = 'CONFIRMED')::bigint AS confirmed_count,
            COUNT(*) FILTER (WHERE status = 'DISMISSED' OR (status = 'CLOSED' AND resolved_at IS NULL))::bigint AS false_alarm_count,
            COUNT(*) FILTER (WHERE status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS resolved_count
          FROM incidents
          ${sqlWhere}
          GROUP BY camera_id
        `,
        this.db.$queryRaw<
          Array<{
            stat_date: string;
            total_incidents: bigint | number;
            true_violations: bigint | number;
            false_alarms: bigint | number;
            resolved_count: bigint | number;
          }>
        >`
          SELECT
            TO_CHAR((detected_at AT TIME ZONE 'UTC') AT TIME ZONE 'Asia/Ho_Chi_Minh', 'YYYY-MM-DD') AS stat_date,
            COUNT(*)::bigint AS total_incidents,
            COUNT(*) FILTER (WHERE status IN ('CONFIRMED', 'RESOLVED') OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS true_violations,
            COUNT(*) FILTER (WHERE status = 'DISMISSED' OR (status = 'CLOSED' AND resolved_at IS NULL))::bigint AS false_alarms,
            COUNT(*) FILTER (WHERE status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS resolved_count
          FROM incidents
          ${sqlWhere}
          GROUP BY TO_CHAR((detected_at AT TIME ZONE 'UTC') AT TIME ZONE 'Asia/Ho_Chi_Minh', 'YYYY-MM-DD')
          ORDER BY stat_date ASC
        `,
        this.db.$queryRaw<
          Array<{
            hour: number;
            severity: string;
            total_count: bigint | number;
          }>
        >`
          SELECT
            EXTRACT(HOUR FROM ((detected_at AT TIME ZONE 'UTC') AT TIME ZONE 'Asia/Ho_Chi_Minh'))::int AS hour,
            UPPER(severity) AS severity,
            COUNT(*)::bigint AS total_count
          FROM incidents
          ${sqlWhere}
          GROUP BY 1, UPPER(severity)
        `,
        this.db.$queryRaw<
          Array<{
            camera_id: string | null;
            violation_type: string;
            severity: string;
            total_count: bigint | number;
            confirmed_count: bigint | number;
            resolved_count: bigint | number;
            false_alarm_count: bigint | number;
          }>
        >`
          SELECT
            camera_id::text AS camera_id,
            violation_type,
            UPPER(severity) AS severity,
            COUNT(*)::bigint AS total_count,
            COUNT(*) FILTER (WHERE status = 'CONFIRMED')::bigint AS confirmed_count,
            COUNT(*) FILTER (WHERE status = 'RESOLVED' OR (status = 'CLOSED' AND resolved_at IS NOT NULL))::bigint AS resolved_count,
            COUNT(*) FILTER (WHERE status = 'DISMISSED' OR (status = 'CLOSED' AND resolved_at IS NULL))::bigint AS false_alarm_count
          FROM incidents
          ${sqlWhere}
          GROUP BY camera_id, violation_type, UPPER(severity)
        `,
      ]);

      const sRow = summaryRows[0];
      const result: IncidentAnalyticsSummaryDto = {
        ...emptyResult,
        totalIncidents: Number(sRow?.total_incidents ?? 0),
        openIncidents: Number(sRow?.open_incidents ?? 0),
        resolvedIncidents: Number(sRow?.resolved_incidents ?? 0),
        trueViolations: Number(sRow?.true_violations ?? 0),
        falseAlarms: Number(sRow?.false_alarms ?? 0),
        meanTimeToResolveHours:
          sRow?.avg_mttr_hours !== null && sRow?.avg_mttr_hours !== undefined
            ? Number(Number(sRow.avg_mttr_hours).toFixed(2))
            : 0,
        byViolationType: violationRows.map((r: any) => ({
          violationType: r.violation_type,
          severity: r.severity,
          count: Number(r.total_count ?? 0),
        })),
        byCamera: cameraRows
          .filter((r: any) => Boolean(r.camera_id))
          .map((r: any) => ({
            cameraId: String(r.camera_id),
            totalViolations: Number(r.total_violations ?? 0),
            confirmedCount: Number(r.confirmed_count ?? 0),
            falseAlarmCount: Number(r.false_alarm_count ?? 0),
            resolvedCount: Number(r.resolved_count ?? 0),
          })),
        byDate: dateRows.map((r: any) => ({
          date: r.stat_date,
          totalIncidents: Number(r.total_incidents ?? 0),
          trueViolations: Number(r.true_violations ?? 0),
          falseAlarms: Number(r.false_alarms ?? 0),
          resolvedCount: Number(r.resolved_count ?? 0),
        })),
        byHour: hourRows.map((r: any) => ({
          hour: Number(r.hour ?? 0),
          severity: r.severity,
          count: Number(r.total_count ?? 0),
        })),
        dailyRollupRows: rollupRows.map((r: any) => ({
          cameraId: r.camera_id ? String(r.camera_id) : null,
          violationType: r.violation_type,
          severity: r.severity,
          totalCount: Number(r.total_count ?? 0),
          confirmedCount: Number(r.confirmed_count ?? 0),
          resolvedCount: Number(r.resolved_count ?? 0),
          falseAlarmCount: Number(r.false_alarm_count ?? 0),
        })),
      };

      for (const r of severityRows) {
        const sev = String(r.severity || "").toUpperCase();
        if (sev in result.severityBreakdown) {
          const key = sev as keyof IncidentAnalyticsSummaryDto["severityBreakdown"];
          result.severityBreakdown[key] = {
            count: Number(r.total_count ?? 0),
            pending: Number(r.pending_count ?? 0),
            confirmed: Number(r.confirmed_count ?? 0),
            resolved: Number(r.resolved_count ?? 0),
            dismissed: Number(r.dismissed_count ?? 0),
            actualMttrMinutes:
              r.avg_mttr_minutes !== null && r.avg_mttr_minutes !== undefined
                ? Number(Number(r.avg_mttr_minutes).toFixed(1))
                : 0,
          };
        }
      }

      return result;
    }

    // Fallback cho mock DB trong unit tests (không giới hạn 1.000 dòng)
    const rows =
      typeof this.db.incident?.findMany === "function"
        ? await this.db.incident.findMany({
            where,
            select: {
              cameraId: true,
              violationType: true,
              severity: true,
              status: true,
              detectedAt: true,
              resolvedAt: true,
            },
          })
        : [];

    let totalMttrHours = 0;
    let totalMttrCount = 0;
    const sevStats: Record<
      keyof IncidentAnalyticsSummaryDto["severityBreakdown"],
      {
        count: number;
        pending: number;
        confirmed: number;
        resolved: number;
        dismissed: number;
        mttrMinSum: number;
        mttrCount: number;
      }
    > = {
      CRITICAL: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, mttrMinSum: 0, mttrCount: 0 },
      HIGH: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, mttrMinSum: 0, mttrCount: 0 },
      MEDIUM: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, mttrMinSum: 0, mttrCount: 0 },
      LOW: { count: 0, pending: 0, confirmed: 0, resolved: 0, dismissed: 0, mttrMinSum: 0, mttrCount: 0 },
    };

    const violationMap = new Map<string, { violationType: string; severity: string; count: number }>();
    const cameraMap = new Map<string, { cameraId: string; totalViolations: number; confirmedCount: number; falseAlarmCount: number; resolvedCount: number }>();
    const dateMap = new Map<string, { date: string; totalIncidents: number; trueViolations: number; falseAlarms: number; resolvedCount: number }>();
    const hourMap = new Map<string, { hour: number; severity: string; count: number }>();
    const rollupMap = new Map<string, { cameraId: string | null; violationType: string; severity: string; totalCount: number; confirmedCount: number; resolvedCount: number; falseAlarmCount: number }>();

    for (const row of rows) {
      emptyResult.totalIncidents++;
      const status = String(row.status || "").toUpperCase();
      const severity = String(row.severity || "MEDIUM").toUpperCase();
      const violationType = String(row.violationType || "NO_HELMET");
      const cameraId = typeof row.cameraId === "string" && row.cameraId.trim() ? row.cameraId.trim() : null;
      const isRemediated =
        status === INCIDENT_STATUS.RESOLVED ||
        (status === INCIDENT_STATUS.CLOSED && Boolean(row.resolvedAt));
      const isFalseAlarm =
        status === INCIDENT_STATUS.DISMISSED ||
        (status === INCIDENT_STATUS.CLOSED && !row.resolvedAt);

      if (status === INCIDENT_STATUS.PENDING_REVIEW) emptyResult.openIncidents++;
      else if (status === INCIDENT_STATUS.CONFIRMED) emptyResult.trueViolations++;
      else if (isRemediated) {
        emptyResult.resolvedIncidents++;
        emptyResult.trueViolations++;
      } else if (isFalseAlarm) {
        emptyResult.falseAlarms++;
      }

      if (severity in sevStats) {
        const sKey = severity as keyof typeof sevStats;
        sevStats[sKey].count++;
        if (status === INCIDENT_STATUS.PENDING_REVIEW) sevStats[sKey].pending++;
        else if (status === INCIDENT_STATUS.CONFIRMED) sevStats[sKey].confirmed++;
        else if (isRemediated) sevStats[sKey].resolved++;
        else if (isFalseAlarm) sevStats[sKey].dismissed++;
      }

      if (isRemediated && row.detectedAt && row.resolvedAt) {
        const diffMs = new Date(row.resolvedAt).getTime() - new Date(row.detectedAt).getTime();
        if (Number.isFinite(diffMs) && diffMs >= 0) {
          totalMttrHours += diffMs / (1000 * 3600);
          totalMttrCount++;
          if (severity in sevStats) {
            const sKey = severity as keyof typeof sevStats;
            sevStats[sKey].mttrMinSum += diffMs / (1000 * 60);
            sevStats[sKey].mttrCount++;
          }
        }
      }

      const vKey = `${violationType}::${severity}`;
      const vEntry = violationMap.get(vKey) || { violationType, severity, count: 0 };
      vEntry.count++;
      violationMap.set(vKey, vEntry);

      if (cameraId) {
        const cEntry = cameraMap.get(cameraId) || {
          cameraId,
          totalViolations: 0,
          confirmedCount: 0,
          falseAlarmCount: 0,
          resolvedCount: 0,
        };
        cEntry.totalViolations++;
        if (status === INCIDENT_STATUS.CONFIRMED) cEntry.confirmedCount++;
        else if (isFalseAlarm) cEntry.falseAlarmCount++;
        else if (isRemediated) {
          cEntry.resolvedCount++;
        }
        cameraMap.set(cameraId, cEntry);
      }

      if (row.detectedAt) {
        const vnDate = new Date(new Date(row.detectedAt).getTime() + 7 * 3600 * 1000);
        if (!Number.isNaN(vnDate.getTime())) {
          const dateKey = vnDate.toISOString().slice(0, 10);
          const hour = vnDate.getUTCHours();

          const dEntry = dateMap.get(dateKey) || {
            date: dateKey,
            totalIncidents: 0,
            trueViolations: 0,
            falseAlarms: 0,
            resolvedCount: 0,
          };
          dEntry.totalIncidents++;
          if (status === INCIDENT_STATUS.CONFIRMED) dEntry.trueViolations++;
          else if (isFalseAlarm) dEntry.falseAlarms++;
          else if (isRemediated) {
            dEntry.resolvedCount++;
            dEntry.trueViolations++;
          }
          dateMap.set(dateKey, dEntry);

          const hKey = `${hour}::${severity}`;
          const hEntry = hourMap.get(hKey) || { hour, severity, count: 0 };
          hEntry.count++;
          hourMap.set(hKey, hEntry);
        }
      }

      const rKey = `${cameraId ?? "null"}::${violationType}::${severity}`;
      const rEntry = rollupMap.get(rKey) || {
        cameraId,
        violationType,
        severity,
        totalCount: 0,
        confirmedCount: 0,
        resolvedCount: 0,
        falseAlarmCount: 0,
      };
      rEntry.totalCount++;
      if (status === INCIDENT_STATUS.CONFIRMED) rEntry.confirmedCount++;
      else if (isFalseAlarm) rEntry.falseAlarmCount++;
      else if (isRemediated) {
        rEntry.resolvedCount++;
      }
      rollupMap.set(rKey, rEntry);
    }

    emptyResult.meanTimeToResolveHours =
      totalMttrCount > 0 ? Number((totalMttrHours / totalMttrCount).toFixed(2)) : 0;
    for (const key of Object.keys(sevStats) as Array<keyof typeof sevStats>) {
      emptyResult.severityBreakdown[key] = {
        count: sevStats[key].count,
        pending: sevStats[key].pending,
        confirmed: sevStats[key].confirmed,
        resolved: sevStats[key].resolved,
        dismissed: sevStats[key].dismissed,
        actualMttrMinutes:
          sevStats[key].mttrCount > 0
            ? Number((sevStats[key].mttrMinSum / sevStats[key].mttrCount).toFixed(1))
            : 0,
      };
    }
    emptyResult.byViolationType = Array.from(violationMap.values());
    emptyResult.byCamera = Array.from(cameraMap.values());
    emptyResult.byDate = Array.from(dateMap.values()).sort((a, b) =>
      a.date.localeCompare(b.date),
    );
    emptyResult.byHour = Array.from(hourMap.values());
    emptyResult.dailyRollupRows = Array.from(rollupMap.values());

    return emptyResult;
  }

  private buildFeedbackDatasetWhere(
    query: Pick<
      FeedbackDatasetQueryDto,
      | "siteId"
      | "cameraId"
      | "cameraIds"
      | "violationType"
      | "label"
      | "fromDate"
      | "toDate"
      | "startDate"
      | "endDate"
    > & { ruleCategory?: string },
    siteFilter?: string[],
  ): IncidentPrisma.IncidentWhereInput {
    const where: IncidentPrisma.IncidentWhereInput = {};

    if (query.siteId) {
      if (!siteFilter || siteFilter.includes(query.siteId)) {
        where.siteId = query.siteId;
      } else {
        where.siteId = { in: [] };
      }
    } else if (siteFilter) {
      where.siteId = { in: siteFilter };
    }

    if (query.cameraId && Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      where.cameraId = query.cameraIds.includes(query.cameraId)
        ? query.cameraId
        : { in: [] };
    } else if (query.cameraId) {
      where.cameraId = query.cameraId;
    } else if (Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      where.cameraId = { in: query.cameraIds };
    }

    if (query.violationType) {
      where.violationType = query.violationType;
    }
    if (query.ruleCategory) {
      where.ruleCategory = query.ruleCategory;
    }

    const fromDate = query.startDate || query.fromDate;
    const toDate = query.endDate || query.toDate;
    if (fromDate || toDate) {
      where.detectedAt = {};
      if (fromDate) where.detectedAt.gte = parseIncidentDateBound(fromDate, "start");
      if (toDate) where.detectedAt.lte = parseIncidentDateBound(toDate, "end");
    }

    if (query.label === "FALSE_ALARM") {
      where.OR = [
        { status: INCIDENT_STATUS.DISMISSED },
        {
          status: INCIDENT_STATUS.CLOSED,
          OR: [
            { statusHistory: { some: { newStatus: INCIDENT_STATUS.DISMISSED } } },
            {
              resolvedAt: null,
              statusHistory: { none: { newStatus: INCIDENT_STATUS.CONFIRMED } },
            },
          ],
        },
      ];
    } else if (query.label === "TRUE_VIOLATION") {
      where.OR = [
        { status: { in: [INCIDENT_STATUS.CONFIRMED, INCIDENT_STATUS.RESOLVED] } },
        {
          status: INCIDENT_STATUS.CLOSED,
          OR: [
            { statusHistory: { some: { newStatus: INCIDENT_STATUS.CONFIRMED } } },
            { resolvedAt: { not: null } },
          ],
        },
      ];
    } else {
      where.status = {
        in: [
          INCIDENT_STATUS.CONFIRMED,
          INCIDENT_STATUS.DISMISSED,
          INCIDENT_STATUS.RESOLVED,
          INCIDENT_STATUS.CLOSED,
        ],
      };
    }

    return where;
  }

  private mapFeedbackDatasetItem(item: any): FeedbackDatasetItemDto {
    const serialized = serializeIncident(item) as any;
    const reviewEntry = Array.isArray(serialized.statusHistory)
      ? serialized.statusHistory[0]
      : undefined;
    const isFalseAlarm =
      serialized.status === INCIDENT_STATUS.DISMISSED ||
      reviewEntry?.newStatus === INCIDENT_STATUS.DISMISSED ||
      (serialized.status === INCIDENT_STATUS.CLOSED &&
        serialized.resolvedAt == null &&
        reviewEntry?.newStatus !== INCIDENT_STATUS.CONFIRMED);
    const label: FeedbackDatasetLabel = isFalseAlarm
      ? "FALSE_ALARM"
      : "TRUE_VIOLATION";

    const evidences = Array.isArray(serialized.evidences)
      ? serialized.evidences
      : [];
    const snapshotEv =
      evidences.find((e: any) => e?.evidenceType === EVIDENCE_TYPE.SNAPSHOT) ||
      evidences.find((e: any) => e?.evidenceType !== EVIDENCE_TYPE.RAW_FRAME) ||
      evidences[0] ||
      null;
    const rawEv =
      evidences.find((e: any) => e?.evidenceType === EVIDENCE_TYPE.RAW_FRAME) ||
      null;

    return {
      incidentId: serialized.id,
      label,
      status: serialized.status,
      reviewReason: reviewEntry?.reason ?? null,
      reviewedBy: reviewEntry?.changedBy ?? null,
      reviewedAt: reviewEntry?.changedAt ?? null,
      violationType: serialized.violationType,
      confidence: serialized.confidence ?? null,
      trackId: serialized.trackId ?? null,
      cameraId: serialized.cameraId,
      siteId: serialized.siteId,
      detectedAt: serialized.detectedAt,
      snapshotStorageKey: snapshotEv?.storageKey ?? null,
      rawFrameStorageKey: rawEv?.storageKey ?? null,
      hasRawFrame: Boolean(rawEv?.storageKey),
      evidenceWidth: rawEv?.metadata?.width ?? snapshotEv?.metadata?.width ?? null,
      evidenceHeight: rawEv?.metadata?.height ?? snapshotEv?.metadata?.height ?? null,
      aiDetections: (snapshotEv?.metadata?.aiDetections as Record<string, unknown>) ?? null,
    };
  }

  /**
   * Truy xuất tập dữ liệu phản hồi Human Review (TRUE_VIOLATION / FALSE_ALARM) phục vụ phân tích & huấn luyện lại mô hình AI (D08.pdf)
   */
  async findFeedbackDataset(
    query: FeedbackDatasetQueryDto,
    siteFilter?: string[],
  ): Promise<{
    data: FeedbackDatasetItemDto[];
    meta: FeedbackDatasetPaginationMeta;
  }> {
    const page = query.page || 1;
    const limit = query.limit || 50;
    const pagination = calculatePaginationSkip(page, limit);

    const where = this.buildFeedbackDatasetWhere(query, siteFilter);
    const rawFrameWhere: IncidentPrisma.IncidentWhereInput = {
      AND: [
        where,
        {
          evidences: {
            some: { evidenceType: EVIDENCE_TYPE.RAW_FRAME },
          },
        },
      ],
    };

    const [total, rawFrameCount, items] = await Promise.all([
      this.db.incident.count({ where }),
      this.db.incident.count({ where: rawFrameWhere }),
      this.db.incident.findMany({
        where,
        skip: pagination.skip,
        take: pagination.take,
        orderBy: { detectedAt: "desc" },
        include: {
          evidences: {
            include: { metadata: true },
            orderBy: { capturedAt: "desc" },
          },
          statusHistory: {
            where: {
              newStatus: { in: [INCIDENT_STATUS.CONFIRMED, INCIDENT_STATUS.DISMISSED] },
            },
            orderBy: { changedAt: "desc" },
            take: 1,
          },
        },
      }),
    ]);

    const data: FeedbackDatasetItemDto[] = items.map((item: any) =>
      this.mapFeedbackDatasetItem(item),
    );
    const baseMeta = formatPaginationMeta(pagination.page, pagination.limit, total);

    return {
      data,
      meta: {
        ...baseMeta,
        rawFrameCount,
        missingRawFrameCount: Math.max(0, total - rawFrameCount),
      },
    };
  }

  /**
   * Truy xuất lô sự cố đã duyệt để đóng gói gói YOLO ZIP tái huấn luyện (tối đa 500 mẫu).
   */
  async findFeedbackDatasetForYoloExport(
    query: ExportYoloDatasetDto,
    siteFilter?: string[],
  ): Promise<{
    items: FeedbackDatasetItemDto[];
    totalMatched: number;
    rawFrameAvailableCount: number;
  }> {
    const maxSamples = Math.min(Math.max(Number(query.maxSamples) || 200, 1), 500);
    const where = this.buildFeedbackDatasetWhere(query, siteFilter);
    const rawFrameWhere: IncidentPrisma.IncidentWhereInput = {
      AND: [
        where,
        {
          evidences: {
            some: { evidenceType: EVIDENCE_TYPE.RAW_FRAME },
          },
        },
      ],
    };

    const [totalMatched, rawFrameAvailableCount, rows] = await Promise.all([
      this.db.incident.count({ where }),
      this.db.incident.count({ where: rawFrameWhere }),
      this.db.incident.findMany({
        where,
        take: maxSamples,
        orderBy: { detectedAt: "desc" },
        include: {
          evidences: {
            include: { metadata: true },
            orderBy: { capturedAt: "desc" },
          },
          statusHistory: {
            where: {
              newStatus: { in: [INCIDENT_STATUS.CONFIRMED, INCIDENT_STATUS.DISMISSED] },
            },
            orderBy: { changedAt: "desc" },
            take: 1,
          },
        },
      }),
    ]);

    return {
      items: rows.map((row: any) => this.mapFeedbackDatasetItem(row)),
      totalMatched,
      rawFrameAvailableCount,
    };
  }

  /**
   * Tìm kiếm sự cố vi phạm bằng PostgreSQL Full-Text Search (tsvector, tsquery & GIN index)
   * Tự động xếp hạng độ tương đồng bằng hàm ts_rank trên trường description và violation_type,
   * đồng thời hỗ trợ linh hoạt tiêu chí sắp xếp tùy chỉnh khi người dùng chỉ định.
   */
  async searchFts(
    query: IncidentQueryDto,
    siteFilter?: string[],
  ): Promise<PaginatedResultDto<IncidentItemDto>> {
    const search = query.search?.trim();
    if (!search) {
      return this.findAllIncidents(query, siteFilter);
    }

    const tsQuery = buildTsQuery(search, "prefix");
    if (!tsQuery) {
      return this.findAllIncidents(query, siteFilter);
    }

    const page = query.page || 1;
    const limit = query.limit || 20;
    const pagination = calculatePaginationSkip(page, limit);

    const whereConditions: IncidentPrisma.Sql[] = [
      IncidentPrisma.sql`to_tsvector('simple', coalesce(i.description, '') || ' ' || coalesce(i.violation_type, '')) @@ to_tsquery('simple', ${tsQuery})`,
    ];

    if (Array.isArray(query.ids) && query.ids.length > 0) {
      const validIds = query.ids.filter((id) => isUuid(id));
      if (validIds.length === 0) {
        whereConditions.push(IncidentPrisma.sql`FALSE`);
      } else {
        whereConditions.push(
          IncidentPrisma.sql`i.id IN (${IncidentPrisma.join(
            validIds.map((id) => IncidentPrisma.sql`${id}::uuid`),
            ", ",
          )})`,
        );
      }
    }

    if (query.siteId) {
      if (!siteFilter || siteFilter.includes(query.siteId)) {
        whereConditions.push(IncidentPrisma.sql`i.site_id = ${query.siteId}::uuid`);
      } else {
        whereConditions.push(IncidentPrisma.sql`FALSE`);
      }
    } else if (siteFilter) {
      if (siteFilter.length === 0) {
        whereConditions.push(IncidentPrisma.sql`FALSE`);
      } else {
        whereConditions.push(
          IncidentPrisma.sql`i.site_id IN (${IncidentPrisma.join(
            siteFilter.map((id) => IncidentPrisma.sql`${id}::uuid`),
            ", ",
          )})`,
        );
      }
    }

    if (query.cameraId && Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      if (query.cameraIds.includes(query.cameraId)) {
        whereConditions.push(IncidentPrisma.sql`i.camera_id = ${query.cameraId}::uuid`);
      } else {
        whereConditions.push(IncidentPrisma.sql`FALSE`);
      }
    } else if (query.cameraId) {
      whereConditions.push(IncidentPrisma.sql`i.camera_id = ${query.cameraId}::uuid`);
    } else if (Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      whereConditions.push(
        IncidentPrisma.sql`i.camera_id IN (${IncidentPrisma.join(
          query.cameraIds.map((id) => IncidentPrisma.sql`${id}::uuid`),
          ", ",
        )})`,
      );
    }

    if (query.assignedTo) {
      whereConditions.push(
        query.includeAllAssignments === true
          ? IncidentPrisma.sql`EXISTS (
              SELECT 1 FROM incident_assignments ia
              WHERE ia.incident_id = i.id
                AND ia.assigned_to = ${query.assignedTo}::uuid
            )`
          : IncidentPrisma.sql`EXISTS (
              SELECT 1 FROM incident_assignments ia
              WHERE ia.incident_id = i.id
                AND ia.assigned_to = ${query.assignedTo}::uuid
                AND ia.status = ${ASSIGNMENT_STATUS.ACTIVE}
            )`,
      );
    }

    if (query.hasActiveAssignment === true) {
      whereConditions.push(
        IncidentPrisma.sql`EXISTS (
          SELECT 1 FROM incident_assignments ia
          WHERE ia.incident_id = i.id
            AND ia.status = ${ASSIGNMENT_STATUS.ACTIVE}
        )`,
      );
    } else if (query.hasActiveAssignment === false) {
      whereConditions.push(
        IncidentPrisma.sql`NOT EXISTS (
          SELECT 1 FROM incident_assignments ia
          WHERE ia.incident_id = i.id
            AND ia.status = ${ASSIGNMENT_STATUS.ACTIVE}
        )`,
      );
    }

    if (query.batchId) {
      whereConditions.push(
        IncidentPrisma.sql`EXISTS (
          SELECT 1 FROM incident_assignments ia
          WHERE ia.incident_id = i.id
            AND ia.batch_id = ${query.batchId}::uuid
        )`,
      );
    }

    if (query.violationType) {
      whereConditions.push(IncidentPrisma.sql`i.violation_type = ${query.violationType}`);
    }

    if (query.severity) {
      whereConditions.push(IncidentPrisma.sql`i.severity = ${query.severity}`);
    }

    if (query.status) {
      whereConditions.push(IncidentPrisma.sql`i.status = ${query.status}`);
    }

    const ftsFromDate = query.startDate || query.fromDate;
    const ftsToDate = query.endDate || query.toDate;

    if (ftsFromDate) {
      const startBound = parseIncidentDateBound(ftsFromDate, "start");
      whereConditions.push(
        IncidentPrisma.sql`i.detected_at >= (${startBound}::timestamptz AT TIME ZONE 'UTC')`,
      );
    }

    if (ftsToDate) {
      const endBound = parseIncidentDateBound(ftsToDate, "end");
      whereConditions.push(
        IncidentPrisma.sql`i.detected_at <= (${endBound}::timestamptz AT TIME ZONE 'UTC')`,
      );
    }

    const whereClause = IncidentPrisma.sql`WHERE ${IncidentPrisma.join(whereConditions, " AND ")}`;

    let orderByClause: IncidentPrisma.Sql;
    const sortOrderSql =
      query.sortOrder === "asc"
        ? IncidentPrisma.sql`ASC`
        : IncidentPrisma.sql`DESC`;

    if (query.sortBy === "detectedAt") {
      orderByClause = IncidentPrisma.sql`ORDER BY i.detected_at ${sortOrderSql}, rank DESC`;
    } else if (query.sortBy === "createdAt") {
      orderByClause = IncidentPrisma.sql`ORDER BY i.created_at ${sortOrderSql}, rank DESC`;
    } else if (query.sortBy === "severity") {
      orderByClause = IncidentPrisma.sql`ORDER BY i.severity ${sortOrderSql}, rank DESC`;
    } else if (query.sortBy === "status") {
      orderByClause = IncidentPrisma.sql`ORDER BY i.status ${sortOrderSql}, rank DESC`;
    } else {
      orderByClause = IncidentPrisma.sql`ORDER BY rank DESC, i.detected_at DESC`;
    }

    try {
      const [rankedRows, countResult] = await Promise.all([
        this.db.$queryRaw<Array<{ id: string; rank: number }>>`
          SELECT
            i.id,
            ts_rank(to_tsvector('simple', coalesce(i.description, '') || ' ' || coalesce(i.violation_type, '')), to_tsquery('simple', ${tsQuery})) as rank
          FROM incidents i
          ${whereClause}
          ${orderByClause}
          OFFSET ${pagination.skip}
          LIMIT ${pagination.take}
        `,
        this.db.$queryRaw<Array<{ count: bigint }>>`
          SELECT COUNT(*)::bigint as count
          FROM incidents i
          ${whereClause}
        `,
      ]);

      const total = Number(countResult[0]?.count ?? 0);
      const ids = rankedRows.map((r) => r.id);

      if (ids.length === 0) {
        return {
          data: [],
          meta: formatPaginationMeta(pagination.page, pagination.limit, total),
        };
      }

      const items = await this.db.incident.findMany({
        where: { id: { in: ids } },
        include: buildIncidentListInclude(query),
      });

      const itemMap = new Map(items.map((item) => [item.id, item]));
      const orderedItems = ids
        .map((id) => itemMap.get(id))
        .filter((item): item is NonNullable<typeof item> => Boolean(item))
        .map((item) => serializeIncident(item) as unknown as IncidentItemDto);

      return {
        data: orderedItems,
        meta: formatPaginationMeta(pagination.page, pagination.limit, total),
      };
    } catch (err: any) {
      // SEC-13: Nếu to_tsquery gặp lỗi cú pháp (ký tự & | !), fallback sang findAllIncidents tránh crash 500
      console.warn(
        `[IncidentRepository] Lỗi cú pháp FTS tsquery cho truy vấn '${search}', fallback sang findAllIncidents:`,
        err?.message || err,
      );
      return this.findAllIncidents(query, siteFilter);
    }
  }

  async updateIncident(
    id: string,
    data: UpdateIncidentDto,
    auditContext?: {
      actorId?: string;
      siteId?: string;
      currentStatus?: string;
      previousValues?: {
        violationType?: string;
        severity?: string;
        description?: string | null;
      };
    },
  ) {
    const prev = auditContext?.previousValues;
    const changedFields: string[] = [];
    const details: string[] = [];

    if (
      data.violationType !== undefined &&
      (!prev || data.violationType !== prev.violationType)
    ) {
      changedFields.push("violationType");
      details.push(
        prev?.violationType
          ? `loại vi phạm (${prev.violationType} -> ${data.violationType})`
          : `loại vi phạm (${data.violationType})`,
      );
    }
    if (
      data.severity !== undefined &&
      (!prev || data.severity !== prev.severity)
    ) {
      changedFields.push("severity");
      details.push(
        prev?.severity
          ? `mức độ (${prev.severity} -> ${data.severity})`
          : `mức độ (${data.severity})`,
      );
    }
    if (
      data.description !== undefined &&
      (!prev || data.description !== prev.description)
    ) {
      changedFields.push("description");
      details.push("mô tả");
    }

    const persistUpdate = async (tx: any) => {
      const updated = await tx.incident.update({
        where: { id },
        data: {
          violationType: data.violationType,
          severity: data.severity,
          description: data.description !== undefined ? data.description : undefined,
        },
        include: {
          evidences: {
            include: { metadata: true },
          },
          statusHistory: {
            orderBy: { changedAt: "desc" },
          },
        },
      });

      if (changedFields.length > 0) {
        const validActorId = normalizeActorUuid(auditContext?.actorId, true);
        const statusForAudit =
          auditContext?.currentStatus ||
          updated?.status ||
          INCIDENT_STATUS.PENDING_REVIEW;
        const reason = `Cập nhật thông tin sự cố: ${details.join("; ")}`;

        if (typeof tx.incidentStatusHistory?.create === "function") {
          const historyEntry = await tx.incidentStatusHistory.create({
            data: {
              incidentId: id,
              oldStatus: statusForAudit,
              newStatus: statusForAudit,
              changedBy: validActorId,
              reason,
            },
          });
          if (historyEntry && Array.isArray(updated?.statusHistory)) {
            updated.statusHistory = [historyEntry, ...updated.statusHistory];
          }
        }

        if (typeof tx.outboxEvent?.create === "function") {
          await tx.outboxEvent.create({
            data: {
              eventType: INCIDENT_OUTBOX_EVENT.STATUS_CHANGED,
              aggregateId: id,
              payload: attachTraceIdToPayload({
                incidentId: id,
                siteId: auditContext?.siteId ?? updated?.siteId ?? null,
                oldStatus: statusForAudit,
                newStatus: statusForAudit,
                action: "INCIDENT_METADATA_UPDATED",
                changedBy: validActorId,
                changedFields,
                reason,
                timestamp: new Date().toISOString(),
              }),
              status: "PENDING",
            },
          });
        }
      }

      return serializeIncident(updated);
    };

    if (typeof (this.db as any).$transaction === "function") {
      return (this.db as any).$transaction(
        async (tx: any) => persistUpdate(tx),
        DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
      );
    }

    return persistUpdate(this.db);
  }

  async transitionStatus(params: {
    incidentId: string;
    oldStatus: string;
    newStatus: string;
    changedBy: string;
    reason?: string | null;
    resolvedAt?: Date | null;
    resolvedByName?: string;
    resolvedByRole?: string;
    resolutionAction?: string;
  }) {
    return this.db.$transaction(
      async (tx: any) => {
        const updateData: any = {
          status: params.newStatus,
        };
        if (params.resolvedAt !== undefined) {
          updateData.resolvedAt = params.resolvedAt;
        }

        let incident: any = null;
        if (typeof tx.incident?.updateMany === "function") {
          // INC-P1-01: Conditional optimistic state guard ngăn chặn race condition READ COMMITTED ghi đè trạng thái
          const updated = await tx.incident.updateMany({
            where: {
              id: params.incidentId,
              status: params.oldStatus,
            },
            data: updateData,
          });
          if (!updated || updated.count === 0) {
            throw new AppError(
              "Trạng thái sự cố đã được thay đổi bởi thao tác khác, vui lòng tải lại",
              409,
              ERROR_CODE.INVALID_STATUS_TRANSITION,
            );
          }
          incident = await tx.incident.findUnique({
            where: { id: params.incidentId },
            select: {
              id: true,
              siteId: true,
              violationId: true,
              status: true,
            },
          });
          if (!incident) {
            throw new AppError(
              "Không tìm thấy sự cố an toàn PPE",
              404,
              ERROR_CODE.NOT_FOUND,
            );
          }
        } else {
          incident = await tx.incident.update({
            where: { id: params.incidentId },
            data: updateData,
          });
        }

        const validActorId = normalizeActorUuid(params.changedBy, false);
        const now = new Date();
        if (
          (params.newStatus === INCIDENT_STATUS.RESOLVED ||
            params.newStatus === INCIDENT_STATUS.DISMISSED ||
            params.newStatus === INCIDENT_STATUS.CLOSED) &&
          typeof tx.incidentAssignment?.updateMany === "function"
        ) {
          await tx.incidentAssignment.updateMany({
            where: {
              incidentId: params.incidentId,
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
            data: {
              status: ASSIGNMENT_STATUS.COMPLETED,
              unassignedAt: now,
            },
          });
        }
        await tx.incidentStatusHistory.create({
          data: {
            incidentId: params.incidentId,
            oldStatus: params.oldStatus,
            newStatus: params.newStatus,
            changedBy: validActorId,
            reason: params.reason || null,
          },
        });

        // SEC-11: Ghi nhận sự kiện vào Transactional Outbox trong cùng transaction để đảm bảo Zero-Message-Loss
        if (typeof tx.outboxEvent?.create === "function") {
          const eventType =
            params.newStatus === INCIDENT_STATUS.RESOLVED
              ? INCIDENT_OUTBOX_EVENT.RESOLVED
              : INCIDENT_OUTBOX_EVENT.STATUS_CHANGED;
          const resolvedAtIso = (params.resolvedAt || new Date()).toISOString();
          const payload =
            eventType === INCIDENT_OUTBOX_EVENT.RESOLVED
              ? {
                  incidentId: params.incidentId,
                  violationId: incident.violationId ?? params.incidentId,
                  siteId: incident.siteId,
                  oldStatus: params.oldStatus,
                  newStatus: params.newStatus,
                  changedBy: validActorId,
                  resolvedBy: {
                    userId: validActorId,
                    fullName: params.resolvedByName || "Safety Officer",
                    role: params.resolvedByRole || "SAFETY_OFFICER",
                  },
                  resolutionAction: params.resolutionAction || "WARNING_ISSUED",
                  ...(params.reason
                    ? { notes: params.reason.slice(0, 1000) }
                    : {}),
                  reason: params.reason || null,
                  resolvedAt: resolvedAtIso,
                  timestamp: new Date().toISOString(),
                }
              : {
                  incidentId: params.incidentId,
                  siteId: incident.siteId,
                  oldStatus: params.oldStatus,
                  newStatus: params.newStatus,
                  changedBy: validActorId,
                  reason: params.reason || null,
                  resolvedAt: params.resolvedAt
                    ? params.resolvedAt.toISOString()
                    : null,
                  timestamp: new Date().toISOString(),
                };

          await tx.outboxEvent.create({
            data: {
              eventType,
              aggregateId: params.incidentId,
              payload: attachTraceIdToPayload(payload),
              status: "PENDING",
            },
          });
        }

        const reloaded = await tx.incident.findUnique({
          where: { id: params.incidentId },
          include: {
            evidences: {
              include: { metadata: true },
            },
            statusHistory: {
              orderBy: { changedAt: "desc" },
            },
            assignments: true,
            comments: true,
          },
        });

        return serializeIncident(reloaded);
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  async batchTransitionStatus(params: {
    incidentIds: string[];
    action: "CONFIRM" | "REJECT";
    changedBy: string;
    reason?: string | null;
    siteFilter?: string[];
  }): Promise<{
    total: number;
    updatedCount: number;
    action: "CONFIRM" | "REJECT";
    newStatus: string;
    updatedIds: string[];
  }> {
    const validActorId = normalizeActorUuid(params.changedBy, false);
    const newStatus =
      params.action === "CONFIRM"
        ? INCIDENT_STATUS.CONFIRMED
        : INCIDENT_STATUS.DISMISSED;

    const defaultReason =
      params.action === "CONFIRM"
        ? "Xác nhận vi phạm quy chuẩn an toàn PPE (hàng loạt)"
        : "Bác bỏ cảnh báo vi phạm quy chuẩn an toàn PPE (hàng loạt)";
    const finalReason = params.reason || defaultReason;

    return this.db.$transaction(
      async (tx: any) => {
        const where: any = {
          id: { in: params.incidentIds },
          status: INCIDENT_STATUS.PENDING_REVIEW,
        };

        if (params.siteFilter && params.siteFilter.length > 0) {
          where.siteId = { in: params.siteFilter };
        }

        const pendingIncidents = await tx.incident.findMany({
          where,
          select: { id: true, siteId: true, status: true },
        });

        if (pendingIncidents.length === 0) {
          return {
            total: params.incidentIds.length,
            updatedCount: 0,
            action: params.action,
            newStatus,
            updatedIds: [],
          };
        }

        const validIds = pendingIncidents.map((i: any) => i.id);
        const now = new Date();

        const updateResult = await tx.incident.updateMany({
          where: {
            id: { in: validIds },
            status: INCIDENT_STATUS.PENDING_REVIEW,
          },
          data: { status: newStatus },
        });
        if (
          updateResult &&
          typeof updateResult.count === "number" &&
          updateResult.count !== validIds.length
        ) {
          throw new AppError(
            "Một số sự cố đã thay đổi trạng thái đồng thời, vui lòng tải lại và thử lại",
            409,
            ERROR_CODE.INVALID_STATUS_TRANSITION,
          );
        }

        if (typeof tx.incidentAssignment?.updateMany === "function") {
          await tx.incidentAssignment.updateMany({
            where: {
              incidentId: { in: validIds },
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
            data: {
              status: ASSIGNMENT_STATUS.COMPLETED,
              unassignedAt: now,
            },
          });
        }

        const historyEntries = pendingIncidents.map((inc: any) => ({
          incidentId: inc.id,
          oldStatus: inc.status,
          newStatus,
          changedBy: validActorId,
          reason: finalReason,
        }));

        if (typeof tx.incidentStatusHistory?.createMany === "function") {
          await tx.incidentStatusHistory.createMany({
            data: historyEntries,
          });
        } else if (typeof tx.incidentStatusHistory?.create === "function") {
          await Promise.all(
            historyEntries.map((entry: any) =>
              tx.incidentStatusHistory.create({ data: entry }),
            ),
          );
        }

        if (
          typeof tx.outboxEvent?.createMany === "function" ||
          typeof tx.outboxEvent?.create === "function"
        ) {
          const outboxEntries = pendingIncidents.map((inc: any) => ({
            eventType: INCIDENT_OUTBOX_EVENT.STATUS_CHANGED,
            aggregateId: inc.id,
            payload: attachTraceIdToPayload({
              incidentId: inc.id,
              siteId: inc.siteId,
              oldStatus: inc.status,
              newStatus,
              changedBy: validActorId,
              reason: finalReason,
              timestamp: new Date().toISOString(),
            }),
            status: "PENDING",
          }));

          if (typeof tx.outboxEvent?.createMany === "function") {
            await tx.outboxEvent.createMany({
              data: outboxEntries,
            });
          } else {
            await Promise.all(
              outboxEntries.map((e: any) => tx.outboxEvent.create({ data: e })),
            );
          }
        }

        return {
          total: params.incidentIds.length,
          updatedCount: validIds.length,
          action: params.action,
          newStatus,
          updatedIds: validIds,
        };
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  async deleteIncident(id: string) {
    return this.db.incident.delete({
      where: { id },
    });
  }

  private async createStatusHistoryEntries(
    tx: any,
    entries: Array<{
      incidentId: string;
      oldStatus: string;
      newStatus: string;
      changedBy: string;
      reason?: string | null;
    }>,
  ): Promise<void> {
    if (entries.length === 0) return;
    if (typeof tx.incidentStatusHistory?.createMany === "function") {
      await tx.incidentStatusHistory.createMany({ data: entries });
    } else if (typeof tx.incidentStatusHistory?.create === "function") {
      await Promise.all(
        entries.map((entry) => tx.incidentStatusHistory.create({ data: entry })),
      );
    }
  }

  private async createOutboxEventEntries(
    tx: any,
    entries: Array<{
      eventType: string;
      aggregateId: string;
      payload: Record<string, unknown>;
      status: string;
    }>,
  ): Promise<void> {
    if (entries.length === 0) return;
    const tracedEntries = entries.map((entry) => ({
      ...entry,
      payload: attachTraceIdToPayload(entry.payload),
    }));
    if (typeof tx.outboxEvent?.createMany === "function") {
      await tx.outboxEvent.createMany({ data: tracedEntries });
    } else if (typeof tx.outboxEvent?.create === "function") {
      await Promise.all(
        tracedEntries.map((entry) => tx.outboxEvent.create({ data: entry })),
      );
    }
  }

  async findCandidateIncidentsForBatch(params: {
    incidentIds: string[];
    statuses: string[];
    siteFilter?: string[];
    requiredActiveAssigneeId?: string;
  }): Promise<
    Array<{
      id: string;
      siteId: string;
      cameraId: string;
      violationType: string;
      severity: string;
      status: string;
      detectedAt: Date;
    }>
  > {
    if (!params.incidentIds || params.incidentIds.length === 0) {
      return [];
    }

    const where: any = {
      id: { in: params.incidentIds },
      status: { in: params.statuses },
    };

    if (params.siteFilter && params.siteFilter.length > 0) {
      where.siteId = { in: params.siteFilter };
    }

    if (params.requiredActiveAssigneeId) {
      where.assignments = {
        some: {
          assignedTo: params.requiredActiveAssigneeId,
          status: ASSIGNMENT_STATUS.ACTIVE,
        },
      };
    }

    return this.db.incident.findMany({
      where,
      select: COMPACT_INCIDENT_SELECT,
    });
  }

  async batchAssignIncidents(params: {
    incidents: Array<{ id: string; siteId: string }>;
    assignedTo: string;
    assignedBy?: string;
    note?: string;
    batchId?: string;
  }): Promise<string[]> {
    if (!params.incidents || params.incidents.length === 0) {
      return [];
    }

    const validAssigneeId = normalizeActorUuid(params.assignedTo, false);
    const validAssignedBy =
      params.assignedBy && UUID_REGEX.test(params.assignedBy)
        ? params.assignedBy
        : undefined;
    const effectiveBatchId =
      params.batchId && UUID_REGEX.test(params.batchId)
        ? params.batchId
        : uuidv7();
    const normalizedNote =
      typeof params.note === "string" && params.note.trim()
        ? params.note.trim()
        : null;
    const assignedIds = params.incidents.map((inc) => inc.id);
    const now = new Date();

    return this.db.$transaction(
      async (tx: any) => {
        if (typeof tx.incident?.findMany === "function") {
          const freshRows = await tx.incident.findMany({
            where: { id: { in: assignedIds }, status: INCIDENT_STATUS.CONFIRMED },
            select: { id: true },
          });
          const confirmedSet = new Set(freshRows.map((r: any) => r.id));
          if (confirmedSet.size !== assignedIds.length) {
            throw new AppError(
              "Một số sự cố không còn ở trạng thái CONFIRMED để phân công, vui lòng tải lại",
              409,
              ERROR_CODE.INVALID_STATUS_TRANSITION,
            );
          }
        }
        await tx.incidentAssignment.updateMany({
          where: {
            incidentId: { in: assignedIds },
            status: ASSIGNMENT_STATUS.ACTIVE,
          },
          data: {
            status: ASSIGNMENT_STATUS.COMPLETED,
            unassignedAt: now,
          },
        });

        const assignmentEntries = assignedIds.map((incidentId) => ({
          incidentId,
          assignedTo: validAssigneeId,
          assignedBy: validAssignedBy ?? null,
          note: normalizedNote,
          batchId: effectiveBatchId,
          status: ASSIGNMENT_STATUS.ACTIVE,
        }));

        if (typeof tx.incidentAssignment?.createMany === "function") {
          await tx.incidentAssignment.createMany({ data: assignmentEntries });
        } else if (typeof tx.incidentAssignment?.create === "function") {
          await Promise.all(
            assignmentEntries.map((entry) =>
              tx.incidentAssignment.create({ data: entry }),
            ),
          );
        }

        const outboxEntries = params.incidents.map((inc) => ({
          eventType: INCIDENT_OUTBOX_EVENT.ASSIGNED,
          aggregateId: inc.id,
          payload: {
            incidentId: inc.id,
            siteId: inc.siteId,
            batchId: effectiveBatchId,
            assignedTo: validAssigneeId,
            ...(validAssignedBy ? { assignedBy: validAssignedBy } : {}),
            ...(normalizedNote ? { note: normalizedNote } : {}),
            assignedAt: now.toISOString(),
            timestamp: now.toISOString(),
          },
          status: "PENDING",
        }));

        await this.createOutboxEventEntries(tx, outboxEntries);
        return assignedIds;
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  async batchResolveIncidents(params: {
    incidentIds: string[];
    changedBy: string;
    resolutionNote: string;
    resolutionAction?: string;
    resolvedByName?: string;
    resolvedByRole?: string;
    siteFilter?: string[];
    requiredActiveAssigneeId?: string;
    sharedEvidence?: SharedResolutionEvidenceDto;
  }): Promise<BatchResolveResultDto> {
    const validActorId = normalizeActorUuid(params.changedBy, false);
    const now = new Date();

    return this.db.$transaction(
      async (tx: any) => {
        const where: any = {
          id: { in: params.incidentIds },
          status: INCIDENT_STATUS.CONFIRMED,
        };

        if (params.siteFilter && params.siteFilter.length > 0) {
          where.siteId = { in: params.siteFilter };
        }

        if (params.requiredActiveAssigneeId) {
          where.assignments = {
            some: {
              assignedTo: params.requiredActiveAssigneeId,
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
          };
        }

        const confirmedIncidents = await tx.incident.findMany({
          where,
          select: {
            id: true,
            siteId: true,
            cameraId: true,
            violationId: true,
            status: true,
          },
        });

        if (confirmedIncidents.length === 0) {
          return {
            total: params.incidentIds.length,
            resolvedCount: 0,
            newStatus: INCIDENT_STATUS.RESOLVED,
            resolvedIds: [],
            skippedIds: [...params.incidentIds],
          };
        }

        if (params.sharedEvidence?.storageKey) {
          const keyParts = params.sharedEvidence.storageKey.split("/");
          if (
            !params.sharedEvidence.storageKey.startsWith("evidences/") ||
            keyParts.length < 3 ||
            !isUuid(keyParts[1]) ||
            !keyParts[2]
          ) {
            throw new AppError(
              "storageKey của bằng chứng dùng chung không hợp lệ (bắt buộc theo cấu trúc 'evidences/<siteId>/...')",
              400,
              ERROR_CODE.VALIDATION_ERROR,
            );
          }
          const mismatchedSite = confirmedIncidents.some(
            (inc: any) => !inc.siteId || keyParts[1] !== inc.siteId,
          );
          if (mismatchedSite) {
            throw new AppError(
              "storageKey của bằng chứng dùng chung không thuộc phạm vi công trường của các sự cố được chọn",
              400,
              ERROR_CODE.VALIDATION_ERROR,
            );
          }
        }

        const validIds = confirmedIncidents.map((inc: any) => inc.id as string);
        const resolvedSet = new Set(validIds);

        const updateResult = await tx.incident.updateMany({
          where: {
            id: { in: validIds },
            status: INCIDENT_STATUS.CONFIRMED,
          },
          data: { status: INCIDENT_STATUS.RESOLVED, resolvedAt: now },
        });
        if (
          updateResult &&
          typeof updateResult.count === "number" &&
          updateResult.count !== validIds.length
        ) {
          throw new AppError(
            "Một số sự cố đã thay đổi trạng thái đồng thời, vui lòng tải lại và thử lại",
            409,
            ERROR_CODE.INVALID_STATUS_TRANSITION,
          );
        }

        if (typeof tx.incidentAssignment?.updateMany === "function") {
          await tx.incidentAssignment.updateMany({
            where: {
              incidentId: { in: validIds },
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
            data: {
              status: ASSIGNMENT_STATUS.COMPLETED,
              unassignedAt: now,
            },
          });
        }

        if (params.sharedEvidence) {
          const shared = params.sharedEvidence;
          const capturedAt = shared.capturedAt ? new Date(shared.capturedAt) : now;
          await Promise.all(
            confirmedIncidents.map((inc: any) =>
              tx.evidence.create({
                data: {
                  incidentId: inc.id,
                  cameraId: shared.cameraId || inc.cameraId,
                  evidenceType:
                    shared.evidenceType || EVIDENCE_TYPE.REFERENCE_SNAPSHOT,
                  storageKey: shared.storageKey,
                  fileName: shared.fileName,
                  mimeType: shared.mimeType,
                  fileSize: BigInt(shared.fileSize || 0),
                  capturedAt,
                  ...(shared.metadata
                    ? {
                        metadata: {
                          create: {
                            width: shared.metadata.width ?? null,
                            height: shared.metadata.height ?? null,
                            durationSeconds:
                              shared.metadata.durationSeconds ?? null,
                            frameRate: shared.metadata.frameRate ?? null,
                            checksum: shared.metadata.checksum ?? null,
                            aiDetections:
                              (shared.metadata.aiDetections as any) ?? undefined,
                          },
                        },
                      }
                    : {}),
                },
              }),
            ),
          );
        }

        await this.createStatusHistoryEntries(
          tx,
          confirmedIncidents.map((inc: any) => ({
            incidentId: inc.id,
            oldStatus: inc.status,
            newStatus: INCIDENT_STATUS.RESOLVED,
            changedBy: validActorId,
            reason: params.resolutionNote,
          })),
        );

        await this.createOutboxEventEntries(
          tx,
          confirmedIncidents.map((inc: any) => ({
            eventType: INCIDENT_OUTBOX_EVENT.RESOLVED,
            aggregateId: inc.id,
            payload: {
              incidentId: inc.id,
              violationId: inc.violationId ?? inc.id,
              siteId: inc.siteId,
              oldStatus: inc.status,
              newStatus: INCIDENT_STATUS.RESOLVED,
              changedBy: validActorId,
              resolvedBy: {
                userId: validActorId,
                fullName: params.resolvedByName || "Safety Officer",
                role: params.resolvedByRole || "SAFETY_OFFICER",
              },
              resolutionAction: params.resolutionAction || "WARNING_ISSUED",
              notes: params.resolutionNote.slice(0, 1000),
              reason: params.resolutionNote,
              resolvedAt: now.toISOString(),
              ...(params.sharedEvidence
                ? { sharedEvidenceStorageKey: params.sharedEvidence.storageKey }
                : {}),
              timestamp: now.toISOString(),
            },
            status: "PENDING",
          })),
        );

        return {
          total: params.incidentIds.length,
          resolvedCount: validIds.length,
          newStatus: INCIDENT_STATUS.RESOLVED,
          resolvedIds: validIds,
          skippedIds: params.incidentIds.filter((id) => !resolvedSet.has(id)),
          ...(params.sharedEvidence
            ? { sharedEvidenceStorageKey: params.sharedEvidence.storageKey }
            : {}),
        };
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  async batchCloseIncidents(params: {
    incidentIds: string[];
    changedBy: string;
    closeNote?: string;
    siteFilter?: string[];
    requiredActiveAssigneeId?: string;
  }): Promise<BatchCloseResultDto> {
    const validActorId = normalizeActorUuid(params.changedBy, false);
    const finalReason = params.closeNote || "Đóng hồ sơ sự cố an toàn (hàng loạt)";
    const now = new Date();

    return this.db.$transaction(
      async (tx: any) => {
        const where: any = {
          id: { in: params.incidentIds },
          status: {
            in: [INCIDENT_STATUS.RESOLVED, INCIDENT_STATUS.DISMISSED],
          },
        };

        if (params.siteFilter && params.siteFilter.length > 0) {
          where.siteId = { in: params.siteFilter };
        }

        if (params.requiredActiveAssigneeId) {
          where.assignments = {
            some: {
              assignedTo: params.requiredActiveAssigneeId,
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
          };
        }

        const closableIncidents = await tx.incident.findMany({
          where,
          select: { id: true, siteId: true, status: true },
        });

        if (closableIncidents.length === 0) {
          return {
            total: params.incidentIds.length,
            closedCount: 0,
            newStatus: INCIDENT_STATUS.CLOSED,
            closedIds: [],
            skippedIds: [...params.incidentIds],
          };
        }

        const validIds = closableIncidents.map((inc: any) => inc.id as string);
        const closedSet = new Set(validIds);

        const updateResult = await tx.incident.updateMany({
          where: {
            id: { in: validIds },
            status: {
              in: [INCIDENT_STATUS.RESOLVED, INCIDENT_STATUS.DISMISSED],
            },
          },
          data: { status: INCIDENT_STATUS.CLOSED },
        });
        if (
          updateResult &&
          typeof updateResult.count === "number" &&
          updateResult.count !== validIds.length
        ) {
          throw new AppError(
            "Một số sự cố đã thay đổi trạng thái đồng thời, vui lòng tải lại và thử lại",
            409,
            ERROR_CODE.INVALID_STATUS_TRANSITION,
          );
        }

        if (typeof tx.incidentAssignment?.updateMany === "function") {
          await tx.incidentAssignment.updateMany({
            where: {
              incidentId: { in: validIds },
              status: ASSIGNMENT_STATUS.ACTIVE,
            },
            data: {
              status: ASSIGNMENT_STATUS.COMPLETED,
              unassignedAt: now,
            },
          });
        }

        await this.createStatusHistoryEntries(
          tx,
          closableIncidents.map((inc: any) => ({
            incidentId: inc.id,
            oldStatus: inc.status,
            newStatus: INCIDENT_STATUS.CLOSED,
            changedBy: validActorId,
            reason: finalReason,
          })),
        );

        await this.createOutboxEventEntries(
          tx,
          closableIncidents.map((inc: any) => ({
            eventType: INCIDENT_OUTBOX_EVENT.STATUS_CHANGED,
            aggregateId: inc.id,
            payload: {
              incidentId: inc.id,
              siteId: inc.siteId,
              oldStatus: inc.status,
              newStatus: INCIDENT_STATUS.CLOSED,
              changedBy: validActorId,
              reason: finalReason,
              timestamp: now.toISOString(),
            },
            status: "PENDING",
          })),
        );

        return {
          total: params.incidentIds.length,
          closedCount: validIds.length,
          newStatus: INCIDENT_STATUS.CLOSED,
          closedIds: validIds,
          skippedIds: params.incidentIds.filter((id) => !closedSet.has(id)),
        };
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  // ── Assignment Operations ──────────────────────────────────────────────────
  async assignIncident(
    incidentId: string,
    assignedTo: string,
    options?: {
      siteId?: string;
      assignedBy?: string;
      note?: string;
    },
  ) {
    const validAssigneeId = normalizeActorUuid(assignedTo, false);
    const validAssignedBy =
      options?.assignedBy && UUID_REGEX.test(options.assignedBy)
        ? options.assignedBy
        : undefined;
    const normalizedNote =
      typeof options?.note === "string" && options.note.trim()
        ? options.note.trim()
        : null;
    const now = new Date();

    return this.db.$transaction(
      async (tx: any) => {
        if (typeof tx.incident?.findUnique === "function") {
          const currentIncident = await tx.incident.findUnique({
            where: { id: incidentId },
            select: { status: true },
          });
          if (currentIncident && currentIncident.status !== INCIDENT_STATUS.CONFIRMED) {
            throw new AppError(
              "Trạng thái sự cố đã thay đổi, chỉ có thể phân công khi sự cố ở trạng thái CONFIRMED",
              409,
              ERROR_CODE.INVALID_STATUS_TRANSITION,
            );
          }
        }
        // Đóng các phân công đang active trước đó nếu có
        await tx.incidentAssignment.updateMany({
          where: {
            incidentId,
            status: ASSIGNMENT_STATUS.ACTIVE,
          },
          data: {
            status: ASSIGNMENT_STATUS.COMPLETED,
            unassignedAt: now,
          },
        });

        const assignment = await tx.incidentAssignment.create({
          data: {
            incidentId,
            assignedTo: validAssigneeId,
            assignedBy: validAssignedBy ?? null,
            note: normalizedNote,
            batchId: null,
            status: ASSIGNMENT_STATUS.ACTIVE,
          },
        });

        await this.createOutboxEventEntries(tx, [
          {
            eventType: INCIDENT_OUTBOX_EVENT.ASSIGNED,
            aggregateId: incidentId,
            payload: {
              incidentId,
              assignmentId: assignment.id,
              ...(options?.siteId ? { siteId: options.siteId } : {}),
              assignedTo: validAssigneeId,
              ...(validAssignedBy ? { assignedBy: validAssignedBy } : {}),
              ...(normalizedNote ? { note: normalizedNote } : {}),
              assignedAt:
                assignment.assignedAt instanceof Date
                  ? assignment.assignedAt.toISOString()
                  : now.toISOString(),
              timestamp: now.toISOString(),
            },
            status: "PENDING",
          },
        ]);

        return serializeAssignment(assignment);
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  async findAssignmentsByIncidentId(incidentId: string) {
    const assignments = await this.db.incidentAssignment.findMany({
      where: { incidentId },
      orderBy: { assignedAt: "desc" },
    });
    return assignments.map((a: any) => serializeAssignment(a));
  }

  async isUserAssignedToIncident(incidentId: string, userId: string): Promise<boolean> {
    if (!userId || !UUID_REGEX.test(userId)) {
      return false;
    }
    const assignment = await this.db.incidentAssignment.findFirst({
      where: {
        incidentId,
        assignedTo: userId,
        status: ASSIGNMENT_STATUS.ACTIVE,
      },
      select: { id: true },
    });
    return !!assignment;
  }

  // ── Comment Operations ─────────────────────────────────────────────────────
  async addComment(
    incidentId: string,
    userId: string,
    comment: string,
    siteId?: string,
  ) {
    const validUserId = normalizeActorUuid(userId, false);
    const persistComment = async (tx: any) => {
      const createdComment = await tx.incidentComment.create({
        data: {
          incidentId,
          userId: validUserId,
          comment,
        },
      });

      // SEC-11: Ghi nhận sự kiện bình luận mới vào Transactional Outbox trong cùng transaction
      if (typeof tx.outboxEvent?.create === "function") {
        await tx.outboxEvent.create({
          data: {
            eventType: INCIDENT_OUTBOX_EVENT.COMMENTED,
            aggregateId: incidentId,
            payload: attachTraceIdToPayload({
              incidentId,
              commentId: createdComment.id,
              ...(siteId ? { siteId } : {}),
              userId: validUserId,
              comment,
              createdAt:
                createdComment.createdAt instanceof Date
                  ? createdComment.createdAt.toISOString()
                  : createdComment.createdAt || new Date().toISOString(),
              timestamp: new Date().toISOString(),
            }),
            status: "PENDING",
          },
        });
      }

      return createdComment;
    };

    if (typeof (this.db as any).$transaction === "function") {
      return (this.db as any).$transaction(
        async (tx: any) => persistComment(tx),
        DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
      );
    }

    return persistComment(this.db);
  }

  async findCommentsByIncidentId(incidentId: string) {
    return this.db.incidentComment.findMany({
      where: { incidentId },
      orderBy: { createdAt: "asc" },
    });
  }

  // ── Evidence Operations ────────────────────────────────────────────────────
  async createEvidence(data: CreateEvidenceDto) {
    if (!data.incidentId) {
      throw new AppError(
        "incidentId là bắt buộc khi tạo Evidence",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    return this.db.$transaction(
      async (tx: any) => {
        const evidence = await tx.evidence.create({
          data: {
            incidentId: data.incidentId,
            cameraId: data.cameraId,
            evidenceType: data.evidenceType,
            storageKey: data.storageKey,
            fileName: data.fileName,
            mimeType: data.mimeType,
            fileSize: data.fileSize ? BigInt(data.fileSize) : BigInt(0),
            capturedAt: new Date(data.capturedAt),
          },
        });

        let metadata = null;
        if (data.metadata) {
          metadata = await tx.evidenceMetadata.create({
            data: {
              evidenceId: evidence.id,
              width: data.metadata.width ?? null,
              height: data.metadata.height ?? null,
              durationSeconds: data.metadata.durationSeconds ?? null,
              frameRate: data.metadata.frameRate ?? null,
              checksum: data.metadata.checksum ?? null,
              aiDetections: data.metadata.aiDetections ?? undefined,
            },
          });
        }

        return serializeEvidence({
          ...evidence,
          metadata,
        });
      },
      DEFAULT_INCIDENT_TRANSACTION_OPTIONS,
    );
  }

  async findEvidenceById(id: string) {
    const evidence = await this.db.evidence.findUnique({
      where: { id },
      include: {
        metadata: true,
        incident: {
          select: COMPACT_INCIDENT_SELECT,
        },
      },
    });

    return evidence ? serializeEvidence(evidence) : null;
  }

  private buildEvidenceWhere(
    query: EvidenceSummaryQueryDto,
    siteFilter?: string[],
  ): IncidentPrisma.EvidenceWhereInput {
    const baseWhere: IncidentPrisma.EvidenceWhereInput = {};
    const andConditions: IncidentPrisma.EvidenceWhereInput[] = [];

    if (query.incidentId) {
      baseWhere.incidentId = query.incidentId;
    }

    if (
      query.cameraId &&
      Array.isArray(query.cameraIds) &&
      query.cameraIds.length > 0
    ) {
      baseWhere.cameraId = query.cameraIds.includes(query.cameraId)
        ? query.cameraId
        : { in: [] };
    } else if (query.cameraId) {
      baseWhere.cameraId = query.cameraId;
    } else if (Array.isArray(query.cameraIds) && query.cameraIds.length > 0) {
      baseWhere.cameraId = { in: query.cameraIds };
    }

    if (query.evidenceType) {
      baseWhere.evidenceType = query.evidenceType;
    } else {
      // Ẩn ảnh RAW_FRAME khỏi kho bằng chứng mặc định để giữ nguyên UX cặp ảnh SNAPSHOT/REFERENCE_SNAPSHOT
      baseWhere.evidenceType = { not: EVIDENCE_TYPE.RAW_FRAME };
    }

    const fromDate = query.startDate || query.fromDate;
    const toDate = query.endDate || query.toDate;
    if (fromDate || toDate) {
      baseWhere.capturedAt = {};
      if (fromDate) {
        baseWhere.capturedAt.gte = parseIncidentDateBound(fromDate, "start");
      }
      if (toDate) {
        baseWhere.capturedAt.lte = parseIncidentDateBound(toDate, "end");
      }
    }

    const incidentFilter: IncidentPrisma.IncidentWhereInput = {};
    if (query.siteId) {
      incidentFilter.siteId =
        !siteFilter || siteFilter.includes(query.siteId)
          ? query.siteId
          : { in: [] };
    } else if (siteFilter) {
      incidentFilter.siteId = { in: siteFilter };
    }

    if (query.violationType) {
      incidentFilter.violationType = query.violationType;
    }
    if (query.incidentStatus) {
      incidentFilter.status = query.incidentStatus;
    }

    if (Object.keys(incidentFilter).length > 0) {
      baseWhere.incident = { is: incidentFilter };
    }

    if (query.lifecycle) {
      if (
        query.lifecycle === EVIDENCE_LIFECYCLE_FILTER.ACTIVE ||
        query.lifecycle === EVIDENCE_LIFECYCLE_FILTER.OPEN
      ) {
        andConditions.push({
          incident: { is: { status: { not: INCIDENT_STATUS.CLOSED } } },
        });
      } else if (
        query.lifecycle === EVIDENCE_LIFECYCLE_FILTER.ARCHIVED ||
        query.lifecycle === INCIDENT_STATUS.CLOSED
      ) {
        andConditions.push({
          incident: { is: { status: INCIDENT_STATUS.CLOSED } },
        });
      } else {
        andConditions.push({
          incident: { is: { status: query.lifecycle } },
        });
      }
    }

    if (query.hasChecksum === true) {
      andConditions.push({
        metadata: {
          is: {
            checksum: { not: null },
            NOT: { checksum: "" },
          },
        },
      });
    } else if (query.hasChecksum === false) {
      andConditions.push({
        OR: [
          { metadata: { is: null } },
          { metadata: { is: { checksum: null } } },
          { metadata: { is: { checksum: "" } } },
        ],
      });
    }

    const rawSearch = query.search?.trim();
    if (rawSearch) {
      const searchOr: IncidentPrisma.EvidenceWhereInput[] = [
        { fileName: { contains: rawSearch, mode: "insensitive" } },
        { storageKey: { contains: rawSearch, mode: "insensitive" } },
        { mimeType: { contains: rawSearch, mode: "insensitive" } },
        {
          metadata: {
            is: { checksum: { contains: rawSearch, mode: "insensitive" } },
          },
        },
        {
          incident: {
            is: { description: { contains: rawSearch, mode: "insensitive" } },
          },
        },
        {
          incident: {
            is: { violationType: { contains: rawSearch, mode: "insensitive" } },
          },
        },
      ];

      if (isUuid(rawSearch)) {
        searchOr.push(
          { id: rawSearch },
          { incidentId: rawSearch },
          { cameraId: rawSearch },
          { incident: { is: { siteId: rawSearch } } },
        );
      }

      andConditions.push({ OR: searchOr });
    }

    if (andConditions.length === 0) {
      return baseWhere;
    }

    return {
      ...baseWhere,
      AND: andConditions,
    };
  }

  async findAllEvidences(
    query: EvidenceQueryDto,
    siteFilter?: string[],
  ): Promise<PaginatedResultDto<any>> {
    const page = query.page || 1;
    const limit = query.limit || 20;
    const pagination = calculatePaginationSkip(page, limit);

    const where = this.buildEvidenceWhere(query, siteFilter);

    const sortOrder: IncidentPrisma.SortOrder = query.sortOrder || "desc";
    const orderBy: IncidentPrisma.EvidenceOrderByWithRelationInput = query.sortBy
      ? { [query.sortBy]: sortOrder }
      : { capturedAt: "desc" };

    const [total, items] = await Promise.all([
      this.db.evidence.count({ where }),
      this.db.evidence.findMany({
        where,
        skip: pagination.skip,
        take: pagination.take,
        orderBy,
        include: {
          metadata: true,
          incident: {
            select: COMPACT_INCIDENT_SELECT,
          },
        },
      }),
    ]);

    return {
      data: items.map((item: any) => serializeEvidence(item)),
      meta: formatPaginationMeta(pagination.page, pagination.limit, total),
    };
  }

  async getEvidencesSummary(
    query: EvidenceSummaryQueryDto,
    siteFilter?: string[],
  ): Promise<EvidenceSummaryDto> {
    const where = this.buildEvidenceWhere(query, siteFilter);

    const [agg, grouped, withChecksumCount] = await Promise.all([
      this.db.evidence.aggregate({
        where,
        _count: { _all: true },
        _sum: { fileSize: true },
      }),
      this.db.evidence.groupBy({
        by: ["evidenceType"],
        where,
        _count: { _all: true },
      }),
      this.db.evidence.count({
        where: {
          ...where,
          metadata: {
            is: {
              checksum: { not: null },
              NOT: { checksum: "" },
            },
          },
        },
      }),
    ]);

    const byType: Record<EvidenceType, number> = {
      [EVIDENCE_TYPE.SNAPSHOT]: 0,
      [EVIDENCE_TYPE.REFERENCE_SNAPSHOT]: 0,
      [EVIDENCE_TYPE.VIDEO_CLIP]: 0,
      [EVIDENCE_TYPE.RAW_FRAME]: 0,
    };

    for (const row of grouped) {
      const evType = row.evidenceType as EvidenceType;
      if (evType in byType) {
        byType[evType] = row._count._all;
      }
    }

    const rawBytes = agg?._sum?.fileSize ?? 0;
    const totalBytes =
      typeof rawBytes === "bigint" ? Number(rawBytes) : Number(rawBytes || 0);

    return {
      total: agg?._count?._all ?? 0,
      byType,
      totalBytes,
      withChecksumCount,
    };
  }

  async findEvidencesByIds(ids: string[]) {
    if (!ids || ids.length === 0) return [];
    const items = await this.db.evidence.findMany({
      where: { id: { in: ids } },
      include: {
        metadata: true,
        incident: {
          select: COMPACT_INCIDENT_SELECT,
        },
      },
    });
    return items.map((item: any) => serializeEvidence(item));
  }

  async deleteEvidencesByIds(ids: string[]): Promise<number> {
    if (!ids || ids.length === 0) return 0;
    const result = await this.db.evidence.deleteMany({
      where: { id: { in: ids } },
    });
    return result.count;
  }

  async countEvidencesByStorageKey(
    storageKey: string,
    excludeIds: string[] = [],
  ): Promise<number> {
    if (!storageKey) return 0;
    return this.db.evidence.count({
      where: {
        storageKey,
        ...(excludeIds.length > 0 ? { id: { notIn: excludeIds } } : {}),
      },
    });
  }

  async deleteEvidence(id: string) {
    const deleted = await this.db.evidence.delete({
      where: { id },
    });
    return serializeEvidence(deleted);
  }

  async logEvidenceAccess(data: CreateEvidenceAccessLogDto) {
    return this.db.evidenceAccessLog.create({
      data: {
        evidenceId: data.evidenceId,
        userId: data.userId,
        action: data.action,
        ...(data.incidentId !== undefined ? { incidentId: data.incidentId } : {}),
        ...(data.siteId !== undefined ? { siteId: data.siteId } : {}),
        ...(data.fileName !== undefined ? { fileName: data.fileName } : {}),
        ...(data.storageKey !== undefined ? { storageKey: data.storageKey } : {}),
      },
    });
  }

  async findEvidenceAccessLogSiteContext(evidenceId: string): Promise<{
    siteId: string | null;
    incidentId: string | null;
  } | null> {
    if (typeof this.db.evidenceAccessLog?.findFirst !== "function") {
      return null;
    }

    const latest = await this.db.evidenceAccessLog.findFirst({
      where: { evidenceId },
      orderBy: { accessedAt: "desc" },
      select: { siteId: true, incidentId: true },
    });

    if (!latest) {
      return null;
    }

    let resolvedSiteId = latest.siteId ?? null;
    if (
      !resolvedSiteId &&
      latest.incidentId &&
      typeof this.db.incident?.findUnique === "function"
    ) {
      const incident = await this.db.incident.findUnique({
        where: { id: latest.incidentId },
        select: { siteId: true },
      });
      resolvedSiteId = incident?.siteId ?? null;
    }

    return {
      siteId: resolvedSiteId,
      incidentId: latest.incidentId ?? null,
    };
  }

  async findEvidenceAccessLogs(
    evidenceId: string,
    query: EvidenceAccessLogsQueryDto = {},
  ): Promise<PaginatedResultDto<EvidenceAccessLogItemDto>> {
    const page = query.page || 1;
    const limit = query.limit || 20;
    const pagination = calculatePaginationSkip(page, limit);

    const where: IncidentPrisma.EvidenceAccessLogWhereInput = {
      evidenceId,
      ...(query.action ? { action: query.action } : {}),
    };

    const [total, items] = await Promise.all([
      this.db.evidenceAccessLog.count({ where }),
      this.db.evidenceAccessLog.findMany({
        where,
        skip: pagination.skip,
        take: pagination.take,
        orderBy: { accessedAt: "desc" },
      }),
    ]);

    return {
      data: items as unknown as EvidenceAccessLogItemDto[],
      meta: formatPaginationMeta(pagination.page, pagination.limit, total),
    };
  }

  async checkDatabaseHealth(): Promise<boolean> {
    try {
      await (this.db as any).$queryRaw`SELECT 1`;
      return true;
    } catch {
      return false;
    }
  }
}

export const incidentRepository = new IncidentRepository();
