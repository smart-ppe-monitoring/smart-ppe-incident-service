import { uuidv7 } from "uuidv7";
import {
  IncidentRepository,
  incidentRepository,
  isDeduplicatedIncident,
  SYSTEM_ACTOR_UUID,
} from "./incident.repository";
import {
  EvidenceStorageService,
  evidenceStorageService,
} from "../../common/services/evidence-storage.service";
import {
  DatasetRetrainingService,
  datasetRetrainingService,
} from "./dataset-retraining.service";
import {
  getTraceContext,
  runWithTraceContext,
} from "../../common/helpers/trace-context.helper";
import {
  NotificationService,
  notificationService,
} from "./notification-client.interface";
import {
  IdentityUserDirectory,
  IncidentSiteUserInfo,
  identityUserDirectory,
} from "./identity-client.interface";
import { imageProcessingService } from "../../common/services/image-processing.service";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  CreateIncidentDto,
  UpdateIncidentDto,
  IncidentQueryDto,
  IncidentUserContext,
  IncidentStatusCountsQueryDto,
  IncidentStatusCountsDto,
  IncidentAnalyticsSummaryDto,
  FeedbackDatasetQueryDto,
  FeedbackDatasetItemDto,
  FeedbackDatasetLabel,
  FeedbackDatasetPaginationMeta,
  ExportYoloDatasetDto,
  ExportYoloDatasetResultDto,
  IncidentItemDto,
  PaginatedResultDto,
  ReviewIncidentDto,
  BatchReviewIncidentDto,
  BatchReviewResultDto,
  ResolveIncidentDto,
  CloseIncidentDto,
  CreateIncidentAssignmentDto,
  BatchAssignIncidentsDto,
  BatchAssignResultDto,
  BatchResolveIncidentsDto,
  BatchResolveResultDto,
  BatchCloseIncidentsDto,
  BatchCloseResultDto,
  CreateIncidentCommentDto,
  CreateEvidenceDto,
  EvidenceQueryDto,
  EvidenceSummaryQueryDto,
  EvidenceSummaryDto,
  EvidenceAccessLogsQueryDto,
  EvidenceAccessLogItemDto,
  BatchDeleteEvidencesDto,
  BatchDeleteEvidencesResultDto,
} from "./incident.dto";
import {
  RequestEvidenceUploadUrlDto,
  DirectUploadEvidenceDto,
  EvidenceUploadUrlResponseDto,
  EvidenceDownloadUrlResponseDto,
  VerifyEvidenceChecksumResponseDto,
} from "./evidence-storage.dto";
import {
  INCIDENT_STATUS,
  ASSIGNMENT_STATUS,
  EVIDENCE_ACCESS_ACTION,
  EvidenceAccessAction,
  EVIDENCE_TYPE,
} from "../../common/constants/incident.constant";
import { SUPPORTED_IMAGE_MIME_TYPES } from "../../common/constants/media.constant";
import { ROLES } from "../../common/constants/role.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import { isUuid } from "../../common/helpers/uuid.helper";
import { ALLOWED_EVIDENCE_MIME_TYPES } from "./evidence-storage.validation";

export class IncidentService {
  private readonly repository: IncidentRepository;
  private readonly storage: EvidenceStorageService;
  private readonly notification: NotificationService;
  private readonly identityDirectory: IdentityUserDirectory;
  private readonly datasetRetraining: DatasetRetrainingService;

  constructor(
    repository?: IncidentRepository,
    storage?: EvidenceStorageService,
    notification?: NotificationService,
    identityDirectory?: IdentityUserDirectory,
    datasetRetraining?: DatasetRetrainingService,
  ) {
    this.repository = repository || incidentRepository;
    this.storage = storage || evidenceStorageService;
    this.notification = notification || notificationService;
    this.identityDirectory = identityDirectory || identityUserDirectory;
    this.datasetRetraining =
      datasetRetraining ||
      (repository || storage
        ? new DatasetRetrainingService(this.repository, this.storage)
        : datasetRetrainingService);
  }

  private isPrivilegedDatasetUser(userContext?: IncidentUserContext): boolean {
    if (!userContext) return false;
    if (userContext.role === ROLES.ADMIN || userContext.role === "ADMIN") {
      return true;
    }
    return Boolean(
      Array.isArray(userContext.permissions) &&
        userContext.permissions.includes(PERMISSIONS.PPE_MODEL_MANAGE),
    );
  }

  private assertRawFrameReadAccess(userContext?: IncidentUserContext): void {
    if (userContext && !this.isPrivilegedDatasetUser(userContext)) {
      throw new AppError(
        "Chỉ ADMIN hoặc tài khoản có quyền PPE_MODEL_MANAGE mới được truy cập ảnh gốc RAW_FRAME",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  private triggerAsyncDatasetStaging(
    incidentIds: string[],
    label: FeedbackDatasetLabel,
    reviewReason?: string | null,
    reviewedBy?: string | null,
  ): void {
    if (!incidentIds.length) return;
    const parentTrace = getTraceContext();
    const run = async () => {
      for (const incidentId of incidentIds) {
        await this.datasetRetraining.stageReviewedIncident(
          incidentId,
          label,
          reviewReason,
          reviewedBy,
        );
      }
    };
    const scheduled = parentTrace
      ? () => runWithTraceContext(parentTrace, run)
      : run;
    void scheduled().catch(() => {
      // Non-blocking: staging errors are logged and counted inside DatasetRetrainingService
    });
  }

  private buildEvidenceAccessSnapshot(evidence: any) {
    return {
      incidentId: evidence?.incidentId ?? evidence?.incident?.id ?? null,
      siteId: evidence?.incident?.siteId ?? null,
      fileName: evidence?.fileName ?? null,
      storageKey: evidence?.storageKey ?? null,
    };
  }

  private assertStorageKeySiteScope(
    storageKey: string,
    siteId: string,
    message: string,
  ): void {
    const parts = storageKey.split("/");
    if (parts.length < 3 || !isUuid(parts[1]) || parts[1] !== siteId) {
      throw new AppError(message, 400, ERROR_CODE.VALIDATION_ERROR);
    }
  }

  // ── Incident CRUD Operations ───────────────────────────────────────────────
  async createIncident(
    data: CreateIncidentDto,
    actorId: string,
    context?: { cameraCode?: string; siteName?: string },
    userContext?: IncidentUserContext,
  ) {
    if (userContext) {
      this.assertIncidentSiteAccess(data.siteId, userContext);
    }

    if (data.initialEvidence?.storageKey && data.siteId) {
      this.assertStorageKeySiteScope(
        data.initialEvidence.storageKey,
        data.siteId,
        "storageKey của bằng chứng ban đầu không thuộc phạm vi công trường của sự cố",
      );
    }

    if (data.initialReferenceEvidence?.storageKey && data.siteId) {
      this.assertStorageKeySiteScope(
        data.initialReferenceEvidence.storageKey,
        data.siteId,
        "storageKey của ảnh đối chứng ban đầu không thuộc phạm vi công trường của sự cố",
      );
    }

    if (data.initialRawEvidence?.storageKey && data.siteId) {
      this.assertStorageKeySiteScope(
        data.initialRawEvidence.storageKey,
        data.siteId,
        "storageKey của ảnh gốc raw_frame không thuộc phạm vi công trường của sự cố",
      );
    }

    const created = await this.repository.createIncident(data, actorId);

    // Chống bắn trùng thông báo realtime/email nếu violationId đã tồn tại (idempotency hit)
    if (isDeduplicatedIncident(created)) {
      return created;
    }

    // Tự động phát thông báo sự cố vi phạm PPE cho cán bộ an toàn (Task BE-08)
    // SEC-29: Sử dụng hằng số tập trung EVIDENCE_TYPE thay vì hardcoded magic strings và enum trạng thái sự cố
    const snapshotEv = created.evidences?.find(
      (e: any) => e.evidenceType === EVIDENCE_TYPE.SNAPSHOT,
    );
    const refEv = created.evidences?.find(
      (e: any) => e.evidenceType === EVIDENCE_TYPE.REFERENCE_SNAPSHOT,
    );

    const snapshotDownloadUrl = snapshotEv?.storageKey
      ? `/api/v1/evidences/${snapshotEv.id}/download-url`
      : undefined;
    const referenceDownloadUrl = refEv?.storageKey
      ? `/api/v1/evidences/${refEv.id}/download-url`
      : undefined;

    this.notification
      .dispatchIncidentNotification({
        incidentId: created.id,
        siteId: created.siteId,
        cameraId: created.cameraId,
        cameraCode: context?.cameraCode,
        siteName: context?.siteName,
        violationType: created.violationType,
        severity: created.severity,
        description: created.description || undefined,
        detectedAt: created.detectedAt,
        snapshotUrl: snapshotDownloadUrl,
        referenceSnapshotUrl: referenceDownloadUrl,
        evidenceUrl: snapshotDownloadUrl,
        referenceEvidenceUrl: referenceDownloadUrl,
      })
      .catch((err) => {
        console.warn(
          "[IncidentService] Không thể tự động phát thông báo sự cố:",
          err?.message || err,
        );
      });

    return created;
  }

  private async getRawIncidentById(id: string) {
    const incident = await this.repository.findIncidentById(id);
    if (!incident) {
      throw new AppError(
        "Không tìm thấy sự cố vi phạm",
        404,
        ERROR_CODE.INCIDENT_NOT_FOUND,
      );
    }
    return incident;
  }

  private async fetchSiteUserMap(
    siteId?: string,
  ): Promise<Map<string, IncidentSiteUserInfo>> {
    if (typeof this.identityDirectory?.getSiteUserMap !== "function") {
      return new Map();
    }
    try {
      return await this.identityDirectory.getSiteUserMap(siteId);
    } catch (err: any) {
      console.warn(
        "[IncidentService] Không thể tải danh bạ người dùng công trường:",
        err?.message || err,
      );
      return new Map();
    }
  }

  private enrichComment<T extends Record<string, any>>(
    comment: T,
    userMap: Map<string, IncidentSiteUserInfo>,
    fallback?: { fullName?: string; email?: string; role?: string },
  ): T & { userName?: string; userRole?: string } {
    if (!comment || typeof comment !== "object") {
      return comment;
    }
    const matched =
      typeof comment.userId === "string" ? userMap.get(comment.userId) : undefined;
    const userName =
      matched?.fullName?.trim() ||
      fallback?.fullName?.trim() ||
      matched?.email?.trim() ||
      fallback?.email?.trim() ||
      (typeof comment.userName === "string" ? comment.userName.trim() : "");
    const userRole =
      matched?.role?.trim() ||
      fallback?.role?.trim() ||
      (typeof comment.userRole === "string" ? comment.userRole.trim() : "");

    const enriched: Record<string, any> = { ...comment };
    if (userName) {
      enriched.userName = userName;
    }
    if (userRole) {
      enriched.userRole = userRole;
    }
    return enriched as T & { userName?: string; userRole?: string };
  }

  private enrichAssignment<T extends Record<string, any>>(
    assignment: T,
    userMap: Map<string, IncidentSiteUserInfo>,
    actorFallback?: { id?: string; fullName?: string; email?: string },
  ): T & { assignedToName?: string; assignedByName?: string } {
    if (!assignment || typeof assignment !== "object") {
      return assignment;
    }
    const matchedTo =
      typeof assignment.assignedTo === "string"
        ? userMap.get(assignment.assignedTo)
        : undefined;
    const assignedToName =
      matchedTo?.fullName?.trim() ||
      matchedTo?.email?.trim() ||
      (typeof assignment.assignedToName === "string"
        ? assignment.assignedToName.trim()
        : "");

    const matchedBy =
      typeof assignment.assignedBy === "string"
        ? userMap.get(assignment.assignedBy)
        : undefined;
    const fallbackByName =
      actorFallback?.id && assignment.assignedBy === actorFallback.id
        ? actorFallback.fullName?.trim() || actorFallback.email?.trim() || ""
        : "";
    const assignedByName =
      matchedBy?.fullName?.trim() ||
      matchedBy?.email?.trim() ||
      fallbackByName ||
      (typeof assignment.assignedByName === "string"
        ? assignment.assignedByName.trim()
        : "");

    if (!assignedToName && !assignedByName) {
      return assignment;
    }
    return {
      ...assignment,
      ...(assignedToName ? { assignedToName } : {}),
      ...(assignedByName ? { assignedByName } : {}),
    };
  }

  private enrichStatusHistory<T extends Record<string, any>>(
    entry: T,
    userMap: Map<string, IncidentSiteUserInfo>,
  ): T & { changedByName?: string; changedByRole?: string } {
    if (!entry || typeof entry !== "object") {
      return entry;
    }

    if (entry.changedBy === SYSTEM_ACTOR_UUID) {
      return {
        ...entry,
        changedByName: "Hệ thống AI",
        changedByRole: "SYSTEM",
      };
    }

    const matched =
      typeof entry.changedBy === "string"
        ? userMap.get(entry.changedBy)
        : undefined;
    const changedByName =
      matched?.fullName?.trim() ||
      matched?.email?.trim() ||
      (typeof entry.changedByName === "string"
        ? entry.changedByName.trim()
        : "");
    const changedByRole =
      matched?.role?.trim() ||
      (typeof entry.changedByRole === "string"
        ? entry.changedByRole.trim()
        : "");

    const enriched: Record<string, any> = { ...entry };
    if (changedByName) {
      enriched.changedByName = changedByName;
    }
    if (changedByRole) {
      enriched.changedByRole = changedByRole;
    }
    return enriched as T & { changedByName?: string; changedByRole?: string };
  }

  private async enrichIncidentsAssignments(
    incidents: IncidentItemDto[],
  ): Promise<IncidentItemDto[]> {
    if (!Array.isArray(incidents) || incidents.length === 0) {
      return incidents;
    }

    const siteIdsWithAssignments = Array.from(
      new Set(
        incidents
          .filter(
            (inc) =>
              Array.isArray(inc.assignments) &&
              inc.assignments.length > 0 &&
              Boolean(inc.siteId),
          )
          .map((inc) => inc.siteId),
      ),
    );

    if (siteIdsWithAssignments.length === 0) {
      return incidents;
    }

    const siteUserMaps = new Map<string, Map<string, IncidentSiteUserInfo>>();
    await Promise.all(
      siteIdsWithAssignments.map(async (siteId) => {
        siteUserMaps.set(siteId, await this.fetchSiteUserMap(siteId));
      }),
    );

    return incidents.map((inc) => {
      if (!Array.isArray(inc.assignments) || inc.assignments.length === 0) {
        return inc;
      }
      const userMap = siteUserMaps.get(inc.siteId);
      if (!userMap || userMap.size === 0) {
        return inc;
      }
      return {
        ...inc,
        assignments: inc.assignments.map((a: any) =>
          this.enrichAssignment(a, userMap),
        ),
      };
    });
  }

  async getIncidentById(
    id: string,
    userContext?: IncidentUserContext,
    options?: { includeRawFrame?: boolean },
  ) {
    const incident = await this.repository.findIncidentById(id);
    if (!incident) {
      throw new AppError(
        "Không tìm thấy sự cố vi phạm",
        404,
        ERROR_CODE.INCIDENT_NOT_FOUND,
      );
    }
    this.assertIncidentSiteAccess(incident.siteId, userContext);

    const rawEvidencesList = Array.isArray(incident.evidences)
      ? incident.evidences
      : [];
    const hasRawFrame =
      Boolean((incident as any).hasRawFrame) ||
      rawEvidencesList.some(
        (ev: any) => ev?.evidenceType === EVIDENCE_TYPE.RAW_FRAME,
      );
    const visibleEvidences =
      options?.includeRawFrame || !Array.isArray(incident.evidences)
        ? incident.evidences
        : rawEvidencesList.filter(
            (ev: any) => ev?.evidenceType !== EVIDENCE_TYPE.RAW_FRAME,
          );

    const hasComments =
      Array.isArray(incident.comments) && incident.comments.length > 0;
    const hasAssignments =
      Array.isArray(incident.assignments) && incident.assignments.length > 0;
    const hasStatusHistory =
      Array.isArray(incident.statusHistory) && incident.statusHistory.length > 0;
    const signedEvidences = await this.attachPresignedEvidences(
      visibleEvidences,
    );

    if (!hasComments && !hasAssignments && !hasStatusHistory) {
      return {
        ...incident,
        hasRawFrame,
        ...(Array.isArray(incident.evidences)
          ? { evidences: signedEvidences }
          : {}),
      };
    }

    const needsSiteDirectory =
      hasComments ||
      hasAssignments ||
      (hasStatusHistory &&
        incident.statusHistory.some(
          (h: any) => h?.changedBy && h.changedBy !== SYSTEM_ACTOR_UUID,
        ));

    const userMap = needsSiteDirectory
      ? await this.fetchSiteUserMap(incident.siteId)
      : new Map<string, IncidentSiteUserInfo>();

    return {
      ...incident,
      hasRawFrame,
      ...(Array.isArray(incident.evidences)
        ? { evidences: signedEvidences }
        : {}),
      ...(hasComments && userMap.size > 0
        ? {
            comments: incident.comments.map((c: any) =>
              this.enrichComment(c, userMap),
            ),
          }
        : {}),
      ...(hasAssignments && userMap.size > 0
        ? {
            assignments: incident.assignments.map((a: any) =>
              this.enrichAssignment(a, userMap),
            ),
          }
        : {}),
      ...(hasStatusHistory
        ? {
            statusHistory: incident.statusHistory.map((h: any) =>
              this.enrichStatusHistory(h, userMap),
            ),
          }
        : {}),
    };
  }

  /**
   * Trích xuất danh sách siteId được phép truy cập cho người dùng non-admin.
   * Trả về `undefined` cho ADMIN hoặc ngữ cảnh nội bộ không truyền userContext.
   */
  private resolveAllowedSiteIds(
    userContext?: IncidentUserContext,
  ): string[] | undefined {
    if (
      !userContext ||
      userContext.role === ROLES.ADMIN ||
      userContext.role === "ADMIN"
    ) {
      return undefined;
    }

    return Array.from(
      new Set([
        ...(userContext.siteId ? [userContext.siteId] : []),
        ...(Array.isArray(userContext.siteIds) ? userContext.siteIds : []),
      ]),
    );
  }

  /**
   * Fail-closed Site-level Ownership / BOLA guard cho toàn bộ endpoint tác động lên từng Incident.
   */
  private assertIncidentSiteAccess(
    siteId: string | null | undefined,
    userContext?: IncidentUserContext,
  ): void {
    const allowedSiteIds = this.resolveAllowedSiteIds(userContext);
    if (allowedSiteIds === undefined) {
      return;
    }

    if (allowedSiteIds.length === 0 || !siteId || !allowedSiteIds.includes(siteId)) {
      throw new AppError(
        "Bạn không có quyền truy cập hoặc thao tác trên sự cố thuộc công trường này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  private isManagerOrAdminRole(userRole?: string): boolean {
    return (
      userRole === ROLES.ADMIN ||
      userRole === ROLES.SAFETY_MANAGER ||
      userRole === ROLES.MANAGER
    );
  }

  private async isStorageKeyReferencedElsewhere(
    storageKey: string,
    excludeIds: string[] = [],
  ): Promise<boolean> {
    if (typeof this.repository.countEvidencesByStorageKey !== "function") {
      return false;
    }
    const remainingCount = await this.repository.countEvidencesByStorageKey(
      storageKey,
      excludeIds,
    );
    return remainingCount > 0;
  }

  private async assertAssigneeInSite(
    siteId: string,
    assignedTo: string,
  ): Promise<IncidentSiteUserInfo> {
    const userMap = await this.fetchSiteUserMap(siteId);
    const matched = userMap.get(assignedTo);
    if (!matched || matched.isActive === false) {
      throw new AppError(
        "Người được phân công không tồn tại, không hoạt động hoặc không thuộc công trường của sự cố này",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
    return matched;
  }

  private async verifyStoredEvidenceObject(
    storageKey: string,
    expectedChecksum?: string | null,
  ): Promise<{ contentLength: number; checksum?: string }> {
    const headInfo = await this.storage.headObject(storageKey);
    if (!headInfo.exists) {
      throw new AppError(
        "Tệp bằng chứng chưa được tải lên hệ thống lưu trữ MinIO/S3",
        400,
        ERROR_CODE.FILE_NOT_FOUND,
      );
    }

    if (!Number.isFinite(headInfo.contentLength) || headInfo.contentLength <= 0) {
      throw new AppError(
        "Tệp bằng chứng trên hệ thống lưu trữ rỗng (0 byte)",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const MAX_PRESIGNED_EVIDENCE_BYTES = 500 * 1024 * 1024;
    if (headInfo.contentLength > MAX_PRESIGNED_EVIDENCE_BYTES) {
      throw new AppError(
        "Kích thước tệp bằng chứng trên lưu trữ vượt quá giới hạn 500MB",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (headInfo.contentType && headInfo.contentType.trim().length > 0) {
      const rawHeadMime = headInfo.contentType.split(";")[0].trim().toLowerCase();
      const normalizedHeadMime =
        rawHeadMime === "image/jpg" ? "image/jpeg" : rawHeadMime;
      const isGenericBinary =
        normalizedHeadMime === "application/octet-stream" ||
        normalizedHeadMime === "binary/octet-stream";
      if (
        !isGenericBinary &&
        !(ALLOWED_EVIDENCE_MIME_TYPES as readonly string[]).includes(
          normalizedHeadMime,
        )
      ) {
        throw new AppError(
          `Định dạng tệp lưu trữ '${headInfo.contentType}' không được hỗ trợ cho bằng chứng số`,
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    if (
      headInfo.sha256Checksum &&
      expectedChecksum &&
      headInfo.sha256Checksum.toLowerCase() !== expectedChecksum.trim().toLowerCase()
    ) {
      throw new AppError(
        "Checksum bằng chứng không khớp với dữ liệu trên Object Storage",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    return {
      contentLength: headInfo.contentLength,
      checksum: headInfo.sha256Checksum,
    };
  }

  private async signEvidenceStorageKeys(
    keys: Iterable<string>,
  ): Promise<Map<string, string>> {
    const signedByKey = new Map<string, string>();
    if (typeof this.storage?.getPresignedDownloadUrl !== "function") {
      return signedByKey;
    }
    const uniqueKeys = Array.from(new Set(keys)).filter(
      (k) => typeof k === "string" && Boolean(k.trim()),
    );
    await Promise.all(
      uniqueKeys.map(async (storageKey) => {
        try {
          const url = await this.storage.getPresignedDownloadUrl(storageKey, 900);
          if (typeof url === "string" && url.trim()) {
            signedByKey.set(storageKey, url);
          }
        } catch {
          // Không chặn hiển thị sự cố nếu Object Storage chậm/lỗi tạm thời
        }
      }),
    );
    return signedByKey;
  }

  private async attachPresignedEvidences<T extends { storageKey?: string | null }>(
    evidences: T[] | undefined,
  ): Promise<T[] | undefined> {
    if (
      !Array.isArray(evidences) ||
      evidences.length === 0 ||
      typeof this.storage?.getPresignedDownloadUrl !== "function"
    ) {
      return evidences;
    }
    const signedByKey = await this.signEvidenceStorageKeys(
      evidences
        .map((ev) => ev?.storageKey)
        .filter((k): k is string => typeof k === "string" && Boolean(k)),
    );
    if (signedByKey.size === 0) {
      return evidences;
    }
    return evidences.map((ev) => {
      const signed = ev?.storageKey ? signedByKey.get(ev.storageKey) : undefined;
      return signed ? { ...ev, presignedUrl: signed } : ev;
    });
  }

  private async attachPresignedListThumbnails(
    incidents: IncidentItemDto[],
  ): Promise<IncidentItemDto[]> {
    if (
      !Array.isArray(incidents) ||
      incidents.length === 0 ||
      typeof this.storage?.getPresignedDownloadUrl !== "function"
    ) {
      return incidents;
    }

    const keys: string[] = [];
    for (const inc of incidents) {
      if (!Array.isArray(inc.evidences) || inc.evidences.length === 0) continue;
      const primary =
        inc.evidences.find(
          (ev) => ev?.evidenceType === EVIDENCE_TYPE.SNAPSHOT && ev?.storageKey,
        ) ||
        inc.evidences.find(
          (ev) =>
            ev?.evidenceType === EVIDENCE_TYPE.REFERENCE_SNAPSHOT && ev?.storageKey,
        ) ||
        inc.evidences.find((ev) => Boolean(ev?.storageKey));
      if (primary?.storageKey) {
        keys.push(primary.storageKey);
      }
    }

    if (keys.length === 0) {
      return incidents;
    }

    const signedByKey = await this.signEvidenceStorageKeys(keys);
    if (signedByKey.size === 0) {
      return incidents;
    }

    return incidents.map((inc) => {
      if (!Array.isArray(inc.evidences) || inc.evidences.length === 0) {
        return inc;
      }
      return {
        ...inc,
        evidences: inc.evidences.map((ev) => {
          const signed = ev?.storageKey ? signedByKey.get(ev.storageKey) : undefined;
          return signed ? { ...ev, presignedUrl: signed } : ev;
        }),
      };
    });
  }

  private emptyIncidentPage(
    query: IncidentQueryDto,
  ): PaginatedResultDto<IncidentItemDto> {
    return {
      data: [],
      meta: {
        total: 0,
        page: query.page || 1,
        limit: query.limit || 20,
        totalPages: 0,
      },
    };
  }

  async getAllIncidents(
    query: IncidentQueryDto,
    userContext?: IncidentUserContext,
  ): Promise<PaginatedResultDto<IncidentItemDto>> {
    let effectiveQuery = query;

    if (query.assignedToMe) {
      if (!userContext?.id) {
        throw new AppError(
          "Không xác định được người dùng hiện tại để lọc việc được giao",
          401,
          ERROR_CODE.UNAUTHORIZED,
        );
      }
      if (query.assignedTo && query.assignedTo !== userContext.id) {
        return this.emptyIncidentPage(query);
      }
      effectiveQuery = {
        ...query,
        assignedTo: userContext.id,
      };
    }

    const siteFilter = this.resolveAllowedSiteIds(userContext);
    if (siteFilter !== undefined) {
      if (siteFilter.length === 0) {
        return this.emptyIncidentPage(effectiveQuery);
      }
      if (
        effectiveQuery.siteId &&
        !siteFilter.includes(effectiveQuery.siteId)
      ) {
        return this.emptyIncidentPage(effectiveQuery);
      }
    }

    const result =
      effectiveQuery.search?.trim() &&
      typeof this.repository.searchFts === "function"
        ? await this.repository.searchFts(effectiveQuery, siteFilter)
        : await this.repository.findAllIncidents(effectiveQuery, siteFilter);

    const enrichedAssignments = await this.enrichIncidentsAssignments(result.data);
    const withThumbnails = await this.attachPresignedListThumbnails(enrichedAssignments);
    return {
      ...result,
      data: withThumbnails,
    };
  }

  async getStatusCounts(
    query: IncidentStatusCountsQueryDto,
    userContext?: IncidentUserContext,
  ): Promise<IncidentStatusCountsDto> {
    const siteFilter = this.resolveAllowedSiteIds(userContext);

    if (siteFilter !== undefined) {
      if (siteFilter.length === 0) {
        return {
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
      }

      if (query.siteId && !siteFilter.includes(query.siteId)) {
        return {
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
      }
    }

    return this.repository.getStatusCounts(query, siteFilter);
  }

  async getAnalyticsSummary(
    query: IncidentStatusCountsQueryDto,
    userContext?: IncidentUserContext,
  ): Promise<IncidentAnalyticsSummaryDto> {
    const siteFilter = this.resolveAllowedSiteIds(userContext);
    const emptySummary: IncidentAnalyticsSummaryDto = {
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

    if (siteFilter !== undefined) {
      if (siteFilter.length === 0) {
        return emptySummary;
      }
      if (query.siteId && !siteFilter.includes(query.siteId)) {
        return emptySummary;
      }
    }

    return this.repository.getAnalyticsSummary(query, siteFilter);
  }

  async getFeedbackDataset(
    query: FeedbackDatasetQueryDto,
    userContext?: IncidentUserContext,
  ): Promise<{
    data: FeedbackDatasetItemDto[];
    meta: FeedbackDatasetPaginationMeta;
  }> {
    const siteFilter = this.resolveAllowedSiteIds(userContext);
    if (siteFilter !== undefined) {
      if (siteFilter.length === 0) {
        return {
          data: [],
          meta: {
            total: 0,
            page: query.page || 1,
            limit: query.limit || 50,
            totalPages: 0,
            rawFrameCount: 0,
            missingRawFrameCount: 0,
          },
        };
      }
      if (query.siteId && !siteFilter.includes(query.siteId)) {
        return {
          data: [],
          meta: {
            total: 0,
            page: query.page || 1,
            limit: query.limit || 50,
            totalPages: 0,
            rawFrameCount: 0,
            missingRawFrameCount: 0,
          },
        };
      }
    }

    return this.repository.findFeedbackDataset(query, siteFilter);
  }

  async exportYoloDatasetZip(
    dto: ExportYoloDatasetDto,
    actorId: string,
    userContext?: IncidentUserContext,
  ): Promise<ExportYoloDatasetResultDto> {
    return this.datasetRetraining.exportYoloDatasetZip(
      dto,
      actorId,
      userContext,
    );
  }

  async updateIncident(
    id: string,
    data: UpdateIncidentDto,
    userContext?: IncidentUserContext,
  ) {
    const incident = await this.getIncidentById(id, userContext);

    if (incident.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể cập nhật thông tin sự cố đã đóng",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const isPostResolution =
      incident.status === INCIDENT_STATUS.RESOLVED ||
      incident.status === INCIDENT_STATUS.DISMISSED;

    if (isPostResolution) {
      const violationTypeChanged =
        data.violationType !== undefined &&
        data.violationType !== incident.violationType;
      const severityChanged =
        data.severity !== undefined && data.severity !== incident.severity;
      if (violationTypeChanged || severityChanged) {
        throw new AppError(
          "Không thể thay đổi loại vi phạm hoặc mức độ nghiêm trọng của sự cố đã xử lý (RESOLVED) hoặc đã bác bỏ (DISMISSED)",
          400,
          ERROR_CODE.BAD_REQUEST,
        );
      }
    }

    if (userContext?.role && !this.isManagerOrAdminRole(userContext.role)) {
      if (isPostResolution) {
        throw new AppError(
          "Chỉ quản lý an toàn hoặc quản trị viên mới có quyền cập nhật sự cố đã xử lý hoặc đã bác bỏ",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      const actorId = userContext.id || "";
      const isAssigned =
        Boolean(actorId) &&
        (typeof this.repository.isUserAssignedToIncident === "function"
          ? await this.repository.isUserAssignedToIncident(id, actorId)
          : Array.isArray(incident.assignments) &&
            incident.assignments.some(
              (a: any) =>
                a.assignedTo === actorId &&
                (!a.status || a.status === ASSIGNMENT_STATUS.ACTIVE),
            ));

      if (!isAssigned) {
        throw new AppError(
          "Bạn không có quyền cập nhật sự cố này (chỉ người được phân công hoặc quản lý mới có quyền)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    return this.repository.updateIncident(id, data, {
      actorId: userContext?.id,
      siteId: incident.siteId,
      currentStatus: incident.status,
      previousValues: {
        violationType: incident.violationType,
        severity: incident.severity,
        description: incident.description ?? null,
      },
    });
  }

  async deleteIncident(id: string, userContext?: IncidentUserContext) {
    // Include RAW_FRAME so MinIO cleanup deletes clean retraining frames too (no orphaned objects)
    const incident = await this.getIncidentById(id, userContext, {
      includeRawFrame: true,
    });

    if (incident.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể xóa sự cố đã đóng để bảo toàn hồ sơ và bằng chứng pháp lý",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const actorId = userContext?.id;
    const deleted = await this.repository.deleteIncident(id);

    // Ghi nhận Chain-of-Custody DELETE cho từng bằng chứng bị xóa cùng sự cố
    if (
      actorId &&
      Array.isArray(incident.evidences) &&
      incident.evidences.length > 0 &&
      typeof this.repository.logEvidenceAccess === "function"
    ) {
      await Promise.all(
        incident.evidences.map((ev: any) =>
          this.repository
            .logEvidenceAccess({
              evidenceId: ev.id,
              userId: actorId,
              action: EVIDENCE_ACCESS_ACTION.DELETE,
              incidentId: id,
              siteId: incident.siteId ?? null,
              fileName: ev.fileName ?? null,
              storageKey: ev.storageKey ?? null,
            })
            .catch((err) => {
              console.warn(
                `[IncidentService] Không thể ghi log DELETE bằng chứng '${ev.id}' khi xóa sự cố:`,
                err?.message || err,
              );
            }),
        ),
      );
    }

    // SEC-03 / GRP-P2-02: Xóa DB trước, sau đó dọn dẹp tệp MinIO mồ côi best-effort để tránh mất dữ liệu khi xóa DB thất bại
    if (incident.evidences && incident.evidences.length > 0) {
      const incidentEvidenceIds = incident.evidences
        .map((ev: any) => ev.id)
        .filter((evId: any): evId is string => typeof evId === "string");
      await Promise.all(
        incident.evidences.map(async (ev: any) => {
          if (ev.storageKey) {
            try {
              const stillReferenced = await this.isStorageKeyReferencedElsewhere(
                ev.storageKey,
                incidentEvidenceIds,
              );
              if (!stillReferenced) {
                await this.storage.deleteObject(ev.storageKey);
              }
            } catch (err) {
              console.warn(
                `[IncidentService] Không thể dọn dẹp tệp MinIO '${ev.storageKey}' khi xóa sự cố:`,
                err,
              );
            }
          }
        }),
      );
    }

    return deleted;
  }

  // ── Incident Lifecycle Transitions ─────────────────────────────────────────
  async reviewIncident(
    id: string,
    dto: ReviewIncidentDto,
    actorId: string,
    userContext?: IncidentUserContext,
  ) {
    const incident = await this.getIncidentById(id, userContext);

    if (incident.status !== INCIDENT_STATUS.PENDING_REVIEW) {
      throw new AppError(
        `Chỉ có thể duyệt sự cố đang ở trạng thái PENDING_REVIEW (hiện tại: ${incident.status})`,
        400,
        ERROR_CODE.INVALID_STATUS_TRANSITION,
      );
    }

    const newStatus =
      dto.decision === "CONFIRMED"
        ? INCIDENT_STATUS.CONFIRMED
        : INCIDENT_STATUS.DISMISSED;

    const reason =
      dto.decision === "CONFIRMED"
        ? dto.reason || "Xác nhận vi phạm quy chuẩn an toàn PPE"
        : dto.reason;

    const updated = await this.repository.transitionStatus({
      incidentId: id,
      oldStatus: incident.status,
      newStatus,
      changedBy: actorId,
      reason,
    });

    this.triggerAsyncDatasetStaging(
      [id],
      newStatus === INCIDENT_STATUS.DISMISSED
        ? "FALSE_ALARM"
        : "TRUE_VIOLATION",
      reason,
      actorId,
    );

    return updated;
  }

  async batchReviewIncidents(
    dto: BatchReviewIncidentDto,
    actorId: string,
    userContext?: IncidentUserContext,
  ): Promise<BatchReviewResultDto> {
    const uniqueIds = Array.from(new Set(dto.ids));
    const siteFilter = this.resolveAllowedSiteIds(userContext);

    if (siteFilter !== undefined && siteFilter.length === 0) {
      return {
        total: uniqueIds.length,
        updatedCount: 0,
        action: dto.action,
        newStatus:
          dto.action === "CONFIRM"
            ? INCIDENT_STATUS.CONFIRMED
            : INCIDENT_STATUS.DISMISSED,
        updatedIds: [],
      };
    }

    const result = await this.repository.batchTransitionStatus({
      incidentIds: uniqueIds,
      action: dto.action,
      changedBy: actorId,
      reason: dto.resolutionNote,
      siteFilter,
    });

    if (result.updatedIds.length > 0) {
      this.triggerAsyncDatasetStaging(
        result.updatedIds,
        dto.action === "REJECT" ? "FALSE_ALARM" : "TRUE_VIOLATION",
        dto.resolutionNote,
        actorId,
      );
    }

    return result;
  }

  async resolveIncident(
    id: string,
    dto: ResolveIncidentDto,
    actorId: string,
    userRole?: string,
    userContext?: IncidentUserContext,
  ) {
    const incident = await this.getIncidentById(id, userContext);

    const effectiveRole = userRole || userContext?.role || ROLES.USER;
    if (!this.isManagerOrAdminRole(effectiveRole)) {
      const isAssigned = await this.repository.isUserAssignedToIncident(id, actorId);
      if (!isAssigned) {
        throw new AppError(
          "Bạn không có quyền xử lý sự cố này (chỉ người được phân công hoặc quản lý mới có quyền)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    if (incident.status !== INCIDENT_STATUS.CONFIRMED) {
      throw new AppError(
        `Chỉ có thể giải quyết sự cố đã được xác nhận vi phạm (CONFIRMED). Trạng thái hiện tại: ${incident.status}`,
        400,
        ERROR_CODE.INVALID_STATUS_TRANSITION,
      );
    }

    return this.repository.transitionStatus({
      incidentId: id,
      oldStatus: incident.status,
      newStatus: INCIDENT_STATUS.RESOLVED,
      changedBy: actorId,
      reason: dto.resolutionNote,
      resolvedAt: new Date(),
      resolvedByName: userContext?.email || "Safety Officer",
      resolvedByRole: userRole || userContext?.role || "SAFETY_OFFICER",
      resolutionAction: dto.resolutionAction || "WARNING_ISSUED",
    });
  }

  async closeIncident(
    id: string,
    dto: CloseIncidentDto,
    actorId: string,
    userRole?: string,
    userContext?: IncidentUserContext,
  ) {
    const incident = await this.getIncidentById(id, userContext);

    const effectiveRole = userRole || userContext?.role || ROLES.USER;
    if (!this.isManagerOrAdminRole(effectiveRole)) {
      const isAssigned = await this.repository.isUserAssignedToIncident(id, actorId);
      if (!isAssigned) {
        throw new AppError(
          "Bạn không có quyền đóng sự cố này (chỉ người được phân công hoặc quản lý mới có quyền)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    if (
      incident.status !== INCIDENT_STATUS.RESOLVED &&
      incident.status !== INCIDENT_STATUS.DISMISSED
    ) {
      throw new AppError(
        `Chỉ có thể đóng sự cố đã được giải quyết (RESOLVED) hoặc đã bị bác bỏ (DISMISSED). Trạng thái hiện tại: ${incident.status}`,
        400,
        ERROR_CODE.INVALID_STATUS_TRANSITION,
      );
    }

    return this.repository.transitionStatus({
      incidentId: id,
      oldStatus: incident.status,
      newStatus: INCIDENT_STATUS.CLOSED,
      changedBy: actorId,
      reason: dto.closeNote || "Đóng hồ sơ sự cố an toàn",
    });
  }

  // ── Batch Workflow Operations ──────────────────────────────────────────────
  async batchAssignIncidents(
    dto: BatchAssignIncidentsDto,
    actorId: string,
    userContext?: IncidentUserContext,
  ): Promise<BatchAssignResultDto> {
    const uniqueIds = Array.from(new Set(dto.ids));
    const siteFilter = this.resolveAllowedSiteIds(userContext);

    if (siteFilter !== undefined && siteFilter.length === 0) {
      return {
        total: uniqueIds.length,
        assignedCount: 0,
        batchId: null,
        assignedTo: dto.assignedTo,
        assignedIds: [],
        skippedIds: uniqueIds,
      };
    }

    const candidates = await this.repository.findCandidateIncidentsForBatch({
      incidentIds: uniqueIds,
      statuses: [INCIDENT_STATUS.CONFIRMED],
      siteFilter,
    });

    if (candidates.length === 0) {
      return {
        total: uniqueIds.length,
        assignedCount: 0,
        batchId: null,
        assignedTo: dto.assignedTo,
        assignedIds: [],
        skippedIds: uniqueIds,
      };
    }

    const uniqueSiteIds = Array.from(
      new Set(candidates.map((c) => c.siteId).filter(Boolean)),
    );
    const siteUserMaps = new Map<string, Map<string, IncidentSiteUserInfo>>();
    await Promise.all(
      uniqueSiteIds.map(async (siteId) => {
        siteUserMaps.set(siteId, await this.fetchSiteUserMap(siteId));
      }),
    );

    let resolvedAssignee: IncidentSiteUserInfo | undefined;
    const assignableIncidents = candidates.filter((inc) => {
      const siteUsers = siteUserMaps.get(inc.siteId);
      const matched = siteUsers?.get(dto.assignedTo);
      if (matched && matched.isActive !== false) {
        resolvedAssignee = resolvedAssignee || matched;
        return true;
      }
      return false;
    });

    if (assignableIncidents.length === 0) {
      throw new AppError(
        "Người được phân công không tồn tại, không hoạt động hoặc không thuộc công trường của các sự cố được chọn",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const batchId = uuidv7();
    const assignedIds = await this.repository.batchAssignIncidents({
      incidents: assignableIncidents.map((inc) => ({
        id: inc.id,
        siteId: inc.siteId,
      })),
      assignedTo: dto.assignedTo,
      assignedBy: actorId,
      note: dto.note,
      batchId,
    });

    const assignedSet = new Set(assignedIds);
    const skippedIds = uniqueIds.filter((id) => !assignedSet.has(id));
    const primaryIncident = assignableIncidents[0];
    const assignedToName =
      resolvedAssignee?.fullName?.trim() ||
      resolvedAssignee?.email?.trim() ||
      undefined;

    if (
      primaryIncident &&
      typeof this.notification?.dispatchIncidentNotification === "function"
    ) {
      this.notification
        .dispatchIncidentNotification({
          incidentId: primaryIncident.id,
          siteId: primaryIncident.siteId,
          cameraId: primaryIncident.cameraId,
          violationType: primaryIncident.violationType,
          severity: primaryIncident.severity,
          description:
            dto.note ||
            `Bạn được phân công xử lý nhóm ${assignedIds.length} sự cố vi phạm PPE`,
          detectedAt: primaryIncident.detectedAt,
          recipientUserIds: [dto.assignedTo],
        })
        .catch((err) => {
          console.warn(
            "[IncidentService] Không thể phát thông báo phân công hàng loạt:",
            err?.message || err,
          );
        });
    }

    return {
      total: uniqueIds.length,
      assignedCount: assignedIds.length,
      batchId: assignedIds.length > 0 ? batchId : null,
      assignedTo: dto.assignedTo,
      ...(assignedToName ? { assignedToName } : {}),
      assignedIds,
      skippedIds,
    };
  }

  async batchResolveIncidents(
    dto: BatchResolveIncidentsDto,
    actorId: string,
    userRole?: string,
    userContext?: IncidentUserContext,
  ): Promise<BatchResolveResultDto> {
    const uniqueIds = Array.from(new Set(dto.ids));
    const siteFilter = this.resolveAllowedSiteIds(userContext);

    if (siteFilter !== undefined && siteFilter.length === 0) {
      return {
        total: uniqueIds.length,
        resolvedCount: 0,
        newStatus: INCIDENT_STATUS.RESOLVED,
        resolvedIds: [],
        skippedIds: uniqueIds,
      };
    }

    let normalizedSharedEvidence = dto.sharedEvidence;
    if (dto.sharedEvidence?.storageKey) {
      if (!dto.sharedEvidence.storageKey.startsWith("evidences/")) {
        throw new AppError(
          "storageKey phải bắt đầu bằng tiền tố 'evidences/'",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      const parts = dto.sharedEvidence.storageKey.split("/");
      if (parts.length < 3 || !isUuid(parts[1]) || !parts[2]) {
        throw new AppError(
          "storageKey của bằng chứng dùng chung không hợp lệ (bắt buộc theo cấu trúc 'evidences/<siteId>/...')",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      if (siteFilter && !siteFilter.includes(parts[1])) {
        throw new AppError(
          "storageKey của bằng chứng dùng chung không thuộc phạm vi công trường được phép",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
      if (typeof this.storage?.headObject === "function") {
        const verified = await this.verifyStoredEvidenceObject(
          dto.sharedEvidence.storageKey,
          dto.sharedEvidence.metadata?.checksum,
        );
        const mergedMeta =
          dto.sharedEvidence.metadata || verified.checksum
            ? {
                ...(dto.sharedEvidence.metadata ?? {}),
                ...(dto.sharedEvidence.metadata?.checksum == null && verified.checksum
                  ? { checksum: verified.checksum }
                  : {}),
              }
            : undefined;
        normalizedSharedEvidence = {
          ...dto.sharedEvidence,
          fileSize: verified.contentLength,
          ...(mergedMeta ? { metadata: mergedMeta } : {}),
        };
      }
    }

    const effectiveRole = userRole || userContext?.role;
    const requiredActiveAssigneeId =
      effectiveRole && !this.isManagerOrAdminRole(effectiveRole)
        ? actorId
        : undefined;

    return this.repository.batchResolveIncidents({
      incidentIds: uniqueIds,
      changedBy: actorId,
      resolutionNote: dto.resolutionNote,
      resolutionAction: dto.resolutionAction || "WARNING_ISSUED",
      resolvedByName: userContext?.email || "Safety Officer",
      resolvedByRole: effectiveRole || "SAFETY_OFFICER",
      siteFilter,
      requiredActiveAssigneeId,
      sharedEvidence: normalizedSharedEvidence,
    });
  }

  async batchCloseIncidents(
    dto: BatchCloseIncidentsDto,
    actorId: string,
    userRole?: string,
    userContext?: IncidentUserContext,
  ): Promise<BatchCloseResultDto> {
    const uniqueIds = Array.from(new Set(dto.ids));
    const siteFilter = this.resolveAllowedSiteIds(userContext);

    if (siteFilter !== undefined && siteFilter.length === 0) {
      return {
        total: uniqueIds.length,
        closedCount: 0,
        newStatus: INCIDENT_STATUS.CLOSED,
        closedIds: [],
        skippedIds: uniqueIds,
      };
    }

    const effectiveRole = userRole || userContext?.role;
    const requiredActiveAssigneeId =
      effectiveRole && !this.isManagerOrAdminRole(effectiveRole)
        ? actorId
        : undefined;

    return this.repository.batchCloseIncidents({
      incidentIds: uniqueIds,
      changedBy: actorId,
      closeNote: dto.closeNote,
      siteFilter,
      requiredActiveAssigneeId,
    });
  }

  // ── Assignment & Comment Operations ────────────────────────────────────────
  async assignIncident(
    id: string,
    dto: CreateIncidentAssignmentDto,
    actorId?: string,
    userContext?: IncidentUserContext,
  ) {
    const incident = await this.getIncidentById(id, userContext);

    if (incident.status !== INCIDENT_STATUS.CONFIRMED) {
      throw new AppError(
        `Chỉ có thể phân công xử lý sự cố đã được xác nhận (CONFIRMED). Trạng thái hiện tại: ${incident.status}`,
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const userMap = await this.fetchSiteUserMap(incident.siteId);
    const matchedAssignee = userMap.get(dto.assignedTo);
    if (!matchedAssignee || matchedAssignee.isActive === false) {
      throw new AppError(
        "Người được phân công không tồn tại, không hoạt động hoặc không thuộc công trường của sự cố này",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const assignment = await this.repository.assignIncident(
      id,
      dto.assignedTo,
      {
        siteId: incident.siteId,
        assignedBy: actorId,
        note: dto.note,
      },
    );

    if (typeof this.notification?.dispatchIncidentNotification === "function") {
      this.notification
        .dispatchIncidentNotification({
          incidentId: incident.id,
          siteId: incident.siteId,
          cameraId: incident.cameraId,
          violationType: incident.violationType,
          severity: incident.severity,
          description:
            dto.note ||
            incident.description ||
            "Bạn vừa được phân công xử lý sự cố vi phạm PPE",
          detectedAt: incident.detectedAt,
          recipientUserIds: [dto.assignedTo],
        })
        .catch((err) => {
          console.warn(
            "[IncidentService] Không thể tự động phát thông báo phân công sự cố:",
            err?.message || err,
          );
        });
    }

    return this.enrichAssignment(assignment, userMap, {
      id: actorId,
      fullName: (userContext as any)?.fullName,
      email: (userContext as any)?.email,
    });
  }

  async getIncidentAssignments(
    id: string,
    userContext?: IncidentUserContext,
  ) {
    const incident =
      typeof (this.repository as any).findIncidentNotificationContext === "function"
        ? await (this.repository as any).findIncidentNotificationContext(id)
        : await this.repository.findIncidentById(id);
    if (!incident) {
      throw new AppError(
        "Không tìm thấy sự cố vi phạm",
        404,
        ERROR_CODE.INCIDENT_NOT_FOUND,
      );
    }
    this.assertIncidentSiteAccess(incident.siteId, userContext);
    const assignments = await this.repository.findAssignmentsByIncidentId(id);
    if (!Array.isArray(assignments) || assignments.length === 0) {
      return assignments;
    }

    const userMap = await this.fetchSiteUserMap(incident.siteId);
    if (userMap.size === 0) {
      return assignments;
    }

    return assignments.map((a: any) => this.enrichAssignment(a, userMap));
  }

  async addIncidentComment(
    id: string,
    dto: CreateIncidentCommentDto,
    actorId: string,
    actorContext?: { email?: string; role?: string; fullName?: string },
    userContext?: IncidentUserContext,
  ) {
    const incident =
      typeof (this.repository as any).findIncidentNotificationContext === "function"
        ? await (this.repository as any).findIncidentNotificationContext(id)
        : await this.repository.findIncidentById(id);
    if (!incident) {
      throw new AppError(
        "Không tìm thấy sự cố vi phạm",
        404,
        ERROR_CODE.INCIDENT_NOT_FOUND,
      );
    }
    this.assertIncidentSiteAccess(incident.siteId, userContext);

    if (incident.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể bình luận cho sự cố đã đóng",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const createdComment = await this.repository.addComment(
      id,
      actorId,
      dto.comment,
      incident.siteId,
    );

    const userMap = await this.fetchSiteUserMap(incident.siteId);
    const enrichedComment = this.enrichComment(
      createdComment,
      userMap,
      actorContext,
    );

    const assignedUserIds: string[] = Array.from(
      new Set(
        ((incident.assignments || []) as any[])
          .filter(
            (a: any) =>
              typeof a?.assignedTo === "string" &&
              isUuid(a.assignedTo) &&
              a.status !== "COMPLETED",
          )
          .map((a: any) => a.assignedTo as string),
      ),
    );

    const participantUserIds: string[] = Array.from(
      new Set(
        ((incident.comments || []) as any[])
          .filter((c: any) => typeof c?.userId === "string" && isUuid(c.userId))
          .map((c: any) => c.userId as string),
      ),
    );

    const resolvedAuthorName =
      enrichedComment?.userName || actorContext?.fullName;
    const resolvedAuthorRole =
      enrichedComment?.userRole || actorContext?.role;

    if (typeof this.notification.dispatchIncidentCommentNotification === "function") {
      this.notification
        .dispatchIncidentCommentNotification({
          incidentId: incident.id,
          commentId: createdComment?.id,
          siteId: incident.siteId,
          cameraId: incident.cameraId,
          violationType: incident.violationType,
          authorId: actorId,
          ...(resolvedAuthorName ? { authorName: resolvedAuthorName } : {}),
          ...(actorContext?.email ? { authorEmail: actorContext.email } : {}),
          ...(resolvedAuthorRole ? { authorRole: resolvedAuthorRole } : {}),
          comment: dto.comment,
          assignedUserIds,
          participantUserIds,
          createdAt: createdComment?.createdAt || new Date(),
        })
        .catch((err) => {
          console.warn(
            "[IncidentService] Không thể phát thông báo bình luận sự cố:",
            err?.message || err,
          );
        });
    }

    return enrichedComment;
  }

  async getIncidentComments(id: string, userContext?: IncidentUserContext) {
    const incident =
      typeof (this.repository as any).findIncidentNotificationContext === "function"
        ? await (this.repository as any).findIncidentNotificationContext(id)
        : await this.repository.findIncidentById(id);
    if (!incident) {
      throw new AppError(
        "Không tìm thấy sự cố vi phạm",
        404,
        ERROR_CODE.INCIDENT_NOT_FOUND,
      );
    }
    this.assertIncidentSiteAccess(incident.siteId, userContext);
    const comments = await this.repository.findCommentsByIncidentId(id);
    if (!Array.isArray(comments) || comments.length === 0) {
      return comments;
    }

    const userMap = await this.fetchSiteUserMap(incident.siteId);
    if (userMap.size === 0) {
      return comments;
    }

    return comments.map((c: any) => this.enrichComment(c, userMap));
  }

  // ── Evidence Operations ────────────────────────────────────────────────────
  async addEvidence(
    incidentId: string,
    dto: CreateEvidenceDto,
    userContext?: IncidentUserContext,
  ) {
    const incident = await this.getIncidentById(incidentId, userContext);

    if (incident.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể đính kèm bằng chứng vào sự cố đã đóng",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    // SEC-04: Phòng thủ chống tráo đổi bằng chứng xuyên công trường (Cross-Tenant/Cross-Incident Substitution)
    if (!dto.storageKey.startsWith("evidences/")) {
      throw new AppError(
        "storageKey phải bắt đầu bằng tiền tố 'evidences/'",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (incident.siteId) {
      this.assertStorageKeySiteScope(
        dto.storageKey,
        incident.siteId,
        "storageKey không thuộc phạm vi công trường của sự cố này",
      );
      const parts = dto.storageKey.split("/");
      if (parts.length >= 7 && isUuid(parts[6])) {
        if (parts[6] !== incident.id) {
          throw new AppError(
            "storageKey không thuộc phạm vi sự cố này",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
      }
    }

    const verified = await this.verifyStoredEvidenceObject(
      dto.storageKey,
      dto.metadata?.checksum,
    );
    const resolvedChecksum = dto.metadata?.checksum ?? verified.checksum;
    const mergedMetadata =
      dto.metadata || resolvedChecksum
        ? {
            ...(dto.metadata || {}),
            ...(resolvedChecksum !== undefined ? { checksum: resolvedChecksum } : {}),
          }
        : undefined;

    return this.repository.createEvidence({
      ...dto,
      fileSize: verified.contentLength,
      ...(mergedMetadata ? { metadata: mergedMetadata } : {}),
      incidentId,
    });
  }

  private assertEvidenceSiteAccess(
    evidence: { incident?: { siteId?: string | null } | null },
    userContext?: IncidentUserContext,
  ): void {
    const allowedSiteIds = this.resolveAllowedSiteIds(userContext);
    if (allowedSiteIds === undefined) {
      return;
    }

    const evidenceSiteId = evidence.incident?.siteId;
    if (
      allowedSiteIds.length === 0 ||
      !evidenceSiteId ||
      !allowedSiteIds.includes(evidenceSiteId)
    ) {
      throw new AppError(
        "Bạn không có quyền truy cập hoặc tải bằng chứng thuộc công trường này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  async getEvidenceById(
    id: string,
    actorId?: string,
    userContext?: IncidentUserContext,
  ) {
    const evidence = await this.repository.findEvidenceById(id);
    if (!evidence) {
      throw new AppError(
        "Không tìm thấy bằng chứng vi phạm",
        404,
        ERROR_CODE.EVIDENCE_NOT_FOUND,
      );
    }

    // SEC-09 / Issue #3: Fail-closed Site-level Ownership / BOLA guard
    this.assertEvidenceSiteAccess(evidence, userContext);

    if (evidence.evidenceType === EVIDENCE_TYPE.RAW_FRAME) {
      this.assertRawFrameReadAccess(userContext);
    }

    if (actorId && typeof this.repository.logEvidenceAccess === "function") {
      // Ghi nhận log truy cập bằng chứng không đồng bộ, không chặn luồng trả dữ liệu
      this.repository
        .logEvidenceAccess({
          evidenceId: id,
          userId: actorId,
          action: EVIDENCE_ACCESS_ACTION.VIEW,
          ...this.buildEvidenceAccessSnapshot(evidence),
        })
        .catch((err) => {
          console.error("Không thể ghi log truy cập bằng chứng:", err);
        });
    }

    return evidence;
  }

  async getAllEvidences(
    query: EvidenceQueryDto,
    userContext?: IncidentUserContext,
  ) {
    if (query.evidenceType === EVIDENCE_TYPE.RAW_FRAME) {
      this.assertRawFrameReadAccess(userContext);
    }
    const siteFilter = this.resolveAllowedSiteIds(userContext);
    if (siteFilter !== undefined) {
      if (
        siteFilter.length === 0 ||
        (query.siteId && !siteFilter.includes(query.siteId))
      ) {
        return {
          data: [],
          meta: {
            total: 0,
            page: query.page || 1,
            limit: query.limit || 20,
            totalPages: 0,
          },
        };
      }
    }

    return this.repository.findAllEvidences(query, siteFilter);
  }

  async getEvidencesSummary(
    query: EvidenceSummaryQueryDto,
    userContext?: IncidentUserContext,
  ): Promise<EvidenceSummaryDto> {
    if (query.evidenceType === EVIDENCE_TYPE.RAW_FRAME) {
      this.assertRawFrameReadAccess(userContext);
    }
    const siteFilter = this.resolveAllowedSiteIds(userContext);
    if (siteFilter !== undefined) {
      if (
        siteFilter.length === 0 ||
        (query.siteId && !siteFilter.includes(query.siteId))
      ) {
        return {
          total: 0,
          byType: {
            [EVIDENCE_TYPE.SNAPSHOT]: 0,
            [EVIDENCE_TYPE.REFERENCE_SNAPSHOT]: 0,
            [EVIDENCE_TYPE.VIDEO_CLIP]: 0,
            [EVIDENCE_TYPE.RAW_FRAME]: 0,
          },
          totalBytes: 0,
          withChecksumCount: 0,
        };
      }
    }

    return this.repository.getEvidencesSummary(query, siteFilter);
  }

  async deleteEvidence(id: string, userContext?: IncidentUserContext) {
    const evidence = await this.getEvidenceById(id, undefined, userContext);

    if (evidence.incident?.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể xóa bằng chứng thuộc sự cố đã đóng",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const actorId = userContext?.id;
    const accessSnapshot = this.buildEvidenceAccessSnapshot(evidence);
    const deleted = await this.repository.deleteEvidence(id);

    if (actorId && typeof this.repository.logEvidenceAccess === "function") {
      await this.repository
        .logEvidenceAccess({
          evidenceId: id,
          userId: actorId,
          action: EVIDENCE_ACCESS_ACTION.DELETE,
          ...accessSnapshot,
        })
        .catch((err) => {
          console.warn(
            "[IncidentService] Không thể ghi log DELETE bằng chứng:",
            err?.message || err,
          );
        });
    }

    if (evidence.storageKey) {
      const stillReferenced = await this.isStorageKeyReferencedElsewhere(
        evidence.storageKey,
        [id],
      );
      if (!stillReferenced) {
        await this.storage.deleteObject(evidence.storageKey);
      }
    }
    return deleted;
  }

  async batchDeleteEvidences(
    dto: BatchDeleteEvidencesDto,
    userContext?: IncidentUserContext,
  ): Promise<BatchDeleteEvidencesResultDto> {
    const uniqueIds = Array.from(new Set(dto.ids));
    const siteFilter = this.resolveAllowedSiteIds(userContext);

    if (siteFilter !== undefined && siteFilter.length === 0) {
      return {
        total: uniqueIds.length,
        deletedCount: 0,
        deletedIds: [],
        skippedIds: uniqueIds,
      };
    }

    const foundEvidences = await this.repository.findEvidencesByIds(uniqueIds);
    const foundMap = new Map<string, any>(
      foundEvidences.map((ev: any) => [ev.id, ev]),
    );

    const deletableEvidences: any[] = [];
    const skippedIds: string[] = [];

    for (const id of uniqueIds) {
      const ev = foundMap.get(id);
      if (!ev) {
        skippedIds.push(id);
        continue;
      }
      if (
        siteFilter !== undefined &&
        (!ev.incident?.siteId || !siteFilter.includes(ev.incident.siteId))
      ) {
        skippedIds.push(id);
        continue;
      }
      if (ev.incident?.status === INCIDENT_STATUS.CLOSED) {
        skippedIds.push(id);
        continue;
      }
      deletableEvidences.push(ev);
    }

    const deletableIds = deletableEvidences.map((ev) => ev.id);

    if (deletableIds.length > 0) {
      await this.repository.deleteEvidencesByIds(deletableIds);

      const actorId = userContext?.id;
      if (actorId && typeof this.repository.logEvidenceAccess === "function") {
        await Promise.allSettled(
          deletableEvidences.map((ev) =>
            this.repository.logEvidenceAccess({
              evidenceId: ev.id,
              userId: actorId,
              action: EVIDENCE_ACCESS_ACTION.DELETE,
              ...this.buildEvidenceAccessSnapshot(ev),
            }),
          ),
        );
      }

      const keysToCheck = Array.from(
        new Set(
          deletableEvidences
            .map((ev) => ev.storageKey)
            .filter((k): k is string => Boolean(k)),
        ),
      );

      await Promise.allSettled(
        keysToCheck.map(async (storageKey) => {
          const stillReferenced = await this.isStorageKeyReferencedElsewhere(
            storageKey,
            deletableIds,
          );
          if (!stillReferenced) {
            await this.storage.deleteObject(storageKey);
          }
        }),
      );
    }

    return {
      total: uniqueIds.length,
      deletedCount: deletableIds.length,
      deletedIds: deletableIds,
      skippedIds,
    };
  }

  async getEvidenceAccessLogs(
    evidenceId: string,
    query: EvidenceAccessLogsQueryDto = {},
    userContext?: IncidentUserContext,
  ): Promise<PaginatedResultDto<EvidenceAccessLogItemDto>> {
    const evidence = await this.repository.findEvidenceById(evidenceId);
    let resolvedSiteId: string | undefined;

    if (evidence) {
      this.assertEvidenceSiteAccess(evidence, userContext);
      resolvedSiteId = evidence.incident?.siteId ?? undefined;
    } else {
      const logScope =
        typeof this.repository.findEvidenceAccessLogSiteContext === "function"
          ? await this.repository.findEvidenceAccessLogSiteContext(evidenceId)
          : null;
      if (!logScope) {
        throw new AppError(
          "Không tìm thấy bằng chứng vi phạm",
          404,
          ERROR_CODE.EVIDENCE_NOT_FOUND,
        );
      }
      this.assertIncidentSiteAccess(logScope.siteId, userContext);
      resolvedSiteId = logScope.siteId ?? undefined;
    }

    const logsResult = await this.repository.findEvidenceAccessLogs(
      evidenceId,
      query,
    );

    if (!logsResult.data || logsResult.data.length === 0) {
      return logsResult;
    }

    const userMap = await this.fetchSiteUserMap(resolvedSiteId);
    if (userMap.size === 0) {
      return logsResult;
    }

    return {
      ...logsResult,
      data: logsResult.data.map((log) => {
        const matched = userMap.get(log.userId);
        const userName =
          matched?.fullName?.trim() || matched?.email?.trim() || log.userName;
        const userRole = matched?.role?.trim() || log.userRole;
        return {
          ...log,
          ...(userName ? { userName } : {}),
          ...(userRole ? { userRole } : {}),
        };
      }),
    };
  }

  // ── Evidence Storage Abstraction Operations (BE-07) ────────────────────────
  /**
   * Sinh Presigned Upload PUT URL để AI Vision / Client tải trực tiếp tệp lên Object Storage (MinIO/S3)
   */
  async requestEvidenceUploadUrl(
    dto: RequestEvidenceUploadUrlDto,
    _actorId: string,
    userContext?: IncidentUserContext,
  ): Promise<EvidenceUploadUrlResponseDto> {
    const incident = await this.getIncidentById(dto.incidentId, userContext);
    this.assertEvidenceSiteAccess({ incident }, userContext);

    if (incident.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể tải lên bằng chứng cho sự cố đã đóng",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    // Luôn ưu tiên siteId chính xác từ sự cố trong CSDL
    const storageKey = this.storage.generateStorageKey({
      siteId: incident.siteId || dto.siteId || "",
      cameraId: dto.cameraId,
      incidentId: dto.incidentId,
      evidenceType: dto.evidenceType,
      originalFileName: dto.fileName,
    });

    const expiresInSeconds = dto.expiresInSeconds || 900; // Mặc định 15 phút
    const uploadUrl = await this.storage.getPresignedUploadUrl(
      storageKey,
      dto.mimeType,
      expiresInSeconds,
    );

    return {
      uploadUrl,
      storageKey,
      expiresInSeconds,
    };
  }

  /**
   * Tải tệp trực tiếp (Direct Multipart Upload), tự động trích xuất metadata và tính toán SHA-256 Checksum
   */
  async uploadEvidenceDirect(
    dto: DirectUploadEvidenceDto,
    file: {
      buffer: Buffer;
      originalname: string;
      mimetype: string;
      size: number;
    },
    _actorId: string,
    userContext?: IncidentUserContext,
  ) {
    if (!file || !file.buffer || file.buffer.length === 0) {
      throw new AppError(
        "Tệp tải lên không hợp lệ hoặc dữ liệu rỗng",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const incident = await this.getIncidentById(dto.incidentId, userContext);
    this.assertEvidenceSiteAccess({ incident }, userContext);
    if (incident.status === INCIDENT_STATUS.CLOSED) {
      throw new AppError(
        "Không thể đính kèm bằng chứng vào sự cố đã đóng",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const sanitizedOriginalName =
      typeof file.originalname === "string" ? file.originalname.trim() : "";
    if (!sanitizedOriginalName || sanitizedOriginalName.length > 255) {
      throw new AppError(
        "Tên tệp tải lên không hợp lệ hoặc vượt quá 255 ký tự",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (
      dto.evidenceType !== EVIDENCE_TYPE.SNAPSHOT &&
      dto.evidenceType !== EVIDENCE_TYPE.REFERENCE_SNAPSHOT
    ) {
      throw new AppError(
        "Loại bằng chứng tải lên trực tiếp chỉ hỗ trợ ảnh (SNAPSHOT | REFERENCE_SNAPSHOT); video phải tải qua Presigned URL",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const rawMime = (file.mimetype || "").split(";")[0].trim().toLowerCase();
    const normalizedMime = rawMime === "image/jpg" ? "image/jpeg" : rawMime;
    if (
      !(SUPPORTED_IMAGE_MIME_TYPES as readonly string[]).includes(normalizedMime)
    ) {
      throw new AppError(
        "Định dạng tệp tải lên không được hỗ trợ hoặc không an toàn (chỉ chấp nhận JPEG, PNG, WebP, AVIF, GIF, TIFF)",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    // 1. Xác thực và trích xuất metadata hình ảnh bằng Sharp TRƯỚC khi đẩy lên storage
    const { metadata } = await imageProcessingService.validateImageBuffer(
      file.buffer,
    );
    const safeRasterFormats = new Set([
      "jpeg",
      "jpg",
      "png",
      "webp",
      "avif",
      "gif",
      "tiff",
      "tif",
      "heif",
      "heic",
    ]);
    const detectedFormat = (metadata.format || "").toLowerCase();
    if (!safeRasterFormats.has(detectedFormat)) {
      throw new AppError(
        `Định dạng hình ảnh '${detectedFormat || "unknown"}' không được phép tải lên`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
    const width = metadata.width ?? null;
    const height = metadata.height ?? null;

    const storageKey = this.storage.generateStorageKey({
      siteId: incident.siteId,
      cameraId: dto.cameraId,
      incidentId: dto.incidentId,
      evidenceType: dto.evidenceType,
      originalFileName: sanitizedOriginalName,
    });

    // 2. Đẩy buffer đã xác thực lên Object Storage (MinIO / S3) và tính SHA-256
    const uploadResult = await this.storage.uploadBuffer(
      storageKey,
      file.buffer,
      normalizedMime || file.mimetype,
    );

    // 3. Lưu bản ghi bằng chứng vào CSDL ppe_incident_db
    return this.repository.createEvidence({
      incidentId: dto.incidentId,
      cameraId: dto.cameraId,
      evidenceType: dto.evidenceType,
      storageKey,
      fileName: sanitizedOriginalName,
      mimeType: normalizedMime || file.mimetype,
      fileSize: uploadResult.fileSize,
      capturedAt: dto.capturedAt || new Date(),
      metadata: {
        width,
        height,
        checksum: uploadResult.checksum,
        aiDetections: dto.aiDetections ?? undefined,
      },
    });
  }

  /**
   * Sinh Presigned GET URL để tải hoặc xem tệp bằng chứng an toàn có hạn định,
   * đồng thời tự động ghi nhận nhật ký truy vết vào EvidenceAccessLog (Mục 1 & 2.1 D08.pdf)
   */
  async getEvidenceDownloadUrl(
    evidenceId: string,
    actorId?: string,
    expiresInSeconds: number = 3600,
    action: EvidenceAccessAction = EVIDENCE_ACCESS_ACTION.DOWNLOAD,
    userContext?: IncidentUserContext,
  ): Promise<EvidenceDownloadUrlResponseDto> {
    // 1. Chỉ tìm bằng chứng và kiểm tra quyền công trường, không truyền actorId vào getEvidenceById để tránh ghi log VIEW kép
    const evidence = await this.getEvidenceById(evidenceId, undefined, userContext);

    // 2. Sinh presigned URL với content-disposition tương ứng (inline vs attachment)
    const downloadUrl = await this.storage.getPresignedDownloadUrl(
      evidence.storageKey,
      expiresInSeconds,
      evidence.fileName,
      action,
    );

    // 3. Ghi nhận log truy vết theo đúng action thực tế được yêu cầu
    if (actorId && typeof this.repository.logEvidenceAccess === "function") {
      this.repository
        .logEvidenceAccess({
          evidenceId,
          userId: actorId,
          action,
          ...this.buildEvidenceAccessSnapshot(evidence),
        })
        .catch((err) => {
          console.warn(
            "[EvidenceStorage] Không thể ghi log truy vết bằng chứng:",
            err?.message || err,
          );
        });
    }

    return {
      downloadUrl,
      expiresInSeconds,
      fileName: evidence.fileName,
      mimeType: evidence.mimeType,
    };
  }

  /**
   * Tải trực tiếp binary hình ảnh bằng chứng từ MinIO/S3 phục vụ kênh cảnh báo nội bộ M2M (vd: Zalo Bot).
   * Ràng buộc chặt `evidence.incidentId === expectedIncidentId` để chống Cross-Site Evidence BOLA.
   */
  async getEvidenceBinaryForInternal(
    evidenceId: string,
    expectedIncidentId: string,
  ): Promise<{
    buffer: Buffer;
    mimeType: string;
    fileName: string;
  }> {
    const evidence = await this.repository.findEvidenceById(evidenceId);
    if (!evidence) {
      throw new AppError(
        "Không tìm thấy bằng chứng vi phạm",
        404,
        ERROR_CODE.EVIDENCE_NOT_FOUND,
      );
    }

    if (!expectedIncidentId || evidence.incidentId !== expectedIncidentId) {
      throw new AppError(
        "Bằng chứng không thuộc sự cố được yêu cầu",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    const ALLOWED_INTERNAL_EVIDENCE_IMAGE_MIMES = new Set([
      "image/jpeg",
      "image/jpg",
      "image/png",
      "image/webp",
      "image/gif",
    ]);
    const mimeType = (evidence.mimeType || "image/jpeg").toLowerCase();
    if (!ALLOWED_INTERNAL_EVIDENCE_IMAGE_MIMES.has(mimeType)) {
      throw new AppError(
        "Chỉ hỗ trợ tải tệp hình ảnh raster (JPEG, PNG, WEBP, GIF) cho kênh cảnh báo",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const MAX_INTERNAL_IMAGE_BYTES = 10 * 1024 * 1024;
    if (
      evidence.fileSize !== undefined &&
      evidence.fileSize !== null &&
      Number(evidence.fileSize) > MAX_INTERNAL_IMAGE_BYTES
    ) {
      throw new AppError(
        "Kích thước ảnh bằng chứng vượt quá giới hạn tối đa 10MB",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const buffer = await (this.storage.getObjectBuffer as any)(
      evidence.storageKey,
      MAX_INTERNAL_IMAGE_BYTES,
    );
    if (!buffer || buffer.length === 0 || buffer.length > MAX_INTERNAL_IMAGE_BYTES) {
      throw new AppError(
        "Kích thước ảnh bằng chứng không hợp lệ hoặc vượt quá giới hạn 10MB",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    return {
      buffer,
      mimeType,
      fileName: evidence.fileName || "evidence.jpg",
    };
  }

  /**
   * Kiểm tra tính toàn vẹn pháp lý (Tamper Evidence Checksum Verification)
   * Tải tệp từ MinIO/S3 và đối chiếu mã băm SHA-256 với giá trị lưu trong CSDL
   */
  async verifyEvidenceIntegrity(
    evidenceId: string,
    userContext?: IncidentUserContext,
    actorId?: string,
  ): Promise<VerifyEvidenceChecksumResponseDto> {
    const evidence = await this.getEvidenceById(evidenceId, undefined, userContext);
    const expectedChecksum = evidence.metadata?.checksum;

    if (!expectedChecksum) {
      throw new AppError(
        "Bằng chứng này chưa có mã băm toàn vẹn (checksum) được ghi nhận trong CSDL",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const verifyResult = await this.storage.verifyChecksum(
      evidence.storageKey,
      expectedChecksum,
    );

    const resolvedActorId = actorId || userContext?.id;
    if (
      resolvedActorId &&
      typeof this.repository.logEvidenceAccess === "function"
    ) {
      this.repository
        .logEvidenceAccess({
          evidenceId,
          userId: resolvedActorId,
          action: EVIDENCE_ACCESS_ACTION.VERIFY,
          ...this.buildEvidenceAccessSnapshot(evidence),
        })
        .catch((err) => {
          console.warn(
            "[IncidentService] Không thể ghi log VERIFY bằng chứng:",
            err?.message || err,
          );
        });
    }

    return {
      evidenceId,
      expectedChecksum,
      actualChecksum: verifyResult.actualChecksum,
      isValid: verifyResult.isValid,
      verifiedAt: new Date().toISOString(),
    };
  }
}

export const incidentService = new IncidentService();
