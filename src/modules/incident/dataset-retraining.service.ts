import { uuidv7 } from "uuidv7";
import {
  EVIDENCE_TYPE,
} from "../../common/constants/incident.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import { ROLES } from "../../common/constants/role.constant";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  EvidenceStorageService,
  evidenceStorageService,
} from "../../common/services/evidence-storage.service";
import {
  datasetExportsTotal,
  datasetSamplesStagedTotal,
  serviceLogger,
} from "../../common/observability";
import {
  IncidentRepository,
  incidentRepository,
} from "./incident.repository";
import {
  ExportYoloDatasetDto,
  ExportYoloDatasetResultDto,
  FeedbackDatasetLabel,
  IncidentUserContext,
} from "./incident.dto";
import {
  buildYoloClassMap,
  buildYoloDataYaml,
  buildZipArchive,
  convertDetectionsToYoloTxt,
  sha256Hex,
  ZipArchiveEntry,
} from "./yolo-dataset.helper";

const MAX_EXPORT_IMAGE_BYTES = 15 * 1024 * 1024;
const DEFAULT_EXPORT_EXPIRES_S = 3600;
const EXPORT_DOWNLOAD_CONCURRENCY = 5;

export interface StageReviewedIncidentResult {
  staged: boolean;
  reason?: string;
  bucket?: string;
  imageKey?: string;
  labelKey?: string;
  metaKey?: string;
}

function resolveLabelFolder(label: FeedbackDatasetLabel): "false_alarm" | "true_violation" {
  return label === "FALSE_ALARM" ? "false_alarm" : "true_violation";
}

async function runWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  const runners = Array.from(
    { length: Math.min(Math.max(limit, 1), items.length) },
    async () => {
      while (nextIndex < items.length) {
        const current = nextIndex++;
        results[current] = await worker(items[current], current);
      }
    },
  );
  await Promise.all(runners);
  return results;
}

export class DatasetRetrainingService {
  constructor(
    private readonly repository: IncidentRepository = incidentRepository,
    private readonly storage: EvidenceStorageService = evidenceStorageService,
  ) {}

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
    const ids = new Set<string>();
    if (typeof userContext.siteId === "string" && userContext.siteId.trim()) {
      ids.add(userContext.siteId.trim());
    }
    if (Array.isArray(userContext.siteIds)) {
      for (const s of userContext.siteIds) {
        if (typeof s === "string" && s.trim()) ids.add(s.trim());
      }
    }
    return Array.from(ids);
  }

  /**
   * Auto-stage a reviewed incident's clean RAW_FRAME + YOLO pre-label + metadata
   * into `ppe-datasets/staging/{siteId}/{false_alarm|true_violation}/{incidentId}.{jpg,txt,json}`.
   * Non-throwing so review APIs never fail if MinIO staging fails.
   */
  async stageReviewedIncident(
    incidentId: string,
    label: FeedbackDatasetLabel,
    reviewReason?: string | null,
    reviewedBy?: string | null,
  ): Promise<StageReviewedIncidentResult> {
    const folder = resolveLabelFolder(label);
    try {
      const incident = await this.repository.findIncidentById(incidentId);
      if (!incident) {
        datasetSamplesStagedTotal.inc({ label: folder, result: "skipped_no_raw" });
        return { staged: false, reason: "incident_not_found" };
      }

      const evidences = Array.isArray((incident as any).evidences)
        ? (incident as any).evidences
        : [];
      const rawEv = evidences.find(
        (e: any) => e?.evidenceType === EVIDENCE_TYPE.RAW_FRAME && e?.storageKey,
      );
      if (!rawEv) {
        datasetSamplesStagedTotal.inc({ label: folder, result: "skipped_no_raw" });
        serviceLogger.info("Dataset staging skipped: missing RAW_FRAME", {
          incidentId,
          label,
        });
        return { staged: false, reason: "missing_raw_frame" };
      }

      const snapshotEv =
        evidences.find((e: any) => e?.evidenceType === EVIDENCE_TYPE.SNAPSHOT) ||
        null;
      const aiDetections =
        (snapshotEv?.metadata?.aiDetections as Record<string, unknown> | null) ??
        null;
      const frameWidth =
        rawEv?.metadata?.width ?? snapshotEv?.metadata?.width ?? 1280;
      const frameHeight =
        rawEv?.metadata?.height ?? snapshotEv?.metadata?.height ?? 720;

      const { classNames, classToId } = buildYoloClassMap([aiDetections]);
      const yoloTxt = convertDetectionsToYoloTxt(aiDetections, classToId, {
        frameWidth,
        frameHeight,
      });

      const prefix = `staging/${incident.siteId}/${folder}/${incident.id}`;
      const imageKey = `${prefix}.jpg`;
      const labelKey = `${prefix}.txt`;
      const metaKey = `${prefix}.json`;

      const sidecarMeta = {
        incidentId: incident.id,
        siteId: incident.siteId,
        cameraId: incident.cameraId,
        label,
        violationType: incident.violationType,
        status: incident.status,
        reviewReason: reviewReason ?? null,
        reviewedBy: reviewedBy ?? null,
        stagedAt: new Date().toISOString(),
        needsRelabel: label === "FALSE_ALARM",
        sourceBucket: this.storage.getBucketName(),
        sourceStorageKey: rawEv.storageKey,
        classNames,
        frameResolution: { width: frameWidth, height: frameHeight },
        aiDetections,
      };

      await this.storage.copyEvidenceToDatasetBucket(rawEv.storageKey, imageKey);
      await this.storage.uploadDatasetBuffer(
        labelKey,
        Buffer.from(yoloTxt, "utf8"),
        "text/plain; charset=utf-8",
        { "incident-id": incident.id, label },
      );
      await this.storage.uploadDatasetBuffer(
        metaKey,
        Buffer.from(JSON.stringify(sidecarMeta, null, 2), "utf8"),
        "application/json; charset=utf-8",
        { "incident-id": incident.id, label },
      );

      datasetSamplesStagedTotal.inc({ label: folder, result: "staged" });
      serviceLogger.info("Dataset sample auto-staged to ppe-datasets", {
        incidentId,
        label,
        bucket: this.storage.getDatasetBucketName(),
        imageKey,
      });

      return {
        staged: true,
        bucket: this.storage.getDatasetBucketName(),
        imageKey,
        labelKey,
        metaKey,
      };
    } catch (err: any) {
      datasetSamplesStagedTotal.inc({ label: folder, result: "error" });
      serviceLogger.warn("Dataset auto-staging failed (non-blocking)", {
        incidentId,
        label,
        error: err?.message || String(err),
      });
      return {
        staged: false,
        reason: err?.message || "staging_error",
      };
    }
  }

  /**
   * Builds a standard Ultralytics YOLO `.zip` retraining archive, uploads it to
   * `ppe-datasets/exports/{YYYY}/{MM}/...zip`, and returns a presigned download URL.
   */
  async exportYoloDatasetZip(
    dto: ExportYoloDatasetDto,
    actorId: string,
    userContext?: IncidentUserContext,
  ): Promise<ExportYoloDatasetResultDto> {
    if (userContext && !this.isPrivilegedDatasetUser(userContext)) {
      throw new AppError(
        "Chỉ ADMIN hoặc tài khoản có quyền PPE_MODEL_MANAGE mới được xuất gói YOLO Dataset",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    const emptyFalseAlarmLabels = Boolean(dto.emptyFalseAlarmLabels);
    const includeSnapshotFallback = Boolean(dto.includeSnapshotFallback);
    const exportId = uuidv7();
    const exportedAt = new Date();
    const bucket = this.storage.getDatasetBucketName();

    const siteFilter = this.resolveAllowedSiteIds(userContext);
    if (
      siteFilter !== undefined &&
      (siteFilter.length === 0 ||
        (dto.siteId && !siteFilter.includes(dto.siteId)))
    ) {
      datasetExportsTotal.inc({ format: "yolo_zip", result: "empty" });
      return {
        exportId,
        bucket,
        storageKey: null,
        fileName: null,
        downloadUrl: null,
        expiresInSeconds: DEFAULT_EXPORT_EXPIRES_S,
        fileSize: 0,
        checksum: null,
        includedCount: 0,
        falseAlarmCount: 0,
        trueViolationCount: 0,
        rawFrameCount: 0,
        snapshotFallbackCount: 0,
        skippedMissingRawCount: 0,
        skippedStorageErrorCount: 0,
        totalMatched: 0,
        classNames: ["person", "helmet", "safety_vest"],
        emptyFalseAlarmLabels,
        includeSnapshotFallback,
        exportedAt: exportedAt.toISOString(),
      };
    }

    try {
      const { items, totalMatched } =
        await this.repository.findFeedbackDatasetForYoloExport(dto, siteFilter);

      let skippedMissingRawCount = 0;
      const candidates = items
        .map((item) => {
          if (item.rawFrameStorageKey) {
            return {
              item,
              imageStorageKey: item.rawFrameStorageKey,
              imageSource: "RAW_FRAME" as const,
            };
          }
          if (includeSnapshotFallback && item.snapshotStorageKey) {
            return {
              item,
              imageStorageKey: item.snapshotStorageKey,
              imageSource: "SNAPSHOT_FALLBACK" as const,
            };
          }
          skippedMissingRawCount += 1;
          return null;
        })
        .filter((entry): entry is NonNullable<typeof entry> => entry !== null);

      const { classNames, classToId } = buildYoloClassMap(
        candidates.map((c) => c.item.aiDetections),
      );

      if (candidates.length === 0) {
        datasetExportsTotal.inc({ format: "yolo_zip", result: "empty" });
        return {
          exportId,
          bucket,
          storageKey: null,
          fileName: null,
          downloadUrl: null,
          expiresInSeconds: DEFAULT_EXPORT_EXPIRES_S,
          fileSize: 0,
          checksum: null,
          includedCount: 0,
          falseAlarmCount: 0,
          trueViolationCount: 0,
          rawFrameCount: 0,
          snapshotFallbackCount: 0,
          skippedMissingRawCount,
          skippedStorageErrorCount: 0,
          totalMatched,
          classNames,
          emptyFalseAlarmLabels,
          includeSnapshotFallback,
          exportedAt: exportedAt.toISOString(),
        };
      }

      const downloaded = await runWithConcurrency(
        candidates,
        EXPORT_DOWNLOAD_CONCURRENCY,
        async (candidate) => {
          try {
            const buffer = await this.storage.getObjectBuffer(
              candidate.imageStorageKey,
              MAX_EXPORT_IMAGE_BYTES,
            );
            return { candidate, buffer, error: null as string | null };
          } catch (err: any) {
            return {
              candidate,
              buffer: null as Buffer | null,
              error: err?.message || "storage_read_error",
            };
          }
        },
      );

      let falseAlarmCount = 0;
      let trueViolationCount = 0;
      let rawFrameCount = 0;
      let snapshotFallbackCount = 0;
      let skippedStorageErrorCount = 0;

      const entries: ZipArchiveEntry[] = [];
      const manifestItems: Array<Record<string, unknown>> = [];

      for (const res of downloaded) {
        if (!res.buffer) {
          skippedStorageErrorCount += 1;
          continue;
        }

        const { item, imageSource, imageStorageKey } = res.candidate;
        const folder = resolveLabelFolder(item.label);
        const imagePath = `images/${folder}/${item.incidentId}.jpg`;
        const labelPath = `labels/${folder}/${item.incidentId}.txt`;

        const isEmptyLabel = item.label === "FALSE_ALARM" && emptyFalseAlarmLabels;
        const yoloTxt = convertDetectionsToYoloTxt(item.aiDetections, classToId, {
          frameWidth: item.evidenceWidth,
          frameHeight: item.evidenceHeight,
          emptyLabel: isEmptyLabel,
        });

        entries.push({
          name: imagePath,
          data: res.buffer,
          compress: false,
        });
        entries.push({
          name: labelPath,
          data: Buffer.from(yoloTxt, "utf8"),
          compress: true,
        });

        if (item.label === "FALSE_ALARM") falseAlarmCount += 1;
        else trueViolationCount += 1;

        if (imageSource === "RAW_FRAME") rawFrameCount += 1;
        else snapshotFallbackCount += 1;

        manifestItems.push({
          incidentId: item.incidentId,
          label: item.label,
          needsRelabel: item.label === "FALSE_ALARM",
          imageSource,
          sourceStorageKey: imageStorageKey,
          imagePath,
          labelPath,
          emptyLabel: isEmptyLabel,
          violationType: item.violationType,
          status: item.status,
          confidence: item.confidence,
          siteId: item.siteId,
          cameraId: item.cameraId,
          detectedAt:
            item.detectedAt instanceof Date
              ? item.detectedAt.toISOString()
              : item.detectedAt,
          reviewedBy: item.reviewedBy,
          reviewedAt:
            item.reviewedAt instanceof Date
              ? item.reviewedAt.toISOString()
              : item.reviewedAt,
          reviewReason: item.reviewReason,
          sha256: sha256Hex(res.buffer),
        });
      }

      const includedCount = manifestItems.length;
      if (includedCount === 0) {
        datasetExportsTotal.inc({ format: "yolo_zip", result: "empty" });
        return {
          exportId,
          bucket,
          storageKey: null,
          fileName: null,
          downloadUrl: null,
          expiresInSeconds: DEFAULT_EXPORT_EXPIRES_S,
          fileSize: 0,
          checksum: null,
          includedCount: 0,
          falseAlarmCount: 0,
          trueViolationCount: 0,
          rawFrameCount: 0,
          snapshotFallbackCount: 0,
          skippedMissingRawCount,
          skippedStorageErrorCount,
          totalMatched,
          classNames,
          emptyFalseAlarmLabels,
          includeSnapshotFallback,
          exportedAt: exportedAt.toISOString(),
        };
      }

      const dataYaml = buildYoloDataYaml(classNames);
      const manifest = {
        exportId,
        format: "ultralytics-yolo-v1",
        exportedAt: exportedAt.toISOString(),
        exportedBy: actorId,
        classNames,
        options: {
          maxSamples: dto.maxSamples ?? 200,
          label: dto.label ?? null,
          siteId: dto.siteId ?? null,
          cameraId: dto.cameraId ?? null,
          violationType: dto.violationType ?? null,
          emptyFalseAlarmLabels,
          includeSnapshotFallback,
        },
        summary: {
          totalMatched,
          includedCount,
          falseAlarmCount,
          trueViolationCount,
          rawFrameCount,
          snapshotFallbackCount,
          skippedMissingRawCount,
          skippedStorageErrorCount,
        },
        items: manifestItems,
      };
      const readmeText = [
        "Smart PPE Monitoring - YOLO Retraining Dataset Export",
        "=====================================================",
        `Export ID: ${exportId}`,
        `Exported At: ${exportedAt.toISOString()}`,
        `Total Samples: ${includedCount} (False Alarm: ${falseAlarmCount}, True Violation: ${trueViolationCount})`,
        `Image Sources: RAW_FRAME=${rawFrameCount}, SNAPSHOT_FALLBACK=${snapshotFallbackCount}`,
        "",
        "Structure:",
        "  data.yaml                  Ultralytics dataset definition",
        "  manifest.json              Traceability metadata, review reasons, SHA-256 checksums",
        "  images/false_alarm/        Clean raw frames from dismissed alerts (re-label recommended)",
        "  images/true_violation/     Clean raw frames from confirmed violations",
        "  labels/false_alarm/        YOLO pre-labels (or empty hard-negative .txt if enabled)",
        "  labels/true_violation/     YOLO pre-labels exported from AI detections",
        "",
        "Next Steps:",
        "  1. Import images/ and labels/ into CVAT or Roboflow to review/fix false_alarm boxes.",
        "  2. Split into train/val subsets before fine-tuning.",
        "  3. Train with: yolo detect train data=data.yaml model=yolo11s.pt epochs=50 imgsz=640",
        "",
      ].join("\n");

      entries.unshift(
        { name: "data.yaml", data: Buffer.from(dataYaml, "utf8"), compress: true },
        { name: "README.txt", data: Buffer.from(readmeText, "utf8"), compress: true },
        {
          name: "manifest.json",
          data: Buffer.from(JSON.stringify(manifest, null, 2), "utf8"),
          compress: true,
        },
      );

      const zipBuffer = buildZipArchive(entries, exportedAt);
      const yyyy = String(exportedAt.getUTCFullYear());
      const mm = String(exportedAt.getUTCMonth() + 1).padStart(2, "0");
      const dateStamp = exportedAt.toISOString().slice(0, 10);
      const labelSlug = dto.label ? dto.label.toLowerCase() : "all";
      const shortId = exportId.slice(0, 8);
      const fileName = `ppe_yolo_dataset_${labelSlug}_${dateStamp}_${shortId}.zip`;
      const storageKey = `exports/${yyyy}/${mm}/${fileName}`;

      const uploaded = await this.storage.uploadDatasetBuffer(
        storageKey,
        zipBuffer,
        "application/zip",
        {
          "export-id": exportId,
          "exported-by": actorId,
          "sample-count": String(includedCount),
        },
      );

      const downloadUrl = await this.storage.getDatasetPresignedDownloadUrl(
        uploaded.storageKey,
        DEFAULT_EXPORT_EXPIRES_S,
        fileName,
      );

      datasetExportsTotal.inc({ format: "yolo_zip", result: "success" });

      return {
        exportId,
        bucket,
        storageKey: uploaded.storageKey,
        fileName,
        downloadUrl,
        expiresInSeconds: DEFAULT_EXPORT_EXPIRES_S,
        fileSize: uploaded.fileSize,
        checksum: uploaded.checksum,
        includedCount,
        falseAlarmCount,
        trueViolationCount,
        rawFrameCount,
        snapshotFallbackCount,
        skippedMissingRawCount,
        skippedStorageErrorCount,
        totalMatched,
        classNames,
        emptyFalseAlarmLabels,
        includeSnapshotFallback,
        exportedAt: exportedAt.toISOString(),
      };
    } catch (err) {
      datasetExportsTotal.inc({ format: "yolo_zip", result: "error" });
      throw err;
    }
  }
}

export const datasetRetrainingService = new DatasetRetrainingService();
