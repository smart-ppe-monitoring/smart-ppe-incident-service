import { Router } from "express";
import { incidentController } from "./incident.controller";
import { authMiddleware } from "../../middlewares/auth.middleware";
import { maintenanceGuard } from "../../middlewares/maintenance.middleware";
import { requireInternalServiceToken } from "../../middlewares/internal-auth.middleware";
import { requirePermission, requireAnyPermission } from "../../middlewares/permission.middleware";
import { validate } from "../../middlewares/validate.middleware";
import { uploadImageMiddleware } from "../../middlewares/upload.middleware";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import {
  incidentIdParamSchema,
  evidenceIdParamSchema,
  createIncidentSchema,
  updateIncidentSchema,
  incidentQuerySchema,
  incidentStatusCountsQuerySchema,
  feedbackDatasetQuerySchema,
  exportYoloDatasetSchema,
  batchReviewIncidentsSchema,
  batchAssignIncidentsSchema,
  batchResolveIncidentsSchema,
  batchCloseIncidentsSchema,
  reviewIncidentSchema,
  resolveIncidentSchema,
  closeIncidentSchema,
  createIncidentAssignmentSchema,
  createIncidentCommentSchema,
  createEvidenceSchema,
  evidenceQuerySchema,
  evidenceSummaryQuerySchema,
  evidenceAccessLogsQuerySchema,
  batchDeleteEvidencesSchema,
  internalEvidenceContentQuerySchema,
} from "./incident.validation";
import {
  requestEvidenceUploadUrlSchema,
  directUploadEvidenceSchema,
  downloadUrlQuerySchema,
} from "./evidence-storage.validation";

// ── Internal M2M Incident Routes (/api/v1/incidents/internal) ────────────────
export const incidentInternalRouter = Router();

incidentInternalRouter.get(
  "/analytics-summary",
  requireInternalServiceToken,
  validate(incidentStatusCountsQuerySchema, "query"),
  incidentController.getAnalyticsSummary,
);

incidentInternalRouter.get(
  "/evidences/:id/content",
  requireInternalServiceToken,
  validate(evidenceIdParamSchema, "params"),
  validate(internalEvidenceContentQuerySchema, "query"),
  incidentController.getInternalEvidenceContent,
);

incidentInternalRouter.get(
  "/:id",
  requireInternalServiceToken,
  validate(incidentIdParamSchema, "params"),
  incidentController.findIncidentById,
);

// ── Incident Routes (/api/v1/incidents) ──────────────────────────────────────
export const incidentRouter = Router();

incidentRouter.get(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(incidentQuerySchema, "query"),
  incidentController.findAllIncidents,
);

incidentRouter.post(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_MANAGE),
  validate(createIncidentSchema),
  incidentController.createIncident,
);

incidentRouter.post(
  "/batch-review",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_REVIEW),
  validate(batchReviewIncidentsSchema),
  incidentController.batchReviewIncidents,
);

incidentRouter.post(
  "/batch-assign",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_MANAGE),
  validate(batchAssignIncidentsSchema),
  incidentController.batchAssignIncidents,
);

incidentRouter.post(
  "/batch-resolve",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  validate(batchResolveIncidentsSchema),
  incidentController.batchResolveIncidents,
);

incidentRouter.post(
  "/batch-close",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_MANAGE),
  validate(batchCloseIncidentsSchema),
  incidentController.batchCloseIncidents,
);

incidentRouter.get(
  "/status-counts",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(incidentStatusCountsQuerySchema, "query"),
  incidentController.getStatusCounts,
);

incidentRouter.get(
  "/analytics-summary",
  authMiddleware,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.PPE_INCIDENT_READ,
    PERMISSIONS.PPE_REPORTING_READ,
  ),
  validate(incidentStatusCountsQuerySchema, "query"),
  incidentController.getAnalyticsSummary,
);

incidentRouter.get(
  "/internal/analytics-summary",
  requireInternalServiceToken,
  validate(incidentStatusCountsQuerySchema, "query"),
  incidentController.getAnalyticsSummary,
);

incidentRouter.get(
  "/feedback-dataset",
  authMiddleware,
  maintenanceGuard(),
  requireAnyPermission(
    PERMISSIONS.PPE_INCIDENT_READ,
    PERMISSIONS.PPE_AI_METRICS_READ,
  ),
  validate(feedbackDatasetQuerySchema, "query"),
  incidentController.getFeedbackDataset,
);

incidentRouter.post(
  "/feedback-dataset/export-yolo",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_MODEL_MANAGE),
  validate(exportYoloDatasetSchema),
  incidentController.exportYoloDataset,
);

// Internal M2M endpoint cho Notification Service tra cứu sự cố & tải ảnh bằng chứng (MUST stay before /:id param route)
incidentRouter.get(
  "/internal/evidences/:id/content",
  requireInternalServiceToken,
  validate(evidenceIdParamSchema, "params"),
  validate(internalEvidenceContentQuerySchema, "query"),
  incidentController.getInternalEvidenceContent,
);

incidentRouter.get(
  "/internal/:id",
  requireInternalServiceToken,
  validate(incidentIdParamSchema, "params"),
  incidentController.findIncidentById,
);

incidentRouter.get(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(incidentIdParamSchema, "params"),
  incidentController.findIncidentById,
);

incidentRouter.put(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  validate(incidentIdParamSchema, "params"),
  validate(updateIncidentSchema),
  incidentController.updateIncident,
);

incidentRouter.delete(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_DELETE),
  validate(incidentIdParamSchema, "params"),
  incidentController.deleteIncident,
);

// ── Incident Lifecycle Transitions ─────────────────────────────────────────
incidentRouter.post(
  "/:id/review",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_REVIEW),
  validate(incidentIdParamSchema, "params"),
  validate(reviewIncidentSchema),
  incidentController.reviewIncident,
);

incidentRouter.post(
  "/:id/resolve",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  validate(incidentIdParamSchema, "params"),
  validate(resolveIncidentSchema),
  incidentController.resolveIncident,
);

incidentRouter.post(
  "/:id/close",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_MANAGE),
  validate(incidentIdParamSchema, "params"),
  validate(closeIncidentSchema),
  incidentController.closeIncident,
);

// ── Incident Assignments & Comments ────────────────────────────────────────
incidentRouter.get(
  "/:id/assignments",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(incidentIdParamSchema, "params"),
  incidentController.getIncidentAssignments,
);

incidentRouter.post(
  "/:id/assignments",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_MANAGE),
  validate(incidentIdParamSchema, "params"),
  validate(createIncidentAssignmentSchema),
  incidentController.assignIncident,
);

incidentRouter.get(
  "/:id/comments",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(incidentIdParamSchema, "params"),
  incidentController.getIncidentComments,
);

incidentRouter.post(
  "/:id/comments",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  validate(incidentIdParamSchema, "params"),
  validate(createIncidentCommentSchema),
  incidentController.addIncidentComment,
);

// ── Incident Evidences (Nested) ─────────────────────────────────────────────
incidentRouter.post(
  "/:id/evidences",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  validate(incidentIdParamSchema, "params"),
  validate(createEvidenceSchema),
  incidentController.addEvidence,
);

// ── Evidence Direct Routes (/api/v1/evidences) ───────────────────────────────
export const evidenceRouter = Router();

// Presigned Upload URL cho AI pipeline hoặc client
evidenceRouter.post(
  "/upload-url",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  validate(requestEvidenceUploadUrlSchema),
  incidentController.requestEvidenceUploadUrl,
);

// Direct Multipart Upload (nhận file buffer, trích xuất metadata và lưu MinIO)
evidenceRouter.post(
  "/direct-upload",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_UPDATE),
  uploadImageMiddleware.single("file"),
  validate(directUploadEvidenceSchema),
  incidentController.uploadEvidenceDirect,
);

evidenceRouter.get(
  "/summary",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(evidenceSummaryQuerySchema, "query"),
  incidentController.getEvidencesSummary,
);

evidenceRouter.post(
  "/batch-delete",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_DELETE),
  validate(batchDeleteEvidencesSchema),
  incidentController.batchDeleteEvidences,
);

evidenceRouter.get(
  "/",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(evidenceQuerySchema, "query"),
  incidentController.findAllEvidences,
);

evidenceRouter.get(
  "/:id/access-logs",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(evidenceIdParamSchema, "params"),
  validate(evidenceAccessLogsQuerySchema, "query"),
  incidentController.getEvidenceAccessLogs,
);

evidenceRouter.get(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(evidenceIdParamSchema, "params"),
  incidentController.findEvidenceById,
);

// Presigned Download / View URL
evidenceRouter.get(
  "/:id/download-url",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(evidenceIdParamSchema, "params"),
  validate(downloadUrlQuerySchema, "query"),
  incidentController.getEvidenceDownloadUrl,
);

// Xác thực tính toàn vẹn pháp lý (Tamper Evidence Checksum Verification - Mục 1 & 2.1 D08.pdf)
evidenceRouter.get(
  "/:id/verify-checksum",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_READ),
  validate(evidenceIdParamSchema, "params"),
  incidentController.verifyEvidenceIntegrity,
);

evidenceRouter.delete(
  "/:id",
  authMiddleware,
  maintenanceGuard(),
  requirePermission(PERMISSIONS.PPE_INCIDENT_DELETE),
  validate(evidenceIdParamSchema, "params"),
  incidentController.deleteEvidence,
);
