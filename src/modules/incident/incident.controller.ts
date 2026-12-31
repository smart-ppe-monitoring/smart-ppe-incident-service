import { Request, Response, NextFunction } from "express";
import { IncidentService, incidentService } from "./incident.service";
import {
  CreateIncidentDto,
  UpdateIncidentDto,
  IncidentQueryDto,
  IncidentStatusCountsQueryDto,
  FeedbackDatasetQueryDto,
  ExportYoloDatasetDto,
  ReviewIncidentDto,
  BatchReviewIncidentDto,
  ResolveIncidentDto,
  CloseIncidentDto,
  CreateIncidentAssignmentDto,
  BatchAssignIncidentsDto,
  BatchResolveIncidentsDto,
  BatchCloseIncidentsDto,
  CreateIncidentCommentDto,
  CreateEvidenceDto,
  EvidenceQueryDto,
  EvidenceSummaryQueryDto,
  EvidenceAccessLogsQueryDto,
  BatchDeleteEvidencesDto,
} from "./incident.dto";
import {
  RequestEvidenceUploadUrlDto,
  DirectUploadEvidenceDto,
  DownloadUrlQueryDto,
} from "./evidence-storage.dto";
import { EVIDENCE_ACCESS_ACTION } from "../../common/constants/incident.constant";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";

function getActorId(req: Request): string {
  return req.user?.id || "";
}

export class IncidentController {
  private readonly service: IncidentService;

  constructor(service?: IncidentService) {
    this.service = service || incidentService;
  }

  // ── Incident CRUD ──────────────────────────────────────────────────────────
  createIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const actorId = getActorId(req);
      const body = req.body as CreateIncidentDto;
      const result = await this.service.createIncident(
        body,
        actorId,
        undefined,
        req.user,
      );
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findIncidentById = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.getIncidentById(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findAllIncidents = async (
    req: Request<unknown, unknown, unknown, IncidentQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const query = req.query;
      const result = await this.service.getAllIncidents(query, req.user);
      res.json({
        success: true,
        data: result.data,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  getStatusCounts = async (
    req: Request<unknown, unknown, unknown, IncidentStatusCountsQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const result = await this.service.getStatusCounts(req.query, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getAnalyticsSummary = async (
    req: Request<unknown, unknown, unknown, IncidentStatusCountsQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const result = await this.service.getAnalyticsSummary(req.query, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getFeedbackDataset = async (
    req: Request<unknown, unknown, unknown, FeedbackDatasetQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const result = await this.service.getFeedbackDataset(req.query, req.user);
      res.json({
        success: true,
        data: result.data,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  exportYoloDataset = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const actorId = getActorId(req);
      const body = req.body as ExportYoloDatasetDto;
      const result = await this.service.exportYoloDatasetZip(
        body,
        actorId,
        req.user,
      );
      res.json({
        success: true,
        message:
          result.includedCount > 0
            ? `Đã đóng gói ${result.includedCount} mẫu YOLO Dataset tái huấn luyện`
            : "Không có mẫu ảnh hợp lệ nào khớp bộ lọc để đóng gói",
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  updateIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const body = req.body as UpdateIncidentDto;
      const result = await this.service.updateIncident(id, body, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  deleteIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const result = await this.service.deleteIncident(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Lifecycle Transitions ──────────────────────────────────────────────────
  reviewIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const actorId = getActorId(req);
      const body = req.body as ReviewIncidentDto;
      const result = await this.service.reviewIncident(
        id,
        body,
        actorId,
        req.user,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  batchReviewIncidents = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const actorId = getActorId(req);
      const body = req.body as BatchReviewIncidentDto;
      const result = await this.service.batchReviewIncidents(
        body,
        actorId,
        req.user,
      );
      res.json({
        success: true,
        message: `Đã duyệt thành công ${result.updatedCount}/${result.total} sự cố`,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  batchAssignIncidents = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const actorId = getActorId(req);
      const body = req.body as BatchAssignIncidentsDto;
      const result = await this.service.batchAssignIncidents(
        body,
        actorId,
        req.user,
      );
      res.json({
        success: true,
        message: `Đã phân công thành công ${result.assignedCount}/${result.total} sự cố`,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  batchResolveIncidents = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const actorId = getActorId(req);
      const role = req.user?.role || "USER";
      const body = req.body as BatchResolveIncidentsDto;
      const result = await this.service.batchResolveIncidents(
        body,
        actorId,
        role,
        req.user,
      );
      res.json({
        success: true,
        message: `Đã xử lý khắc phục thành công ${result.resolvedCount}/${result.total} sự cố`,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  batchCloseIncidents = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const actorId = getActorId(req);
      const role = req.user?.role || "USER";
      const body = req.body as BatchCloseIncidentsDto;
      const result = await this.service.batchCloseIncidents(
        body,
        actorId,
        role,
        req.user,
      );
      res.json({
        success: true,
        message: `Đã đóng hồ sơ thành công ${result.closedCount}/${result.total} sự cố`,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  resolveIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const actorId = getActorId(req);
      const role = req.user?.role || "USER";
      const body = req.body as ResolveIncidentDto;
      const result = await this.service.resolveIncident(
        id,
        body,
        actorId,
        role,
        req.user,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  closeIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const actorId = getActorId(req);
      const role = req.user?.role || "USER";
      const body = req.body as CloseIncidentDto;
      const result = await this.service.closeIncident(
        id,
        body,
        actorId,
        role,
        req.user,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Assignment & Comments ──────────────────────────────────────────────────
  assignIncident = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const actorId = getActorId(req);
      const body = req.body as CreateIncidentAssignmentDto;
      const result = await this.service.assignIncident(
        id,
        body,
        actorId,
        req.user,
      );
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getIncidentAssignments = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.getIncidentAssignments(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  addIncidentComment = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const actorId = getActorId(req);
      const body = req.body as CreateIncidentCommentDto;
      const result = await this.service.addIncidentComment(
        id,
        body,
        actorId,
        {
          fullName: (req.user as any)?.fullName,
          email: req.user?.email,
          role: req.user?.role,
        },
        req.user,
      );
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getIncidentComments = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.getIncidentComments(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Evidence Endpoints ─────────────────────────────────────────────────────
  addEvidence = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const body = req.body as CreateEvidenceDto;
      const result = await this.service.addEvidence(id, body, req.user);
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findEvidenceById = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const actorId = req.user?.id;
      const result = await this.service.getEvidenceById(id, actorId, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  findAllEvidences = async (
    req: Request<unknown, unknown, unknown, EvidenceQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const query = req.query;
      const result = await this.service.getAllEvidences(query, req.user);
      res.json({
        success: true,
        data: result.data,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  getEvidencesSummary = async (
    req: Request<unknown, unknown, unknown, EvidenceSummaryQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const result = await this.service.getEvidencesSummary(
        req.query,
        req.user,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  deleteEvidence = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      const result = await this.service.deleteEvidence(id, req.user);
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  batchDeleteEvidences = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as BatchDeleteEvidencesDto;
      const result = await this.service.batchDeleteEvidences(body, req.user);
      res.json({
        success: true,
        message: `Đã xóa thành công ${result.deletedCount}/${result.total} bằng chứng`,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getEvidenceAccessLogs = async (
    req: Request<{ id: string }, unknown, unknown, EvidenceAccessLogsQueryDto>,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.getEvidenceAccessLogs(
        id,
        req.query,
        req.user,
      );
      res.json({
        success: true,
        data: result.data,
        meta: result.meta,
      });
    } catch (error) {
      next(error);
    }
  };

  // ── Evidence Storage Operations (BE-07) ────────────────────────────────────
  requestEvidenceUploadUrl = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const actorId = getActorId(req);
      const body = req.body as RequestEvidenceUploadUrlDto;
      const result = await this.service.requestEvidenceUploadUrl(
        body,
        actorId,
        req.user,
      );
      res.status(200).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  uploadEvidenceDirect = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      if (!req.file) {
        throw new AppError(
          "Vui lòng đính kèm tệp tin bằng chứng (file)",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      const actorId = getActorId(req);
      const body = req.body as DirectUploadEvidenceDto;
      const result = await this.service.uploadEvidenceDirect(
        body,
        req.file,
        actorId,
        req.user,
      );
      res.status(201).json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getEvidenceDownloadUrl = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const actorId = req.user?.id;
      const query = req.query as unknown as DownloadUrlQueryDto;
      const expiresIn = query.expiresInSeconds
        ? Number(query.expiresInSeconds)
        : 900;
      const action = query.action || EVIDENCE_ACCESS_ACTION.VIEW;
      const result = await this.service.getEvidenceDownloadUrl(
        id,
        actorId,
        expiresIn,
        action,
        req.user,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getInternalEvidenceContent = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const incidentId = String(req.query.incidentId || "");
      const result = await this.service.getEvidenceBinaryForInternal(id, incidentId);
      res.setHeader("Content-Type", result.mimeType);
      res.setHeader("Content-Length", String(result.buffer.length));
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "private, no-store");
      res.setHeader(
        "X-Evidence-Filename",
        encodeURIComponent(result.fileName),
      );
      res.status(200).send(result.buffer);
    } catch (error) {
      next(error);
    }
  };

  verifyEvidenceIntegrity = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { id } = req.params;
      const result = await this.service.verifyEvidenceIntegrity(
        id,
        req.user,
        req.user?.id,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };
}

export const incidentController = new IncidentController();
