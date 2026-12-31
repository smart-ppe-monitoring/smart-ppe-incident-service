import crypto from "node:crypto";
import path from "node:path";
import { uuidv7 } from "uuidv7";
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  DeleteObjectCommand,
  CopyObjectCommand,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { envConfig } from "../../config/env.config";
import { AppError } from "../errors/app-error";
import { ERROR_CODE } from "../errors/error-code";

export interface GenerateStorageKeyParams {
  siteId: string;
  cameraId: string;
  incidentId: string;
  evidenceType: string;
  originalFileName: string;
}

export interface UploadBufferResult {
  storageKey: string;
  fileSize: number;
  checksum: string;
}

export interface VerifyChecksumResult {
  isValid: boolean;
  actualChecksum: string;
  expectedChecksum: string;
}

export interface HeadEvidenceObjectResult {
  exists: boolean;
  contentLength: number;
  contentType?: string;
  sha256Checksum?: string;
  etag?: string;
}

export interface EvidenceStorageServiceOptions {
  presignClient?: S3Client;
  endpoint?: string;
  publicEndpoint?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  forcePathStyle?: boolean;
  datasetBucket?: string;
}

export class EvidenceStorageService {
  private readonly client: S3Client;
  private readonly presignClient: S3Client;
  private readonly bucketName: string;
  private readonly datasetBucketName: string;

  constructor(
    s3Client?: S3Client,
    bucket?: string,
    options?: EvidenceStorageServiceOptions,
  ) {
    this.bucketName = bucket || envConfig.minio.bucketEvidences || "ppe-evidences";
    this.datasetBucketName =
      options?.datasetBucket ||
      envConfig.minio.bucketDatasets ||
      "ppe-datasets";

    if (s3Client) {
      this.client = s3Client;
      this.presignClient = options?.presignClient || s3Client;
    } else {
      const minioConfig = envConfig.minio;
      const endpoint = (options?.endpoint ?? minioConfig.endpoint ?? "").trim();
      const publicEndpoint = (
        options?.publicEndpoint ??
        minioConfig.publicEndpoint ??
        ""
      ).trim();
      const accessKeyId = options?.accessKeyId ?? minioConfig.accessKeyId;
      const secretAccessKey =
        options?.secretAccessKey ?? minioConfig.secretAccessKey;
      const forcePathStyle =
        options?.forcePathStyle ?? minioConfig.forcePathStyle;
      const isMinio = Boolean(endpoint);

      if (isMinio) {
        // Cấu hình S3 Client kết nối tới MinIO S3 Object Storage (nội bộ Docker hoặc localhost)
        this.client = new S3Client({
          region: "us-east-1", // MinIO mặc định us-east-1
          endpoint,
          credentials: {
            accessKeyId,
            secretAccessKey,
          },
          forcePathStyle, // MinIO yêu cầu forcePathStyle = true
        });

        // Ký Presigned URL bằng publicEndpoint (nếu khác endpoint nội bộ) để giữ nguyên chữ ký SigV4 trên trình duyệt
        if (options?.presignClient) {
          this.presignClient = options.presignClient;
        } else if (publicEndpoint && publicEndpoint !== endpoint) {
          this.presignClient = new S3Client({
            region: "us-east-1",
            endpoint: publicEndpoint,
            credentials: {
              accessKeyId,
              secretAccessKey,
            },
            forcePathStyle,
          });
        } else {
          this.presignClient = this.client;
        }
      } else {
        // Fallback sang Cloudflare R2 nếu không dùng MinIO
        const r2 = envConfig.r2;
        this.client = new S3Client({
          region: "auto",
          endpoint: `https://${r2.accountId}.r2.cloudflarestorage.com`,
          credentials: {
            accessKeyId: r2.accessKeyId,
            secretAccessKey: r2.secretAccessKey,
          },
        });
        this.presignClient = options?.presignClient || this.client;
      }
    }
  }

  getBucketName(): string {
    return this.bucketName;
  }

  getDatasetBucketName(): string {
    return this.datasetBucketName;
  }

  /**
   * Sao chép tệp bằng chứng (vd: raw_frame) từ bucket bằng chứng sang bucket dataset tái huấn luyện.
   */
  async copyEvidenceToDatasetBucket(
    sourceStorageKey: string,
    destStorageKey: string,
  ): Promise<void> {
    const encodedSource = sourceStorageKey
      .replace(/^\/+/, "")
      .split("/")
      .map((seg) => encodeURIComponent(seg))
      .join("/");
    const command = new CopyObjectCommand({
      Bucket: this.datasetBucketName,
      Key: destStorageKey.replace(/^\/+/, ""),
      CopySource: `${this.bucketName}/${encodedSource}`,
    });
    await this.client.send(command, {
      abortSignal: AbortSignal.timeout(15_000),
    });
  }

  /**
   * Tải buffer dữ liệu (nhãn YOLO, metadata sidecar, gói ZIP export) lên bucket dataset.
   */
  async uploadDatasetBuffer(
    storageKey: string,
    buffer: Buffer,
    mimeType: string,
    metadata?: Record<string, string>,
  ): Promise<UploadBufferResult> {
    const checksum = this.calculateSha256(buffer);
    const cleanKey = storageKey.replace(/^\/+/, "");

    const command = new PutObjectCommand({
      Bucket: this.datasetBucketName,
      Key: cleanKey,
      Body: buffer,
      ContentType: mimeType,
      Metadata: {
        "sha256-checksum": checksum,
        ...(metadata || {}),
      },
    });

    await this.client.send(command, {
      abortSignal: AbortSignal.timeout(30_000),
    });

    return {
      storageKey: cleanKey,
      fileSize: buffer.length,
      checksum,
    };
  }

  /**
   * Sinh Presigned GET URL để tải gói dataset từ bucket `ppe-datasets`.
   */
  async getDatasetPresignedDownloadUrl(
    storageKey: string,
    expiresInSeconds: number = 3600,
    originalFileName?: string,
  ): Promise<string> {
    let contentDisposition: string | undefined = undefined;
    if (originalFileName) {
      const asciiFallback = originalFileName
        .replace(/[^\x20-\x7E]/g, "_")
        .replace(/["\\]/g, "");
      const utf8Encoded = encodeURIComponent(originalFileName);
      contentDisposition = `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
    }

    const command = new GetObjectCommand({
      Bucket: this.datasetBucketName,
      Key: storageKey.replace(/^\/+/, ""),
      ResponseContentDisposition: contentDisposition,
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Sinh storageKey chuẩn hóa có phân cấp ngày tháng và thông tin công trường, camera, sự cố
   * Cấu trúc: evidences/{siteId}/{cameraId}/{YYYY}/{MM}/{DD}/{incidentId}/{evidenceType}_{timestamp}_{uuid}.{ext}
   */
  generateStorageKey(params: GenerateStorageKeyParams): string {
    const now = new Date();
    const year = now.getUTCFullYear();
    const month = String(now.getUTCMonth() + 1).padStart(2, "0");
    const day = String(now.getUTCDate()).padStart(2, "0");
    const timestamp = Date.now();
    const uniqueId = uuidv7();

    const rawExt = path.extname(params.originalFileName || "").toLowerCase();
    const ext = rawExt && /^\.[a-z0-9]+$/i.test(rawExt) ? rawExt : ".jpg";

    const cleanType = (params.evidenceType || "SNAPSHOT").toUpperCase();

    return `evidences/${params.siteId}/${params.cameraId}/${year}/${month}/${day}/${params.incidentId}/${cleanType}_${timestamp}_${uniqueId}${ext}`;
  }

  /**
   * Tính toán chuỗi băm mật mã SHA-256 (64 ký tự hex) cho dữ liệu tệp
   */
  calculateSha256(buffer: Buffer): string {
    return crypto.createHash("sha256").update(buffer).digest("hex");
  }

  /**
   * Sinh Presigned PUT URL để client hoặc AI Vision upload trực tiếp lên MinIO/S3
   */
  async getPresignedUploadUrl(
    storageKey: string,
    mimeType: string,
    expiresInSeconds: number = 900, // 15 phút
  ): Promise<string> {
    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: storageKey,
      ContentType: mimeType,
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Sinh Presigned GET URL để client tải hoặc xem bằng chứng an toàn có hạn định
   * @param action "VIEW" (inline) | "DOWNLOAD" (attachment)
   */
  async getPresignedDownloadUrl(
    storageKey: string,
    expiresInSeconds: number = 3600, // 1 giờ
    originalFileName?: string,
    action: string = "VIEW",
  ): Promise<string> {
    let contentDisposition: string | undefined = undefined;
    if (originalFileName) {
      const asciiFallback = originalFileName
        .replace(/[^\x20-\x7E]/g, "_")
        .replace(/["\\]/g, "");
      const utf8Encoded = encodeURIComponent(originalFileName);
      const dispositionType = action.toUpperCase() === "DOWNLOAD" ? "attachment" : "inline";
      contentDisposition = `${dispositionType}; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
    }

    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: storageKey,
      ResponseContentDisposition: contentDisposition,
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Đẩy trực tiếp buffer tệp lên Object Storage và tính toán SHA-256 Checksum
   */
  async uploadBuffer(
    storageKey: string,
    buffer: Buffer,
    mimeType: string,
  ): Promise<UploadBufferResult> {
    const checksum = this.calculateSha256(buffer);

    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: storageKey,
      Body: buffer,
      ContentType: mimeType,
      Metadata: {
        "sha256-checksum": checksum,
      },
    });

    await this.client.send(command, {
      abortSignal: AbortSignal.timeout(15_000),
    });

    return {
      storageKey,
      fileSize: buffer.length,
      checksum,
    };
  }

  /**
   * Kiểm tra sự tồn tại và metadata của tệp trên Object Storage (MinIO/S3) qua HeadObject
   */
  async headObject(storageKey: string): Promise<HeadEvidenceObjectResult> {
    try {
      const command = new HeadObjectCommand({
        Bucket: this.bucketName,
        Key: storageKey,
      });
      const response = await this.client.send(command, {
        abortSignal: AbortSignal.timeout(15_000),
      });
      return {
        exists: true,
        contentLength:
          typeof response.ContentLength === "number" &&
          Number.isFinite(response.ContentLength)
            ? response.ContentLength
            : 0,
        contentType: response.ContentType,
        sha256Checksum:
          response.Metadata?.["sha256-checksum"] ||
          response.ChecksumSHA256 ||
          undefined,
        etag: response.ETag,
      };
    } catch (error: any) {
      if (
        error?.name === "NotFound" ||
        error?.name === "NoSuchKey" ||
        error?.$metadata?.httpStatusCode === 404
      ) {
        return {
          exists: false,
          contentLength: 0,
        };
      }
      throw new AppError(
        `Không thể kiểm tra trạng thái tệp bằng chứng trên Object Storage: ${error?.message || "Unknown error"}`,
        502,
        ERROR_CODE.INTERNAL_SERVER_ERROR,
      );
    }
  }

  /**
   * Tải toàn bộ nội dung tệp từ Object Storage về bộ nhớ đệm Buffer (kèm giới hạn dung lượng đọc stream an toàn)
   */
  async getObjectBuffer(storageKey: string, maxBytes?: number): Promise<Buffer> {
    try {
      const command = new GetObjectCommand({
        Bucket: this.bucketName,
        Key: storageKey,
      });

      const response = await this.client.send(command, {
        abortSignal: AbortSignal.timeout(15_000),
      });
      if (!response.Body) {
        throw new AppError(
          "Tệp trên kho lưu trữ không có nội dung",
          404,
          ERROR_CODE.FILE_NOT_FOUND,
        );
      }

      if (
        maxBytes &&
        typeof response.ContentLength === "number" &&
        response.ContentLength > maxBytes
      ) {
        await (response.Body as any)?.destroy?.();
        throw new AppError(
          `Kích thước tệp vượt quá giới hạn tối đa ${Math.round(maxBytes / (1024 * 1024))}MB`,
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }

      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      const stream = response.Body as AsyncIterable<Uint8Array>;
      for await (const chunk of stream) {
        totalBytes += chunk.byteLength;
        if (maxBytes && totalBytes > maxBytes) {
          await (stream as any)?.destroy?.();
          throw new AppError(
            `Kích thước tệp vượt quá giới hạn tối đa ${Math.round(maxBytes / (1024 * 1024))}MB`,
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        chunks.push(chunk);
      }

      return Buffer.concat(chunks, totalBytes);
    } catch (error: any) {
      if (error instanceof AppError) throw error;
      if (error.name === "NoSuchKey" || error.$metadata?.httpStatusCode === 404) {
        throw new AppError(
          `Không tìm thấy tệp tin trên Object Storage (${storageKey})`,
          404,
          ERROR_CODE.FILE_NOT_FOUND,
        );
      }
      throw new AppError(
        `Lỗi khi truy xuất tệp từ Object Storage: ${error.message}`,
        500,
        ERROR_CODE.INTERNAL_SERVER_ERROR,
      );
    }
  }

  /**
   * Tính toán SHA-256 Checksum trực tiếp từ Readable Stream trên Object Storage mà không giữ toàn bộ tệp trong RAM
   */
  async computeChecksumFromStorage(storageKey: string): Promise<string> {
    try {
      const command = new GetObjectCommand({
        Bucket: this.bucketName,
        Key: storageKey,
      });

      const response = await this.client.send(command, {
        abortSignal: AbortSignal.timeout(15_000),
      });
      if (!response.Body) {
        throw new AppError(
          "Tệp trên kho lưu trữ không có nội dung",
          404,
          ERROR_CODE.FILE_NOT_FOUND,
        );
      }

      const hash = crypto.createHash("sha256");
      const stream = response.Body as AsyncIterable<Uint8Array>;
      for await (const chunk of stream) {
        hash.update(chunk);
      }

      return hash.digest("hex");
    } catch (error: any) {
      if (error instanceof AppError) throw error;
      if (error.name === "NoSuchKey" || error.$metadata?.httpStatusCode === 404) {
        throw new AppError(
          `Không tìm thấy tệp tin trên Object Storage (${storageKey})`,
          404,
          ERROR_CODE.FILE_NOT_FOUND,
        );
      }
      throw new AppError(
        `Lỗi khi truy xuất tệp từ Object Storage: ${error.message}`,
        500,
        ERROR_CODE.INTERNAL_SERVER_ERROR,
      );
    }
  }

  /**
   * Xác thực tính toàn vẹn pháp lý (Tamper Evidence Checksum Verification)
   * Tải tệp từ MinIO/S3 dạng stream, tính SHA-256 thực tế và so khớp an toàn với expectedChecksum
   */
  async verifyChecksum(
    storageKey: string,
    expectedChecksum: string,
  ): Promise<VerifyChecksumResult> {
    const actualChecksum = await this.computeChecksumFromStorage(storageKey);

    let isValid = false;
    try {
      if (
        actualChecksum &&
        expectedChecksum &&
        actualChecksum.length === expectedChecksum.length
      ) {
        isValid = crypto.timingSafeEqual(
          Buffer.from(actualChecksum, "utf8"),
          Buffer.from(expectedChecksum, "utf8"),
        );
      }
    } catch {
      isValid = false;
    }

    return {
      isValid,
      actualChecksum,
      expectedChecksum,
    };
  }

  /**
   * Xóa đối tượng vật lý trên Object Storage
   */
  async deleteObject(storageKey: string): Promise<void> {
    try {
      const command = new DeleteObjectCommand({
        Bucket: this.bucketName,
        Key: storageKey,
      });
      await this.client.send(command, {
      abortSignal: AbortSignal.timeout(15_000),
    });
    } catch (error: any) {
      console.warn(
        `[EvidenceStorageService] Cảnh báo: Không thể xóa đối tượng ${storageKey} trên Object Storage:`,
        error.message,
      );
    }
  }
}

export const evidenceStorageService = new EvidenceStorageService();
