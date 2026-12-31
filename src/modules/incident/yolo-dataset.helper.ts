import crypto from "node:crypto";
import zlib from "node:zlib";

export const CORE_YOLO_CLASSES = ["person", "helmet", "safety_vest"] as const;

const POSITIVE_CLASS_ALIASES: Record<string, string> = {
  person: "person",
  worker: "person",
  human: "person",
  helmet: "helmet",
  hardhat: "helmet",
  safetyhelmet: "helmet",
  safetyvest: "safety_vest",
  vest: "safety_vest",
  reflectivevest: "safety_vest",
  highvisvest: "safety_vest",
};

const IGNORED_NEGATIVE_LABELS = new Set<string>([
  "nohelmet",
  "novest",
  "nosafetyvest",
  "restrictedarea",
  "multiviolation",
  "missinghelmet",
  "missingvest",
  "withouthelmet",
  "withoutvest",
]);

function normalizeAliasKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[-_\s]+/g, "");
}

function toSnakeCaseClass(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[-\s]+/g, "_")
    .replace(/[^a-z0-9_]/g, "")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "");
}

export function normalizeYoloClassName(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const aliasKey = normalizeAliasKey(trimmed);
  if (!aliasKey || IGNORED_NEGATIVE_LABELS.has(aliasKey)) {
    return null;
  }

  if (aliasKey.startsWith("no") && IGNORED_NEGATIVE_LABELS.has(aliasKey)) {
    return null;
  }

  const mapped = POSITIVE_CLASS_ALIASES[aliasKey];
  if (mapped) return mapped;

  if (
    aliasKey.startsWith("missing") ||
    aliasKey.startsWith("without")
  ) {
    return null;
  }

  const snake = toSnakeCaseClass(trimmed);
  return snake || null;
}

function extractRawDetections(aiDetections: unknown): Array<Record<string, unknown>> {
  if (!aiDetections) return [];
  if (Array.isArray(aiDetections)) {
    return aiDetections.filter(
      (item): item is Record<string, unknown> =>
        Boolean(item && typeof item === "object"),
    );
  }
  if (typeof aiDetections === "object") {
    const record = aiDetections as Record<string, unknown>;
    if (Array.isArray(record.allDetections)) {
      return record.allDetections.filter(
        (item): item is Record<string, unknown> =>
          Boolean(item && typeof item === "object"),
      );
    }
    if (Array.isArray(record.detections)) {
      return record.detections.filter(
        (item): item is Record<string, unknown> =>
          Boolean(item && typeof item === "object"),
      );
    }
  }
  return [];
}

export interface YoloClassMap {
  classNames: string[];
  classToId: Map<string, number>;
}

/**
 * Locks core class IDs (0: person, 1: helmet, 2: safety_vest) and appends any
 * extra detected classes in deterministic sorted order starting from ID 3.
 */
export function buildYoloClassMap(
  detectionsList: Array<unknown>,
): YoloClassMap {
  const extraSet = new Set<string>();
  const coreSet = new Set<string>(CORE_YOLO_CLASSES);

  for (const aiDetections of detectionsList) {
    const detections = extractRawDetections(aiDetections);
    for (const d of detections) {
      const cls = normalizeYoloClassName(
        d.class ?? d.className ?? d.classLabel,
      );
      if (cls && !coreSet.has(cls)) {
        extraSet.add(cls);
      }
    }
  }

  const extraClasses = Array.from(extraSet).sort((a, b) =>
    a.localeCompare(b),
  );
  const classNames = [...CORE_YOLO_CLASSES, ...extraClasses];
  const classToId = new Map<string, number>();
  classNames.forEach((name, idx) => classToId.set(name, idx));

  return { classNames, classToId };
}

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  if (value < 0) return 0;
  if (value > 1) return 1;
  return value;
}

function extractNormalizedBox(
  detection: Record<string, unknown>,
  frameWidth: number,
  frameHeight: number,
): [number, number, number, number] | null {
  const boxObj = detection.box;
  if (boxObj && typeof boxObj === "object" && !Array.isArray(boxObj)) {
    const b = boxObj as Record<string, unknown>;
    const x = Number(b.x);
    const y = Number(b.y);
    const w = Number(b.width);
    const h = Number(b.height);
    if (
      Number.isFinite(x) &&
      Number.isFinite(y) &&
      Number.isFinite(w) &&
      Number.isFinite(h) &&
      w > 0 &&
      h > 0
    ) {
      const looksPixel = x > 1.001 || y > 1.001 || w > 1.001 || h > 1.001;
      const denomW = looksPixel ? (frameWidth > 0 ? frameWidth : 1280) : 1;
      const denomH = looksPixel ? (frameHeight > 0 ? frameHeight : 720) : 1;
      const x1 = clamp01(x / denomW);
      const y1 = clamp01(y / denomH);
      const x2 = clamp01((x + w) / denomW);
      const y2 = clamp01((y + h) / denomH);
      if (x2 - x1 > 0.0001 && y2 - y1 > 0.0001) {
        return [x1, y1, x2, y2];
      }
      return null;
    }
  }

  const bboxArr = detection.bbox;
  if (Array.isArray(bboxArr) && bboxArr.length === 4) {
    const rx1 = Number(bboxArr[0]);
    const ry1 = Number(bboxArr[1]);
    const rx2 = Number(bboxArr[2]);
    const ry2 = Number(bboxArr[3]);
    if (
      Number.isFinite(rx1) &&
      Number.isFinite(ry1) &&
      Number.isFinite(rx2) &&
      Number.isFinite(ry2) &&
      rx2 > rx1 &&
      ry2 > ry1
    ) {
      const looksPixel =
        rx1 > 1.001 || ry1 > 1.001 || rx2 > 1.001 || ry2 > 1.001;
      const denomW = looksPixel ? (frameWidth > 0 ? frameWidth : 1280) : 1;
      const denomH = looksPixel ? (frameHeight > 0 ? frameHeight : 720) : 1;
      const x1 = clamp01(rx1 / denomW);
      const y1 = clamp01(ry1 / denomH);
      const x2 = clamp01(rx2 / denomW);
      const y2 = clamp01(ry2 / denomH);
      if (x2 - x1 > 0.0001 && y2 - y1 > 0.0001) {
        return [x1, y1, x2, y2];
      }
    }
  }

  return null;
}

export interface ConvertYoloOptions {
  frameWidth?: number | null;
  frameHeight?: number | null;
  emptyLabel?: boolean;
}

/**
 * Converts stored `aiDetections` JSON into Ultralytics YOLO label lines:
 * `<class_id> <cx> <cy> <w> <h>` (all coordinates normalized in [0, 1]).
 */
export function convertDetectionsToYoloTxt(
  aiDetections: Record<string, unknown> | null | undefined,
  classToId: Map<string, number>,
  options: ConvertYoloOptions = {},
): string {
  if (options.emptyLabel) {
    return "";
  }

  const detections = extractRawDetections(aiDetections);
  if (detections.length === 0) {
    return "";
  }

  const frameWidth =
    typeof options.frameWidth === "number" && options.frameWidth > 0
      ? options.frameWidth
      : 1280;
  const frameHeight =
    typeof options.frameHeight === "number" && options.frameHeight > 0
      ? options.frameHeight
      : 720;

  const lines: string[] = [];
  for (const d of detections) {
    const className = normalizeYoloClassName(
      d.class ?? d.className ?? d.classLabel,
    );
    if (!className) continue;

    const classId = classToId.get(className);
    if (classId === undefined) continue;

    const coords = extractNormalizedBox(d, frameWidth, frameHeight);
    if (!coords) continue;

    const [x1, y1, x2, y2] = coords;
    const w = x2 - x1;
    const h = y2 - y1;
    const cx = x1 + w / 2;
    const cy = y1 + h / 2;

    lines.push(
      `${classId} ${cx.toFixed(6)} ${cy.toFixed(6)} ${w.toFixed(6)} ${h.toFixed(6)}`,
    );
  }

  return lines.length > 0 ? `${lines.join("\n")}\n` : "";
}

export function buildYoloDataYaml(classNames: readonly string[]): string {
  const lines = [
    "path: .",
    "train: images",
    "val: images",
    "names:",
    ...classNames.map((name, idx) => `  ${idx}: ${name}`),
  ];
  return `${lines.join("\n")}\n`;
}

// ── Zero-dependency PKZIP Archive Builder (STORE / DEFLATE + CRC-32) ─────────
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export interface ZipArchiveEntry {
  name: string;
  data: Buffer;
  compress?: boolean;
}

function shouldDefaultCompress(name: string): boolean {
  const lower = name.toLowerCase();
  if (
    lower.endsWith(".jpg") ||
    lower.endsWith(".jpeg") ||
    lower.endsWith(".png") ||
    lower.endsWith(".webp") ||
    lower.endsWith(".zip")
  ) {
    return false;
  }
  return true;
}

function toDosDateTime(date: Date): { dosTime: number; dosDate: number } {
  const year = Math.max(1980, date.getUTCFullYear());
  const month = date.getUTCMonth() + 1;
  const day = date.getUTCDate();
  const hours = date.getUTCHours();
  const minutes = date.getUTCMinutes();
  const seconds = Math.floor(date.getUTCSeconds() / 2);

  const dosTime = ((hours & 0x1f) << 11) | ((minutes & 0x3f) << 5) | (seconds & 0x1f);
  const dosDate = (((year - 1980) & 0x7f) << 9) | ((month & 0x0f) << 5) | (day & 0x1f);
  return { dosTime, dosDate };
}

/**
 * Builds a standards-compliant ZIP archive buffer using only Node built-ins.
 * Uses STORE (method 0) for already-compressed images and DEFLATE (method 8) for text/JSON/YAML.
 */
export function buildZipArchive(
  entries: ZipArchiveEntry[],
  modifiedAt: Date = new Date(),
): Buffer {
  const { dosTime, dosDate } = toDosDateTime(modifiedAt);
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const cleanName = entry.name.replace(/^\/+/, "").replace(/\\/g, "/");
    const nameBuf = Buffer.from(cleanName, "utf8");
    const rawData = entry.data;
    const checksum = crc32(rawData);
    const useDeflate = entry.compress ?? shouldDefaultCompress(cleanName);
    const payload = useDeflate ? zlib.deflateRawSync(rawData, { level: 6 }) : rawData;
    const method = useDeflate ? 8 : 0;

    // Local File Header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // signature
    localHeader.writeUInt16LE(20, 4); // version needed to extract (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(payload.length, 18);
    localHeader.writeUInt32LE(rawData.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra field length

    localParts.push(localHeader, nameBuf, payload);

    // Central Directory File Header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // signature
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed to extract
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 filename flag
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(payload.length, 20);
    centralHeader.writeUInt32LE(rawData.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra length
    centralHeader.writeUInt16LE(0, 32); // comment length
    centralHeader.writeUInt16LE(0, 34); // disk number start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE(0, 38); // external attrs
    centralHeader.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + payload.length;
  }

  const centralDirSize = centralParts.reduce((sum, p) => sum + p.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // EOCD signature
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // central dir disk
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

export function sha256Hex(buffer: Buffer): string {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}
