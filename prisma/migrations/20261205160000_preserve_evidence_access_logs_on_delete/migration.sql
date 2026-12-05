-- DropForeignKey
ALTER TABLE "evidence_access_logs" DROP CONSTRAINT IF EXISTS "evidence_access_logs_evidence_id_fkey";

-- AlterTable
ALTER TABLE "evidence_access_logs"
ADD COLUMN "incident_id" UUID,
ADD COLUMN "site_id" UUID,
ADD COLUMN "file_name" VARCHAR(255),
ADD COLUMN "storage_key" TEXT;

-- Backfill existing access logs with snapshot context
UPDATE "evidence_access_logs" AS eal
SET
  "incident_id" = e."incident_id",
  "site_id" = i."site_id",
  "file_name" = e."file_name",
  "storage_key" = e."storage_key"
FROM "evidences" AS e
LEFT JOIN "incidents" AS i ON i."id" = e."incident_id"
WHERE eal."evidence_id" = e."id"
  AND eal."incident_id" IS NULL;

-- CreateIndex
CREATE INDEX "evidence_access_logs_incident_id_idx" ON "evidence_access_logs"("incident_id");
