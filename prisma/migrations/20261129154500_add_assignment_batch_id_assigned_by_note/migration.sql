-- AlterTable
ALTER TABLE "incident_assignments"
ADD COLUMN "assigned_by" UUID,
ADD COLUMN "note" TEXT,
ADD COLUMN "batch_id" UUID;

-- CreateIndex
CREATE INDEX "incident_assignments_batch_id_idx" ON "incident_assignments"("batch_id");
