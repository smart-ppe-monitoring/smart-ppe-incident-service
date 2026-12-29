-- Phase 2: Dynamic violation codes, ruleCategory, violationCodes[], zoneId, modelVersionId

ALTER TABLE "incidents"
  ALTER COLUMN "violation_type" TYPE VARCHAR(64),
  ADD COLUMN IF NOT EXISTS "zone_id" UUID,
  ADD COLUMN IF NOT EXISTS "rule_category" VARCHAR(30),
  ADD COLUMN IF NOT EXISTS "violation_codes" JSONB,
  ADD COLUMN IF NOT EXISTS "model_version_id" UUID;

CREATE INDEX IF NOT EXISTS "incidents_site_id_rule_category_detected_at_idx"
  ON "incidents"("site_id", "rule_category", "detected_at");

CREATE INDEX IF NOT EXISTS "incidents_site_id_violation_type_detected_at_idx"
  ON "incidents"("site_id", "violation_type", "detected_at");

UPDATE "incidents"
SET
  "rule_category" = CASE
    WHEN "violation_type" = 'RESTRICTED_AREA' THEN 'ZONE'
    ELSE 'PPE'
  END
WHERE "rule_category" IS NULL;

UPDATE "incidents"
SET "violation_codes" = jsonb_build_array("violation_type")
WHERE "violation_codes" IS NULL;
