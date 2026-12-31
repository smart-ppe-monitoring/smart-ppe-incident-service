import { Counter } from "prom-client";
import { createStructuredLogger } from "./helpers/structured-logger.helper";
import { createServiceMetrics } from "./helpers/metrics.helper";

export const SERVICE_NAME = "incident-service";

export const serviceLogger = createStructuredLogger(SERVICE_NAME);
export const serviceMetrics = createServiceMetrics(SERVICE_NAME);

export const kafkaMessagesTotal = new Counter({
  name: "ppe_kafka_messages_total",
  help: "Total Kafka messages consumed by incident-service",
  labelNames: ["topic", "status"],
  registers: [serviceMetrics.registry],
});

export const outboxEventsPublishedTotal = new Counter({
  name: "ppe_outbox_events_published_total",
  help: "Total transactional outbox events relayed by incident-service",
  labelNames: ["event_type", "status"],
  registers: [serviceMetrics.registry],
});

export const incidentsIngestedTotal = new Counter({
  name: "ppe_incidents_ingested_total",
  help: "Total AI vision violation events ingested by incident-service",
  labelNames: ["source", "result"],
  registers: [serviceMetrics.registry],
});

export const datasetSamplesStagedTotal = new Counter({
  name: "ppe_dataset_samples_staged_total",
  help: "Total reviewed incident samples auto-staged into ppe-datasets",
  labelNames: ["label", "result"],
  registers: [serviceMetrics.registry],
});

export const datasetExportsTotal = new Counter({
  name: "ppe_dataset_exports_total",
  help: "Total retraining dataset export jobs executed by incident-service",
  labelNames: ["format", "result"],
  registers: [serviceMetrics.registry],
});

export const incidentDedupCacheTotal = new Counter({
  name: "ppe_incident_dedup_cache_total",
  help: "Total Redis fast-path deduplication checks for AI vision ingestion",
  labelNames: ["outcome"],
  registers: [serviceMetrics.registry],
});
