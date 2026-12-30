import type { InvestigationMapping } from "@/lib/investigation-api";
import type { SecuritySourceType } from "@/lib/security-api";

// Connected sources report the event time as _time. Each names a record by its
// own metadata: Splunk by _cd, OpenSearch by the document's _id.
const SOURCE_FIELDS = {
  file: { timestamp: "timestamp", event_id: "id" },
  splunk: { timestamp: "_time", event_id: "_cd" },
  opensearch: { timestamp: "_time", event_id: "_id" },
} as const;

type MappingSource = "file" | SecuritySourceType;

// Change only the untouched source defaults. In particular, Splunk's host
// metadata may identify the collector, so never replace the target mapping.
export function investigationMappingForSource(
  current: InvestigationMapping,
  previous: MappingSource,
  next: MappingSource,
): InvestigationMapping {
  const updated = { ...current };
  for (const key of ["timestamp", "event_id"] as const) {
    if (current[key] === SOURCE_FIELDS[previous][key]) updated[key] = SOURCE_FIELDS[next][key];
  }
  return updated;
}
