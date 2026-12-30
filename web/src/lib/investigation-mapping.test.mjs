import { investigationMappingForSource } from "./investigation-mapping.ts";
import assert from "node:assert/strict";
import test from "node:test";

const file = { timestamp: "timestamp", event_id: "id", target: "host", bytes: "bytes" };

test("each kind of log connection starts from its own time and event ID fields", () => {
  const splunk = investigationMappingForSource(file, "file", "splunk");
  assert.deepEqual([splunk.timestamp, splunk.event_id], ["_time", "_cd"]);
  const opensearch = investigationMappingForSource(splunk, "splunk", "opensearch");
  assert.deepEqual([opensearch.timestamp, opensearch.event_id], ["_time", "_id"]);
  assert.deepEqual(investigationMappingForSource(opensearch, "opensearch", "file"), file);
});

test("a field the user typed stays when the connection changes", () => {
  const typed = { ...file, timestamp: "_time", event_id: "audit_id" };
  assert.equal(investigationMappingForSource(typed, "splunk", "opensearch").event_id, "audit_id");
});
