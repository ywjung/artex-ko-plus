import { attackerArtexOnly, attackerSteps, outcomeParts } from "./siem-outcome.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("outcomeParts lists the classes that occurred in a fixed order", () => {
  assert.deepEqual(outcomeParts(undefined), []);
  assert.deepEqual(outcomeParts({}), []);
  assert.deepEqual(outcomeParts({ other: 1, blocked: 2, ok: 3, error: 0, rejected: 4, success: 3, large: 1 }), [
    { key: "ok", n: 3 },
    { key: "rejected", n: 4 },
    { key: "blocked", n: 2 },
    { key: "other", n: 1 },
  ]);
});

const attacker = (over) => ({
  source_ip: "10.0.0.1",
  stage: "recon",
  detections: 0,
  outcomes: {},
  rules: [],
  risk: { score: 0, level: "low", detections: 0, anomalies: 0, success: 0 },
  ...over,
});

test("attackerArtexOnly needs every detection from ARTEX and no anomaly", () => {
  assert.equal(attackerArtexOnly(attacker({ detections: 2, artex: 2 })), true);
  assert.equal(attackerArtexOnly(attacker({ detections: 2, artex: 1 })), false);
  assert.equal(attackerArtexOnly(attacker({ detections: 2, artex: 2, anomalies: ["path_scan"] })), false);
  assert.equal(attackerArtexOnly(attacker({})), false);
});

test("attackerSteps reads stages from detections and anomalies", () => {
  const t = "2026-12-22T03:00:00Z";
  assert.deepEqual(attackerSteps(attacker({ recon: t, attempt: t, success: t })), {
    recon: { reached: true, time: t },
    attempt: { reached: true, time: t },
    success: { reached: true, time: t },
  });
  const scan = attackerSteps(attacker({ anomalies: ["path_scan"] }));
  assert.equal(scan.recon.reached, true);
  assert.equal(scan.recon.time, undefined);
  assert.equal(scan.attempt.reached, false);
  const brute = attackerSteps(attacker({ anomalies: ["auth_failures"] }));
  assert.equal(brute.recon.reached, false);
  assert.equal(brute.attempt.reached, true);
  assert.equal(brute.success.reached, false);
  // One address on many accounts is an attempt too, not reconnaissance.
  const spray = attackerSteps(attacker({ anomalies: ["password_spray"] }));
  assert.equal(spray.recon.reached, false);
  assert.equal(spray.attempt.reached, true);
});
