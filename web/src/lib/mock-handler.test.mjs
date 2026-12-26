import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

// The mock imports its siblings as the bundler does, without an extension.
registerHooks({
  resolve: (specifier, context, next) =>
    next(specifier.startsWith(".") && !/\.\w+$/.test(specifier) ? `${specifier}.ts` : specifier, context),
});
const { mockHandle } = await import("./mock/handler.ts");

const get = (path) => mockHandle("GET", path);
const send = (method, path, body) => mockHandle(method, path, body && JSON.stringify(body));
const board = (filter, page = 1, limit = 100) => get(`/purple/overview?page=${page}&limit=${limit}&filter=${filter}`);
const findings = (query) => get(`/exploration/findings?page=1&limit=200&${query}`);

test("each count on the dashboard is the total of the list it opens", async () => {
  const { offensive, defensive, closed_loop, flow } = await get("/aegis/overview");
  assert.equal(offensive.tasks, (await get("/tasks")).tasks.length);
  assert.equal(offensive.findings, (await findings("")).total);
  assert.ok(offensive.assets > 0);
  assert.equal(defensive.sources, 0); // the demo has no log connection
  assert.equal(closed_loop.cycles, 0);

  assert.equal(flow.open, (await findings("status=open")).total);
  assert.equal(flow.open - flow.reproduced, (await findings("status=open&confidence=unproven")).total);
  assert.equal(flow.recurred, (await findings("retest_flag=recurred")).total);
  assert.equal(flow.conflict, (await findings("retest_flag=conflict")).total);
  for (const filter of ["checked", "manual", "missed", "regressed"])
    assert.equal(flow[filter], (await board(filter)).total, filter);
  assert.equal(flow.open - flow.checked - flow.manual, (await board("unchecked")).total);
});

test("the defense board lists every finding, a page at a time", async () => {
  const all = await board("all");
  assert.equal(all.total, all.stats.total_findings);
  assert.equal(all.items.length, all.total);
  assert.ok(all.stats.detected > 0 && all.stats.missed > 0);
  for (const [name, value] of Object.entries(all.stats)) assert.equal(typeof value, "number", name);

  const second = await board("all", 2, 5);
  assert.deepEqual(second.items, all.items.slice(5, 10));
  assert.equal(second.total, all.total);
});

test("a finding's defense tab says what the board says of it", async () => {
  const { items } = await board("all");
  const tabs = await Promise.all(items.map((item) => get(`/exploration/findings/${item.finding_id}/defense`)));
  for (const [i, { state, plan, validations }] of tabs.entries()) {
    const item = items[i];
    assert.equal(state, item.state, item.finding_id);
    assert.equal(plan?.revision ?? 0, item.plan_revision, item.finding_id);
    assert.equal(validations[0]?.detection ?? "not_tested", item.detection, item.finding_id);
    assert.equal(validations[0]?.prevention ?? "not_tested", item.prevention, item.finding_id);
  }
});

test("what the demo cannot do is refused, not answered with something the screen cannot show", async () => {
  await assert.rejects(send("PUT", "/exploration/findings/f-1/defense", { hypothesis: "x" }), /데모/);
  await assert.rejects(send("POST", "/exploration/findings/f-1/defense/scenario/generate?format=sigma"), /데모/);
  await assert.rejects(send("POST", "/purple/executions", { ids: [1], source_id: "1" }), /데모/);
});

test("the allowed addresses can be changed and read back", async () => {
  const before = await get("/remote-access");
  assert.ok(Array.isArray(before.entries) && Array.isArray(before.denied));

  const entry = { cidr: "192.0.2.10", note: "시연", expires_in: 3600 };
  const saved = await send("PUT", "/remote-access", { entries: [...before.entries, entry] });
  const added = saved.entries.at(-1);
  assert.equal(added.cidr, entry.cidr);
  assert.ok(Date.parse(added.expires) > Date.now());
  assert.deepEqual(await get("/remote-access"), saved);

  assert.equal((await send("PUT", "/remote-access/alerts", { enabled: true })).alerts.enabled, true);
  assert.deepEqual((await send("DELETE", "/remote-access/denied")).denied, []);
  assert.deepEqual((await send("POST", "/remote-access/alerts/test", {})).results, []);
});

test("the access log and the notification settings have what their screens read", async () => {
  assert.deepEqual(await get("/access-log?limit=100&kind="), { events: [], more: false, keep: 5000 });
  const meta = await get("/notify/meta");
  assert.ok(meta.kinds.length > 0);
  assert.equal(meta.stats.channels, 0);
  assert.deepEqual(await get("/notify/channels"), { channels: [] });
});
