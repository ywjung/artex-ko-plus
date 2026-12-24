import { followLoad, forgetLoadFailures, loadFailure, onLoadFailure } from "./load-failures.ts";
import assert from "node:assert/strict";
import test, { beforeEach } from "node:test";

beforeEach(() => {
  globalThis.location = { pathname: "/function/tasks/" };
  forgetLoadFailures();
});

const later = () => new Promise((resolve) => setTimeout(resolve, 2));

test("a failure stays until the same thing loads", async () => {
  followLoad("/tasks?page=2")("GET /tasks: 500");
  followLoad("/settings")("no connection");
  assert.equal(loadFailure(), "GET /tasks: 500"); // the first, so that the text does not alternate

  await later();
  followLoad("/stats")();
  assert.equal(loadFailure(), "GET /tasks: 500");
  followLoad("/tasks")();
  assert.equal(loadFailure(), "no connection");
  followLoad("/settings")();
  assert.equal(loadFailure(), undefined);
});

test("an answer that was already on its way makes nothing good", () => {
  const first = followLoad("/findings?task=1");
  const second = followLoad("/findings?task=2");
  first("GET /findings: 500");
  second();
  assert.equal(loadFailure(), "GET /findings: 500");
});

test("the reason stays as it was while the same thing goes on failing", async () => {
  followLoad("/tasks")("timeout after 3.1 s");
  await later();
  followLoad("/tasks")("timeout after 3.4 s");
  assert.equal(loadFailure(), "timeout after 3.1 s");
});

test("what a page that was left had asked for is of no interest", () => {
  const over = followLoad("/tasks");
  globalThis.location = { pathname: "/dashboard/" };
  over("GET /tasks: 500");
  assert.equal(loadFailure(), undefined);
});

test("listeners hear of changes only", () => {
  let heard = 0;
  const stop = onLoadFailure(() => heard++);
  followLoad("/tasks")();
  assert.equal(heard, 0);
  followLoad("/tasks")("GET /tasks: 500");
  assert.equal(heard, 1);
  stop();
  forgetLoadFailures();
  assert.equal(heard, 1);
});
