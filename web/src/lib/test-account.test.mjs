import { hidesPassword } from "./test-account.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

// The same cases as TestHidesPassword in agent/test_accounts_test.go.
test("a short or plain password cannot be masked", () => {
  for (const password of ["", "short-1", "onlyletters", "비밀번호는글자뿐"])
    assert.equal(hidesPassword(password), false, password);
  for (const password of ["longer-1", "12345678", "letters1", "비번12"])
    assert.equal(hidesPassword(password), true, password);
});
