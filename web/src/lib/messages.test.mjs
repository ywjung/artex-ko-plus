import * as ts from "typescript/ast";
import { API } from "typescript/sync";

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// A label missing from a message file is no build error: the screen shows its key. These
// tests read the labels the code asks for by name and look for them in both languages.

const src = fileURLToPath(new URL("..", import.meta.url));
const messages = Object.fromEntries(
  ["ko", "zh"].map((locale) => [
    locale,
    JSON.parse(readFileSync(new URL(`../../messages/${locale}.json`, import.meta.url), "utf8")),
  ]),
);

const at = (tree, path) => path.split(".").reduce((node, key) => node?.[key], tree);

function keysOf(tree, prefix = "") {
  return Object.entries(tree).flatMap(([key, value]) =>
    value !== null && typeof value === "object" ? keysOf(value, `${prefix}${key}.`) : [`${prefix}${key}`],
  );
}

// "text" or `text`: a string whose characters are all in the code.
const isPlainString = (node) => ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);

// The namespace the translator called `name` was made with where `node` stands, and
// undefined when that cannot be read from this file, such as for one passed in.
function namespaceOf(name, node) {
  for (let scope = node.parent; scope; scope = scope.parent) {
    if (ts.isFunctionLike(scope) && scope.parameters.some((parameter) => parameter.name.getText() === name)) return;
    for (const statement of scope.statements ?? []) {
      if (!ts.isVariableStatement(statement)) continue;
      for (const { name: declared, initializer } of statement.declarationList.declarations) {
        if (declared.getText() !== name) continue;
        if (!initializer || !ts.isCallExpression(initializer)) return;
        if (initializer.expression.getText() !== "useTranslations") return;
        const [namespace] = initializer.arguments;
        if (!namespace) return "";
        return isPlainString(namespace) ? namespace.text : undefined;
      }
    }
  }
}

// The keys an argument names: both sides of a condition, and none of a computed one.
function literals(node) {
  if (isPlainString(node)) return [node.text];
  if (ts.isParenthesizedExpression(node)) return literals(node.expression);
  if (ts.isConditionalExpression(node)) return [...literals(node.whenTrue), ...literals(node.whenFalse)];
  return [];
}

function labelsUsed() {
  const parser = new API();
  const used = [];
  for (const entry of readdirSync(src, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !/\.tsx?$/.test(entry.name)) continue;
    const path = join(entry.parentPath, entry.name);
    const { sourceFile: file } = parser.createSourceFile(path, readFileSync(path, "utf8"));
    const visit = (node) => {
      node.forEachChild(visit);
      if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
      const called = node.expression;
      const method = ts.isPropertyAccessExpression(called) && ["rich", "markup", "raw"].includes(called.name.text);
      const translator = method ? called.expression : called;
      if (!ts.isIdentifier(translator)) return;
      const keys = literals(node.arguments[0]);
      if (keys.length === 0) return;
      const namespace = namespaceOf(translator.text, node);
      if (namespace === undefined) return;
      const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
      for (const key of keys) {
        used.push({ key: namespace ? `${namespace}.${key}` : key, where: `${relative(src, path)}:${line}` });
      }
    };
    visit(file);
  }
  parser.close();
  return used;
}

test("화면이 쓰는 라벨은 두 언어에 모두 있다", () => {
  const used = labelsUsed();
  assert.ok(used.length > 1000, `읽은 라벨이 ${used.length}개뿐입니다`);
  for (const [locale, tree] of Object.entries(messages)) {
    const missing = used.filter(({ key }) => at(tree, key) === undefined).map(({ key, where }) => `${key} (${where})`);
    assert.deepEqual(missing, [], `${locale}.json에 없는 라벨`);
  }
});

test("두 언어의 라벨은 같다", () => {
  assert.deepEqual(keysOf(messages.zh).sort(), keysOf(messages.ko).sort());
});
