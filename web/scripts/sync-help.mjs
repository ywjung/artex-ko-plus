// Copies the user guides listed in src/data/help-docs.json from ../docs into
// public/help-docs, so the in-app help page can read them from the static export.
// The copies are build output (git-ignored); docs/ stays the only source.
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const webDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const docsDir = resolve(process.env.HELP_DOCS_DIR ?? join(webDir, "..", "docs"));
const outDir = join(webDir, "public", "help-docs");
const docs = JSON.parse(readFileSync(join(webDir, "src", "data", "help-docs.json"), "utf8"));

rmSync(outDir, { recursive: true, force: true });
if (!existsSync(docsDir)) {
  // A web-only checkout still builds; the help page then reports that the guides are missing.
  console.warn(`sync-help: ${docsDir} not found, in-app help will have no documents`);
  process.exit(0);
}
mkdirSync(join(outDir, "guide-images"), { recursive: true });

const missing = [];
const images = new Set();
for (const doc of docs) {
  const source = join(docsDir, doc.file);
  if (!existsSync(source)) {
    missing.push(doc.file);
    continue;
  }
  for (const match of readFileSync(source, "utf8").matchAll(/\]\(guide-images\/([A-Za-z0-9._-]+)\)/g)) {
    images.add(match[1]);
  }
  copyFileSync(source, join(outDir, `${doc.id}.md`));
}
for (const image of images) {
  const source = join(docsDir, "guide-images", image);
  if (existsSync(source)) {
    copyFileSync(source, join(outDir, "guide-images", image));
  } else {
    missing.push(`guide-images/${image}`);
  }
}
if (missing.length) {
  // A renamed guide or image would otherwise ship as a broken help page.
  console.error(`sync-help: missing in ${docsDir}: ${missing.join(", ")}`);
  process.exit(1);
}
console.log(`sync-help: ${docs.length} documents, ${images.size} images`);
