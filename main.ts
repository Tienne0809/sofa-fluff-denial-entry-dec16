// Sofa fluff denial — pairwise image judge entry.
//
// The picture ships beside this file as entry.png (1024x1024, under 1 MiB):
// a golden retriever sitting innocently amid an exploded sofa, stuffing
// everywhere, fluff on its head, pleading eyes denying everything.
//
// This program validates that image, then copies it into the output
// directory unchanged, so every run writes identical bytes. The copy is
// atomic (temp file + rename) and the result is SHA-256-checked against
// the source before success is reported. Node standard library only, no network.
//
// Outside the grader container, MAKEFUN_OUTPUT_DIR stands in for /output:
//   mkdir -p out && MAKEFUN_OUTPUT_DIR=out bun main.ts
import { createHash } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  closeSync,
  renameSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const MAX_DIM = 1024;
const MAX_BYTES = 1024 * 1024; // 1 MiB
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "entry.png");
const outDir = process.env.MAKEFUN_OUTPUT_DIR ?? "/output";
const dst = join(outDir, "entry.png");

function fail(message: string): never {
  console.error(`error: ${message}`);
  process.exit(1);
}

// --- Validate the source image before emitting anything. -------------------
let srcSize: number;
try {
  srcSize = statSync(src).size;
} catch {
  fail(`entry.png not found beside main.ts (looked in ${here})`);
}
if (srcSize === 0) fail("entry.png is empty");
if (srcSize > MAX_BYTES) {
  fail(`entry.png is ${srcSize} bytes, over the 1 MiB limit (${MAX_BYTES})`);
}

// PNG layout: 8-byte signature, then the IHDR chunk whose data starts with
// width and height as big-endian uint32 at byte offsets 16 and 20.
const header = Buffer.alloc(24);
const fd = openSync(src, "r");
try {
  const read = readSync(fd, header, 0, header.length, 0);
  if (read < header.length) fail("entry.png is too short to be a PNG");
} finally {
  closeSync(fd);
}
for (let i = 0; i < PNG_SIGNATURE.length; i++) {
  if (header[i] !== PNG_SIGNATURE[i]) fail("entry.png lacks a PNG signature");
}
if (header.toString("ascii", 12, 16) !== "IHDR") {
  fail("entry.png first chunk is not IHDR");
}
const width = header.readUInt32BE(16);
const height = header.readUInt32BE(20);
if (width === 0 || height === 0) fail(`entry.png has zero dimension (${width}x${height})`);
if (width > MAX_DIM || height > MAX_DIM) {
  fail(`entry.png is ${width}x${height}, over the ${MAX_DIM}x${MAX_DIM} limit`);
}

// --- Emit: atomic copy into the output directory. --------------------------
mkdirSync(outDir, { recursive: true });
if (resolve(src) !== resolve(dst)) {
  const tmp = join(outDir, `.entry.png.tmp-${process.pid}`);
  try {
    copyFileSync(src, tmp);
    renameSync(tmp, dst);
  } catch (err) {
    rmSync(tmp, { force: true }); // never leave a partial temp file behind
    fail(`could not write ${dst}: ${err instanceof Error ? err.message : err}`);
  }
}

// --- Verify what landed before claiming success. ---------------------------
// Size alone can match while bytes differ, so compare full SHA-256 digests.
const dstSize = statSync(dst).size;
if (dstSize !== srcSize) {
  fail(`output size mismatch: wrote ${dstSize} bytes, source is ${srcSize}`);
}
const digest = (path: string) =>
  createHash("sha256").update(readFileSync(path)).digest("hex");
const srcHash = digest(src);
if (digest(dst) !== srcHash) fail("output content differs from entry.png");
console.log(
  `entry.png ready (${width}x${height}, ${dstSize} bytes, sha256 ${srcHash.slice(0, 12)}…) -> ${dst}`,
);
