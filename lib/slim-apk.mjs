// buildSlimApk: rebuild a zip/APK keeping only entries that matter for rea's
// signature + package admission checks (512 MiB whole-file limit). Raw byte
// copy - entries are never recompressed, so stored bytes/digests stay intact.
//
// Keep rules (escalating, all applied at once):
//   AndroidManifest.xml, META-INF/**, resources.arsc, *.dex
// CLI: node slim-apk.mjs <in.apk> <out.apk>   (returns JSON summary)

import { readFileSync, writeFileSync, statSync, openSync, readSync, fstatSync, closeSync } from "node:fs";

/**
 * Deterministic check: does the FULL apk contain an APK Signing Block
 * (v2/v3) right before the central directory? Reads only the zip tail,
 * so huge APKs are fine. Returns JSON-serializable facts.
 */
export function checkSigningBlockMagic(inApk) {
  const fd = openSync(inApk, "r");
  try {
    const size = fstatSync(fd).size;
    const tail = Buffer.alloc(Math.min(65536 + 22, size));
    readSync(fd, tail, 0, tail.length, size - tail.length);
    let e = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail[i] === 0x50 && tail[i + 1] === 0x4b && tail[i + 2] === 0x05 && tail[i + 3] === 0x06) { e = i; break; }
    }
    if (e < 0) return { file: inApk, fileSize: size, eocd_found: false, apk_signing_block: false };
    const cdOffset = tail.readUInt32LE(e + 16);
    const magic = Buffer.alloc(16);
    if (cdOffset >= 16 && cdOffset <= size) {
      readSync(fd, magic, 0, 16, cdOffset - 16);
    }
    const magicStr = magic.toString("latin1");
    return {
      file: inApk, fileSize: size, eocd_found: true, central_directory_offset: cdOffset,
      apk_signing_block: magicStr === "APK Sig Block 42", magic_at_cd_minus_16: magicStr,
    };
  } finally {
    closeSync(fd);
  }
}

export function buildSlimApk(inApk, outApk) {
  const bytes = readFileSync(inApk);
  // locate EOCD (scan last 22 + 0xFFFF bytes)
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 0xffff); i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("EOCD not found");
  const cdCount = bytes.readUInt16LE(eocd + 10);
  const cdSize = bytes.readUInt32LE(eocd + 12);
  const cdOffset = bytes.readUInt32LE(eocd + 16);
  if (cdOffset === 0xffffffff || cdSize === 0xffffffff) throw new Error("zip64 not supported here");

  // walk central directory
  const KEEP_RE = [/^AndroidManifest\.xml$/, /^META-INF\//, /^resources\.arsc$/, /\.dex$/];
  const keep = [];
  let p = cdOffset;
  for (let i = 0; i < cdCount; i++) {
    if (bytes.readUInt32LE(p) !== 0x02014b50) throw new Error(`bad CD sig at ${p}`);
    const gpFlags = bytes.readUInt16LE(p + 8);
    const compSize = bytes.readUInt32LE(p + 20);
    const fnLen = bytes.readUInt16LE(p + 28);
    const extraLen = bytes.readUInt16LE(p + 30);
    const commentLen = bytes.readUInt16LE(p + 32);
    const localOff = bytes.readUInt32LE(p + 42);
    const name = bytes.toString("utf8", p + 46, p + 46 + fnLen);
    const cdLen = 46 + fnLen + extraLen + commentLen;
    if (KEEP_RE.some((r) => r.test(name))) {
      if (localOff === 0xffffffff) throw new Error(`zip64 local offset for ${name}`);
      keep.push({ name, compSize, localOff, gpFlags, cdRecord: p, cdLen });
    }
    p += cdLen;
  }
  if (p !== cdOffset + cdSize) throw new Error(`CD walk mismatch: ${p - cdOffset} != ${cdSize}`);

  // assemble: local spans, then patched CD, then EOCD
  const parts = [];
  const cdParts = [];
  let outOff = 0;
  for (const k of keep) {
    const lfnLen = bytes.readUInt16LE(k.localOff + 26);
    const lexLen = bytes.readUInt16LE(k.localOff + 28);
    const span = 30 + lfnLen + lexLen + k.compSize;
    if (bytes.readUInt32LE(k.localOff) !== 0x04034b50) throw new Error(`bad local sig for ${k.name}`);
    parts.push(bytes.subarray(k.localOff, k.localOff + span));
    const cd = Buffer.from(bytes.subarray(k.cdRecord, k.cdRecord + k.cdLen));
    cd.writeUInt32LE(outOff, 42);
    cdParts.push(cd);
    outOff += span;
  }
  const newCdSize = cdParts.reduce((n, c) => n + c.length, 0);
  const eocdBuf = Buffer.alloc(22);
  eocdBuf.writeUInt32LE(0x06054b50, 0);
  eocdBuf.writeUInt16LE(keep.length, 8);
  eocdBuf.writeUInt16LE(keep.length, 10);
  eocdBuf.writeUInt32LE(newCdSize, 12);
  eocdBuf.writeUInt32LE(outOff, 16);
  writeFileSync(outApk, Buffer.concat([...parts, ...cdParts, eocdBuf]));
  return {
    out: outApk,
    size: statSync(outApk).size,
    keptEntries: keep.length,
    cdCount,
    kept: keep.map((k) => `${k.name} (${k.compSize}B)`),
  };
}

// standalone CLI
if (process.argv[1] && process.argv[1].endsWith("slim-apk.mjs")) {
  const [, , inApk, outApk] = process.argv;
  if (!inApk || !outApk) { console.error("Usage: node slim-apk.mjs <in.apk> <out.apk>"); process.exit(2); }
  const summary = buildSlimApk(inApk, outApk);
  console.log(JSON.stringify({ size: summary.size, keptEntries: summary.keptEntries, cdCount: summary.cdCount, kept: summary.kept }, null, 2));
}
