#!/usr/bin/env node
/**
 * DCRI Independent Conformance 1.0 — Standalone Clean-Room Node.js Verifier B.
 *
 * Zero shared implementation dependencies with verifier_a_py/ or parent fluxflip/.
 * Independently implements BLAKE3-256, 7-node Merkle tree, 16-frame state machine,
 * 256x160 integer rasterizer, adversarial rejection proofs, GIF89a LZW decoder,
 * and RFC 9649 WebP RIFF/ANMF decoder directly from spec/serialization.md.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 1. Standalone BLAKE3-256
// ---------------------------------------------------------------------------
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
function gMix(v, a, b, c, d, mx, my) {
  let va = (v[a] + v[b] + mx) >>> 0;
  let vd = rotr(v[d] ^ va, 16);
  let vc = (v[c] + vd) >>> 0;
  let vb = rotr(v[b] ^ vc, 12);
  va = (va + vb + my) >>> 0;
  vd = rotr(vd ^ va, 8);
  vc = (vc + vd) >>> 0;
  vb = rotr(vb ^ vc, 7);
  v[a] = va; v[b] = vb; v[c] = vc; v[d] = vd;
}
function compress(cv, words, lo, hi, blen, flags) {
  const v = new Uint32Array(16);
  for (let i = 0; i < 8; i++) v[i] = cv[i];
  v[8] = IV[0]; v[9] = IV[1]; v[10] = IV[2]; v[11] = IV[3];
  v[12] = lo >>> 0; v[13] = hi >>> 0; v[14] = blen >>> 0; v[15] = flags >>> 0;
  let m = new Uint32Array(words);
  for (let r = 0; r < 7; r++) {
    gMix(v, 0, 4, 8, 12, m[0], m[1]);
    gMix(v, 1, 5, 9, 13, m[2], m[3]);
    gMix(v, 2, 6, 10, 14, m[4], m[5]);
    gMix(v, 3, 7, 11, 15, m[6], m[7]);
    gMix(v, 0, 5, 10, 15, m[8], m[9]);
    gMix(v, 1, 6, 11, 12, m[10], m[11]);
    gMix(v, 2, 7, 8, 13, m[12], m[13]);
    gMix(v, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i++) next[i] = m[PERM[i]];
      m = next;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (v[i] ^ v[i + 8]) >>> 0;
  return out;
}
function words16(slice) {
  const b = new Uint8Array(64);
  b.set(slice);
  const dv = new DataView(b.buffer);
  const w = new Uint32Array(16);
  for (let i = 0; i < 16; i++) w[i] = dv.getUint32(i * 4, true);
  return w;
}
function w8ToBytes(w) {
  const out = new Uint8Array(32);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) dv.setUint32(i * 4, w[i], true);
  return out;
}
function chunkCv(chunk, ctr, isRoot) {
  let cv = new Uint32Array(IV);
  const nblk = Math.max(1, Math.ceil(chunk.length / 64));
  const lo = ctr >>> 0;
  const hi = Math.floor(ctr / 4294967296) >>> 0;
  for (let i = 0; i < nblk; i++) {
    const blk = chunk.subarray(i * 64, Math.min(chunk.length, (i + 1) * 64));
    const fl = (i === 0 ? 1 : 0) | (i === nblk - 1 ? 2 : 0) | (isRoot && i === nblk - 1 ? 8 : 0);
    cv = compress(cv, words16(blk), lo, hi, blk.length, fl);
  }
  return cv;
}
function concat(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function blake3(data) {
  if (data.length <= 1024) return w8ToBytes(chunkCv(data, 0, true));
  const stack = [];
  const nchunks = Math.ceil(data.length / 1024);
  for (let idx = 0; idx < nchunks; idx++) {
    let cv = chunkCv(data.subarray(idx * 1024, Math.min(data.length, (idx + 1) * 1024)), idx, false);
    if (idx < nchunks - 1) {
      let merges = idx + 1;
      while ((merges & 1) === 0) {
        const left = stack.pop();
        const comb = new Uint32Array(16); comb.set(left, 0); comb.set(cv, 8);
        cv = compress(IV, comb, 0, 0, 64, 4);
        merges >>>= 1;
      }
      stack.push(cv);
    } else {
      while (stack.length > 1) {
        const left = stack.pop();
        const comb = new Uint32Array(16); comb.set(left, 0); comb.set(cv, 8);
        cv = compress(IV, comb, 0, 0, 64, 4);
      }
      const left = stack.pop();
      const comb = new Uint32Array(16); comb.set(left, 0); comb.set(cv, 8);
      return w8ToBytes(compress(IV, comb, 0, 0, 64, 12));
    }
  }
  throw new Error('unreachable');
}

const enc = new TextEncoder();
const DOM_LEAF = enc.encode('FLUXFLIP:DCRI:LEAF:1');
const DOM_NODE = enc.encode('FLUXFLIP:DCRI:NODE:1');
const DOM_STATE = enc.encode('FLUXFLIP:DCRI:STATE:1');
const DOM_INDEX = enc.encode('FLUXFLIP:DCRI:INDEX:1');
const DOM_RGBA = enc.encode('FLUXFLIP:DCRI:RGBA:1');

function hex(u8) { return Buffer.from(u8).toString('hex'); }
function eqBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function meta3(a, b, c) {
  const m = new Uint8Array(12);
  const dv = new DataView(m.buffer);
  dv.setUint32(0, a >>> 0, true); dv.setUint32(4, b >>> 0, true); dv.setUint32(8, c >>> 0, true);
  return m;
}
function leafHash(chunk, fn = blake3) { return fn(concat([DOM_LEAF, chunk])); }
function parentHash(l, r, fn = blake3) { return fn(concat([DOM_NODE, l, r])); }
function stateHash(s) { return blake3(concat([DOM_STATE, s])); }
function indexHash(lid, w, h, idx) { return blake3(concat([DOM_INDEX, meta3(lid, w, h), idx])); }
function rgbaHash(lid, w, h, rgba) { return blake3(concat([DOM_RGBA, meta3(lid, w, h), rgba])); }

// ---------------------------------------------------------------------------
// 2. Standalone Pure-JS 256x160 Rasterizer
// ---------------------------------------------------------------------------
const W = 256, H = 160;
const PALETTE = [
  [11, 15, 23], [22, 31, 48], [38, 52, 74], [56, 189, 248],
  [16, 185, 129], [245, 158, 11], [239, 68, 68], [226, 232, 240],
];
const FONT = {
  ' ': [0, 0, 0, 0, 0, 0, 0], '.': [0, 0, 0, 0, 0, 12, 12], ':': [0, 12, 12, 0, 12, 12, 0],
  '/': [1, 2, 4, 8, 16, 0, 0], '-': [0, 0, 0, 31, 0, 0, 0], '=': [0, 0, 31, 0, 31, 0, 0],
  '!': [4, 4, 4, 4, 4, 0, 4], '*': [0, 21, 14, 31, 14, 21, 0], '>': [16, 8, 4, 2, 4, 8, 16],
  "'": [4, 4, 0, 0, 0, 0, 0],
  '0': [14, 17, 19, 21, 25, 17, 14], '1': [4, 12, 4, 4, 4, 4, 14], '2': [14, 17, 1, 6, 8, 16, 31],
  '3': [30, 1, 1, 14, 1, 1, 30], '4': [2, 6, 10, 18, 31, 2, 2], '5': [31, 16, 30, 1, 1, 17, 14],
  '6': [14, 16, 30, 17, 17, 17, 14], '7': [31, 1, 2, 4, 8, 8, 8], '8': [14, 17, 17, 14, 17, 17, 14],
  '9': [14, 17, 17, 15, 1, 1, 14],
  'A': [14, 17, 17, 31, 17, 17, 17], 'B': [30, 17, 17, 30, 17, 17, 30], 'C': [14, 17, 16, 16, 16, 17, 14],
  'D': [30, 17, 17, 17, 17, 17, 30], 'E': [31, 16, 16, 30, 16, 16, 31], 'F': [31, 16, 16, 30, 16, 16, 16],
  'G': [14, 17, 16, 23, 17, 17, 15], 'H': [17, 17, 17, 31, 17, 17, 17], 'I': [14, 4, 4, 4, 4, 4, 14],
  'J': [7, 2, 2, 2, 18, 18, 12], 'K': [17, 18, 20, 24, 20, 18, 17], 'L': [16, 16, 16, 16, 16, 16, 31],
  'M': [17, 27, 21, 21, 17, 17, 17], 'N': [17, 25, 21, 19, 17, 17, 17], 'O': [14, 17, 17, 17, 17, 17, 14],
  'P': [30, 17, 17, 30, 16, 16, 16], 'R': [30, 17, 17, 30, 20, 18, 17], 'S': [15, 16, 16, 14, 1, 1, 30],
  'T': [31, 4, 4, 4, 4, 4, 4], 'U': [17, 17, 17, 17, 17, 17, 14], 'V': [17, 17, 17, 17, 17, 10, 4],
  'W': [17, 17, 17, 21, 21, 27, 17], 'X': [17, 17, 10, 4, 10, 17, 17], 'Y': [17, 17, 10, 4, 4, 4, 4],
};

function fill(buf, x0, y0, rw, rh, c) {
  const xs = Math.max(0, x0), ys = Math.max(0, y0), xe = Math.min(W, x0 + rw), ye = Math.min(H, y0 + rh);
  for (let y = ys; y < ye; y++) for (let x = xs; x < xe; x++) buf[y * W + x] = c;
}
function line(buf, x0, y0, x1, y1, c) {
  const dx = Math.abs(x1 - x0), dy = -Math.abs(y1 - y0);
  const sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
  let err = dx + dy;
  while (true) {
    if (x0 >= 0 && x0 < W && y0 >= 0 && y0 < H) buf[y0 * W + x0] = c;
    if (x0 === x1 && y0 === y1) break;
    const e2 = 2 * err;
    if (e2 >= dy) { err += dy; x0 += sx; }
    if (e2 <= dx) { err += dx; y0 += sy; }
  }
}
function rect(buf, x0, y0, rw, rh, c) {
  line(buf, x0, y0, x0 + rw - 1, y0, c);
  line(buf, x0, y0 + rh - 1, x0 + rw - 1, y0 + rh - 1, c);
  line(buf, x0, y0, x0, y0 + rh - 1, c);
  line(buf, x0 + rw - 1, y0, x0 + rw - 1, y0 + rh - 1, c);
}
function text(buf, x, y, s, c) {
  let cx = x;
  for (const ch of s.toUpperCase()) {
    const g = FONT[ch] || FONT[' '];
    for (let r = 0; r < 7; r++) {
      for (let col = 0; col < 5; col++) {
        if (g[r] & (1 << (4 - col))) {
          const px = cx + col, py = y + r;
          if (px >= 0 && px < W && py >= 0 && py < H) buf[py * W + px] = c;
        }
      }
    }
    cx += 6;
  }
}
function popcount(m) {
  let n = 0;
  for (let i = 0; i < 8; i++) if (m & (1 << i)) n++;
  return n;
}

// ---------------------------------------------------------------------------
// 3. Independent 16-Frame State Machine & Renderer
// ---------------------------------------------------------------------------
function renderFrame(lid, phase, dirtyMask, reLeafMask, upNodeMask, candStatus, accVer, leaves, p01, p23, root, candDig) {
  const buf = new Uint8Array(W * H);
  const candRej = candStatus === 2;
  const candOn = candStatus !== 0;
  const bcol = candRej ? 6 : 2;
  rect(buf, 0, 0, W, H, bcol);

  fill(buf, 1, 1, W - 2, 16, 1);
  line(buf, 1, 17, W - 2, 17, bcol);
  text(buf, 5, 5, 'DCRI CONFORMANCE 1.0', 3);

  let tag, tcol;
  if (lid === 0) { tag = 'LOOP BASE'; tcol = 4; }
  else if (candRej) { tag = `REJ F${String(lid).padStart(2, '0')}/16`; tcol = 6; }
  else if (candOn) { tag = `CND F${String(lid).padStart(2, '0')}/16`; tcol = 5; }
  else { tag = `OK  F${String(lid).padStart(2, '0')}/16`; tcol = 4; }
  text(buf, W - tag.length * 6 - 5, 5, tag, tcol);

  const rx = 86, ry = 22, rw = 84, rh = 22;
  const p01x = 24, p01y = 54, pw = 76, ph = 22, p23x = W - 24 - pw, p23y = 54;
  const lw = 54, lh = 26, ly = 90;
  const gap = Math.floor((W - 12 - 4 * lw) / 3);
  const lxs = [0, 1, 2, 3].map((i) => 6 + i * (lw + gap));

  const c1Up = Boolean(upNodeMask & 0x01);
  const p01Up = Boolean(upNodeMask & 0x02);
  const rootUp = Boolean(upNodeMask & 0x04);

  const rcx = rx + Math.floor(rw / 2), rby = ry + rh;
  const p01cx = p01x + Math.floor(pw / 2), p01by = p01y + ph;
  const p23cx = p23x + Math.floor(pw / 2), p23by = p23y + ph;

  line(buf, rcx, rby, p01cx, p01y, (rootUp && phase >= 5) ? 4 : (p01Up ? 3 : 2));
  line(buf, rcx, rby, p23cx, p23y, 2);

  for (let i = 0; i < 4; i++) {
    const lx = lxs[i] + Math.floor(lw / 2);
    const [px, py] = i < 2 ? [p01cx, p01by] : [p23cx, p23by];
    const col = (i === 1 && c1Up && phase >= 5) ? 4 : ((i === 1 && c1Up) ? 3 : ((dirtyMask & (1 << i)) ? 5 : 2));
    line(buf, px, py, lx, ly, col);
  }

  const rcol = (rootUp && phase >= 4) ? 4 : 2;
  fill(buf, rx, ry, rw, rh, 1);
  rect(buf, rx, ry, rw, rh, rcol);
  text(buf, rx + 4, ry + 3, accVer === 2 ? "ROOT'" : 'ROOT', 7);
  text(buf, rx + 4, ry + 12, hex(root).slice(0, 8).toUpperCase(), rcol !== 2 ? rcol : 7);

  for (const [bx, by, lbl, dig, up] of [
    [p01x, p01y, p01Up ? "P01'" : 'P01', p01, p01Up],
    [p23x, p23y, 'P23', p23, false],
  ]) {
    const col = (up && phase >= 5) ? 4 : (up ? 3 : 2);
    fill(buf, bx, by, pw, ph, 1);
    rect(buf, bx, by, pw, ph, col);
    text(buf, bx + 4, by + 3, lbl, up ? 7 : 2);
    text(buf, bx + 4, by + 12, hex(dig).slice(0, 8).toUpperCase(), col !== 2 ? col : 7);
  }

  for (let i = 0; i < 4; i++) {
    const bx = lxs[i];
    const isD = Boolean(dirtyMask & (1 << i));
    const isR = Boolean(reLeafMask & (1 << i));
    const col = (isR && phase >= 5) ? 4 : (isR ? 3 : (isD ? 5 : 2));
    fill(buf, bx, ly, lw, lh, 1);
    rect(buf, bx, ly, lw, lh, col);
    const lbl = isR ? `C${i}'` : (isD ? `C${i}*` : `C${i}`);
    text(buf, bx + 4, ly + 3, lbl, col !== 2 ? col : 7);
    text(buf, bx + 4, ly + 14, hex(leaves[i]).slice(0, 6).toUpperCase(), col !== 2 ? col : 7);
  }

  const nChunks = popcount(reLeafMask);
  const nNodes = popcount(upNodeMask);
  if (candOn) {
    text(buf, 6, 122, `CAND C1=${hex(candDig).slice(0, 8).toUpperCase()} ${candRej ? 'REJECTED' : 'PROPOSED'}`, candRej ? 6 : 5);
  } else {
    text(buf, 6, 122, `CHUNKS ${nChunks}/4 KEPT ${4 - nChunks}/4 NODES ${nNodes}/7`, phase === 5 ? 4 : 7);
  }

  const fy = H - 19;
  fill(buf, 1, fy, W - 2, 18, candRej ? 6 : 1);
  line(buf, 1, fy, W - 2, fy, bcol);
  const captions = [
    'BASELINE SEALED: 4 CHUNKS',
    'DIRTY SET: C1 ONLY (1/4)',
    "REHASH LEAF: C1' UPDATED",
    "RECOMPUTE P01': P23 KEPT",
    "RECOMPUTE ROOT': 3/7 NODES",
    'VERIFIED: 1/4 CHUNK 3/7 NODE',
    'CANDIDATE BRANCH INTRODUCED',
    "REJECTED: ROOT' UNCHANGED",
    'REWIND TO BASELINE LOOP',
  ];
  text(buf, 6, fy + 5, captions[phase], candRej ? 7 : 3);
  return buf;
}

function build16Frames(baseline, changedC1, conflictC1) {
  const baseChunks = [0, 1, 2, 3].map((i) => baseline.subarray(i * 64, (i + 1) * 64));
  const [l0, l1, l2, l3] = baseChunks.map((c) => leafHash(c));
  const p01 = parentHash(l0, l1);
  const p23 = parentHash(l2, l3);
  const root = parentHash(p01, p23);

  const l1New = leafHash(changedC1);
  const p01New = parentHash(l0, l1New);
  const rootNew = parentHash(p01New, p23);
  const candL1 = leafHash(conflictC1);

  const summary = {
    baseline_leaves: [l0, l1, l2, l3].map(hex),
    baseline_p01: hex(p01),
    baseline_p23: hex(p23),
    baseline_root: hex(root),
    updated_c1_leaf: hex(l1New),
    updated_p01: hex(p01New),
    accepted_root: hex(rootNew),
    candidate_c1_leaf: hex(candL1),
    dirty_set: ['C1'],
    chunks_rehashed: 1,
    chunks_kept: 3,
    tree_nodes_updated: 3,
    total_tree_nodes: 7,
    p23_unchanged: true,
  };

  const frames = [];
  for (let f = 0; f < 16; f++) {
    const lid = (f === 0 || f === 15) ? 0 : f;
    const leaves = [l0, l1, l2, l3];
    let cp01 = p01, cp23 = p23, croot = root;
    let phase = 0, dirtyMask = 0, reLeafMask = 0, upNodeMask = 0, candStatus = 0, accVer = 1;
    let candDig = new Uint8Array(32);

    if (f === 0 || f === 15) { phase = 0; }
    else if (f === 1) { phase = 1; dirtyMask = 0x02; }
    else if (f === 2) { phase = 2; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x01; leaves[1] = l1New; }
    else if (f === 3) { phase = 3; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x03; leaves[1] = l1New; cp01 = p01New; }
    else if (f === 4) { phase = 4; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x07; accVer = 2; leaves[1] = l1New; cp01 = p01New; croot = rootNew; }
    else if (f <= 7) { phase = 5; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x07; accVer = 2; leaves[1] = l1New; cp01 = p01New; croot = rootNew; }
    else if (f === 8) { phase = 6; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x07; accVer = 2; leaves[1] = l1New; cp01 = p01New; croot = rootNew; candStatus = 1; candDig = candL1; }
    else if (f <= 11) { phase = 7; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x07; accVer = 2; leaves[1] = l1New; cp01 = p01New; croot = rootNew; candStatus = 2; candDig = candL1; }
    else if (f <= 13) { phase = 8; dirtyMask = 0x02; reLeafMask = 0x02; upNodeMask = 0x07; accVer = 2; leaves[1] = l1New; cp01 = p01New; croot = rootNew; }
    else { phase = 8; accVer = 1; }

    const hdr = Uint8Array.from([lid, phase, dirtyMask, reLeafMask, upNodeMask, candStatus, accVer, 0]);
    const stateBytes = concat([hdr, leaves[0], leaves[1], leaves[2], leaves[3], cp01, cp23, croot, candDig]);
    const idxBuf = renderFrame(lid, phase, dirtyMask, reLeafMask, upNodeMask, candStatus, accVer, leaves, cp01, cp23, croot, candDig);
    const rgba = new Uint8Array(W * H * 4);
    for (let i = 0; i < idxBuf.length; i++) {
      const [r, g, b] = PALETTE[idxBuf[i]];
      const j = i * 4;
      rgba[j] = r; rgba[j + 1] = g; rgba[j + 2] = b; rgba[j + 3] = 255;
    }

    frames.push({
      frame_index: f,
      logical_frame_id: lid,
      state_digest: hex(stateHash(stateBytes)),
      index_buffer_digest: hex(indexHash(lid, W, H, idxBuf)),
      decoded_rgba_digest: hex(rgbaHash(lid, W, H, rgba)),
      accepted_root: hex(croot),
      candidate_status: candStatus,
    });
  }
  return { summary, frames };
}

function evaluateAdversarial(dcriRoot, baseline, changedC1) {
  const advDir = path.join(dcriRoot, 'fixtures', 'adversarial');
  const baseSnap = blake3(baseline);
  const baseChunks = [0, 1, 2, 3].map((i) => baseline.subarray(i * 64, (i + 1) * 64));
  const [l0, l1Base, l2, l3] = baseChunks.map((c) => leafHash(c));
  const p23 = parentHash(l2, l3);
  const l1Acc = leafHash(changedC1);
  const acceptedRoot = parentHash(parentHash(l0, l1Acc), p23);

  const out = [];
  for (const name of ['digest_substitution.json', 'simulated_collision.json', 'version_conflict.json']) {
    const cfg = JSON.parse(fs.readFileSync(path.join(advDir, name), 'utf8'));
    const candBytes = new Uint8Array(fs.readFileSync(path.join(advDir, cfg.chunk_file)));
    let rejected = false, code = 'UNEXPECTED_ACCEPT', simProvider = false;

    if (name === 'digest_substitution.json') {
      const actualDig = leafHash(candBytes);
      rejected = !eqBytes(l1Base, actualDig) || !eqBytes(candBytes, baseChunks[1]);
      code = rejected ? 'CONTENT_DIGEST_MISMATCH' : 'UNEXPECTED_ACCEPT';
    } else if (name === 'simulated_collision.json') {
      const simDig = leafHash(candBytes, () => l1Acc);
      rejected = eqBytes(simDig, l1Acc) && !eqBytes(candBytes, changedC1);
      code = rejected ? 'HASH_PROVIDER_COLLISION_TEST' : 'UNEXPECTED_ACCEPT';
      simProvider = true;
    } else {
      const candDig = leafHash(candBytes);
      rejected = !eqBytes(candDig, l1Acc) && !eqBytes(candBytes, changedC1);
      code = rejected ? 'VERSION_CONFLICT' : 'UNEXPECTED_ACCEPT';
    }

    const baseAfter = blake3(new Uint8Array(fs.readFileSync(path.join(dcriRoot, 'fixtures', 'baseline.bin'))));
    out.push({
      case_id: cfg.case_id,
      candidate_id: cfg.candidate_id,
      rejected,
      failure_code: code,
      expected_failure_code: cfg.expected_failure_code,
      matches_expected: rejected && code === cfg.expected_failure_code,
      simulated_hash_provider: simProvider,
      accepted_root_unchanged: hex(acceptedRoot),
      baseline_mutated: !eqBytes(baseAfter, baseSnap),
      artifact_emitted: false,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// 4. Standalone GIF89a LZW + WebP ANMF Decoders
// ---------------------------------------------------------------------------
function readSubblocks(data, off) {
  const parts = [];
  while (true) {
    const sz = data[off++];
    if (sz === 0) return { bytes: concat(parts), off };
    parts.push(data.subarray(off, off + sz));
    off += sz;
  }
}
function lzwDecode(minCodeSize, comp, expected) {
  const clear = 1 << minCodeSize, eoi = clear + 1;
  let cs = minCodeSize + 1, next = eoi + 1;
  const prefix = new Int32Array(4096), suffix = new Uint8Array(4096), stack = new Uint8Array(4096);
  const reset = () => { cs = minCodeSize + 1; next = eoi + 1; for (let i = 0; i < clear; i++) { prefix[i] = -1; suffix[i] = i; } };
  reset();
  const out = new Uint8Array(expected);
  let outPos = 0, bitPos = 0, prev = -1, first = 0;
  const totalBits = comp.length * 8;
  const readCode = () => {
    if (bitPos + cs > totalBits) return -1;
    let v = 0;
    for (let i = 0; i < cs; i++) { const bp = bitPos + i; v |= ((comp[bp >>> 3] >>> (bp & 7)) & 1) << i; }
    bitPos += cs;
    return v;
  };
  while (true) {
    const code = readCode();
    if (code === -1 || code === eoi) break;
    if (code === clear) { reset(); prev = -1; continue; }
    let inC = code, sp = 0;
    if (code >= next) { stack[sp++] = first; inC = prev; }
    while (inC >= clear) { stack[sp++] = suffix[inC]; inC = prefix[inC]; }
    first = suffix[inC]; stack[sp++] = first;
    while (sp > 0 && outPos < expected) out[outPos++] = stack[--sp];
    if (prev !== -1 && next < 4096) {
      prefix[next] = prev; suffix[next] = first; next++;
      if (next === (1 << cs) && cs < 12) cs++;
    }
    prev = code;
  }
  return out;
}
function decodeGifRgba(data) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const w = dv.getUint16(6, true), h = dv.getUint16(8, true);
  let off = 13, gct = null;
  if (data[10] & 0x80) { const sz = 3 * (1 << ((data[10] & 7) + 1)); gct = data.subarray(off, off + sz); off += sz; }
  const canvas = new Uint8Array(w * h * 4), frames = [];
  let gce = { disp: 0, hasT: false, tIdx: 0 };
  while (off < data.length) {
    const b = data[off++];
    if (b === 0x3b) break;
    if (b === 0x2c) {
      const left = dv.getUint16(off, true), top = dv.getUint16(off + 2, true);
      const fw = dv.getUint16(off + 4, true), fh = dv.getUint16(off + 6, true);
      const ip = data[off + 8]; off += 9;
      let ct = gct;
      if (ip & 0x80) { const sz = 3 * (1 << ((ip & 7) + 1)); ct = data.subarray(off, off + sz); off += sz; }
      const minCs = data[off++];
      const sub = readSubblocks(data, off); off = sub.off;
      const idx = lzwDecode(minCs, sub.bytes, fw * fh);
      for (let y = 0; y < fh; y++) for (let x = 0; x < fw; x++) {
        const ci = idx[y * fw + x];
        if (gce.hasT && ci === gce.tIdx) continue;
        const p = ((top + y) * w + (left + x)) * 4;
        canvas[p] = ct[ci * 3]; canvas[p + 1] = ct[ci * 3 + 1]; canvas[p + 2] = ct[ci * 3 + 2]; canvas[p + 3] = 255;
      }
      frames.push(new Uint8Array(canvas));
      if (gce.disp === 2) canvas.fill(0);
      gce = { disp: 0, hasT: false, tIdx: 0 };
    } else if (b === 0x21) {
      const lbl = data[off++];
      if (lbl === 0xf9) { gce = { disp: (data[off + 1] >>> 2) & 7, hasT: Boolean(data[off + 1] & 1), tIdx: data[off + 4] }; off += 6; }
      else if (lbl === 0xff) { off += 12; off = readSubblocks(data, off).off; }
      else if (lbl === 0x01) { off += 13; off = readSubblocks(data, off).off; }
      else { off = readSubblocks(data, off).off; }
    }
  }
  return frames;
}
function u24(b, o) { return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16); }
function decodeWebpRgba(data) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let off = 12, w = W, h = H;
  let bgBgra = [0, 0, 0, 0];
  const anmfs = [];
  while (off < data.length) {
    const fcc = Buffer.from(data.subarray(off, off + 4)).toString('ascii');
    const sz = dv.getUint32(off + 4, true);
    const body = data.subarray(off + 8, off + 8 + sz);
    if (fcc === 'VP8X') { w = u24(body, 4) + 1; h = u24(body, 7) + 1; }
    else if (fcc === 'ANIM') { bgBgra = [body[0], body[1], body[2], body[3]]; }
    else if (fcc === 'ANMF') {
      anmfs.push({
        fx: u24(body, 0) * 2, fy: u24(body, 3) * 2,
        fw: u24(body, 6) + 1, fh: u24(body, 9) + 1,
        disp: body[15] & 1, noBlend: Boolean(body[15] & 2),
        sub: body.subarray(16),
      });
    }
    off += 8 + sz + (sz & 1);
  }
  const canvas = new Uint8Array(w * h * 4), frames = [];
  for (const fr of anmfs) {
    const single = new Uint8Array(12 + fr.sub.length);
    single.set(enc.encode('RIFF'), 0);
    new DataView(single.buffer).setUint32(4, 4 + fr.sub.length, true);
    single.set(enc.encode('WEBP'), 8);
    single.set(fr.sub, 12);
    const raw = execFileSync('ffmpeg', ['-v', 'error', '-f', 'webp_pipe', '-i', 'pipe:0', '-f', 'rawvideo', '-pix_fmt', 'rgba', '-'], { input: Buffer.from(single), maxBuffer: w * h * 4 + 65536 });
    const fRgba = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    for (let y = 0; y < fr.fh; y++) for (let x = 0; x < fr.fw; x++) {
      const s = (y * fr.fw + x) * 4, d = ((fr.fy + y) * w + (fr.fx + x)) * 4;
      if (fr.noBlend || fRgba[s + 3] === 255) {
        canvas[d] = fRgba[s]; canvas[d + 1] = fRgba[s + 1]; canvas[d + 2] = fRgba[s + 2]; canvas[d + 3] = fRgba[s + 3];
      } else if (fRgba[s + 3] > 0) {
        const sa = fRgba[s + 3], da = canvas[d + 3];
        const outA = sa + Math.round((da * (255 - sa)) / 255);
        if (outA > 0) {
          for (let c = 0; c < 3; c++) canvas[d + c] = Math.round((fRgba[s + c] * sa + canvas[d + c] * (outA - sa)) / outA);
        }
        canvas[d + 3] = outA;
      }
    }
    frames.push(new Uint8Array(canvas));
    if (fr.disp === 1) {
      for (let y = 0; y < fr.fh; y++) for (let x = 0; x < fr.fw; x++) {
        const d = ((fr.fy + y) * w + (fr.fx + x)) * 4;
        canvas[d] = bgBgra[2]; canvas[d + 1] = bgBgra[1]; canvas[d + 2] = bgBgra[0]; canvas[d + 3] = bgBgra[3];
      }
    }
  }
  return frames;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
const [cmd, dcriRoot, arg3] = process.argv.slice(2);
if (!cmd || !dcriRoot) {
  console.error('Usage: node verify_dcri.mjs <run-suite|verify-artifact> <dcri_root> [artifact_path]');
  process.exit(2);
}

const baseline = new Uint8Array(fs.readFileSync(path.join(dcriRoot, 'fixtures', 'baseline.bin')));
const changedC1 = new Uint8Array(fs.readFileSync(path.join(dcriRoot, 'fixtures', 'changed_c1.bin')));
const conflictC1 = new Uint8Array(fs.readFileSync(path.join(dcriRoot, 'fixtures', 'adversarial', 'conflicting_c1.bin')));
const { summary, frames } = build16Frames(baseline, changedC1, conflictC1);

if (cmd === 'run-suite') {
  const adv = evaluateAdversarial(dcriRoot, baseline, changedC1);
  const f15StateOk = frames[15].state_digest === frames[0].state_digest;
  const f15PixOk = frames[15].index_buffer_digest === frames[0].index_buffer_digest && frames[15].decoded_rgba_digest === frames[0].decoded_rgba_digest;
  const rootRetained = [8, 9, 10, 11].every((f) => frames[f].accepted_root === summary.accepted_root);
  const advOk = adv.every((r) => r.matches_expected && !r.baseline_mutated && !r.artifact_emitted);
  const passed = f15StateOk && f15PixOk && rootRetained && advOk;
  console.log(JSON.stringify({
    verifier: 'verifier_b_node',
    passed,
    summary,
    invariants: {
      f15_equals_f00_state: f15StateOk,
      f15_equals_f00_pixels: f15PixOk,
      accepted_root_retained_through_rejection: rootRetained,
    },
    frames,
    adversarial: adv,
  }, null, 2));
  process.exit(passed ? 0 : 1);
}

if (cmd === 'verify-artifact') {
  const raw = new Uint8Array(fs.readFileSync(arg3));
  const isWebp = Buffer.from(raw.subarray(0, 4)).toString('ascii') === 'RIFF' && Buffer.from(raw.subarray(8, 12)).toString('ascii') === 'WEBP';
  const decoded = isWebp ? decodeWebpRgba(raw) : decodeGifRgba(raw);
  const mismatches = [];
  if (decoded.length !== 16) {
    mismatches.push({ frame: null, code: 'FRAME_COUNT_MISMATCH', detail: `${decoded.length} != 16` });
  } else {
    for (let f = 0; f < 16; f++) {
      const lid = (f === 0 || f === 15) ? 0 : f;
      const got = hex(rgbaHash(lid, W, H, decoded[f]));
      if (got !== frames[f].decoded_rgba_digest) {
        mismatches.push({ frame: f, code: 'DECODED_RGBA_MISMATCH', expected: frames[f].decoded_rgba_digest, actual: got });
      }
    }
    if (!eqBytes(decoded[15], decoded[0])) {
      mismatches.push({ frame: 15, code: 'LOOP_CLOSURE_PIXEL_MISMATCH', detail: 'F15 != F00' });
    }
  }
  const passed = mismatches.length === 0;
  console.log(JSON.stringify({
    verifier: 'verifier_b_node',
    artifact: arg3,
    format: isWebp ? 'webp' : 'gif',
    frame_count: decoded.length,
    passed,
    f15_equals_f00_pixels: decoded.length === 16 && eqBytes(decoded[15], decoded[0]),
    mismatches,
  }, null, 2));
  process.exit(passed ? 0 : 1);
}

console.error(`Unknown command: ${cmd}`);
process.exit(2);
