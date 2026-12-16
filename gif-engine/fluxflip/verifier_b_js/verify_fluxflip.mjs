#!/usr/bin/env node
/**
 * FLUXFLIP1.1 — Clean-Room Independent Verifier B (Node.js ESM, zero dependencies).
 *
 * Independently implements:
 *   1. Pure-JS BLAKE3-256 (Uint32Array)
 *   2. Strict GIF89a binary parser + LZW pixel decoder (zero Pillow/canvas deps)
 *   3. FLUXFLIP1.0 binary receipt deserializer
 *   4. BigInt Q32.32 integer geometry kernel + Bresenham/Midpoint/5x7 rasterizer
 *   5. 4-pillar verification outcomes:
 *      - state_validity
 *      - receipt_validity
 *      - artifact_validity
 *      - reproducibility
 *
 * Usage:
 *   node verify_fluxflip.mjs <artifact.gif> [--json]
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

// ---------------------------------------------------------------------------
// 1. Clean-Room BLAKE3-256 (Spec §2.2 / §2.4)
// ---------------------------------------------------------------------------
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START = 1;
const B3_CHUNK_END = 2;
const B3_PARENT = 4;
const B3_ROOT = 8;

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function b3G(v, a, b, c, d, mx, my) {
  let va = (v[a] + v[b] + mx) >>> 0;
  let vd = rotr32(v[d] ^ va, 16);
  let vc = (v[c] + vd) >>> 0;
  let vb = rotr32(v[b] ^ vc, 12);
  va = (va + vb + my) >>> 0;
  vd = rotr32(vd ^ va, 8);
  vc = (vc + vd) >>> 0;
  vb = rotr32(vb ^ vc, 7);
  v[a] = va;
  v[b] = vb;
  v[c] = vc;
  v[d] = vd;
}

function b3Compress(cv, blockWords, counterLo, counterHi, blockLen, flags) {
  const v = new Uint32Array(16);
  for (let i = 0; i < 8; i++) v[i] = cv[i];
  v[8] = B3_IV[0];
  v[9] = B3_IV[1];
  v[10] = B3_IV[2];
  v[11] = B3_IV[3];
  v[12] = counterLo >>> 0;
  v[13] = counterHi >>> 0;
  v[14] = blockLen >>> 0;
  v[15] = flags >>> 0;

  let m = new Uint32Array(blockWords);
  for (let r = 0; r < 7; r++) {
    b3G(v, 0, 4, 8, 12, m[0], m[1]);
    b3G(v, 1, 5, 9, 13, m[2], m[3]);
    b3G(v, 2, 6, 10, 14, m[4], m[5]);
    b3G(v, 3, 7, 11, 15, m[6], m[7]);
    b3G(v, 0, 5, 10, 15, m[8], m[9]);
    b3G(v, 1, 6, 11, 12, m[10], m[11]);
    b3G(v, 2, 7, 8, 13, m[12], m[13]);
    b3G(v, 3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i++) next[i] = m[B3_MSG_PERM[i]];
      m = next;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (v[i] ^ v[i + 8]) >>> 0;
  return out;
}

function bytesToWords16(slice) {
  const buf = new Uint8Array(64);
  buf.set(slice);
  const dv = new DataView(buf.buffer);
  const words = new Uint32Array(16);
  for (let i = 0; i < 16; i++) words[i] = dv.getUint32(i * 4, true);
  return words;
}

function words8ToBytes(words) {
  const out = new Uint8Array(32);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) dv.setUint32(i * 4, words[i], true);
  return out;
}

function b3ChunkCv(chunk, chunkCounter, isRoot) {
  let cv = new Uint32Array(B3_IV);
  const nBlocks = Math.max(1, Math.ceil(chunk.length / 64));
  const counterLo = chunkCounter >>> 0;
  const counterHi = Math.floor(chunkCounter / 4294967296) >>> 0;
  for (let i = 0; i < nBlocks; i++) {
    const start = i * 64;
    const end = Math.min(chunk.length, start + 64);
    const blk = chunk.subarray(start, end);
    let flags = 0;
    if (i === 0) flags |= B3_CHUNK_START;
    if (i === nBlocks - 1) {
      flags |= B3_CHUNK_END;
      if (isRoot) flags |= B3_ROOT;
    }
    cv = b3Compress(cv, bytesToWords16(blk), counterLo, counterHi, blk.length, flags);
  }
  return cv;
}

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function blake3Digest(...parts) {
  const data = parts.length === 1 ? parts[0] : concatBytes(parts);
  if (data.length <= 1024) {
    return words8ToBytes(b3ChunkCv(data, 0, true));
  }
  const stack = [];
  const totalChunks = Math.ceil(data.length / 1024);
  for (let idx = 0; idx < totalChunks; idx++) {
    const start = idx * 1024;
    const end = Math.min(data.length, start + 1024);
    let newCv = b3ChunkCv(data.subarray(start, end), idx, false);
    if (idx < totalChunks - 1) {
      let merges = idx + 1;
      while ((merges & 1) === 0) {
        const left = stack.pop();
        const combined = new Uint32Array(16);
        combined.set(left, 0);
        combined.set(newCv, 8);
        newCv = b3Compress(B3_IV, combined, 0, 0, 64, B3_PARENT);
        merges >>>= 1;
      }
      stack.push(newCv);
    } else {
      while (stack.length > 1) {
        const left = stack.pop();
        const combined = new Uint32Array(16);
        combined.set(left, 0);
        combined.set(newCv, 8);
        newCv = b3Compress(B3_IV, combined, 0, 0, 64, B3_PARENT);
      }
      const left = stack.pop();
      const combined = new Uint32Array(16);
      combined.set(left, 0);
      combined.set(newCv, 8);
      return words8ToBytes(b3Compress(B3_IV, combined, 0, 0, 64, B3_PARENT | B3_ROOT));
    }
  }
  throw new Error('unreachable');
}

function bytesEq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function toHex(u8) {
  return Buffer.from(u8).toString('hex');
}

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

const DOMAIN_GENESIS = enc.encode('FLUXFLIP1.0:GENESIS:');
const DOMAIN_STATE = enc.encode('FLUXFLIP1.0:STATE:');
const DOMAIN_PIXEL = enc.encode('FLUXFLIP1.0:PIXEL:');
const DOMAIN_CHAIN = enc.encode('FLUXFLIP1.0:CHAIN:');
const DOMAIN_RECEIPT = enc.encode('FLUXFLIP1.0:RECEIPT:');

function u32le(v) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function hashState(stateBytes) {
  return blake3Digest(DOMAIN_STATE, stateBytes);
}

function hashPixels(frameIdx, width, height, rgba) {
  const meta = new Uint8Array(12);
  const dv = new DataView(meta.buffer);
  dv.setUint32(0, frameIdx >>> 0, true);
  dv.setUint32(4, width >>> 0, true);
  dv.setUint32(8, height >>> 0, true);
  return blake3Digest(DOMAIN_PIXEL, meta, rgba);
}

function hashProvenance(prev, frameIdx, stateHash, pixelHash) {
  return blake3Digest(DOMAIN_CHAIN, prev, u32le(frameIdx), stateHash, pixelHash);
}

// ---------------------------------------------------------------------------
// 2. Clean-Room GIF89a Stream Parser + LZW Frame Decoder
// ---------------------------------------------------------------------------
class ParseFail extends Error {
  constructor(layer, code, message) {
    super(`[${code}] ${message}`);
    this.layer = layer;
    this.code = code;
    this.detail = message;
  }
}

function readSubblocks(data, offset) {
  const chunks = [];
  const n = data.length;
  while (true) {
    if (offset >= n) throw new ParseFail('CONTAINER', 'TRUNCATED_SUBBLOCK', 'Unexpected EOF waiting for sub-block size.');
    const size = data[offset++];
    if (size === 0) return { bytes: concatBytes(chunks), offset };
    if (offset + size > n) {
      throw new ParseFail('CONTAINER', 'TRUNCATED_SUBBLOCK', `Sub-block declares ${size} bytes, only ${n - offset} remain.`);
    }
    chunks.push(data.subarray(offset, offset + size));
    offset += size;
  }
}

function lzwDecode(minCodeSize, compressed, expectedPixels) {
  if (minCodeSize < 2 || minCodeSize > 8) {
    throw new ParseFail('VISUAL', 'INVALID_LZW_MIN_CODE_SIZE', `Invalid LZW min code size: ${minCodeSize}`);
  }
  const clearCode = 1 << minCodeSize;
  const eoiCode = clearCode + 1;
  let codeSize = minCodeSize + 1;
  let nextCode = eoiCode + 1;

  const prefix = new Int32Array(4096);
  const suffix = new Uint8Array(4096);
  const stack = new Uint8Array(4096);

  const reset = () => {
    codeSize = minCodeSize + 1;
    nextCode = eoiCode + 1;
    for (let i = 0; i < clearCode; i++) {
      prefix[i] = -1;
      suffix[i] = i;
    }
  };
  reset();

  const out = new Uint8Array(expectedPixels);
  let outPos = 0;
  let bitPos = 0;
  const totalBits = compressed.length * 8;

  const readCode = () => {
    if (bitPos + codeSize > totalBits) return -1;
    let val = 0;
    for (let i = 0; i < codeSize; i++) {
      const bp = bitPos + i;
      const bit = (compressed[bp >>> 3] >>> (bp & 7)) & 1;
      val |= bit << i;
    }
    bitPos += codeSize;
    return val;
  };

  let prevCode = -1;
  let firstChar = 0;

  while (true) {
    const code = readCode();
    if (code === -1) break;
    if (code === clearCode) {
      reset();
      prevCode = -1;
      continue;
    }
    if (code === eoiCode) break;

    let inCode = code;
    let sp = 0;
    if (code >= nextCode) {
      if (code > nextCode || prevCode === -1) {
        throw new ParseFail('VISUAL', 'CORRUPT_LZW_STREAM', `Invalid LZW code ${code} (nextCode=${nextCode}).`);
      }
      stack[sp++] = firstChar;
      inCode = prevCode;
    }
    while (inCode >= clearCode) {
      if (sp >= 4096) throw new ParseFail('VISUAL', 'CORRUPT_LZW_STREAM', 'LZW stack overflow.');
      stack[sp++] = suffix[inCode];
      inCode = prefix[inCode];
    }
    firstChar = suffix[inCode];
    stack[sp++] = firstChar;

    while (sp > 0 && outPos < expectedPixels) {
      out[outPos++] = stack[--sp];
    }

    if (prevCode !== -1 && nextCode < 4096) {
      prefix[nextCode] = prevCode;
      suffix[nextCode] = firstChar;
      nextCode++;
      if (nextCode === (1 << codeSize) && codeSize < 12) {
        codeSize++;
      }
    }
    prevCode = code;
  }

  if (outPos !== expectedPixels) {
    throw new ParseFail('VISUAL', 'TRUNCATED_LZW_PIXELS', `Decoded ${outPos} pixels, expected ${expectedPixels}.`);
  }
  return out;
}

function parseAndDecodeGif(data) {
  const n = data.length;
  if (n < 13) throw new ParseFail('CONTAINER', 'TRUNCATED_GIF', 'GIF stream shorter than 13 bytes.');
  const version = Buffer.from(data.subarray(0, 6)).toString('ascii');
  if (version !== 'GIF89a' && version !== 'GIF87a') {
    throw new ParseFail('CONTAINER', 'INVALID_GIF_HEADER', `Not a GIF header: ${version}`);
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const width = dv.getUint16(6, true);
  const height = dv.getUint16(8, true);
  const packed = data[10];
  let offset = 13;

  let gct = null;
  if (packed & 0x80) {
    const entries = 1 << ((packed & 0x07) + 1);
    const gctLen = entries * 3;
    if (offset + gctLen > n) throw new ParseFail('CONTAINER', 'TRUNCATED_GCT', 'EOF inside Global Color Table.');
    gct = data.subarray(offset, offset + gctLen);
    offset += gctLen;
  }

  const canvas = new Uint8Array(width * height * 4);
  const framesRgba = [];
  const gceDelaysCs = [];
  let netscapeLoopCount = null;
  let fluxflipPayload = null;
  let trailerSeen = false;

  let curGce = { disposal: 0, delayCs: 0, hasTrans: false, transIdx: 0 };

  while (offset < n) {
    const intro = data[offset++];
    if (intro === 0x3b) {
      trailerSeen = true;
      if (offset !== n) {
        throw new ParseFail('CONTAINER', 'TRAILING_GIF_BYTES', `Found ${n - offset} trailing bytes after 0x3B.`);
      }
      break;
    }
    if (intro === 0x2c) {
      if (offset + 9 > n) throw new ParseFail('CONTAINER', 'TRUNCATED_IMAGE_DESC', 'EOF in Image Descriptor.');
      const left = dv.getUint16(offset, true);
      const top = dv.getUint16(offset + 2, true);
      const fw = dv.getUint16(offset + 4, true);
      const fh = dv.getUint16(offset + 6, true);
      const ipacked = data[offset + 8];
      offset += 9;

      let ct = gct;
      if (ipacked & 0x80) {
        const entries = 1 << ((ipacked & 0x07) + 1);
        const lctLen = entries * 3;
        if (offset + lctLen > n) throw new ParseFail('CONTAINER', 'TRUNCATED_LCT', 'EOF in Local Color Table.');
        ct = data.subarray(offset, offset + lctLen);
        offset += lctLen;
      }
      if (!ct) throw new ParseFail('VISUAL', 'MISSING_COLOR_TABLE', 'Frame has neither LCT nor GCT.');
      if (ipacked & 0x40) throw new ParseFail('VISUAL', 'UNSUPPORTED_INTERLACE', 'Interlaced GIF not supported.');
      if (offset >= n) throw new ParseFail('CONTAINER', 'TRUNCATED_LZW', 'EOF before LZW min code size.');
      const minCodeSize = data[offset++];
      const sub = readSubblocks(data, offset);
      offset = sub.offset;

      const indices = lzwDecode(minCodeSize, sub.bytes, fw * fh);
      const prevCanvas = curGce.disposal === 3 ? new Uint8Array(canvas) : null;

      for (let y = 0; y < fh; y++) {
        for (let x = 0; x < fw; x++) {
          const ci = indices[y * fw + x];
          if (curGce.hasTrans && ci === curGce.transIdx) continue;
          const dx = left + x;
          const dy = top + y;
          if (dx < width && dy < height) {
            const pOff = (dy * width + dx) * 4;
            const cOff = ci * 3;
            canvas[pOff] = ct[cOff];
            canvas[pOff + 1] = ct[cOff + 1];
            canvas[pOff + 2] = ct[cOff + 2];
            canvas[pOff + 3] = 255;
          }
        }
      }
      framesRgba.push(new Uint8Array(canvas));
      gceDelaysCs.push(curGce.delayCs);

      if (curGce.disposal === 2) {
        for (let y = 0; y < fh; y++) {
          for (let x = 0; x < fw; x++) {
            const dx = left + x;
            const dy = top + y;
            if (dx < width && dy < height) {
              const pOff = (dy * width + dx) * 4;
              canvas[pOff] = 0;
              canvas[pOff + 1] = 0;
              canvas[pOff + 2] = 0;
              canvas[pOff + 3] = 0;
            }
          }
        }
      } else if (curGce.disposal === 3 && prevCanvas) {
        canvas.set(prevCanvas);
      }
      curGce = { disposal: 0, delayCs: 0, hasTrans: false, transIdx: 0 };
    } else if (intro === 0x21) {
      if (offset >= n) throw new ParseFail('CONTAINER', 'TRUNCATED_EXTENSION', 'EOF reading extension label.');
      const label = data[offset++];
      if (label === 0xff) {
        if (offset >= n) throw new ParseFail('CONTAINER', 'TRUNCATED_EXTENSION', 'EOF reading App Ext size.');
        const bsize = data[offset++];
        if (bsize !== 0x0b) throw new ParseFail('CONTAINER', 'MALFORMED_APP_EXTENSION', `App Ext size ${bsize} != 11.`);
        if (offset + 11 > n) throw new ParseFail('CONTAINER', 'TRUNCATED_EXTENSION', 'EOF reading App Ext ID.');
        const appId = Buffer.from(data.subarray(offset, offset + 8)).toString('ascii');
        const auth = Buffer.from(data.subarray(offset + 8, offset + 11)).toString('ascii');
        offset += 11;
        const sub = readSubblocks(data, offset);
        offset = sub.offset;
        if (appId === 'FLUXFLIP' && auth === '1.0') {
          if (fluxflipPayload !== null) {
            throw new ParseFail('CONTAINER', 'DUPLICATE_FLUXFLIP_EXTENSION', 'Multiple FLUXFLIP1.0 extensions found.');
          }
          fluxflipPayload = sub.bytes;
        } else if (appId === 'NETSCAPE' && auth === '2.0' && sub.bytes.length >= 3 && sub.bytes[0] === 1) {
          netscapeLoopCount = sub.bytes[1] | (sub.bytes[2] << 8);
        }
      } else if (label === 0xf9) {
        if (offset + 6 > n) throw new ParseFail('CONTAINER', 'TRUNCATED_GCE', 'EOF in GCE.');
        if (data[offset] !== 0x04 || data[offset + 5] !== 0x00) {
          throw new ParseFail('CONTAINER', 'MALFORMED_GCE', 'Invalid GCE framing.');
        }
        const gpacked = data[offset + 1];
        curGce = {
          disposal: (gpacked >>> 2) & 0x07,
          delayCs: data[offset + 2] | (data[offset + 3] << 8),
          hasTrans: Boolean(gpacked & 0x01),
          transIdx: data[offset + 4],
        };
        offset += 6;
      } else if (label === 0x01) {
        if (offset >= n || data[offset] !== 0x0c || offset + 13 > n) {
          throw new ParseFail('CONTAINER', 'MALFORMED_PLAIN_TEXT', 'Invalid Plain Text Extension.');
        }
        offset += 13;
        offset = readSubblocks(data, offset).offset;
      } else {
        offset = readSubblocks(data, offset).offset;
      }
    } else {
      throw new ParseFail('CONTAINER', 'MALFORMED_GIF_BLOCK', `Unknown GIF block introducer 0x${intro.toString(16)}.`);
    }
  }

  if (!trailerSeen) throw new ParseFail('CONTAINER', 'TRUNCATED_GIF', 'Missing 0x3B GIF trailer.');
  if (version !== 'GIF89a') throw new ParseFail('CONTAINER', 'UNSUPPORTED_GIF_VERSION', `Requires GIF89a, got ${version}.`);
  if (fluxflipPayload === null) throw new ParseFail('CONTAINER', 'MISSING_FLUXFLIP_EXTENSION', 'No FLUXFLIP1.0 extension found.');

  return {
    containerFormat: 'gif',
    version,
    width,
    height,
    framesRgba,
    fluxflipPayload,
    containerMetadata: { gce_delays_cs: gceDelaysCs, netscape_loop_count: netscapeLoopCount },
  };
}

// ---------------------------------------------------------------------------
// 2b. Clean-Room RFC 9649 Animated WebP RIFF Parser + Per-ANMF FFmpeg Decoder
// ---------------------------------------------------------------------------
function u24le(buf, off) {
  return buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16);
}

function decodeSingleWebpFrameViaFfmpeg(subChunks, fw, fh) {
  const riffSize = 4 + subChunks.length;
  const single = new Uint8Array(12 + subChunks.length);
  single.set(enc.encode('RIFF'), 0);
  new DataView(single.buffer).setUint32(4, riffSize >>> 0, true);
  single.set(enc.encode('WEBP'), 8);
  single.set(subChunks, 12);
  let out;
  try {
    out = execFileSync(
      'ffmpeg',
      ['-v', 'error', '-f', 'webp_pipe', '-i', 'pipe:0', '-f', 'rawvideo', '-pix_fmt', 'rgba', '-'],
      { input: Buffer.from(single), maxBuffer: fw * fh * 4 + 65536 },
    );
  } catch (err) {
    throw new ParseFail('VISUAL', 'WEBP_FRAME_DECODE_FAILED', `FFmpeg VP8L decode failed: ${err.message}`);
  }
  const expected = fw * fh * 4;
  if (out.length !== expected) {
    throw new ParseFail('VISUAL', 'WEBP_FRAME_SIZE_MISMATCH', `Decoded ${out.length} RGBA bytes, expected ${expected}.`);
  }
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
}

function parseAndDecodeWebP(data) {
  const n = data.length;
  if (n < 12) throw new ParseFail('CONTAINER', 'TRUNCATED_WEBP', 'WebP shorter than 12 bytes.');
  const riff = Buffer.from(data.subarray(0, 4)).toString('ascii');
  const webp = Buffer.from(data.subarray(8, 12)).toString('ascii');
  if (riff !== 'RIFF' || webp !== 'WEBP') {
    throw new ParseFail('CONTAINER', 'INVALID_WEBP_HEADER', `Not RIFF/WEBP: ${riff}/${webp}`);
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const riffSize = dv.getUint32(4, true);
  if (riffSize + 8 !== n) {
    throw new ParseFail('CONTAINER', 'RIFF_SIZE_MISMATCH', `RIFF declares ${riffSize + 8} bytes, actual ${n}.`);
  }

  let off = 12;
  let width = null;
  let height = null;
  let loopCount = null;
  let bgBgra = [0, 0, 0, 0];
  let fluxflipPayload = null;
  let seenFxfp = false;
  const anmfFrames = [];
  const frameDurationsMs = [];

  while (off < n) {
    if (off + 8 > n) throw new ParseFail('CONTAINER', 'TRUNCATED_CHUNK_HEADER', `Truncated chunk at ${off}.`);
    const fourcc = Buffer.from(data.subarray(off, off + 4)).toString('ascii');
    const csize = dv.getUint32(off + 4, true);
    const padded = csize + (csize & 1);
    const cend = off + 8 + padded;
    if (cend > n) throw new ParseFail('CONTAINER', 'TRUNCATED_CHUNK', `Chunk ${fourcc} exceeds EOF.`);
    const body = data.subarray(off + 8, off + 8 + csize);

    if (fourcc === 'VP8X') {
      if (csize < 10) throw new ParseFail('CONTAINER', 'MALFORMED_VP8X', 'VP8X too short.');
      width = u24le(body, 4) + 1;
      height = u24le(body, 7) + 1;
    } else if (fourcc === 'ANIM') {
      if (csize < 6) throw new ParseFail('CONTAINER', 'MALFORMED_ANIM', 'ANIM too short.');
      bgBgra = [body[0], body[1], body[2], body[3]];
      loopCount = body[4] | (body[5] << 8);
    } else if (fourcc === 'ANMF') {
      if (csize < 16) throw new ParseFail('CONTAINER', 'MALFORMED_ANMF', 'ANMF too short.');
      if (seenFxfp) throw new ParseFail('CONTAINER', 'FXFP_ORDER_VIOLATION', 'FXFP must appear after final ANMF.');
      const fx = u24le(body, 0) * 2;
      const fy = u24le(body, 3) * 2;
      const fw = u24le(body, 6) + 1;
      const fh = u24le(body, 9) + 1;
      const durMs = u24le(body, 12);
      const flags = body[15];
      const disposal = flags & 0x01;
      const noBlend = Boolean(flags & 0x02);
      frameDurationsMs.push(durMs);
      anmfFrames.push({ fx, fy, fw, fh, disposal, noBlend, subChunks: body.subarray(16) });
    } else if (fourcc === 'FXFP') {
      if (fluxflipPayload !== null) {
        throw new ParseFail('CONTAINER', 'DUPLICATE_FXFP_CHUNK', 'Multiple FXFP chunks found.');
      }
      fluxflipPayload = body;
      seenFxfp = true;
    }
    off = cend;
  }

  if (width === null || height === null) throw new ParseFail('CONTAINER', 'MISSING_VP8X', 'Missing VP8X header.');
  if (fluxflipPayload === null) throw new ParseFail('CONTAINER', 'MISSING_FXFP_CHUNK', 'No FXFP RIFF chunk found.');

  // Composite decoded ANMF frames onto RGBA canvas (RFC 9649 §2.7.1)
  const canvas = new Uint8Array(width * height * 4);
  const framesRgba = [];
  for (const fr of anmfFrames) {
    const fRgba = decodeSingleWebpFrameViaFfmpeg(fr.subChunks, fr.fw, fr.fh);
    for (let y = 0; y < fr.fh; y++) {
      for (let x = 0; x < fr.fw; x++) {
        const dx = fr.fx + x;
        const dy = fr.fy + y;
        if (dx >= width || dy >= height) continue;
        const src = (y * fr.fw + x) * 4;
        const dst = (dy * width + dx) * 4;
        if (fr.noBlend || fRgba[src + 3] === 255) {
          canvas[dst] = fRgba[src];
          canvas[dst + 1] = fRgba[src + 1];
          canvas[dst + 2] = fRgba[src + 2];
          canvas[dst + 3] = fRgba[src + 3];
        } else if (fRgba[src + 3] > 0) {
          const sa = fRgba[src + 3];
          const da = canvas[dst + 3];
          const outA = sa + Math.round((da * (255 - sa)) / 255);
          if (outA > 0) {
            for (let c = 0; c < 3; c++) {
              canvas[dst + c] = Math.round((fRgba[src + c] * sa + canvas[dst + c] * (outA - sa)) / outA);
            }
          }
          canvas[dst + 3] = outA;
        }
      }
    }
    framesRgba.push(new Uint8Array(canvas));
    if (fr.disposal === 1) {
      for (let y = 0; y < fr.fh; y++) {
        for (let x = 0; x < fr.fw; x++) {
          const dx = fr.fx + x;
          const dy = fr.fy + y;
          if (dx >= width || dy >= height) continue;
          const dst = (dy * width + dx) * 4;
          canvas[dst] = bgBgra[2];
          canvas[dst + 1] = bgBgra[1];
          canvas[dst + 2] = bgBgra[0];
          canvas[dst + 3] = bgBgra[3];
        }
      }
    }
  }

  return {
    containerFormat: 'webp',
    version: 'WEBP-RIFF',
    width,
    height,
    framesRgba,
    fluxflipPayload,
    containerMetadata: { frame_durations_ms: frameDurationsMs, anim_loop_count: loopCount },
  };
}

function parseAndDecodeContainer(data) {
  if (data.length >= 12 &&
      Buffer.from(data.subarray(0, 4)).toString('ascii') === 'RIFF' &&
      Buffer.from(data.subarray(8, 12)).toString('ascii') === 'WEBP') {
    return parseAndDecodeWebP(data);
  }
  return parseAndDecodeGif(data);
}

// ---------------------------------------------------------------------------
// 3. Clean-Room FLUXFLIP1.0 Receipt Deserializer
// ---------------------------------------------------------------------------
function parseReceipt(buf) {
  if (buf.length < 22) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', 'Payload shorter than fixed header.');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const magic = buf.subarray(0, 8);
  const expectedMagic = Uint8Array.from([0x46, 0x58, 0x46, 0x50, 1, 0, 0, 0]);
  if (!bytesEq(magic, expectedMagic)) throw new ParseFail('CONTAINER', 'INVALID_MAGIC', 'Unexpected payload magic.');

  const formatVersion = dv.getUint16(8, true);
  const serVersion = dv.getUint16(10, true);
  const hashAlg = buf[12];
  const flags = buf[13];
  const frameCount = dv.getUint32(14, true);
  const width = dv.getUint16(18, true);
  const height = dv.getUint16(20, true);

  if (formatVersion !== 1) throw new ParseFail('CONTAINER', 'UNSUPPORTED_FORMAT_VERSION', `Unsupported version ${formatVersion}`);
  if (serVersion !== 1) throw new ParseFail('CONTAINER', 'UNSUPPORTED_SERIALIZATION_VERSION', `Unsupported ser version ${serVersion}`);
  if (hashAlg !== 1) throw new ParseFail('CONTAINER', 'UNSUPPORTED_HASH_ALG', `Unsupported hash alg ${hashAlg}`);
  if (flags & ~0x01) throw new ParseFail('CONTAINER', 'UNKNOWN_FLAGS', `Unknown flags 0x${flags.toString(16)}`);
  if (frameCount === 0) throw new ParseFail('CONTAINER', 'ZERO_FRAMES', 'Receipt declares zero frames.');

  let off = 22;
  const readStr = () => {
    if (off + 2 > buf.length) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', 'EOF reading string len.');
    const len = dv.getUint16(off, true);
    off += 2;
    if (off + len > buf.length) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', 'EOF reading string bytes.');
    const s = dec.decode(buf.subarray(off, off + len));
    off += len;
    return s;
  };

  const kernelId = readStr();
  const kernelVersion = readStr();
  const arithmeticSpec = readStr();

  if (off + 4 > buf.length) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', 'EOF reading params len.');
  const paramsLen = dv.getUint32(off, true);
  off += 4;
  if (off + paramsLen > buf.length) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', 'EOF reading initial_params.');
  const initialParams = buf.subarray(off, off + paramsLen);
  off += paramsLen;

  const headerCoreEnd = off;
  if (off + 32 > buf.length) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', 'EOF reading genesis_hash.');
  const genesisHash = buf.subarray(off, off + 32);
  off += 32;

  const expectedRem = frameCount * 100 + 32;
  const actualRem = buf.length - off;
  if (actualRem < expectedRem) throw new ParseFail('CONTAINER', 'TRUNCATED_PAYLOAD', `Truncated frames: ${actualRem} < ${expectedRem}.`);
  if (actualRem > expectedRem) throw new ParseFail('CONTAINER', 'TRAILING_BYTES', `Found ${actualRem - expectedRem} trailing bytes.`);

  const frames = [];
  for (let i = 0; i < frameCount; i++) {
    const frameIndex = dv.getUint32(off, true);
    off += 4;
    const stateHash = buf.subarray(off, off + 32);
    off += 32;
    const provenanceHash = buf.subarray(off, off + 32);
    off += 32;
    const pixelHash = buf.subarray(off, off + 32);
    off += 32;
    frames.push({ frameIndex, stateHash, provenanceHash, pixelHash });
  }
  const receiptDigest = buf.subarray(off, off + 32);

  return {
    formatVersion,
    serVersion,
    hashAlg,
    loopClosureAsserted: Boolean(flags & 0x01),
    frameCount,
    width,
    height,
    kernelId,
    kernelVersion,
    arithmeticSpec,
    initialParams,
    headerCoreBytes: buf.subarray(0, headerCoreEnd),
    bodyWithoutDigest: buf.subarray(0, buf.length - 32),
    genesisHash,
    frames,
    receiptDigest,
  };
}

// ---------------------------------------------------------------------------
// 4. Clean-Room BigInt Q32.32 Kernel + Integer Rasterizer
// ---------------------------------------------------------------------------
const Q32_MIN = -(1n << 63n);
const Q32_MAX = (1n << 63n) - 1n;

function checkQ32(v) {
  if (v < Q32_MIN || v > Q32_MAX) throw new RangeError(`Q32.32 signed 64-bit overflow: ${v}`);
  return v;
}
function q32Add(a, b) { return checkQ32(a + b); }
function q32Mul(a, b) { return checkQ32((a * b) >> 32n); }

const C0 = 4294967296n;
const C1 = 3968033315n;
const C2 = 3037000500n;
const C3 = 1643611572n;
const Q32_ROT16 = [
  [C0, 0n], [C1, C3], [C2, C2], [C3, C1],
  [0n, C0], [-C3, C1], [-C2, C2], [-C1, C3],
  [-C0, 0n], [-C1, -C3], [-C2, -C2], [-C3, -C1],
  [0n, -C0], [C3, -C1], [C2, -C2], [C1, -C3],
];

const Q32_PALETTE = [
  [11, 15, 23],
  [22, 31, 48],
  [38, 52, 74],
  [56, 189, 248],
  [16, 185, 129],
  [245, 158, 11],
  [239, 68, 68],
  [226, 232, 240],
];

const FONT_5X7 = {
  ' ': [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
  '.': [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c],
  ':': [0x00, 0x0c, 0x0c, 0x00, 0x0c, 0x0c, 0x00],
  '/': [0x01, 0x02, 0x04, 0x08, 0x10, 0x00, 0x00],
  '-': [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00],
  '+': [0x00, 0x04, 0x04, 0x1f, 0x04, 0x04, 0x00],
  '=': [0x00, 0x00, 0x1f, 0x00, 0x1f, 0x00, 0x00],
  '!': [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
  '*': [0x00, 0x15, 0x0e, 0x1f, 0x0e, 0x15, 0x00],
  '>': [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
  '0': [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
  '1': [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
  '2': [0x0e, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1f],
  '3': [0x1e, 0x01, 0x01, 0x0e, 0x01, 0x01, 0x1e],
  '4': [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
  '5': [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
  '6': [0x0e, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x0e],
  '7': [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
  '8': [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
  '9': [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x01, 0x0e],
  'A': [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
  'B': [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
  'C': [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
  'D': [0x1e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1e],
  'E': [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
  'F': [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
  'G': [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
  'H': [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
  'I': [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
  'J': [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0c],
  'K': [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
  'L': [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
  'M': [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
  'N': [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
  'O': [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
  'P': [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
  'Q': [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
  'R': [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
  'S': [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
  'T': [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
  'U': [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
  'V': [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
  'X': [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
  'Y': [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
};

function setPx(buf, w, h, x, y, c) {
  if (x >= 0 && x < w && y >= 0 && y < h) buf[y * w + x] = c;
}
function fillRect(buf, w, h, x0, y0, rw, rh, c) {
  const xs = Math.max(0, x0), ys = Math.max(0, y0);
  const xe = Math.min(w, x0 + rw), ye = Math.min(h, y0 + rh);
  for (let y = ys; y < ye; y++) {
    for (let x = xs; x < xe; x++) buf[y * w + x] = c;
  }
}
function drawLine(buf, w, h, x0, y0, x1, y1, c) {
  const dx = Math.abs(x1 - x0);
  const dy = -Math.abs(y1 - y0);
  const sx = x0 < x1 ? 1 : -1;
  const sy = y0 < y1 ? 1 : -1;
  let err = dx + dy;
  while (true) {
    setPx(buf, w, h, x0, y0, c);
    if (x0 === x1 && y0 === y1) break;
    const e2 = 2 * err;
    if (e2 >= dy) { err += dy; x0 += sx; }
    if (e2 <= dx) { err += dx; y0 += sy; }
  }
}
function drawRect(buf, w, h, x0, y0, rw, rh, c) {
  if (rw <= 0 || rh <= 0) return;
  const x1 = x0 + rw - 1, y1 = y0 + rh - 1;
  drawLine(buf, w, h, x0, y0, x1, y0, c);
  drawLine(buf, w, h, x0, y1, x1, y1, c);
  drawLine(buf, w, h, x0, y0, x0, y1, c);
  drawLine(buf, w, h, x1, y0, x1, y1, c);
}
function drawCircle(buf, w, h, cx, cy, r, c) {
  if (r <= 0) { setPx(buf, w, h, cx, cy, c); return; }
  let x = r, y = 0, err = 1 - r;
  while (x >= y) {
    setPx(buf, w, h, cx + x, cy + y, c);
    setPx(buf, w, h, cx + y, cy + x, c);
    setPx(buf, w, h, cx - y, cy + x, c);
    setPx(buf, w, h, cx - x, cy + y, c);
    setPx(buf, w, h, cx - x, cy - y, c);
    setPx(buf, w, h, cx - y, cy - x, c);
    setPx(buf, w, h, cx + y, cy - x, c);
    setPx(buf, w, h, cx + x, cy - y, c);
    y++;
    if (err < 0) err += 2 * y + 1;
    else { x--; err += 2 * (y - x) + 1; }
  }
}
function drawText(buf, w, h, x, y, text, c) {
  let cx = x;
  for (const ch of text.toUpperCase()) {
    const g = FONT_5X7[ch] || FONT_5X7[' '];
    for (let row = 0; row < 7; row++) {
      const bits = g[row];
      for (let col = 0; col < 5; col++) {
        if (bits & (1 << (4 - col))) setPx(buf, w, h, cx + col, y + row, c);
      }
    }
    cx += 6;
  }
}

const Q32_GEOMETRY_KERNEL = {
  kernelId: 'ep001.q32.geometry',
  kernelVersion: '1.0.0',
  arithmeticSpec: 'Q32.32-int64-exact-bresenham-midpoint',
  unpackParams(params) {
    if (params.length !== 10) throw new Error(`Expected 10-byte params, got ${params.length}`);
    const dv = new DataView(params.buffer, params.byteOffset, params.byteLength);
    const seed = dv.getUint32(0, true);
    const period = dv.getUint32(4, true);
    const radius = dv.getUint16(8, true);
    if (period === 0) throw new Error('period must be > 0');
    return { seed, period, radius };
  },
  computeState(seed, stepIdx) {
    const phase16 = (seed + stepIdx) % 16;
    const [c, s] = Q32_ROT16[phase16];
    const energy = q32Add(q32Mul(c, c), q32Mul(s, s));
    const acc = (BigInt(seed + stepIdx) * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
    const out = new Uint8Array(24);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, stepIdx >>> 0, true);
    dv.setUint32(4, phase16 >>> 0, true);
    dv.setBigInt64(8, energy, true);
    dv.setBigUint64(16, acc, true);
    return out;
  },
  initialState(params) {
    const { seed } = this.unpackParams(params);
    return this.computeState(seed, 0);
  },
  step(state, params) {
    const { seed, period } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const stepIdx = dv.getUint32(0, true);
    return this.computeState(seed, (stepIdx + 1) % period);
  },
  renderRgba(state, width, height, params) {
    const { period, radius } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const stepIdx = dv.getUint32(0, true);
    const phase16 = dv.getUint32(4, true);
    const buf = new Uint8Array(width * height);

    const headerH = 13, footerH = 13;
    fillRect(buf, width, height, 0, 0, width, headerH, 1);
    fillRect(buf, width, height, 0, height - footerH, width, footerH, 1);
    drawLine(buf, width, height, 0, headerH, width - 1, headerH, 2);
    drawLine(buf, width, height, 0, height - footerH - 1, width - 1, height - footerH - 1, 2);

    drawText(buf, width, height, 4, 3, 'EP001 Q32.32', 3);
    const label = `F${String(stepIdx).padStart(2, '0')}/${String(period).padStart(2, '0')}`;
    drawText(buf, width, height, Math.max(4, width - label.length * 6 - 3), 3, label, 4);
    drawText(buf, width, height, 4, height - footerH + 3, 'DRIFT=0 EXACT', 4);

    const cx = Math.floor(width / 2);
    const cy = headerH + Math.floor((height - headerH - footerH) / 2);
    const maxR = Math.max(6, Math.min(cx - 6, Math.floor((height - headerH - footerH) / 2) - 4));
    const rOuter = Math.min(radius, maxR);
    const rInner = Math.max(4, Math.floor((rOuter * 5) / 8));

    drawCircle(buf, width, height, cx, cy, rOuter, 2);

    const outerPts = [];
    for (let k = 0; k < 4; k++) {
      const [c, s] = Q32_ROT16[(phase16 + 4 * k) % 16];
      const px = cx + Number((BigInt(rOuter) * c) >> 32n);
      const py = cy + Number((BigInt(rOuter) * s) >> 32n);
      outerPts.push([px, py]);
    }
    for (let k = 0; k < 4; k++) {
      const [x0, y0] = outerPts[k];
      const [x1, y1] = outerPts[(k + 1) % 4];
      drawLine(buf, width, height, x0, y0, x1, y1, 3);
    }

    const innerPts = [];
    const revPhase = (((-2 * phase16) % 16) + 16) % 16;
    for (let k = 0; k < 3; k++) {
      const [c, s] = Q32_ROT16[(revPhase + 5 * k) % 16];
      const px = cx + Number((BigInt(rInner) * c) >> 32n);
      const py = cy + Number((BigInt(rInner) * s) >> 32n);
      innerPts.push([px, py]);
    }
    for (let k = 0; k < 3; k++) {
      const [x0, y0] = innerPts[k];
      const [x1, y1] = innerPts[(k + 1) % 3];
      drawLine(buf, width, height, x0, y0, x1, y1, 4);
    }

    const [ox, oy] = outerPts[0];
    drawLine(buf, width, height, cx, cy, ox, oy, 5);
    fillRect(buf, width, height, ox - 1, oy - 1, 3, 3, 5);
    fillRect(buf, width, height, cx - 1, cy - 1, 3, 3, 7);

    const barW = Math.max(8, width - 12);
    const filledW = Math.floor(((stepIdx + 1) * barW) / period);
    drawRect(buf, width, height, 6, height - footerH - 5, barW, 3, 2);
    if (filledW > 0) fillRect(buf, width, height, 6, height - footerH - 5, filledW, 3, 4);

    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < buf.length; i++) {
      const [r, g, b] = Q32_PALETTE[buf[i]];
      const j = i * 4;
      rgba[j] = r;
      rgba[j + 1] = g;
      rgba[j + 2] = b;
      rgba[j + 3] = 255;
    }
    return rgba;
  },
};

const _f32Scratch = new DataView(new ArrayBuffer(4));
function f32ToU32(val) {
  _f32Scratch.setFloat32(0, val, true);
  return _f32Scratch.getUint32(0, true);
}
function u32ToF32(bits) {
  _f32Scratch.setUint32(0, bits >>> 0, true);
  return _f32Scratch.getFloat32(0, true);
}
function f32ToMicro(bits) {
  const sign = (bits >>> 31) & 1;
  const exp = (bits >>> 23) & 0xff;
  const frac = bits & 0x7fffff;
  if (exp === 0 && frac === 0) return 0n;
  if (exp === 0xff) throw new Error('Non-finite float32');
  const mant = exp === 0 ? BigInt(frac) : BigInt((1 << 23) | frac);
  const shift = exp === 0 ? -149 : exp - 150;
  const num = mant * 1000000n;
  const mag = shift >= 0 ? (num << BigInt(shift)) : (num >> BigInt(-shift));
  return sign ? -mag : mag;
}
function q32ToMicro(q32Val) {
  const neg = q32Val < 0n;
  const mag = ((neg ? -q32Val : q32Val) * 1000000n) >> 32n;
  return neg ? -mag : mag;
}
function absBig(v) { return v < 0n ? -v : v; }

const Q32_STEP_TENTH = ((1n << 32n) + 5n) / 10n;
const F32_STEP_TENTH = Math.fround(0.1);
const Q32_FAULT_MASK = 1n << 28n;
const NO_FAULT = 0xffffffff;

const Q32_VS_F32_KERNEL = {
  kernelId: 'ep001.q32.vs.f32.drift',
  kernelVersion: '1.0.0',
  arithmeticSpec: 'Q32.32-vs-IEEE754-binary32-exact-integer-hud',
  unpackParams(params) {
    if (params.length !== 16) throw new Error(`Expected 16-byte params, got ${params.length}`);
    const dv = new DataView(params.buffer, params.byteOffset, params.byteLength);
    const stepsPerFrame = dv.getUint32(0, true);
    const totalFrames = dv.getUint32(4, true);
    const faultFrame = dv.getUint32(8, true);
    const seed = dv.getUint32(12, true);
    if (stepsPerFrame === 0 || totalFrames === 0) throw new Error('stepsPerFrame and totalFrames must be > 0');
    return { stepsPerFrame, totalFrames, faultFrame, seed };
  },
  computeTrace(targetFrame, stepsPerFrame, faultFrame) {
    let q32Acc = 0n;
    let f32Acc = Math.fround(0.0);
    let faultActive = 0;
    let stepCount = 0;
    const history = [];

    for (let f = 0; f <= targetFrame; f++) {
      if (f > 0) {
        for (let s = 0; s < stepsPerFrame; s++) {
          q32Acc = q32Add(q32Acc, Q32_STEP_TENTH);
          f32Acc = Math.fround(f32Acc + F32_STEP_TENTH);
        }
        stepCount += stepsPerFrame;
      }
      if (faultFrame !== NO_FAULT && f === faultFrame) {
        q32Acc = q32Acc ^ Q32_FAULT_MASK;
        faultActive = 1;
      }
      const exactMicro = BigInt(stepCount) * 100000n;
      const q32Err = Number(absBig(q32ToMicro(q32Acc) - exactMicro));
      const f32Bits = f32ToU32(f32Acc);
      const f32Err = Number(absBig(f32ToMicro(f32Bits) - exactMicro));
      if (q32Err > 10) faultActive = 1;
      history.push([q32Err, f32Err]);
    }
    const [q32ErrCur, f32ErrCur] = history[history.length - 1];
    return { stepCount, faultActive, q32Acc, f32Bits: f32ToU32(f32Acc), q32Err: q32ErrCur, f32Err: f32ErrCur, history };
  },
  packState(frameIdx, stepCount, faultActive, q32Acc, f32Bits, q32Err, f32Err) {
    const out = new Uint8Array(32);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, frameIdx >>> 0, true);
    dv.setUint32(4, stepCount >>> 0, true);
    dv.setUint32(8, faultActive >>> 0, true);
    dv.setBigInt64(12, q32Acc, true);
    dv.setUint32(20, f32Bits >>> 0, true);
    dv.setUint32(24, q32Err >>> 0, true);
    dv.setUint32(28, f32Err >>> 0, true);
    return out;
  },
  initialState(params) {
    const { stepsPerFrame, faultFrame } = this.unpackParams(params);
    const tr = this.computeTrace(0, stepsPerFrame, faultFrame);
    return this.packState(0, tr.stepCount, tr.faultActive, tr.q32Acc, tr.f32Bits, tr.q32Err, tr.f32Err);
  },
  step(state, params) {
    const { stepsPerFrame, totalFrames, faultFrame } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const frameIdx = dv.getUint32(0, true);
    let stepCount = dv.getUint32(4, true);
    let faultActive = dv.getUint32(8, true);
    let q32Acc = dv.getBigInt64(12, true);
    const f32Bits = dv.getUint32(20, true);

    const nextFrame = frameIdx + 1;
    if (nextFrame >= totalFrames) return this.initialState(params);

    let f32Acc = u32ToF32(f32Bits);
    for (let s = 0; s < stepsPerFrame; s++) {
      q32Acc = q32Add(q32Acc, Q32_STEP_TENTH);
      f32Acc = Math.fround(f32Acc + F32_STEP_TENTH);
    }
    stepCount += stepsPerFrame;
    if (faultFrame !== NO_FAULT && nextFrame === faultFrame) {
      q32Acc = q32Acc ^ Q32_FAULT_MASK;
      faultActive = 1;
    }
    const exactMicro = BigInt(stepCount) * 100000n;
    const q32Err = Number(absBig(q32ToMicro(q32Acc) - exactMicro));
    const nextF32Bits = f32ToU32(f32Acc);
    const f32Err = Number(absBig(f32ToMicro(nextF32Bits) - exactMicro));
    if (q32Err > 10) faultActive = 1;

    return this.packState(nextFrame, stepCount, faultActive, q32Acc, nextF32Bits, q32Err, f32Err);
  },
  renderRgba(state, width, height, params) {
    const { stepsPerFrame, totalFrames, faultFrame } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const frameIdx = dv.getUint32(0, true);
    const stepCount = dv.getUint32(4, true);
    const faultActive = dv.getUint32(8, true);
    const f32Bits = dv.getUint32(20, true);
    const q32Err = dv.getUint32(24, true);
    const f32Err = dv.getUint32(28, true);
    const { history } = this.computeTrace(frameIdx, stepsPerFrame, faultFrame);

    const buf = new Uint8Array(width * height);
    const isFail = faultActive !== 0;
    const borderCol = isFail ? 6 : 2;
    drawRect(buf, width, height, 0, 0, width, height, borderCol);

    fillRect(buf, width, height, 1, 1, width - 2, 16, 1);
    drawLine(buf, width, height, 1, 17, width - 2, 17, borderCol);
    drawText(buf, width, height, 5, 5, 'FLUXFLIP Q32 VS F32', 3);

    const statusTxt = isFail ? 'FAIL:FAULT' : 'PASS:OK';
    drawText(buf, width, height, Math.max(6, width - statusTxt.length * 6 - 5), 5, statusTxt, isFail ? 6 : 4);

    fillRect(buf, width, height, 6, 21, width - 12, 24, 1);
    drawRect(buf, width, height, 6, 21, width - 12, 24, 2);
    const fHex = (f32Bits >>> 0).toString(16).toUpperCase().padStart(8, '0');
    drawText(
      buf, width, height, 10, 24,
      `F${String(frameIdx).padStart(2, '0')}/${String(totalFrames).padStart(2, '0')} N=${String(stepCount).padStart(5, '0')} F32=${fHex}`,
      7,
    );
    drawText(
      buf, width, height, 10, 34,
      `Q32ERR=${String(q32Err).padStart(5, '0')} F32ERR=${String(f32Err).padStart(5, '0')}`,
      isFail ? 6 : 4,
    );

    const plotX = 8, plotY = 49;
    const plotW = Math.max(32, width - 16);
    const plotH = Math.max(32, height - 74);
    fillRect(buf, width, height, plotX, plotY, plotW, plotH, 1);
    drawRect(buf, width, height, plotX, plotY, plotW, plotH, borderCol);

    for (const frac of [1, 2, 3]) {
      const gy = plotY + Math.floor((plotH * frac) / 4);
      drawLine(buf, width, height, plotX + 1, gy, plotX + plotW - 2, gy, 2);
    }

    if (faultFrame !== NO_FAULT && faultFrame < totalFrames && totalFrames > 1) {
      const fx = plotX + 3 + Math.floor(((plotW - 6) * faultFrame) / (totalFrames - 1));
      for (let y = plotY + 2; y < plotY + plotH - 2; y += 3) {
        drawLine(buf, width, height, fx, y, fx, Math.min(y + 1, plotY + plotH - 2), 6);
      }
    }

    const maxScale = 70000;
    const innerH = Math.max(4, plotH - 6);
    const innerW = Math.max(4, plotW - 6);
    const xy = (i, val) => {
      const x = plotX + 3 + Math.floor((innerW * i) / Math.max(1, totalFrames - 1));
      const clamped = Math.min(maxScale, Math.max(0, val));
      const y = (plotY + plotH - 3) - Math.floor((innerH * clamped) / maxScale);
      return [x, y];
    };

    for (let i = 1; i < history.length; i++) {
      const [x0, y0f] = xy(i - 1, history[i - 1][1]);
      const [x1, y1f] = xy(i, history[i][1]);
      drawLine(buf, width, height, x0, y0f, x1, y1f, 5);

      const [x0q, y0q] = xy(i - 1, history[i - 1][0]);
      const [x1q, y1q] = xy(i, history[i][0]);
      const qCol = (faultFrame !== NO_FAULT && i >= faultFrame) ? 6 : 4;
      drawLine(buf, width, height, x0q, y0q, x1q, y1q, qCol);
    }

    const [cxf, cyf] = xy(frameIdx, f32Err);
    fillRect(buf, width, height, cxf - 1, cyf - 1, 3, 3, 5);
    const [cxq, cyq] = xy(frameIdx, q32Err);
    fillRect(buf, width, height, cxq - 1, cyq - 1, 3, 3, isFail ? 6 : 4);

    const footY = height - 20;
    fillRect(buf, width, height, 1, footY, width - 2, 19, isFail ? 6 : 1);
    drawLine(buf, width, height, 1, footY, width - 2, footY, borderCol);
    if (isFail) {
      drawText(buf, width, height, 6, footY + 6, `INVARIANT FAIL F${String(faultFrame).padStart(2, '0')} BIT28`, 7);
    } else {
      drawText(buf, width, height, 6, footY + 6, 'Q32=EXACT F32=DRIFTING', 3);
    }

    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < buf.length; i++) {
      const [r, g, b] = Q32_PALETTE[buf[i]];
      const j = i * 4;
      rgba[j] = r;
      rgba[j + 1] = g;
      rgba[j + 2] = b;
      rgba[j + 3] = 255;
    }
    return rgba;
  },
};

const DCRI_DOMAIN_LEAF = enc.encode('FLUXFLIP1.0:DCRI:LEAF:');
const DCRI_DOMAIN_NODE = enc.encode('FLUXFLIP1.0:DCRI:NODE:');
const DCRI_DOMAIN_ROOT = enc.encode('FLUXFLIP1.0:DCRI:ROOT:');

function dcriLeafHash(idx, bytes) { return blake3Digest(DCRI_DOMAIN_LEAF, u32le(idx), bytes); }
function dcriNodeHash(left, right) { return blake3Digest(DCRI_DOMAIN_NODE, left, right); }
function dcriRootHash(p01, p23) { return blake3Digest(DCRI_DOMAIN_ROOT, p01, p23); }

function makeBaseChunks(seed) {
  const chunks = [];
  for (let c = 0; c < 4; c++) {
    const b = new Uint8Array(64);
    for (let i = 0; i < 64; i++) b[i] = ((seed * 31) + (c * 53) + (i * 17) + 7) & 0xff;
    chunks.push(b);
  }
  return chunks;
}
function mutateChunk(chunk, xorMask) {
  const b = new Uint8Array(chunk);
  b[0] ^= xorMask & 0xff;
  b[1] ^= ((xorMask * 3) + 1) & 0xff;
  return b;
}
function popcount4(m) {
  let n = 0;
  for (let i = 0; i < 4; i++) if (m & (1 << i)) n++;
  return n;
}

const DCRI_MERKLE_KERNEL = {
  kernelId: 'ep001.dcri.merkle.diff',
  kernelVersion: '1.0.0',
  arithmeticSpec: 'BLAKE3-256-DCRI-4chunk-merkle-exact-integer-hud',
  unpackParams(params) {
    if (params.length !== 12) throw new Error(`Expected 12-byte DCRI params, got ${params.length}`);
    const dv = new DataView(params.buffer, params.byteOffset, params.byteLength);
    const seed = dv.getUint32(0, true);
    const totalFrames = dv.getUint32(4, true);
    const targetChunk = dv.getUint32(8, true);
    if (totalFrames < 16 || targetChunk >= 4) throw new Error('Invalid DCRI params');
    return { seed, totalFrames, targetChunk };
  },
  computeState(frameIdx, params) {
    const { seed, targetChunk } = this.unpackParams(params);
    const baseChunks = makeBaseChunks(seed);
    const baseLeaves = baseChunks.map((c, i) => dcriLeafHash(i, c));
    const baseP01 = dcriNodeHash(baseLeaves[0], baseLeaves[1]);
    const baseP23 = dcriNodeHash(baseLeaves[2], baseLeaves[3]);
    const baseRoot = dcriRootHash(baseP01, baseP23);

    const leafA = dcriLeafHash(targetChunk, mutateChunk(baseChunks[targetChunk], 0xa5));
    const leafB = dcriLeafHash(targetChunk, mutateChunk(baseChunks[targetChunk], 0x3c));

    const leavesA = baseLeaves.slice();
    leavesA[targetChunk] = leafA;
    const p01A = targetChunk < 2 ? dcriNodeHash(leavesA[0], leavesA[1]) : baseP01;
    const p23A = targetChunk >= 2 ? dcriNodeHash(leavesA[2], leavesA[3]) : baseP23;
    const rootA = dcriRootHash(p01A, p23A);

    const parentBit = targetChunk < 2 ? 0x04 : 0x01;
    const chunkBit = 1 << targetChunk;

    const leaves = baseLeaves.slice();
    let p01 = baseP01, p23 = baseP23, root = baseRoot;
    let phase = 0, dirtyMask = 0, conflictMask = 0, rehashedLeafMask = 0, rehashedNodeMask = 0, statusCode = 0, version = 1;
    let conflictDigest = new Uint8Array(32);

    if (frameIdx <= 2) {
      phase = 0;
    } else if (frameIdx <= 5) {
      phase = 1; dirtyMask = chunkBit;
    } else if (frameIdx === 6) {
      phase = 2; dirtyMask = chunkBit; leaves[targetChunk] = leafA; rehashedLeafMask = chunkBit;
    } else if (frameIdx === 7) {
      phase = 2; dirtyMask = chunkBit; leaves[targetChunk] = leafA; p01 = p01A; p23 = p23A;
      rehashedLeafMask = chunkBit; rehashedNodeMask = parentBit;
    } else if (frameIdx === 8) {
      phase = 2; dirtyMask = chunkBit; leaves[targetChunk] = leafA; p01 = p01A; p23 = p23A; root = rootA;
      rehashedLeafMask = chunkBit; rehashedNodeMask = parentBit | 0x02; version = 2;
    } else if (frameIdx <= 11) {
      phase = 3; dirtyMask = chunkBit; leaves[targetChunk] = leafA; p01 = p01A; p23 = p23A; root = rootA;
      rehashedLeafMask = chunkBit; rehashedNodeMask = parentBit | 0x02; version = 2;
    } else {
      phase = frameIdx <= 13 ? 4 : 5;
      dirtyMask = chunkBit; conflictMask = chunkBit; leaves[targetChunk] = leafA; p01 = p01A; p23 = p23A; root = rootA;
      rehashedLeafMask = chunkBit; rehashedNodeMask = parentBit | 0x02; statusCode = 1; version = 2; conflictDigest = leafB;
    }

    const hdr = new Uint8Array(12);
    const dv = new DataView(hdr.buffer);
    hdr[0] = frameIdx;
    hdr[1] = phase;
    hdr[2] = dirtyMask;
    hdr[3] = conflictMask;
    hdr[4] = rehashedLeafMask;
    hdr[5] = rehashedNodeMask;
    hdr[6] = statusCode;
    hdr[7] = 0;
    dv.setUint32(8, version >>> 0, true);
    return concatBytes([hdr, leaves[0], leaves[1], leaves[2], leaves[3], p01, p23, root, conflictDigest]);
  },
  initialState(params) { return this.computeState(0, params); },
  step(state, params) {
    const { totalFrames } = this.unpackParams(params);
    return this.computeState((state[0] + 1) % totalFrames, params);
  },
  renderRgba(state, width, height, params) {
    const { totalFrames, targetChunk } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const frameIdx = state[0], phase = state[1], dirtyMask = state[2], conflictMask = state[3];
    const rehashedLeafMask = state[4], rehashedNodeMask = state[5], statusCode = state[6];
    const version = dv.getUint32(8, true);

    const leaves = [0, 1, 2, 3].map((i) => state.subarray(12 + i * 32, 12 + (i + 1) * 32));
    const p01 = state.subarray(140, 172);
    const p23 = state.subarray(172, 204);
    const root = state.subarray(204, 236);
    const conflictDigest = state.subarray(236, 268);

    const buf = new Uint8Array(width * height);
    const isFail = statusCode !== 0;
    const borderCol = isFail ? 6 : 2;
    drawRect(buf, width, height, 0, 0, width, height, borderCol);

    fillRect(buf, width, height, 1, 1, width - 2, 16, 1);
    drawLine(buf, width, height, 1, 17, width - 2, 17, borderCol);
    drawText(buf, width, height, 5, 5, 'DCRI MERKLE DIFF', 3);

    const statusTxt = isFail
      ? `FAIL F${String(frameIdx).padStart(2, '0')}/${String(totalFrames).padStart(2, '0')}`
      : `PASS F${String(frameIdx).padStart(2, '0')}/${String(totalFrames).padStart(2, '0')}`;
    drawText(buf, width, height, Math.max(6, width - statusTxt.length * 6 - 5), 5, statusTxt, isFail ? 6 : 4);

    const rootW = 84, rootH = 22, rootX = Math.floor((width - rootW) / 2), rootY = 24;
    const pW = 76, pH = 22, p01X = 26, p01Y = 58, p23X = width - 26 - pW, p23Y = 58;
    const leafW = 54, leafH = 28, leafY = 96;
    const gap = Math.floor((width - 12 - 4 * leafW) / 3);
    const leafXs = [0, 1, 2, 3].map((i) => 6 + i * (leafW + gap));

    const rootRe = Boolean(rehashedNodeMask & 0x02);
    const p23Re = Boolean(rehashedNodeMask & 0x01);
    const p01Re = Boolean(rehashedNodeMask & 0x04);

    const rootCx = rootX + Math.floor(rootW / 2), rootBy = rootY + rootH;
    const p01Cx = p01X + Math.floor(pW / 2), p01By = p01Y + pH;
    const p23Cx = p23X + Math.floor(pW / 2), p23By = p23Y + pH;

    const eP01 = p01Re ? 3 : 2;
    const eP23 = (isFail && targetChunk >= 2) ? 6 : ((rootRe && targetChunk >= 2) ? 4 : (p23Re ? 3 : 2));
    drawLine(buf, width, height, rootCx, rootBy, p01Cx, p01Y, eP01);
    drawLine(buf, width, height, rootCx, rootBy, p23Cx, p23Y, eP23);

    for (let i = 0; i < 4; i++) {
      const lx = leafXs[i] + Math.floor(leafW / 2);
      const px = i < 2 ? p01Cx : p23Cx;
      const py = i < 2 ? p01By : p23By;
      const isDirty = Boolean(dirtyMask & (1 << i));
      const isConf = Boolean(conflictMask & (1 << i));
      const isRe = Boolean(rehashedLeafMask & (1 << i));
      const ecol = isConf ? 6 : ((isRe && phase === 3) ? 4 : (isRe ? 3 : (isDirty ? 5 : 2)));
      drawLine(buf, width, height, px, py, lx, leafY, ecol);
    }

    const rootCol = isFail ? 6 : ((rootRe && phase === 3) ? 4 : (rootRe ? 3 : 2));
    fillRect(buf, width, height, rootX, rootY, rootW, rootH, 1);
    drawRect(buf, width, height, rootX, rootY, rootW, rootH, rootCol);
    drawText(buf, width, height, rootX + 4, rootY + 3, `ROOT V${version}`, 7);
    drawText(buf, width, height, rootX + 4, rootY + 12, toHex(root).slice(0, 8).toUpperCase(), rootCol !== 2 ? rootCol : 7);

    for (const [bx, by, lbl, dig, isRe, activeSide] of [
      [p01X, p01Y, 'P01', p01, p01Re, targetChunk < 2],
      [p23X, p23Y, 'P23', p23, p23Re, targetChunk >= 2],
    ]) {
      const col = (isFail && activeSide) ? 6 : ((isRe && phase === 3) ? 4 : (isRe ? 3 : 2));
      fillRect(buf, width, height, bx, by, pW, pH, 1);
      drawRect(buf, width, height, bx, by, pW, pH, col);
      drawText(buf, width, height, bx + 4, by + 3, lbl, isRe ? 7 : 2);
      drawText(buf, width, height, bx + 4, by + 12, toHex(dig).slice(0, 8).toUpperCase(), col !== 2 ? col : 7);
    }

    for (let i = 0; i < 4; i++) {
      const bx = leafXs[i];
      const isDirty = Boolean(dirtyMask & (1 << i));
      const isConf = Boolean(conflictMask & (1 << i));
      const isRe = Boolean(rehashedLeafMask & (1 << i));
      const col = isConf ? 6 : ((isRe && phase === 3) ? 4 : (isRe ? 3 : (isDirty ? 5 : 2)));
      fillRect(buf, width, height, bx, leafY, leafW, leafH, 1);
      drawRect(buf, width, height, bx, leafY, leafW, leafH, col);
      const tag = isConf ? `C${i}!` : (isDirty ? `C${i}*` : `C${i}`);
      drawText(buf, width, height, bx + 4, leafY + 4, tag, col !== 2 ? col : 7);
      drawText(buf, width, height, bx + 4, leafY + 15, toHex(leaves[i]).slice(0, 6).toUpperCase(), col !== 2 ? col : 7);
    }

    if (isFail) {
      drawText(
        buf, width, height, 6, 128,
        `A=${toHex(leaves[targetChunk]).slice(0, 6).toUpperCase()} B=${toHex(conflictDigest).slice(0, 6).toUpperCase()} A!=B`,
        6,
      );
    } else {
      const reCnt = popcount4(rehashedLeafMask);
      drawText(buf, width, height, 6, 128, `REHASHED=${reCnt}/4 KEPT=${4 - reCnt}/4`, phase === 3 ? 4 : 7);
    }

    const footY = height - 19;
    fillRect(buf, width, height, 1, footY, width - 2, 18, isFail ? 6 : 1);
    drawLine(buf, width, height, 1, footY, width - 2, footY, borderCol);
    const captions = [
      'BASELINE: 4 CHUNKS SEALED',
      `EDIT C${targetChunk}: ONLY 1/4 DIRTY`,
      `RECONCILE: L${targetChunk}->P23->ROOT`,
      'VERIFY: 3/4 LEAVES KEPT',
      `CONFLICT: C${targetChunk} VERSION A!=B`,
      'FAIL CLOSED: MERGE REJECT',
    ];
    drawText(buf, width, height, 6, footY + 5, captions[phase], isFail ? 7 : 3);

    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < buf.length; i++) {
      const [r, g, b] = Q32_PALETTE[buf[i]];
      const j = i * 4;
      rgba[j] = r;
      rgba[j + 1] = g;
      rgba[j + 2] = b;
      rgba[j + 3] = 255;
    }
    return rgba;
  },
};

const Q32_SIN256 = Array.from({ length: 256 }, (_, i) => BigInt(Math.round(Math.sin((2 * Math.PI * i) / 256) * 4294967296)));
const Q32_G = 42133629174n;
const Q32_DT = 64424509n;
const Q32_INV_TWO_PI = 683565276n;
const Q32_THREE = 3n << 32n;
const Q32_ONE_B = 1n << 32n;
const INIT_THETA1 = (3n * Q32_ONE_B) / 8n;
const INIT_THETA2 = (3n * Q32_ONE_B) / 8n;

function q32Sub(a, b) { return checkQ32(a - b); }
function q32TruncDiv(num, den) {
  if (den === 0n) throw new Error('Q32.32 division by zero');
  const neg = (num < 0n) !== (den < 0n);
  const mag = (absBig(num) << 32n) / absBig(den);
  return checkQ32(neg ? -mag : mag);
}
function q32SinTurns(turn) {
  const u = turn & 0xffffffffn;
  const idx = Number((u >> 24n) & 0xffn);
  const frac = (u >> 8n) & 0xffffn;
  const s0 = Q32_SIN256[idx];
  const s1 = Q32_SIN256[(idx + 1) & 0xff];
  const diff = s1 - s0;
  const mag = (absBig(diff) * frac) >> 16n;
  return s0 + (diff < 0n ? -mag : mag);
}
function q32CosTurns(turn) { return q32SinTurns(turn + (Q32_ONE_B >> 2n)); }

function stepPendulumQ32(th1, th2, w1, w2) {
  const delta = th1 - th2;
  const s1 = q32SinTurns(th1);
  const c1 = q32CosTurns(th1);
  const s1m22 = q32SinTurns(th1 - 2n * th2);
  const sd = q32SinTurns(delta);
  const cd = q32CosTurns(delta);
  const c2d = q32CosTurns(2n * delta);

  const den = q32Sub(Q32_THREE, c2d);
  const w1Sq = q32Mul(w1, w1);
  const w2Sq = q32Mul(w2, w2);

  const t1a = q32Mul(-Q32_G, q32Add(3n * s1, s1m22));
  const t1b = q32Mul(2n * sd, q32Add(w2Sq, q32Mul(w1Sq, cd)));
  const a1 = q32TruncDiv(q32Sub(t1a, t1b), den);

  const in2 = q32Add(q32Add(2n * w1Sq, 2n * q32Mul(Q32_G, c1)), q32Mul(w2Sq, cd));
  const a2 = q32TruncDiv(q32Mul(2n * sd, in2), den);

  const nw1 = q32Add(w1, q32Mul(a1, Q32_DT));
  const nw2 = q32Add(w2, q32Mul(a2, Q32_DT));
  const nth1 = q32Add(th1, q32Mul(q32Mul(nw1, Q32_DT), Q32_INV_TWO_PI));
  const nth2 = q32Add(th2, q32Mul(q32Mul(nw2, Q32_DT), Q32_INV_TWO_PI));
  return [nth1, nth2, nw1, nw2];
}

function bobPos(th1, th2, cx, cy, armPx) {
  const arm = BigInt(armPx);
  const x1 = cx + Number((arm * q32SinTurns(th1)) >> 32n);
  const y1 = cy + Number((arm * q32CosTurns(th1)) >> 32n);
  const x2 = x1 + Number((arm * q32SinTurns(th2)) >> 32n);
  const y2 = y1 + Number((arm * q32CosTurns(th2)) >> 32n);
  return [x1, y1, x2, y2];
}

function angularDivMdeg(th2a, th2b) {
  let diff = (th2a - th2b) & 0xffffffffn;
  if (diff > (Q32_ONE_B >> 1n)) diff = Q32_ONE_B - diff;
  return Number((diff * 360000n) >> 32n);
}

const DOUBLE_PENDULUM_KERNEL = {
  kernelId: 'ep001.double.pendulum.chaos',
  kernelVersion: '1.0.0',
  arithmeticSpec: 'Q32.32-int64-symplectic-sin256-exact-integer-hud',
  unpackParams(params) {
    if (params.length !== 16) throw new Error(`Expected 16-byte params, got ${params.length}`);
    const dv = new DataView(params.buffer, params.byteOffset, params.byteLength);
    const seed = dv.getUint32(0, true);
    const totalFrames = dv.getUint32(4, true);
    const substeps = dv.getUint32(8, true);
    const epsQ32 = BigInt(dv.getUint32(12, true));
    if (totalFrames === 0 || substeps === 0) throw new Error('Invalid pendulum params');
    return { seed, totalFrames, substeps, epsQ32 };
  },
  simulateToFrame(targetFrame, substeps, epsQ32) {
    let a = [INIT_THETA1, INIT_THETA2, 0n, 0n];
    let b = [q32Add(INIT_THETA1, epsQ32), INIT_THETA2, 0n, 0n];
    const trails = [[a[0], a[1], b[0], b[1]]];
    for (let f = 0; f < targetFrame; f++) {
      for (let s = 0; s < substeps; s++) {
        a = stepPendulumQ32(...a);
        b = stepPendulumQ32(...b);
      }
      trails.push([a[0], a[1], b[0], b[1]]);
    }
    return { a, b, trails };
  },
  packState(frameIdx, divMd, a, b) {
    const out = new Uint8Array(72);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, frameIdx >>> 0, true);
    dv.setUint32(4, divMd >>> 0, true);
    for (let i = 0; i < 4; i++) dv.setBigInt64(8 + i * 8, a[i], true);
    for (let i = 0; i < 4; i++) dv.setBigInt64(40 + i * 8, b[i], true);
    return out;
  },
  initialState(params) {
    const { substeps, epsQ32 } = this.unpackParams(params);
    const { a, b } = this.simulateToFrame(0, substeps, epsQ32);
    return this.packState(0, angularDivMdeg(a[1], b[1]), a, b);
  },
  step(state, params) {
    const { totalFrames, substeps } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const nextFrame = dv.getUint32(0, true) + 1;
    if (nextFrame >= totalFrames) return this.initialState(params);
    let a = [dv.getBigInt64(8, true), dv.getBigInt64(16, true), dv.getBigInt64(24, true), dv.getBigInt64(32, true)];
    let b = [dv.getBigInt64(40, true), dv.getBigInt64(48, true), dv.getBigInt64(56, true), dv.getBigInt64(64, true)];
    for (let s = 0; s < substeps; s++) {
      a = stepPendulumQ32(...a);
      b = stepPendulumQ32(...b);
    }
    return this.packState(nextFrame, angularDivMdeg(a[1], b[1]), a, b);
  },
  renderRgba(state, width, height, params) {
    const { totalFrames, substeps, epsQ32 } = this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const frameIdx = dv.getUint32(0, true);
    const divMd = dv.getUint32(4, true);
    const a = [dv.getBigInt64(8, true), dv.getBigInt64(16, true), dv.getBigInt64(24, true), dv.getBigInt64(32, true)];
    const b = [dv.getBigInt64(40, true), dv.getBigInt64(48, true), dv.getBigInt64(56, true), dv.getBigInt64(64, true)];
    const { trails } = this.simulateToFrame(frameIdx, substeps, epsQ32);

    const buf = new Uint8Array(width * height);
    drawRect(buf, width, height, 0, 0, width, height, 2);

    fillRect(buf, width, height, 1, 1, width - 2, 16, 1);
    drawLine(buf, width, height, 1, 17, width - 2, 17, 2);
    drawText(buf, width, height, 5, 5, 'Q32 DOUBLE PENDULUM', 3);
    const flbl = `F${String(frameIdx).padStart(2, '0')}/${String(totalFrames).padStart(2, '0')}`;
    drawText(buf, width, height, Math.max(6, width - flbl.length * 6 - 5), 5, flbl, 4);

    const cx = Math.floor(width / 2);
    const cy = 18 + Math.floor((height - 38) / 2);
    const armPx = Math.max(14, Math.min(Math.floor((width - 28) / 4), Math.floor((height - 48) / 4)));

    drawCircle(buf, width, height, cx, cy, armPx * 2, 1);

    const startT = Math.max(0, trails.length - 12);
    let prevA = null, prevB = null;
    for (let idx = startT; idx < trails.length; idx++) {
      const [t1a, t2a, t1b, t2b] = trails[idx];
      const [, , x2a, y2a] = bobPos(t1a, t2a, cx, cy, armPx);
      const [, , x2b, y2b] = bobPos(t1b, t2b, cx, cy, armPx);
      const recent = idx >= trails.length - 5;
      if (prevA !== null) {
        drawLine(buf, width, height, prevA[0], prevA[1], x2a, y2a, recent ? 3 : 2);
        drawLine(buf, width, height, prevB[0], prevB[1], x2b, y2b, recent ? 5 : 1);
      }
      prevA = [x2a, y2a];
      prevB = [x2b, y2b];
    }

    const [bx1, by1, bx2, by2] = bobPos(b[0], b[1], cx, cy, armPx);
    drawLine(buf, width, height, cx, cy, bx1, by1, 5);
    drawLine(buf, width, height, bx1, by1, bx2, by2, 5);
    fillRect(buf, width, height, bx1 - 1, by1 - 1, 3, 3, 5);
    fillRect(buf, width, height, bx2 - 2, by2 - 2, 5, 5, divMd > 15000 ? 6 : 5);

    const [ax1, ay1, ax2, ay2] = bobPos(a[0], a[1], cx, cy, armPx);
    drawLine(buf, width, height, cx, cy, ax1, ay1, 3);
    drawLine(buf, width, height, ax1, ay1, ax2, ay2, 3);
    fillRect(buf, width, height, ax1 - 1, ay1 - 1, 3, 3, 3);
    fillRect(buf, width, height, ax2 - 2, ay2 - 2, 5, 5, 4);

    fillRect(buf, width, height, cx - 1, cy - 1, 3, 3, 7);

    const footY = height - 19;
    fillRect(buf, width, height, 1, footY, width - 2, 18, 1);
    drawLine(buf, width, height, 1, footY, width - 2, footY, 2);
    const degWhole = Math.floor(divMd / 1000);
    const degFrac = Math.floor((divMd % 1000) / 100);
    const divCol = degWhole >= 15 ? 6 : (degWhole >= 2 ? 5 : 4);
    drawText(buf, width, height, 6, footY + 5, `REF VS +EPS  DIV=${String(degWhole).padStart(3, '0')}.${degFrac}DEG`, divCol);

    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < buf.length; i++) {
      const [r, g, bCol] = Q32_PALETTE[buf[i]];
      const j = i * 4;
      rgba[j] = r;
      rgba[j + 1] = g;
      rgba[j + 2] = bCol;
      rgba[j + 3] = 255;
    }
    return rgba;
  },
};

const AMP1_FUND = (Q32_ONE_B * 52n) / 360n;
const AMP1_H2 = (Q32_ONE_B * 14n) / 360n;
const AMP2_FUND = (Q32_ONE_B * 74n) / 360n;
const AMP2_SWAY = (Q32_ONE_B * 20n) / 360n;

function evalPeriodicAngles(frameIdx) {
  const t = BigInt(((frameIdx % 24) + 24) % 24);
  const p1 = (t * Q32_ONE_B) / 24n;
  const p2 = ((2n * t) * Q32_ONE_B) / 24n;
  const tl = BigInt((((frameIdx - 2) % 24) + 24) % 24);
  const pl1 = (tl * Q32_ONE_B) / 24n;
  const pl2 = ((2n * tl) * Q32_ONE_B) / 24n;
  const th1 = q32Add(INIT_THETA1, q32Add(q32Mul(AMP1_FUND, q32SinTurns(p1)), q32Mul(AMP1_H2, q32SinTurns(p2))));
  const th2 = q32Add(INIT_THETA2, q32Add(q32Mul(AMP2_FUND, q32SinTurns(pl1)), -q32Mul(AMP2_SWAY, q32SinTurns(pl2))));
  return [th1, th2];
}

const PERIODIC_PENDULUM_KERNEL = {
  kernelId: 'ep001.double.pendulum.periodic',
  kernelVersion: '1.0.0',
  arithmeticSpec: 'Q32.32-int64-periodic-harmonic24-exact-integer-hud',
  unpackParams(params) {
    if (params.length !== 12) throw new Error(`Expected 12-byte params, got ${params.length}`);
    const dv = new DataView(params.buffer, params.byteOffset, params.byteLength);
    const period = dv.getUint32(4, true);
    if (period !== 24) throw new Error(`Expected period=24, got ${period}`);
    return { seed: dv.getUint32(0, true), period, armScale: dv.getUint32(8, true) };
  },
  packState(frameIdx, th1, th2) {
    const out = new Uint8Array(20);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, frameIdx >>> 0, true);
    dv.setBigInt64(4, th1, true);
    dv.setBigInt64(12, th2, true);
    return out;
  },
  initialState(params) {
    this.unpackParams(params);
    const [th1, th2] = evalPeriodicAngles(0);
    return this.packState(0, th1, th2);
  },
  step(state, params) {
    this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const nextIdx = (dv.getUint32(0, true) + 1) % 24;
    const [th1, th2] = evalPeriodicAngles(nextIdx);
    return this.packState(nextIdx, th1, th2);
  },
  renderRgba(state, width, height, params) {
    this.unpackParams(params);
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const frameIdx = dv.getUint32(0, true);
    const th1 = dv.getBigInt64(4, true);
    const th2 = dv.getBigInt64(12, true);

    const buf = new Uint8Array(width * height);
    drawRect(buf, width, height, 0, 0, width, height, 2);

    fillRect(buf, width, height, 1, 1, width - 2, 16, 1);
    drawLine(buf, width, height, 1, 17, width - 2, 17, 2);
    drawText(buf, width, height, 5, 5, 'Q32 DOUBLE PENDULUM', 3);
    const flbl = `F${String(frameIdx).padStart(2, '0')}/24`;
    drawText(buf, width, height, Math.max(6, width - flbl.length * 6 - 5), 5, flbl, 4);

    const cx = Math.floor(width / 2);
    const cy = 18 + Math.floor((height - 38) / 2);
    const armPx = Math.max(14, Math.min(Math.floor((width - 28) / 4), Math.floor((height - 48) / 4)));
    drawCircle(buf, width, height, cx, cy, armPx * 2, 2);

    const [x1, y1, x2, y2] = bobPos(th1, th2, cx, cy, armPx);
    drawLine(buf, width, height, cx, cy, x1, y1, 3);
    drawLine(buf, width, height, x1, y1, x2, y2, 3);
    fillRect(buf, width, height, x1 - 1, y1 - 1, 3, 3, 3);
    fillRect(buf, width, height, x2 - 2, y2 - 2, 5, 5, 4);
    fillRect(buf, width, height, cx - 1, cy - 1, 3, 3, 7);

    const footY = height - 19;
    fillRect(buf, width, height, 1, footY, width - 2, 18, 1);
    drawLine(buf, width, height, 1, footY, width - 2, footY, 2);
    drawText(buf, width, height, 6, footY + 5, 'REF VS +EPS  DIV=000.0DEG', 4);

    const rgba = new Uint8Array(width * height * 4);
    for (let i = 0; i < buf.length; i++) {
      const [r, g, bCol] = Q32_PALETTE[buf[i]];
      const j = i * 4;
      rgba[j] = r; rgba[j + 1] = g; rgba[j + 2] = bCol; rgba[j + 3] = 255;
    }
    return rgba;
  },
};

const KERNEL_REGISTRY = new Map([
  [`${Q32_GEOMETRY_KERNEL.kernelId}@${Q32_GEOMETRY_KERNEL.kernelVersion}`, Q32_GEOMETRY_KERNEL],
  [`${Q32_VS_F32_KERNEL.kernelId}@${Q32_VS_F32_KERNEL.kernelVersion}`, Q32_VS_F32_KERNEL],
  [`${DCRI_MERKLE_KERNEL.kernelId}@${DCRI_MERKLE_KERNEL.kernelVersion}`, DCRI_MERKLE_KERNEL],
  [`${DOUBLE_PENDULUM_KERNEL.kernelId}@${DOUBLE_PENDULUM_KERNEL.kernelVersion}`, DOUBLE_PENDULUM_KERNEL],
  [`${PERIODIC_PENDULUM_KERNEL.kernelId}@${PERIODIC_PENDULUM_KERNEL.kernelVersion}`, PERIODIC_PENDULUM_KERNEL],
]);

// ---------------------------------------------------------------------------
// 5. Independent 4-Pillar Verifier
// ---------------------------------------------------------------------------
function verifyArtifact(gifBytes, artifactPath) {
  const failures = [];
  let parsed = null;
  let receipt = null;

  try {
    parsed = parseAndDecodeContainer(gifBytes);
    receipt = parseReceipt(parsed.fluxflipPayload);
  } catch (err) {
    const layer = err instanceof ParseFail ? err.layer : 'CONTAINER';
    const code = err instanceof ParseFail ? err.code : 'PARSE_ERROR';
    const detail = err instanceof ParseFail ? err.detail : String(err);
    failures.push({ layer, code, frame_index: null, detail });
    return {
      verifier: 'verifier_b_nodejs',
      artifact: artifactPath,
      passed: false,
      outcomes: { state_validity: false, receipt_validity: false, artifact_validity: false, reproducibility: false },
      kernel_id: null,
      kernel_version: null,
      frame_count: 0,
      container_format: parsed ? parsed.containerFormat : null,
      container_metadata: parsed ? parsed.containerMetadata : null,
      failure_count: failures.length,
      failures,
    };
  }

  const expectedReceiptDigest = blake3Digest(DOMAIN_RECEIPT, receipt.bodyWithoutDigest);
  if (!bytesEq(expectedReceiptDigest, receipt.receiptDigest)) {
    failures.push({ layer: 'RECEIPT', code: 'RECEIPT_DIGEST_MISMATCH', frame_index: null, detail: 'Receipt digest mismatch.' });
  }
  const expectedGenesis = blake3Digest(DOMAIN_GENESIS, receipt.headerCoreBytes);
  if (!bytesEq(expectedGenesis, receipt.genesisHash)) {
    failures.push({ layer: 'PROVENANCE', code: 'GENESIS_HASH_MISMATCH', frame_index: null, detail: 'Genesis hash mismatch.' });
  }

  const kernel = KERNEL_REGISTRY.get(`${receipt.kernelId}@${receipt.kernelVersion}`);
  if (!kernel) {
    failures.push({ layer: 'EXECUTION', code: 'UNSUPPORTED_KERNEL', frame_index: null, detail: `Unregistered kernel ${receipt.kernelId}@${receipt.kernelVersion}` });
  } else if (receipt.arithmeticSpec !== kernel.arithmeticSpec) {
    failures.push({ layer: 'EXECUTION', code: 'ARITHMETIC_SPEC_MISMATCH', frame_index: null, detail: `Spec mismatch: ${receipt.arithmeticSpec}` });
  }

  if (parsed.width !== receipt.width || parsed.height !== receipt.height) {
    failures.push({ layer: 'VISUAL', code: 'DIMENSION_MISMATCH', frame_index: null, detail: `GIF ${parsed.width}x${parsed.height} != receipt ${receipt.width}x${receipt.height}` });
  }
  if (parsed.framesRgba.length !== receipt.frameCount) {
    failures.push({ layer: 'RECEIPT', code: 'FRAME_COUNT_MISMATCH', frame_index: null, detail: `GIF frames ${parsed.framesRgba.length} != receipt ${receipt.frameCount}` });
  }

  if (kernel && parsed.width === receipt.width && parsed.height === receipt.height && parsed.framesRgba.length === receipt.frameCount) {
    let state = kernel.initialState(receipt.initialParams);
    const initialStateHash = hashState(state);
    let prevProv = expectedGenesis;

    for (let t = 0; t < receipt.frameCount; t++) {
      const fr = receipt.frames[t];
      const gifRgba = parsed.framesRgba[t];
      if (fr.frameIndex !== t) {
        failures.push({ layer: 'PROVENANCE', code: 'FRAME_ORDER_VIOLATION', frame_index: t, detail: `Expected ${t}, found ${fr.frameIndex}` });
      }
      const expStateHash = hashState(state);
      if (!bytesEq(fr.stateHash, expStateHash)) {
        failures.push({ layer: 'EXECUTION', code: 'STATE_DIGEST_MISMATCH', frame_index: t, detail: `Expected ${toHex(expStateHash).slice(0, 16)} != ${toHex(fr.stateHash).slice(0, 16)}` });
      }
      const decPixHash = hashPixels(t, parsed.width, parsed.height, gifRgba);
      if (!bytesEq(fr.pixelHash, decPixHash)) {
        failures.push({ layer: 'VISUAL', code: 'GIF_PIXEL_HASH_MISMATCH', frame_index: t, detail: `Decoded ${toHex(decPixHash).slice(0, 16)} != receipt ${toHex(fr.pixelHash).slice(0, 16)}` });
      }
      const renRgba = kernel.renderRgba(state, parsed.width, parsed.height, receipt.initialParams);
      const renPixHash = hashPixels(t, parsed.width, parsed.height, renRgba);
      if (!bytesEq(decPixHash, renPixHash)) {
        failures.push({ layer: 'VISUAL', code: 'RENDER_REPRODUCTION_MISMATCH', frame_index: t, detail: `Decoded ${toHex(decPixHash).slice(0, 16)} != rendered ${toHex(renPixHash).slice(0, 16)}` });
      }
      const expProv = hashProvenance(prevProv, t, expStateHash, renPixHash);
      if (!bytesEq(fr.provenanceHash, expProv)) {
        failures.push({ layer: 'PROVENANCE', code: 'PROVENANCE_CHAIN_MISMATCH', frame_index: t, detail: `Expected ${toHex(expProv).slice(0, 16)} != ${toHex(fr.provenanceHash).slice(0, 16)}` });
      }
      prevProv = expProv;
      state = kernel.step(state, receipt.initialParams);
    }

    if (receipt.loopClosureAsserted) {
      const closureHash = hashState(state);
      if (!bytesEq(closureHash, initialStateHash)) {
        failures.push({ layer: 'LOOP_CLOSURE', code: 'LOOP_CLOSURE_VIOLATION', frame_index: receipt.frameCount - 1, detail: 'Post-final state != initial state.' });
      }
    }
  }

  const passed = failures.length === 0;
  const stateValidity = !failures.some((f) => f.layer === 'EXECUTION' || f.layer === 'LOOP_CLOSURE');
  const receiptValidity = !failures.some((f) => f.layer === 'CONTAINER' || f.layer === 'RECEIPT' || f.layer === 'PROVENANCE');
  const artifactValidity = !failures.some((f) => f.layer === 'CONTAINER' || f.layer === 'VISUAL');
  const reproducibility = stateValidity && artifactValidity && !failures.some(
    (f) => f.code === 'RENDER_REPRODUCTION_MISMATCH' || f.code === 'STATE_DIGEST_MISMATCH' || f.code === 'UNSUPPORTED_KERNEL',
  );

  return {
    verifier: 'verifier_b_nodejs',
    artifact: artifactPath,
    passed,
    outcomes: {
      state_validity: stateValidity,
      receipt_validity: receiptValidity,
      artifact_validity: artifactValidity,
      reproducibility,
    },
    kernel_id: receipt.kernelId,
    kernel_version: receipt.kernelVersion,
    frame_count: receipt.frameCount,
    container_format: parsed.containerFormat,
    container_metadata: parsed.containerMetadata,
    failure_count: failures.length,
    failures,
  };
}

// CLI Entrypoint
const args = process.argv.slice(2);
const jsonMode = args.includes('--json');
const target = args.find((a) => !a.startsWith('-'));

if (!target) {
  console.error('Usage: node verify_fluxflip.mjs <artifact.gif> [--json]');
  process.exit(2);
}
if (!fs.existsSync(target)) {
  const errObj = { verifier: 'verifier_b_nodejs', artifact: target, passed: false, error: `Artifact not found: ${target}` };
  if (jsonMode) console.log(JSON.stringify(errObj, null, 2));
  else console.error(`ERROR: ${errObj.error}`);
  process.exit(2);
}

const bytes = new Uint8Array(fs.readFileSync(target));
const report = verifyArtifact(bytes, target);
if (jsonMode) {
  console.log(JSON.stringify(report, null, 2));
} else if (report.passed) {
  console.log(`PASS [Verifier B Node.js] | kernel=${report.kernel_id}@${report.kernel_version} | frames=${report.frame_count}`);
} else {
  console.log(`FAIL [Verifier B Node.js] | failures=${report.failure_count}`);
  for (const f of report.failures) {
    console.log(`  - [${f.layer}] ${f.code} (frame=${f.frame_index ?? 'GLOBAL'}): ${f.detail}`);
  }
}
process.exit(report.passed ? 0 : 1);
