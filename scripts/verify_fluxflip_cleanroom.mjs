#!/usr/bin/env node
/**
 * Clean-Room Independent Node.js Verifier for FLUXFLIP1.0 / DCRI_VRF1.0 Polyglot GIF89a.
 *
 * Zero npm dependencies; GIF parsing is pure Node. WebP frame decoding shells out to the system
  * `ffmpeg` binary (VP8L/VP8), so `ffmpeg` must be installed. No imports from Python scripts
  * or flux-chamber-core helpers.
 *
 * Capabilities:
 *   1. Direct binary GIF89a parser + LZW pixel decoder (fs.readFileSync)
 *   2. 0x21 0xFF Application Extension extraction (FLUXFLIP1.0 / DCRI_VRF1.0)
 *   3. Pure-JS BLAKE3-256 + Node crypto SHA-256 per-frame digest verification
 *   4. Independent BigInt Q32.32 state transition & integer rasterizer re-execution
 *      for ep001.double.pendulum.periodic@1.0.0
 *   5. Exact loop-closure verification (S_N == S_0)
 *   6. Built-in 1-bit tamper negative controls on both pixel/LZW bytes and 0x21 0xFF block
 *
 * Usage:
 *   node scripts/verify_fluxflip_cleanroom.mjs [artifact.gif] [--tamper-test] [--json]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ARTIFACT = path.resolve(
  __dirname,
  '..',
  'gif-engine',
  'output',
  'ep001_double_pendulum_periodic_loop.gif',
);

// ---------------------------------------------------------------------------
// 1. Pure-JS BLAKE3-256 (Spec §2.2 / §2.4) & SHA-256 Helpers
// ---------------------------------------------------------------------------
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START = 1;
const B3_CHUNK_END = 2;
const B3_PARENT = 4;
const B3_ROOT = 8;

const textEnc = new TextEncoder();
const textDec = new TextDecoder('utf-8', { fatal: true });

const DOMAIN_GENESIS = textEnc.encode('FLUXFLIP1.0:GENESIS:');
const DOMAIN_STATE = textEnc.encode('FLUXFLIP1.0:STATE:');
const DOMAIN_PIXEL = textEnc.encode('FLUXFLIP1.0:PIXEL:');
const DOMAIN_CHAIN = textEnc.encode('FLUXFLIP1.0:CHAIN:');
const DOMAIN_RECEIPT = textEnc.encode('FLUXFLIP1.0:RECEIPT:');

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
      for (let i = 0; i < 16; i++) next[i] = m[B3_PERM[i]];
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

function sha256Hex(u8) {
  return crypto.createHash('sha256').update(u8).digest('hex');
}

function bytesEq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function toHex(u8) {
  return Buffer.from(u8).toString('hex');
}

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
// 2. Clean-Room Binary GIF89a Parser + LZW Pixel Decoder
// ---------------------------------------------------------------------------
class CleanRoomError extends Error {
  constructor(layer, code, detail) {
    super(`[${layer}:${code}] ${detail}`);
    this.layer = layer;
    this.code = code;
    this.detail = detail;
  }
}

function readSubblocks(data, offset) {
  const chunks = [];
  const spans = [];
  const n = data.length;
  while (true) {
    if (offset >= n) {
      throw new CleanRoomError('CONTAINER', 'TRUNCATED_SUBBLOCK', 'Unexpected EOF waiting for sub-block length.');
    }
    const size = data[offset++];
    if (size === 0) return { bytes: concatBytes(chunks), spans, offset };
    if (offset + size > n) {
      throw new CleanRoomError(
        'CONTAINER',
        'TRUNCATED_SUBBLOCK',
        `Sub-block declares ${size} bytes, only ${n - offset} remain.`,
      );
    }
    spans.push({ start: offset, length: size });
    chunks.push(data.subarray(offset, offset + size));
    offset += size;
  }
}

function lzwDecode(minCodeSize, compressed, expectedPixels) {
  if (minCodeSize < 2 || minCodeSize > 8) {
    throw new CleanRoomError('VISUAL', 'INVALID_LZW_MIN_CODE_SIZE', `Invalid LZW min code size: ${minCodeSize}`);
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
        throw new CleanRoomError('VISUAL', 'CORRUPT_LZW_STREAM', `Invalid LZW code ${code} (nextCode=${nextCode}).`);
      }
      stack[sp++] = firstChar;
      inCode = prevCode;
    }
    while (inCode >= clearCode) {
      if (sp >= 4096) throw new CleanRoomError('VISUAL', 'CORRUPT_LZW_STREAM', 'LZW stack overflow.');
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
    throw new CleanRoomError(
      'VISUAL',
      'TRUNCATED_LZW_PIXELS',
      `Decoded ${outPos} pixels, expected ${expectedPixels}.`,
    );
  }
  return out;
}

function parseGif89a(data) {
  const n = data.length;
  if (n < 13) throw new CleanRoomError('CONTAINER', 'TRUNCATED_GIF', 'GIF stream shorter than 13 bytes.');
  const version = Buffer.from(data.subarray(0, 6)).toString('ascii');
  if (version !== 'GIF89a') {
    throw new CleanRoomError('CONTAINER', 'UNSUPPORTED_GIF_VERSION', `Expected GIF89a, got ${version}`);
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
    if (offset + gctLen > n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_GCT', 'EOF inside Global Color Table.');
    gct = data.subarray(offset, offset + gctLen);
    offset += gctLen;
  }

  const canvas = new Uint8Array(width * height * 4);
  const framesRgba = [];
  const lzwSpans = [];
  let extTag = null;
  let extPayload = null;
  let extSpans = [];
  let trailerSeen = false;
  let curGce = { disposal: 0, delayCs: 0, hasTrans: false, transIdx: 0 };

  while (offset < n) {
    const intro = data[offset++];
    if (intro === 0x3b) {
      trailerSeen = true;
      if (offset !== n) {
        throw new CleanRoomError(
          'CONTAINER',
          'TRAILING_GIF_BYTES',
          `Found ${n - offset} trailing bytes after 0x3B trailer.`,
        );
      }
      break;
    }
    if (intro === 0x2c) {
      if (offset + 9 > n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_IMAGE_DESC', 'EOF in Image Descriptor.');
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
        if (offset + lctLen > n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_LCT', 'EOF in Local Color Table.');
        ct = data.subarray(offset, offset + lctLen);
        offset += lctLen;
      }
      if (!ct) throw new CleanRoomError('VISUAL', 'MISSING_COLOR_TABLE', 'Frame lacks color table.');
      if (ipacked & 0x40) throw new CleanRoomError('VISUAL', 'UNSUPPORTED_INTERLACE', 'Interlaced GIF unsupported.');
      if (offset >= n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_LZW', 'EOF before LZW min code size.');

      const minCodeSize = data[offset++];
      const sub = readSubblocks(data, offset);
      offset = sub.offset;
      if (sub.spans.length > 0) {
        lzwSpans.push(sub.spans[0]);
      }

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
      if (offset >= n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_EXTENSION', 'EOF reading extension label.');
      const label = data[offset++];
      if (label === 0xff) {
        if (offset >= n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_EXTENSION', 'EOF reading App Ext size.');
        const bsize = data[offset++];
        if (bsize !== 0x0b) {
          throw new CleanRoomError('CONTAINER', 'MALFORMED_APP_EXTENSION', `App Ext size ${bsize} != 11.`);
        }
        if (offset + 11 > n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_EXTENSION', 'EOF reading App Ext ID.');
        const appId = Buffer.from(data.subarray(offset, offset + 8)).toString('ascii');
        const auth = Buffer.from(data.subarray(offset + 8, offset + 11)).toString('ascii');
        offset += 11;
        const sub = readSubblocks(data, offset);
        offset = sub.offset;

        const fullTag = `${appId}${auth}`;
        if (fullTag === 'FLUXFLIP1.0' || fullTag === 'DCRI_VRF1.0') {
          if (extPayload !== null) {
            throw new CleanRoomError('CONTAINER', 'DUPLICATE_PROOF_EXTENSION', `Duplicate ${fullTag} block.`);
          }
          extTag = fullTag;
          extPayload = sub.bytes;
          extSpans = sub.spans;
        }
      } else if (label === 0xf9) {
        if (offset + 6 > n) throw new CleanRoomError('CONTAINER', 'TRUNCATED_GCE', 'EOF in GCE.');
        if (data[offset] !== 0x04 || data[offset + 5] !== 0x00) {
          throw new CleanRoomError('CONTAINER', 'MALFORMED_GCE', 'Invalid GCE framing.');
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
          throw new CleanRoomError('CONTAINER', 'MALFORMED_PLAIN_TEXT', 'Invalid Plain Text Extension.');
        }
        offset += 13;
        offset = readSubblocks(data, offset).offset;
      } else {
        offset = readSubblocks(data, offset).offset;
      }
    } else {
      throw new CleanRoomError('CONTAINER', 'MALFORMED_GIF_BLOCK', `Unknown block introducer 0x${intro.toString(16)}.`);
    }
  }

  if (!trailerSeen) throw new CleanRoomError('CONTAINER', 'TRUNCATED_GIF', 'Missing 0x3B GIF trailer.');
  if (extPayload === null) {
    throw new CleanRoomError('CONTAINER', 'MISSING_PROOF_EXTENSION', 'No FLUXFLIP1.0 / DCRI_VRF1.0 0x21 0xFF block found.');
  }

  return { width, height, framesRgba, extTag, extPayload, extSpans, lzwSpans };
}

// ---------------------------------------------------------------------------
// 3. Clean-Room FLUXFLIP1.0 Receipt Deserializer
// ---------------------------------------------------------------------------
function parseFluxFlipReceipt(buf) {
  if (buf.length < 22) {
    throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', 'Payload shorter than 22-byte fixed header.');
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const expectedMagic = Uint8Array.from([0x46, 0x58, 0x46, 0x50, 1, 0, 0, 0]);
  if (!bytesEq(buf.subarray(0, 8), expectedMagic)) {
    throw new CleanRoomError('RECEIPT', 'INVALID_MAGIC', 'Unexpected FLUXFLIP payload magic.');
  }

  const formatVersion = dv.getUint16(8, true);
  const serVersion = dv.getUint16(10, true);
  const hashAlg = buf[12];
  const flags = buf[13];
  const frameCount = dv.getUint32(14, true);
  const width = dv.getUint16(18, true);
  const height = dv.getUint16(20, true);

  if (formatVersion !== 1) throw new CleanRoomError('RECEIPT', 'UNSUPPORTED_FORMAT_VERSION', `Version ${formatVersion}`);
  if (serVersion !== 1) throw new CleanRoomError('RECEIPT', 'UNSUPPORTED_SER_VERSION', `SerVersion ${serVersion}`);
  if (hashAlg !== 1) throw new CleanRoomError('RECEIPT', 'UNSUPPORTED_HASH_ALG', `HashAlg ${hashAlg}`);
  if (flags & ~0x01) throw new CleanRoomError('RECEIPT', 'UNKNOWN_FLAGS', `Flags 0x${flags.toString(16)}`);
  if (frameCount === 0) throw new CleanRoomError('RECEIPT', 'ZERO_FRAMES', 'Receipt declares 0 frames.');

  let off = 22;
  const readStr = () => {
    if (off + 2 > buf.length) throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', 'EOF reading string length.');
    const len = dv.getUint16(off, true);
    off += 2;
    if (off + len > buf.length) throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', 'EOF reading string bytes.');
    const s = textDec.decode(buf.subarray(off, off + len));
    off += len;
    return s;
  };

  const kernelId = readStr();
  const kernelVersion = readStr();
  const arithmeticSpec = readStr();

  if (off + 4 > buf.length) throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', 'EOF reading params length.');
  const paramsLen = dv.getUint32(off, true);
  off += 4;
  if (off + paramsLen > buf.length) throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', 'EOF reading initial_params.');
  const initialParams = buf.subarray(off, off + paramsLen);
  off += paramsLen;

  const headerCoreEnd = off;
  if (off + 32 > buf.length) throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', 'EOF reading genesis_hash.');
  const genesisHash = buf.subarray(off, off + 32);
  off += 32;

  const expectedRem = frameCount * 100 + 32;
  const actualRem = buf.length - off;
  if (actualRem < expectedRem) {
    throw new CleanRoomError('RECEIPT', 'TRUNCATED_PAYLOAD', `Truncated frames: ${actualRem} < ${expectedRem}.`);
  }
  if (actualRem > expectedRem) {
    throw new CleanRoomError('RECEIPT', 'TRAILING_BYTES', `Unexpected ${actualRem - expectedRem} trailing bytes.`);
  }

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
// 4. Independent BigInt Q32.32 Periodic Double Pendulum Kernel & Rasterizer
// ---------------------------------------------------------------------------
const Q32_ONE = 1n << 32n;
const Q32_MIN = -(1n << 63n);
const Q32_MAX = (1n << 63n) - 1n;

function checkQ32(v) {
  if (v < Q32_MIN || v > Q32_MAX) throw new RangeError(`Q32.32 overflow: ${v}`);
  return v;
}
function q32Add(a, b) { return checkQ32(a + b); }
function q32Mul(a, b) { return checkQ32((a * b) >> 32n); }

// 256-entry Q32.32 sine table: round(sin(2*pi*i/256) * 2^32)
const Q32_SIN256 = Array.from({ length: 256 }, (_, i) =>
  BigInt(Math.round(Math.sin((2.0 * Math.PI * i) / 256.0) * 4294967296.0)),
);

function q32SinTurns(turnQ32) {
  const u = Number(turnQ32 & 0xffffffffn);
  const idx = (u >>> 24) & 0xff;
  const frac = BigInt((u >>> 8) & 0xffff);
  const s0 = Q32_SIN256[idx];
  const s1 = Q32_SIN256[(idx + 1) & 0xff];
  const diff = s1 - s0;
  const absDiff = diff < 0n ? -diff : diff;
  const interp = ((absDiff * frac) >> 16n) * (diff < 0n ? -1n : 1n);
  return s0 + interp;
}

function q32CosTurns(turnQ32) {
  return q32SinTurns(turnQ32 + (Q32_ONE >> 2n));
}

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
  'B': [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
  'D': [0x1e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1e],
  'E': [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
  'F': [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
  'G': [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
  'I': [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
  'L': [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
  'M': [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
  'N': [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
  'O': [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
  'P': [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
  'Q': [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
  'R': [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
  'S': [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
  'U': [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
  'V': [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
};

function setPx(buf, w, h, x, y, ci) {
  if (x >= 0 && x < w && y >= 0 && y < h) buf[y * w + x] = ci;
}

function fillRect(buf, w, h, x0, y0, rw, rh, ci) {
  const xs = Math.max(0, x0);
  const ys = Math.max(0, y0);
  const xe = Math.min(w, x0 + rw);
  const ye = Math.min(h, y0 + rh);
  for (let y = ys; y < ye; y++) {
    buf.fill(ci, y * w + xs, y * w + xe);
  }
}

function drawLineBresenham(buf, w, h, x0, y0, x1, y1, ci) {
  const dx = Math.abs(x1 - x0);
  const dy = -Math.abs(y1 - y0);
  const sx = x0 < x1 ? 1 : -1;
  const sy = y0 < y1 ? 1 : -1;
  let err = dx + dy;
  let cx = x0;
  let cy = y0;
  while (true) {
    setPx(buf, w, h, cx, cy, ci);
    if (cx === x1 && cy === y1) break;
    const e2 = 2 * err;
    if (e2 >= dy) {
      err += dy;
      cx += sx;
    }
    if (e2 <= dx) {
      err += dx;
      cy += sy;
    }
  }
}

function drawRect(buf, w, h, x0, y0, rw, rh, ci) {
  if (rw <= 0 || rh <= 0) return;
  const x1 = x0 + rw - 1;
  const y1 = y0 + rh - 1;
  drawLineBresenham(buf, w, h, x0, y0, x1, y0, ci);
  drawLineBresenham(buf, w, h, x0, y1, x1, y1, ci);
  drawLineBresenham(buf, w, h, x0, y0, x0, y1, ci);
  drawLineBresenham(buf, w, h, x1, y0, x1, y1, ci);
}

function drawCircleMidpoint(buf, w, h, cx, cy, radius, ci) {
  if (radius <= 0) {
    setPx(buf, w, h, cx, cy, ci);
    return;
  }
  let x = radius;
  let y = 0;
  let err = 1 - radius;
  while (x >= y) {
    setPx(buf, w, h, cx + x, cy + y, ci);
    setPx(buf, w, h, cx + y, cy + x, ci);
    setPx(buf, w, h, cx - y, cy + x, ci);
    setPx(buf, w, h, cx - x, cy + y, ci);
    setPx(buf, w, h, cx - x, cy - y, ci);
    setPx(buf, w, h, cx - y, cy - x, ci);
    setPx(buf, w, h, cx + y, cy - x, ci);
    setPx(buf, w, h, cx + x, cy - y, ci);
    y += 1;
    if (err < 0) {
      err += 2 * y + 1;
    } else {
      x -= 1;
      err += 2 * (y - x) + 1;
    }
  }
}

function drawBitmapText(buf, w, h, x, y, text, ci) {
  let cx = x;
  for (const ch of text.toUpperCase()) {
    const glyph = FONT_5X7[ch] || FONT_5X7[' '];
    for (let r = 0; r < 7; r++) {
      const bits = glyph[r];
      for (let c = 0; c < 5; c++) {
        if (bits & (1 << (4 - c))) setPx(buf, w, h, cx + c, y + r, ci);
      }
    }
    cx += 6;
  }
}

const PERIOD_24 = 24;
const LAG_FRAMES = 2;
const BASE_THETA1 = (3n * Q32_ONE) / 8n;
const BASE_THETA2 = (3n * Q32_ONE) / 8n;
const AMP1_FUND = (Q32_ONE * 52n) / 360n;
const AMP1_H2 = (Q32_ONE * 14n) / 360n;
const AMP2_FUND = (Q32_ONE * 74n) / 360n;
const AMP2_SWAY = (Q32_ONE * 20n) / 360n;

function evalPeriodicAngles(frameIdx) {
  const t = ((frameIdx % PERIOD_24) + PERIOD_24) % PERIOD_24;
  const p1 = (BigInt(t) * Q32_ONE) / 24n;
  const p2 = (BigInt(2 * t) * Q32_ONE) / 24n;
  const tl = ((t - LAG_FRAMES) % PERIOD_24 + PERIOD_24) % PERIOD_24;
  const pl1 = (BigInt(tl) * Q32_ONE) / 24n;
  const pl2 = (BigInt(2 * tl) * Q32_ONE) / 24n;

  const th1 = q32Add(
    BASE_THETA1,
    q32Add(q32Mul(AMP1_FUND, q32SinTurns(p1)), q32Mul(AMP1_H2, q32SinTurns(p2))),
  );
  const th2 = q32Add(
    BASE_THETA2,
    q32Add(q32Mul(AMP2_FUND, q32SinTurns(pl1)), -q32Mul(AMP2_SWAY, q32SinTurns(pl2))),
  );
  return [th1, th2];
}

function packPeriodicState(frameIdx, th1, th2) {
  const buf = new Uint8Array(20);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, frameIdx >>> 0, true);
  dv.setBigInt64(4, th1, true);
  dv.setBigInt64(12, th2, true);
  return buf;
}

function unpackPeriodicState(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return {
    frameIdx: dv.getUint32(0, true),
    th1: dv.getBigInt64(4, true),
    th2: dv.getBigInt64(12, true),
  };
}

const PeriodicPendulumKernel = {
  kernelId: 'ep001.double.pendulum.periodic',
  kernelVersion: '1.0.0',
  arithmeticSpec: 'Q32.32-int64-periodic-harmonic24-exact-integer-hud',

  validateParams(params) {
    if (params.length !== 12) {
      throw new CleanRoomError('EXECUTION', 'INVALID_INITIAL_PARAMS', `Expected 12-byte params, got ${params.length}.`);
    }
    const dv = new DataView(params.buffer, params.byteOffset, params.byteLength);
    const period = dv.getUint32(4, true);
    if (period !== PERIOD_24) {
      throw new CleanRoomError('EXECUTION', 'INVALID_INITIAL_PARAMS', `Expected period=24, got ${period}.`);
    }
  },

  initialState(params) {
    this.validateParams(params);
    const [th1, th2] = evalPeriodicAngles(0);
    return packPeriodicState(0, th1, th2);
  },

  step(stateBuf, params) {
    this.validateParams(params);
    const { frameIdx } = unpackPeriodicState(stateBuf);
    const nextIdx = (frameIdx + 1) % PERIOD_24;
    const [th1, th2] = evalPeriodicAngles(nextIdx);
    return packPeriodicState(nextIdx, th1, th2);
  },

  renderRgba(stateBuf, width, height, params) {
    this.validateParams(params);
    const { frameIdx, th1, th2 } = unpackPeriodicState(stateBuf);
    const buf = new Uint8Array(width * height);
    drawRect(buf, width, height, 0, 0, width, height, 2);

    fillRect(buf, width, height, 1, 1, width - 2, 16, 1);
    drawLineBresenham(buf, width, height, 1, 17, width - 2, 17, 2);
    drawBitmapText(buf, width, height, 5, 5, 'Q32 DOUBLE PENDULUM', 3);
    const flbl = `F${String(frameIdx).padStart(2, '0')}/24`;
    drawBitmapText(buf, width, height, Math.max(6, width - flbl.length * 6 - 5), 5, flbl, 4);

    const cx = Math.floor(width / 2);
    const cy = 18 + Math.floor((height - 38) / 2);
    const armPx = Math.max(14, Math.min(Math.floor((width - 28) / 4), Math.floor((height - 48) / 4)));
    drawCircleMidpoint(buf, width, height, cx, cy, armPx * 2, 2);

    const x1 = cx + Number((BigInt(armPx) * q32SinTurns(th1)) >> 32n);
    const y1 = cy + Number((BigInt(armPx) * q32CosTurns(th1)) >> 32n);
    const x2 = x1 + Number((BigInt(armPx) * q32SinTurns(th2)) >> 32n);
    const y2 = y1 + Number((BigInt(armPx) * q32CosTurns(th2)) >> 32n);

    drawLineBresenham(buf, width, height, cx, cy, x1, y1, 3);
    drawLineBresenham(buf, width, height, x1, y1, x2, y2, 3);
    fillRect(buf, width, height, x1 - 1, y1 - 1, 3, 3, 3);
    fillRect(buf, width, height, x2 - 2, y2 - 2, 5, 5, 4);
    fillRect(buf, width, height, cx - 1, cy - 1, 3, 3, 7);

    const footY = height - 19;
    fillRect(buf, width, height, 1, footY, width - 2, 18, 1);
    drawLineBresenham(buf, width, height, 1, footY, width - 2, footY, 2);
    drawBitmapText(buf, width, height, 6, footY + 5, 'REF VS +EPS  DIV=000.0DEG', 4);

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

// ---------------------------------------------------------------------------
// 5. Fail-Closed End-to-End Clean-Room Verifier
// ---------------------------------------------------------------------------
function verifyGifBuffer(gifData) {
  const failures = [];
  const fail = (layer, code, frameIndex, detail) => {
    failures.push({ layer, code, frame_index: frameIndex, detail });
  };

  let gif;
  let receipt;
  try {
    gif = parseGif89a(gifData);
    receipt = parseFluxFlipReceipt(gif.extPayload);
  } catch (err) {
    if (err instanceof CleanRoomError) {
      fail(err.layer, err.code, null, err.detail);
    } else {
      fail('CONTAINER', 'UNEXPECTED_PARSE_ERROR', null, String(err));
    }
    return { passed: false, failures, frame_sha256: [] };
  }

  // Whole-receipt BLAKE3 digest & genesis binding
  const expectedReceiptDigest = blake3Digest(DOMAIN_RECEIPT, receipt.bodyWithoutDigest);
  if (!bytesEq(expectedReceiptDigest, receipt.receiptDigest)) {
    fail('RECEIPT', 'RECEIPT_DIGEST_MISMATCH', null, 'Embedded receipt_digest does not match payload.');
  }
  const expectedGenesis = blake3Digest(DOMAIN_GENESIS, receipt.headerCoreBytes);
  if (!bytesEq(expectedGenesis, receipt.genesisHash)) {
    fail('PROVENANCE', 'GENESIS_HASH_MISMATCH', null, 'Embedded genesis_hash does not match header.');
  }

  if (
    receipt.kernelId !== PeriodicPendulumKernel.kernelId ||
    receipt.kernelVersion !== PeriodicPendulumKernel.kernelVersion
  ) {
    fail(
      'EXECUTION',
      'UNSUPPORTED_KERNEL',
      null,
      `Clean-room verifier expects ${PeriodicPendulumKernel.kernelId}@${PeriodicPendulumKernel.kernelVersion}, got ${receipt.kernelId}@${receipt.kernelVersion}.`,
    );
    return { passed: false, failures, frame_sha256: [] };
  }

  if (receipt.arithmeticSpec !== PeriodicPendulumKernel.arithmeticSpec) {
    fail(
      'EXECUTION',
      'ARITHMETIC_SPEC_MISMATCH',
      null,
      `Receipt spec '${receipt.arithmeticSpec}' != '${PeriodicPendulumKernel.arithmeticSpec}'.`,
    );
  }

  if (gif.width !== receipt.width || gif.height !== receipt.height) {
    fail('VISUAL', 'DIMENSION_MISMATCH', null, `GIF ${gif.width}x${gif.height} != receipt ${receipt.width}x${receipt.height}.`);
    return { passed: false, failures, frame_sha256: [] };
  }

  if (gif.framesRgba.length !== receipt.frameCount) {
    fail('RECEIPT', 'FRAME_COUNT_MISMATCH', null, `GIF has ${gif.framesRgba.length} frames, receipt declares ${receipt.frameCount}.`);
    return { passed: false, failures, frame_sha256: [] };
  }

  let state;
  try {
    state = PeriodicPendulumKernel.initialState(receipt.initialParams);
  } catch (err) {
    fail('EXECUTION', 'INVALID_INITIAL_PARAMS', 0, String(err));
    return { passed: false, failures, frame_sha256: [] };
  }

  const s0Bytes = new Uint8Array(state);
  const s0Hash = hashState(s0Bytes);
  let prevProv = expectedGenesis;
  const frameSha256 = [];

  for (let t = 0; t < receipt.frameCount; t++) {
    const fr = receipt.frames[t];
    const decodedRgba = gif.framesRgba[t];

    if (fr.frameIndex !== t) {
      fail('PROVENANCE', 'FRAME_ORDER_VIOLATION', t, `Expected frame_index=${t}, got ${fr.frameIndex}.`);
    }

    // Layer 1: Execution Integrity (Q32.32 state transition digest)
    const expStateHash = hashState(state);
    if (!bytesEq(fr.stateHash, expStateHash)) {
      fail('EXECUTION', 'STATE_DIGEST_MISMATCH', t, `Recomputed state hash ${toHex(expStateHash).slice(0, 16)} != embedded.`);
    }

    // Layer 3: Visual Integrity (decoded GIF RGBA vs receipt BLAKE3 + re-rendered RGBA + SHA-256)
    const decPixelHash = hashPixels(t, gif.width, gif.height, decodedRgba);
    if (!bytesEq(fr.pixelHash, decPixelHash)) {
      fail('VISUAL', 'GIF_PIXEL_HASH_MISMATCH', t, `Decoded GIF BLAKE3 ${toHex(decPixelHash).slice(0, 16)} != receipt.`);
    }
    const renderedRgba = PeriodicPendulumKernel.renderRgba(state, gif.width, gif.height, receipt.initialParams);
    const renPixelHash = hashPixels(t, gif.width, gif.height, renderedRgba);
    if (!bytesEq(decPixelHash, renPixelHash)) {
      fail('VISUAL', 'RENDER_REPRODUCTION_MISMATCH', t, 'Decoded GIF pixels differ from clean-room Q32.32 render.');
    }

    const decSha = sha256Hex(decodedRgba);
    const renSha = sha256Hex(renderedRgba);
    if (decSha !== renSha) {
      fail('VISUAL', 'SHA256_MISMATCH', t, `Decoded SHA-256 ${decSha.slice(0, 16)} != rendered ${renSha.slice(0, 16)}.`);
    }
    frameSha256.push(decSha);

    // Layer 2: Provenance Chain Integrity
    const expProv = hashProvenance(prevProv, t, expStateHash, renPixelHash);
    if (!bytesEq(fr.provenanceHash, expProv)) {
      fail('PROVENANCE', 'PROVENANCE_CHAIN_MISMATCH', t, `Chain mismatch at frame ${t}.`);
    }

    prevProv = expProv;
    state = PeriodicPendulumKernel.step(state, receipt.initialParams);
  }

  // Loop closure: S_N == S_0 (exact byte-for-byte & hash equality)
  const sNHash = hashState(state);
  const loopClosureExact = bytesEq(state, s0Bytes) && bytesEq(sNHash, s0Hash);
  if (receipt.loopClosureAsserted && !loopClosureExact) {
    fail(
      'LOOP_CLOSURE',
      'LOOP_CLOSURE_VIOLATION',
      receipt.frameCount - 1,
      `S_N (${toHex(sNHash).slice(0, 16)}) != S_0 (${toHex(s0Hash).slice(0, 16)}).`,
    );
  }

  return {
    passed: failures.length === 0,
    extension_tag: gif.extTag,
    kernel_id: receipt.kernelId,
    kernel_version: receipt.kernelVersion,
    width: gif.width,
    height: gif.height,
    frame_count: receipt.frameCount,
    loop_closure_asserted: receipt.loopClosureAsserted,
    loop_closure_verified: loopClosureExact,
    s0_hash: toHex(s0Hash),
    sN_hash: toHex(sNHash),
    genesis_hash: toHex(receipt.genesisHash),
    receipt_digest: toHex(receipt.receiptDigest),
    frame_sha256: frameSha256,
    lzw_probe_offset: gif.lzwSpans.length > 0 ? gif.lzwSpans[0].start + Math.floor(gif.lzwSpans[0].length / 2) : null,
    ext_probe_offset: gif.extSpans.length > 0 ? gif.extSpans[0].start + Math.floor(gif.extSpans[0].length / 2) : null,
    failures,
  };
}

function runTamperControls(validBytes, baseReport) {
  const controls = [];

  // Control A: 1-bit flip inside pixel/LZW stream
  if (baseReport.lzw_probe_offset === null) {
    throw new Error('Could not locate LZW byte offset for negative control.');
  }
  const pixelTampered = new Uint8Array(validBytes);
  pixelTampered[baseReport.lzw_probe_offset] ^= 0x01;
  const pixelRes = verifyGifBuffer(pixelTampered);
  controls.push({
    name: '1-bit pixel/LZW tamper',
    byte_offset: baseReport.lzw_probe_offset,
    rejected_fail_closed: !pixelRes.passed,
    failure_codes: pixelRes.failures.map((f) => `${f.layer}:${f.code}`),
  });

  // Control B: 1-bit flip inside 0x21 0xFF Application Extension block
  if (baseReport.ext_probe_offset === null) {
    throw new Error('Could not locate 0x21 0xFF extension byte offset for negative control.');
  }
  const extTampered = new Uint8Array(validBytes);
  extTampered[baseReport.ext_probe_offset] ^= 0x01;
  const extRes = verifyGifBuffer(extTampered);
  controls.push({
    name: '1-bit 0x21 0xFF extension tamper',
    byte_offset: baseReport.ext_probe_offset,
    rejected_fail_closed: !extRes.passed,
    failure_codes: extRes.failures.map((f) => `${f.layer}:${f.code}`),
  });

  return controls;
}

function main() {
  const argv = process.argv.slice(2);
  let artifactPath = DEFAULT_ARTIFACT;
  let emitJson = false;
  let runTamper = false;

  for (const arg of argv) {
    if (arg === '--json') emitJson = true;
    else if (arg === '--tamper-test') runTamper = true;
    else if (!arg.startsWith('-')) artifactPath = path.resolve(arg);
  }

  if (!fs.existsSync(artifactPath)) {
    console.error(`FAIL | Artifact not found: ${artifactPath}`);
    process.exit(2);
  }

  const t0 = performance.now();
  const rawBuf = fs.readFileSync(artifactPath);
  const rawU8 = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
  const report = verifyGifBuffer(rawU8);
  const elapsedMs = Number((performance.now() - t0).toFixed(2));

  let tamperControls = null;
  let tamperOk = true;
  if (runTamper) {
    if (!report.passed) {
      tamperOk = false;
    } else {
      tamperControls = runTamperControls(rawU8, report);
      tamperOk = tamperControls.every((c) => c.rejected_fail_closed);
    }
  }

  const finalPassed = report.passed && tamperOk;

  if (emitJson) {
    console.log(
      JSON.stringify(
        {
          passed: finalPassed,
          artifact: artifactPath,
          artifact_bytes: rawU8.length,
          artifact_sha256: sha256Hex(rawU8),
          elapsed_ms: elapsedMs,
          report,
          tamper_controls: tamperControls,
        },
        null,
        2,
      ),
    );
    process.exit(finalPassed ? 0 : 1);
  }

  console.log('='.repeat(78));
  console.log('FLUXFLIP CLEAN-ROOM NODE.JS VERIFIER');
  console.log('='.repeat(78));
  console.log(`Artifact   : ${path.basename(artifactPath)} (${rawU8.length} bytes)`);
  console.log(`SHA-256    : ${sha256Hex(rawU8)}`);
  console.log(`Time       : ${elapsedMs.toFixed(2)} ms`);
  if (report.passed) {
    console.log(`Extension  : 0x21 0xFF [${report.extension_tag}]`);
    console.log(`Kernel     : ${report.kernel_id}@${report.kernel_version}`);
    console.log(`Geometry   : ${report.width}x${report.height}, ${report.frame_count} frames`);
    console.log(`Loop Close : S_N == S_0 = ${report.loop_closure_verified} (${report.s0_hash.slice(0, 16)} == ${report.sN_hash.slice(0, 16)})`);
    console.log(`Genesis    : ${report.genesis_hash}`);
    console.log(`Receipt    : ${report.receipt_digest}`);
    console.log(`Frame[00]  : sha256=${report.frame_sha256[0]}`);
    console.log(`Frame[${String(report.frame_count - 1).padStart(2, '0')}]  : sha256=${report.frame_sha256[report.frame_count - 1]}`);
    console.log('STATUS     : PASS (Layer 1 Execution + Layer 2 Provenance + Layer 3 Visual + Loop Closure)');
  } else {
    console.log('STATUS     : FAIL (Fail-Closed Rejection)');
    for (const f of report.failures) {
      const loc = f.frame_index !== null ? `frame=${f.frame_index}` : 'frame=GLOBAL';
      console.log(`  - [${f.layer}] ${f.code} (${loc}): ${f.detail}`);
    }
  }

  if (tamperControls) {
    console.log('-'.repeat(78));
    console.log('1-BIT TAMPER NEGATIVE CONTROLS:');
    for (const c of tamperControls) {
      const tag = c.rejected_fail_closed ? 'PASS (REJECTED)' : 'FAIL (ACCEPTED!)';
      console.log(`  [${tag}] ${c.name} @ byte ${c.byte_offset} -> ${c.failure_codes.join(', ')}`);
    }
  }
  console.log('='.repeat(78));
  process.exit(finalPassed ? 0 : 1);
}

main();
