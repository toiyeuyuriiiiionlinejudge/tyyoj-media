/**
 * Max-effort lossless WebP compression & RIFF/WebP metadata inspection for tyyoj-media.
 *
 * Uses native `libwebp-tools` (`cwebp`, `gif2webp`, `webpmux`, `webpinfo`) inside
 * containerized Alpine deployments, falling back cleanly to local `libwebp` via
 * Python Pillow in minimal host test harnesses (zero external network access).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);

const MAX_RAW_IMAGE_BYTES = 20 * 1024 * 1024;
const WEBP_EXEC_TIMEOUT_MS = 30000;

/**
 * Classifies raster images strictly from leading magic bytes.
 *
 * @param {Buffer} buf - Raw image bytes.
 * @returns {'png' | 'jpeg' | 'webp' | 'gif' | 'bmp' | null} Detected image format or `null`.
 */
function detectRasterFormat(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return null;
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'png';
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'jpeg';
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  const head6 = buf.subarray(0, 6).toString('ascii');
  if (head6 === 'GIF87a' || head6 === 'GIF89a') {
    return 'gif';
  }
  if (buf.length >= 26 && buf[0] === 0x42 && buf[1] === 0x4d) {
    return 'bmp';
  }
  return null;
}

/**
 * Parses WebP RIFF chunks to extract exact pixel dimensions, animation flag,
 * and lossless VP8L presence without external dependencies.
 *
 * @param {Buffer} buf - Valid WebP RIFF buffer.
 * @returns {{ width: number, height: number, isAnimated: boolean, hasVp8l: boolean, hasVp8: boolean, hasMetadata: boolean }}
 */
function parseWebpMetadata(buf) {
  if (
    !Buffer.isBuffer(buf) ||
    buf.length < 20 ||
    buf.subarray(0, 4).toString('ascii') !== 'RIFF' ||
    buf.subarray(8, 12).toString('ascii') !== 'WEBP'
  ) {
    throw new Error('Invalid WebP container output');
  }

  let width = 0;
  let height = 0;
  let isAnimated = false;
  let hasVp8l = false;
  let hasVp8 = false;
  let hasMetadata = false;

  let offset = 12;
  while (offset + 8 <= buf.length) {
    const chunkId = buf.subarray(offset, offset + 4).toString('ascii');
    const chunkSize = buf.readUInt32LE(offset + 4);
    const dataStart = offset + 8;
    const dataEnd = Math.min(buf.length, dataStart + chunkSize);

    if (chunkId === 'VP8X' && dataEnd - dataStart >= 10) {
      const flags = buf[dataStart];
      if ((flags & 0x02) !== 0) isAnimated = true;
      width = 1 + (buf[dataStart + 4] | (buf[dataStart + 5] << 8) | (buf[dataStart + 6] << 16));
      height = 1 + (buf[dataStart + 7] | (buf[dataStart + 8] << 8) | (buf[dataStart + 9] << 16));
    } else if (chunkId === 'VP8L' && dataEnd - dataStart >= 5) {
      hasVp8l = true;
      if (buf[dataStart] === 0x2f && width === 0 && height === 0) {
        const b0 = buf[dataStart + 1];
        const b1 = buf[dataStart + 2];
        const b2 = buf[dataStart + 3];
        const b3 = buf[dataStart + 4];
        const bits = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
        width = (bits & 0x3fff) + 1;
        height = ((bits >> 14) & 0x3fff) + 1;
      }
    } else if (chunkId === 'VP8 ' && dataEnd - dataStart >= 10) {
      hasVp8 = true;
      if (
        width === 0 &&
        height === 0 &&
        buf[dataStart + 3] === 0x9d &&
        buf[dataStart + 4] === 0x01 &&
        buf[dataStart + 5] === 0x2a
      ) {
        width = buf.readUInt16LE(dataStart + 6) & 0x3fff;
        height = buf.readUInt16LE(dataStart + 8) & 0x3fff;
      }
    } else if (chunkId === 'ANIM') {
      isAnimated = true;
    } else if (chunkId === 'ANMF' && dataEnd - dataStart >= 16) {
      isAnimated = true;
      const frameData = buf.subarray(dataStart + 16, dataEnd);
      if (frameData.includes(Buffer.from('VP8L'))) hasVp8l = true;
      if (frameData.includes(Buffer.from('VP8 '))) hasVp8 = true;
    } else if (chunkId === 'EXIF' || chunkId === 'ICCP' || chunkId === 'XMP ') {
      hasMetadata = true;
    }

    offset = dataStart + chunkSize + (chunkSize & 1);
  }

  return { width, height, isAnimated, hasVp8l, hasVp8, hasMetadata };
}

/**
 * Counts sub-images inside a GIF byte stream to distinguish single-frame from animated GIFs.
 *
 * @param {Buffer} buf - Raw GIF payload.
 * @returns {number} Number of image descriptors found.
 */
function countGifFrames(buf) {
  if (buf.length < 13) return 0;
  let offset = 13;
  const packed = buf[10];
  if (packed & 0x80) {
    const gctSize = 3 * (1 << ((packed & 0x07) + 1));
    offset += gctSize;
  }
  let frames = 0;
  while (offset < buf.length) {
    const introducer = buf[offset];
    if (introducer === 0x3b) break; // trailer
    if (introducer === 0x2c) {
      frames += 1;
      if (offset + 10 > buf.length) break;
      const lctPacked = buf[offset + 9];
      offset += 10;
      if (lctPacked & 0x80) {
        offset += 3 * (1 << ((lctPacked & 0x07) + 1));
      }
      offset += 1; // LZW minimum code size
      while (offset < buf.length) {
        const blockLen = buf[offset];
        offset += 1;
        if (blockLen === 0) break;
        offset += blockLen;
      }
      if (frames > 1) return frames;
    } else if (introducer === 0x21) {
      offset += 2;
      while (offset < buf.length) {
        const blockLen = buf[offset];
        offset += 1;
        if (blockLen === 0) break;
        offset += blockLen;
      }
    } else {
      break;
    }
  }
  return Math.max(frames, 1);
}

/** CRC32 lookup table for minimal uncompressed BMP->PNG wrapper. */
const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcVal = crc32(Buffer.concat([typeBuf, data]));
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crcVal, 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

/**
 * Converts uncompressed 24-bit BGR or 32-bit BGRA BMP payloads cleanly into lossless RGBA PNG
 * so native `cwebp` can process BMP uploads without extra container dependencies.
 *
 * @param {Buffer} bmp - Raw BMP bytes.
 * @returns {Buffer | null} Encoded PNG buffer, or `null` if exotic BMP compression is used.
 */
function convertSimpleBmpToPng(bmp) {
  if (bmp.length < 54 || bmp[0] !== 0x42 || bmp[1] !== 0x4d) return null;
  const pixelOffset = bmp.readUInt32LE(10);
  const dibSize = bmp.readUInt32LE(14);
  if (dibSize < 40 || pixelOffset >= bmp.length) return null;

  const width = bmp.readInt32LE(18);
  const rawHeight = bmp.readInt32LE(22);
  const topDown = rawHeight < 0;
  const height = Math.abs(rawHeight);
  const planes = bmp.readUInt16LE(26);
  const bpp = bmp.readUInt16LE(28);
  const compression = bmp.readUInt32LE(30);

  if (planes !== 1 || width <= 0 || height <= 0 || width > 16384 || height > 16384) return null;
  if (!((bpp === 24 && compression === 0) || (bpp === 32 && (compression === 0 || compression === 3)))) {
    return null;
  }

  const bytesPerPixel = bpp / 8;
  const rowStride = Math.floor((bpp * width + 31) / 32) * 4;
  if (pixelOffset + rowStride * height > bmp.length) return null;

  const rawScanlines = Buffer.alloc(height * (1 + width * 4));
  let hasAlpha = bpp === 32;
  if (hasAlpha) {
    let anyNonZeroAlpha = false;
    for (let y = 0; y < height && !anyNonZeroAlpha; y += 1) {
      const srcRowStart = pixelOffset + y * rowStride;
      for (let x = 0; x < width; x += 1) {
        if (bmp[srcRowStart + x * 4 + 3] !== 0) {
          anyNonZeroAlpha = true;
          break;
        }
      }
    }
    if (!anyNonZeroAlpha) hasAlpha = false;
  }

  for (let y = 0; y < height; y += 1) {
    const srcY = topDown ? y : height - 1 - y;
    const srcRow = pixelOffset + srcY * rowStride;
    const dstRow = y * (1 + width * 4);
    rawScanlines[dstRow] = 0; // filter None
    for (let x = 0; x < width; x += 1) {
      const sp = srcRow + x * bytesPerPixel;
      const dp = dstRow + 1 + x * 4;
      rawScanlines[dp] = bmp[sp + 2];     // R
      rawScanlines[dp + 1] = bmp[sp + 1]; // G
      rawScanlines[dp + 2] = bmp[sp];     // B
      rawScanlines[dp + 3] = hasAlpha ? bmp[sp + 3] : 255;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const idat = zlib.deflateSync(rawScanlines, { level: 1 });
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

let cachedBinaryProbe = null;
function hasNativeWebpTools() {
  if (cachedBinaryProbe !== null) return cachedBinaryProbe;
  const paths = ['/usr/bin/cwebp', '/usr/local/bin/cwebp', '/bin/cwebp'];
  cachedBinaryProbe = paths.some((p) => {
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return true;
    } catch (_) {
      return false;
    }
  });
  return cachedBinaryProbe;
}

async function runTool(bin, args) {
  await execFileAsync(bin, args, {
    timeout: WEBP_EXEC_TIMEOUT_MS,
    maxBuffer: 4 * 1024 * 1024,
  });
}

async function compressWithPythonPillow(inputPath, outPath, isGifOrWebpAnimatedHint) {
  const script = [
    'import sys',
    'from PIL import Image, ImageSequence',
    'src, dst = sys.argv[1], sys.argv[2]',
    'im = Image.open(src)',
    'frames = []',
    'durations = []',
    'for fr in ImageSequence.Iterator(im):',
    '    frames.append(fr.convert("RGBA"))',
    '    d = fr.info.get("duration", im.info.get("duration", 100))',
    '    durations.append(int(d) if isinstance(d, (int, float)) and d > 0 else 100)',
    'loop = int(im.info.get("loop", 0)) if isinstance(im.info.get("loop", 0), int) else 0',
    'if len(frames) > 1:',
    '    frames[0].save(dst, format="WEBP", save_all=True, append_images=frames[1:], duration=durations, loop=loop, lossless=True, quality=100, method=6, minimize_size=True)',
    'else:',
    '    frames[0].save(dst, format="WEBP", lossless=True, quality=100, method=6)',
  ].join('\n');
  await execFileAsync('python3', ['-c', script, inputPath, outPath], {
    timeout: WEBP_EXEC_TIMEOUT_MS,
    maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
  });
  void isGifOrWebpAnimatedHint;
}

/**
 * Compresses a validated raster image buffer into max-effort lossless WebP
 * preserving original pixel dimensions and animation frames while stripping metadata.
 *
 * @param {Buffer} inputBuf - Raw uploaded image bytes (`<= 20 MiB`).
 * @returns {Promise<{
 *   webpBuffer: Buffer,
 *   mimeType: 'image/webp',
 *   originalSizeBytes: number,
 *   sizeBytes: number,
 *   width: number,
 *   height: number,
 *   isAnimated: boolean,
 *   hasLosslessVp8l: boolean,
 *   compressionSavedBytes: number
 * }>}
 */
async function compressToLosslessWebp(inputBuf) {
  if (!Buffer.isBuffer(inputBuf) || inputBuf.length === 0) {
    const err = new Error('Uploaded image file is empty.');
    err.statusCode = 400;
    throw err;
  }
  if (inputBuf.length > MAX_RAW_IMAGE_BYTES) {
    const err = new Error('Uploaded image exceeds the 20 MiB raw input limit.');
    err.statusCode = 413;
    throw err;
  }

  const format = detectRasterFormat(inputBuf);
  if (!format) {
    const err = new Error('Unsupported file format. Only PNG, JPEG, WebP, GIF, and BMP images are allowed.');
    err.statusCode = 400;
    throw err;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `tyyoj-webp-${crypto.randomUUID()}-`));
  try {
    let sourceBuf = inputBuf;
    let sourceExt = format;

    const nativeTools = hasNativeWebpTools();
    if (format === 'bmp' && nativeTools) {
      const convertedPng = convertSimpleBmpToPng(inputBuf);
      if (convertedPng) {
        sourceBuf = convertedPng;
        sourceExt = 'png';
      }
    }

    const inPath = path.join(tmpDir, `input.${sourceExt}`);
    const outPath = path.join(tmpDir, 'output.webp');
    fs.writeFileSync(inPath, sourceBuf);

    let usedFallback = false;
    if (nativeTools && sourceExt !== 'bmp') {
      if (sourceExt === 'png' || sourceExt === 'jpeg') {
        await runTool('cwebp', ['-lossless', '-z', '9', '-m', '6', '-mt', '-metadata', 'none', inPath, '-o', outPath]);
      } else if (sourceExt === 'gif') {
        const gifFrames = countGifFrames(sourceBuf);
        await runTool('gif2webp', ['-m', '6', '-min_size', '-mt', '-metadata', 'none', inPath, '-o', outPath]);
        if (gifFrames <= 1 && fs.existsSync(outPath)) {
          const singleCandidate = fs.readFileSync(outPath);
          const meta = parseWebpMetadata(singleCandidate);
          if (!meta.isAnimated && meta.hasVp8l) {
            const reoptPath = path.join(tmpDir, 'reopt.webp');
            await runTool('cwebp', ['-lossless', '-z', '9', '-m', '6', '-mt', '-metadata', 'none', outPath, '-o', reoptPath]);
            const reoptBuf = fs.readFileSync(reoptPath);
            if (reoptBuf.length < singleCandidate.length) {
              fs.writeFileSync(outPath, reoptBuf);
            }
          }
        }
      } else if (sourceExt === 'webp') {
        const inMeta = parseWebpMetadata(sourceBuf);
        if (!inMeta.isAnimated) {
          await runTool('cwebp', ['-lossless', '-z', '9', '-m', '6', '-mt', '-metadata', 'none', inPath, '-o', outPath]);
          if (inMeta.hasVp8l && !inMeta.hasVp8 && !inMeta.hasMetadata) {
            const outCandidate = fs.readFileSync(outPath);
            if (sourceBuf.length < outCandidate.length) {
              fs.writeFileSync(outPath, sourceBuf);
            }
          }
        } else if (inMeta.hasVp8l && !inMeta.hasVp8) {
          // Animated lossless WebP: strip optional EXIF/ICC/XMP metadata via webpmux cleanly.
          let stripped = sourceBuf;
          if (inMeta.hasMetadata) {
            for (const tag of ['exif', 'icc', 'xmp']) {
              const stepOut = path.join(tmpDir, `strip-${tag}.webp`);
              try {
                await runTool('webpmux', ['-strip', tag, inPath, '-o', stepOut]);
                if (fs.existsSync(stepOut)) {
                  stripped = fs.readFileSync(stepOut);
                  fs.writeFileSync(inPath, stripped);
                }
              } catch (_) {
                // Chunk not present; keep previous lossless output.
              }
            }
          }
          fs.writeFileSync(outPath, stripped);
        } else {
          // Animated WebP with lossy frames: re-encode frames losslessly via webpmux + cwebp.
          const { stdout: infoOut } = await execFileAsync('webpmux', ['-info', inPath], { timeout: WEBP_EXEC_TIMEOUT_MS });
          const frameLines = infoOut
            .split('\n')
            .map((l) => l.trim())
            .filter((l) => /^\d+:\s+/.test(l));
          if (frameLines.length === 0) {
            await compressWithPythonPillow(inPath, outPath, true);
            usedFallback = true;
          } else {
            const muxArgs = [];
            for (let idx = 0; idx < frameLines.length; idx += 1) {
              const parts = frameLines[idx].split(/\s+/);
              const frameNo = Number(parts[0].replace(':', '')) || idx + 1;
              const xOff = Number(parts[4]) || 0;
              const yOff = Number(parts[5]) || 0;
              const duration = Math.max(10, Number(parts[6]) || 100);
              const rawFrame = path.join(tmpDir, `f-${frameNo}.webp`);
              const pngFrame = path.join(tmpDir, `f-${frameNo}.png`);
              const llFrame = path.join(tmpDir, `f-${frameNo}-ll.webp`);
              await runTool('webpmux', ['-get', 'frame', String(frameNo), inPath, '-o', rawFrame]);
              await runTool('dwebp', [rawFrame, '-o', pngFrame]);
              await runTool('cwebp', ['-lossless', '-z', '9', '-m', '6', '-mt', '-metadata', 'none', pngFrame, '-o', llFrame]);
              muxArgs.push('-frame', llFrame, `+${duration}+${xOff}+${yOff}+0`);
            }
            muxArgs.push('-loop', '0', '-o', outPath);
            await runTool('webpmux', muxArgs);
          }
        }
      }
    } else {
      await compressWithPythonPillow(inPath, outPath, format === 'gif' || format === 'webp');
      usedFallback = true;
    }

    if (!fs.existsSync(outPath)) {
      throw new Error('Lossless WebP encoder did not produce output.');
    }

    const webpBuffer = fs.readFileSync(outPath);
    const outMeta = parseWebpMetadata(webpBuffer);
    if (!outMeta.hasVp8l || outMeta.hasVp8) {
      throw new Error(`Encoder produced non-lossless output (${usedFallback ? 'pillow' : 'libwebp'})`);
    }

    const originalSizeBytes = inputBuf.length;
    const sizeBytes = webpBuffer.length;
    return {
      webpBuffer,
      mimeType: 'image/webp',
      originalSizeBytes,
      sizeBytes,
      width: outMeta.width,
      height: outMeta.height,
      isAnimated: outMeta.isAnimated,
      hasLosslessVp8l: outMeta.hasVp8l,
      compressionSavedBytes: originalSizeBytes > sizeBytes ? originalSizeBytes - sizeBytes : 0,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

module.exports = {
  MAX_RAW_IMAGE_BYTES,
  detectRasterFormat,
  parseWebpMetadata,
  countGifFrames,
  convertSimpleBmpToPng,
  compressToLosslessWebp,
};
