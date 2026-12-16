const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const {
  detectRasterFormat,
  parseWebpMetadata,
  convertSimpleBmpToPng,
  compressToLosslessWebp,
} = require('../src/webp');

function makeBmp24(width, height) {
  const rowStride = Math.floor((24 * width + 31) / 32) * 4;
  const pixelSize = rowStride * height;
  const buf = Buffer.alloc(54 + pixelSize);
  buf.write('BM', 0, 'ascii');
  buf.writeUInt32LE(54 + pixelSize, 2);
  buf.writeUInt32LE(54, 10);
  buf.writeUInt32LE(40, 14);
  buf.writeInt32LE(width, 18);
  buf.writeInt32LE(height, 22);
  buf.writeUInt16LE(1, 26);
  buf.writeUInt16LE(24, 28);
  buf.writeUInt32LE(0, 30);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const p = 54 + y * rowStride + x * 3;
      buf[p] = (x * 17) & 0xff;
      buf[p + 1] = (y * 23) & 0xff;
      buf[p + 2] = 0x90;
    }
  }
  return buf;
}

function makeAnimatedGif() {
  // Minimal valid 2x2 2-frame GIF89a
  return Buffer.from([
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, // GIF89a
    0x02, 0x00, 0x02, 0x00, // 2x2
    0x80, 0x00, 0x00, // GCT 2 colors
    0xff, 0x00, 0x00, // color 0: red
    0x00, 0xff, 0x00, // color 1: green
    0x21, 0xff, 0x0b, // Netscape looping extension
    0x4e, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2e, 0x30,
    0x03, 0x01, 0x00, 0x00, 0x00,
    0x21, 0xf9, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00, // GCE 1
    0x2c, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00,
    0x02, 0x02, 0x84, 0x51, 0x00, // frame 1 LZW
    0x21, 0xf9, 0x04, 0x00, 0x0a, 0x00, 0x00, 0x00, // GCE 2
    0x2c, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00,
    0x02, 0x02, 0x8c, 0x51, 0x00, // frame 2 LZW
    0x3b,
  ]);
}

test('compresses BMP via lossless PNG bridge into pure VP8L lossless WebP', async () => {
  const bmp = makeBmp24(17, 13);
  assert.equal(detectRasterFormat(bmp), 'bmp');
  const png = convertSimpleBmpToPng(bmp);
  assert.ok(png && detectRasterFormat(png) === 'png');

  const res = await compressToLosslessWebp(bmp);
  assert.equal(res.mimeType, 'image/webp');
  assert.equal(res.width, 17);
  assert.equal(res.height, 13);
  assert.equal(res.isAnimated, false);
  assert.equal(res.hasLosslessVp8l, true);
  const meta = parseWebpMetadata(res.webpBuffer);
  assert.equal(meta.hasVp8, false);
  assert.equal(meta.hasVp8l, true);
});

test('compresses PNG into pure VP8L lossless WebP preserving exact dimensions', async () => {
  const bmp = makeBmp24(24, 19);
  const png = convertSimpleBmpToPng(bmp);
  const res = await compressToLosslessWebp(png);
  assert.equal(res.width, 24);
  assert.equal(res.height, 19);
  assert.equal(res.hasLosslessVp8l, true);
  assert.equal(res.isAnimated, false);
});

test('compresses multi-frame GIF into lossless animated WebP', async () => {
  const gif = makeAnimatedGif();
  assert.equal(detectRasterFormat(gif), 'gif');
  const res = await compressToLosslessWebp(gif);
  assert.equal(res.mimeType, 'image/webp');
  assert.equal(res.width, 2);
  assert.equal(res.height, 2);
  assert.equal(res.isAnimated, true);
  assert.equal(res.hasLosslessVp8l, true);
});

test('rejects non-image payloads cleanly', async () => {
  await assert.rejects(
    () => compressToLosslessWebp(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')),
    (err) => err.statusCode === 400
  );
  await assert.rejects(
    () => compressToLosslessWebp(Buffer.from('%PDF-1.7\n')),
    (err) => err.statusCode === 400
  );
  void zlib;
});
