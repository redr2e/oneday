// Minimal sharp decode harness: node decode_test.js <sharp-module-dir> <image-file>
const path = require('path')
const fs = require('fs')
const sharp = require(path.join(process.argv[2], 'node_modules', 'sharp'))
const buf = fs.readFileSync(process.argv[3])
console.log('sharp', sharp.versions.sharp, 'vips', sharp.versions.vips, 'heif', sharp.versions.heif)
sharp(buf)
  .toFormat('webp', { quality: 75 })
  .toBuffer()
  .then((b) => {
    console.log('DECODE_OK len=' + b.length)
  })
  .catch((e) => {
    console.log('DECODE_ERR ' + e.message)
  })
