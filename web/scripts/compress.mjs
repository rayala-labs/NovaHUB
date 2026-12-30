// After `vite build`: write .br and .gz copies of the hashed assets so the server can send them without compressing per request.
import { readdirSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, gzipSync, constants } from "node:zlib";

const dir = fileURLToPath(new URL("../dist/assets/", import.meta.url));
let raw = 0, br = 0, gz = 0;
for (const name of readdirSync(dir)) {
  if (!/\.(js|css|svg|json|map)$/.test(name)) continue;
  const path = join(dir, name);
  const buf = readFileSync(path);
  if (buf.length < 512) continue;
  const b = brotliCompressSync(buf, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: buf.length } });
  const g = gzipSync(buf, { level: 9 });
  writeFileSync(path + ".br", b);
  writeFileSync(path + ".gz", g);
  raw += statSync(path).size; br += b.length; gz += g.length;
}
console.log(`compress: assets ${(raw / 1024).toFixed(1)} kB -> brotli ${(br / 1024).toFixed(1)} kB, gzip ${(gz / 1024).toFixed(1)} kB`);
