import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, "../out");
const destDir = path.resolve(__dirname, "../../internal/webui/dist");

if (!fs.existsSync(outDir)) {
  console.error(`Next.js export directory not found at ${outDir}. Run "npm run build" first.`);
  process.exit(1);
}

fs.rmSync(destDir, { recursive: true, force: true });
fs.mkdirSync(destDir, { recursive: true });
fs.cpSync(outDir, destDir, { recursive: true });

// Remove Next.js internal build-manifest text clutter not needed at runtime if any
console.log(`Embedded Next.js static export -> ${destDir}`);
