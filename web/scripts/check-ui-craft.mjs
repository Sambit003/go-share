import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.resolve(__dirname, "../src");

const RULES = [
  {
    name: "no-transition-all",
    regex: /\btransition-all\b/g,
    message: "Specify exact CSS properties instead of transition-all (GPU compositor best practice).",
  },
  {
    name: "no-scale-zero",
    regex: /\bscale-0\b/g,
    message: "Never animate elements from scale-0; start from scale-[0.85..0.96] with opacity-0.",
  },
  {
    name: "no-100vh-app-shell",
    regex: /\bmin-h-screen\b/g,
    message: "Use min-h-[100dvh] (app shell) or min-h-[100svh] (hero/auth) instead of min-h-screen (mobile URL bar bug).",
  },
  {
    name: "no-layout-width-transition",
    regex: /\btransition-\[width\]/g,
    message: "Animate transform: scaleX(...) instead of width to stay on the GPU compositor.",
  },
  {
    name: "no-invalid-tailwind-spacing",
    regex: /\b(min-h-13|pl-4\.5)\b/g,
    message: "Invalid Tailwind v3 spacing token; use arbitrary value or standard scale.",
  },
];

const violations = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (/\.(tsx?|css)$/.test(entry.name)) {
      const lines = fs.readFileSync(full, "utf8").split(/\r?\n/);
      lines.forEach((line, i) => {
        for (const rule of RULES) {
          if (rule.regex.test(line)) {
            violations.push(`${path.relative(srcDir, full)}:${i + 1} [${rule.name}] ${rule.message}`);
          }
          rule.regex.lastIndex = 0;
        }
      });
    }
  }
}

walk(srcDir);

if (violations.length > 0) {
  console.error("UI craft check failed:\n" + violations.map((v) => "  - " + v).join("\n"));
  process.exit(1);
}

console.log("UI craft check passed (0 motion/viewport anti-patterns).");
