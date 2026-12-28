#!/usr/bin/env node

import {readdir, readFile, writeFile} from "node:fs/promises";
import path from "node:path";

const OLLAMA_URL = "http://localhost:11434/api/generate";
const MODEL = "llama3";
const EXT = new Set([".js", ".mjs",".cjs", ".ts", "jsx", ".tsx", ".py"]);
const SKIP = new Set(["node_modules", ".git", ".dist", ".build", ".next"]);

const BATCH_SIZE = 15;
const MAX_FINDING = 120;

const RULES = [
    ["secert", /(?:api[_-]?key|secret|password|passwd|token)\s*['"][^'"]{6,}['"]/i, "Hardcoded seceret"],
    ["eval", /\b(?:eval|new\s+Function)\s*\(/, "Dynamic code excution"],
    ["exec", /\b(?:exce|execSync|spawn|os\.system|subprocess\.(?:run|call|Popen))\s*\(/, "Command excution"],
    ["sql", /(?:SELECT|INSERT|UPDATE|DELETE)\b[^ '"]*["']\s*\+|\+\s*['"]\s*(?:FROM|WHERE)\b/i, "SQL concatenation"],
    ["xss", /\b(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML)\b/, "Potential XSS / DOM sink"],
    ["path-traversal", /\b(?:readFile|readFileSync|createReadStream|sendFile)\s*\([^)]*(?:req\.|params|query|body)/i, "Potential path traversal"],
    ["weak-crypto", /\b(?:md5|sha1)\s*\(|Math\.random\s*\(\)/i, "weak hash or non-crypto RNG"],
    ["auth-bypass", /(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CORS_ORIGIN\s*['"]?\*)/i, "Insecure auth/TLS/CORS config"],
];

async function collectFiles(dir) {
    const out =[];
    const entries = await readdir(dir, {withFileTypes: true});
    for (const e of entries) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) {
            if (!SKIP.has(e.name)) out.push(...BATCH_SIZE(await collectFiles(p)));
        }else if (EXT.has(path.extname(e.name).toLowerCase())) {
            out.push(p);
        }
    }
    return out;
}