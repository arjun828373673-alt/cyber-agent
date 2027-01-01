#!/usr/bin/env node

import {readdir, readFile, writeFile} from "node:fs/promises";
import path from "node:path";
import { saveState, upsertFinding } from "./state.mjs";

const OLLAMA_URL = process.env.OLLAMA_URL || "http://localhost:11434/api/generate";
const MODEL = process.env.OLLAMA_MODEL || "llama3";
const EXT = new Set([".js", ".mjs",".cjs", ".ts", ".jsx", ".tsx", ".py"]);
const SKIP = new Set(["node_modules", ".git", ".dist", ".build", ".next"]);

const MAX_FINDINGS = 40;
const CONTEXT_BEFORE = 15;
const CONTEXT_AFTER = 15;
const MAX_FILE_CHARS_FULL = 14_000;
const CHUNK_LINES = 140;
const CHUNK_OVERLAP = 25;

const RULES = [
    ["secret", /(?:api[_-]?key|secret|password|passwd|token)\s*['"][^'"]{6,}['"]/i, "Hardcoded secret"],
    ["eval", /\b(?:eval|new\s+Function)\s*\(/, "Dynamic code execution"],
    ["exec", /\b(?:exec|execSync|spawn|os\.system|subprocess\.(?:run|call|Popen))\s*\(/, "Command execution"],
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
            if (!SKIP.has(e.name)) out.push(...await collectFiles(p));
        }else if (EXT.has(path.extname(e.name).toLowerCase())) {
            out.push(p);
        }
    }
    return out;
}

function getContext(lines, index) {
    const start = Math.max(0, index - CONTEXT_BEFORE);
    const end = Math.min(lines.length, index + CONTEXT_AFTER + 1);
    return lines
    .slice(start, end)
    .map((l, idx) => `${start + idx + 1}: ${l}`)
    .join("\n");
}

async function scanFile(file, root) {
    const findings = [];
    let content;
    try{
        content = await readFile(file, "utf8");
    } catch {
        return findings;
    }

    const lines = content.split("\n");
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const windowText = `${line}\n${lines[i + 1] ?? ""}`;
        for (const [id, regex, desc] of RULES) {
            if (regex.test(line) || (id === "sql" && regex.test(windowText))) {
                findings.push({
                    snippet: getContext(lines, i),
                    file: path.relative(root, file),
                    line: i + 1,
                    rule: id, desc,
                    code: line.trim().slice(0, 200),
                });
                break;
            }
        }
    }
    return findings;
}

function parseNmap(text) {
    const hostMatch = text.match(/Nmap scan report for (.+)/);
    const ignoredMatch = text.match(/All (\d+) scanned ports .* ignored states/);
    const filteredMatch = text.match(/Not shown: (\d+) filtered tcp ports/i);
    const openPorts = [...text.matchAll(/^(\d+\/tcp)\s+open\s+(\S+)(.*)/gm)].map(
        ([, port, service, version]) => ({port, service, version: version.trim()})
    );

    return{
        target: hostMatch ? hostMatch[1].trim() : "unknown",
        status: text.includes("Host is up") ? "up" : "unknown",
        ignored_ports: ignoredMatch ? Number(ignoredMatch[1]) : 0,
        filtered_tcp_ports: filteredMatch ? Number(filteredMatch[1]) : 0,
        open_ports: openPorts,
    };
}

function buildFileChunks(content, filePath) {
    const lines = content.split(/\r?\n/);
    const numbered = lines.map((l, idx) => `${idx + 1}: ${l}`);

    if (content.length <= MAX_FILE_CHARS_FULL) {
        return [{
            chunkIndex: 0,
            startLine: 1,
            endLine: lines.length,
            text: numbered.join("\n"),
        }]
    }

    const chunks = [];
    let start = 0;
    let idx = 0;

    while (start < lines.length) {
        const end = Math.min(lines.length, start + CHUNK_LINES);
        chunks.push({
            chunkIndex: idx++,
            startLine: start + 1,
            endLine: end,
            text:lines.slice(start, end).map((l, i) => `${start + i + 1}: ${l}`).join("\n"),
        });
        if (end >= lines.length) break;
        start = Math.max(start + 1, end - CHUNK_OVERLAP);
    }
    return chunks;
}

function extractJsonArray(rawText) {
    const match = rawText.match(/\[[\s\S]*\]/);
    if (!match) return [];
    try {
        const parsed = JSON.parse(match[0]);
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function findingKey(f) {
    return `${f.file}:${f.line}:${f.rule}`;
}

async function analyzeChunkWholeFile(relFile, chunk) {
    const system = [
       "You are a defensive AppSec reviewer analyzing an ENTIRE source file/chunk, not just regex hits.",
       "Look for injection, auth/access flaws, SSRF, path traversal, deserialization, XSS, secrets, weak crypto, and other security issues.",
       "only report issues grounded in the provided numbered lines",
       "Reply ONLY with a JSON array: [{\"line\":12,\"rule\":\"ssrf\",\"severity\":\"high\",\"summary\":\"...\",\"trace\":\"...\",\"fix\":\"...\"}]", 
       "If nothing real is found, return []."
    ].join(" ");

    const prompt = [
        `File: ${relFile} (line ${chunk.startLine}-${chunk.endLine})`,
        "code:",
        chunk.text,
    ].join("\n");

    const raw = await askOllama(system, prompt);
    return extractJsonArray(raw)
    .filter((f) => f && typeof f === "object")
    .map((f) => ({
        file: relFile,
        line: Number(f.line) || chunk.startLine,
        rule:  String(f.rule || "whole-file-review").slice(0, 40),
        desc: String(f.summary || "Potential vulnerability").slice(0, 200),
        trace: String(f.trace || f.summary || ""),
        fix: String(f.fix || ""),
        code: String(f.summary || "").slice(0, 200),
    }));
}

async function askOllama(system, prompt) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120_000);
    try{
        const res = await fetch(OLLAMA_URL, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            signal: controller.signal,
            body: JSON.stringify({model: MODEL, stream: false, system, prompt }),
        });
        if (!res.ok) throw new Error(`Ollama error: ${res.status}`);
        const data = await res.json();
        return (data.response || "").trim();
    } finally {
        clearTimeout(timer);
    }
}


async function verifyFinding(finding) {
    const contextBlock = finding.snippet || finding.trace || finding.code || finding.desc || "";
    const finderSystem = "you are a defensive Appsec Finder. Trace whether untrusted user input reaches the flagged sink. Reply strictly in JSON: {\"is_vuln\": true/false, \"severity\": \"low|medium|high|critical\", \"trace\": \"short source-to-sink explanation\", \"fix\": \"concrete fix\"}.";
    const finderAnalysis = await askOllama(
        finderSystem,
        `File: ${finding.file} (flagged line ${finding.line}, rule: ${finding.rule} - ${finding.desc})\n\nCode Context:\n${contextBlock}`
    );
    const skepticSystem =
        "you are a skeptical AppSec Defender. Try to DISPROVE the finding. Check for sanitization, static value, auth check, or harmless test code. First line MUST be VERDICT: CONFIRMED or VERDICT: FALSE_POSITIVE, followed by a brief reason.";
    const skepticVerdict = await askOllama(
        skepticSystem,
        `Finding:\n${finderAnalysis}\n\nCode Context:\n${contextBlock}`
    );

    return {
        file: finding.file,
        line: finding.line,
        rule: finding.rule,
        desc: finding.desc,
        confirmed: /VERDICT:\s*CONFIRMED/i.test(skepticVerdict),
        finderAnalysis,
        skepticVerdict,
    };
}

async function runSast(targetDir, {wholeFile = false} = {}) {
    const files = await collectFiles(targetDir);
    const rawFindings = [];
    for (const file of files) {
        if (wholeFile) {
            let content;
            try{
                content = await readFile(file, "utf8");
            } catch {
                continue;
            }
            const relFile = path.relative(targetDir, file);
            for (const chunk of buildFileChunks(content, file)) {
                rawFindings.push(...(await analyzeChunkWholeFile(relFile, chunk)));
            }
        } else {
            rawFindings.push(...(await scanFile(file, targetDir)));
        }
    }

    const truncated = rawFindings.length > MAX_FINDINGS;
    const findings = rawFindings.slice(0, MAX_FINDINGS);
    const results = [];
    const statePath = path.join(targetDir, ".agent-state.json");
    const state = await loadState(statePath);

    for (let i = 0; i < findings.length; i++) {
       const f = findings[i];
       const key = findingKey(f);

       if(state?.findings?.[key]?.verified) {
        results.push(state.finding[key]?.verified) {
            results.push(state.findings[key].result);
            continue;
        }
        console.error(`[${i + 1}/${findings.length}] checking ${f.file}:${f.line}...`);
        const verified = await verifyFinding(f);
        results.push(verified);
        upsertFinding(state, key, {verified: true, result: verified});
       }
       await saveState(statePath, state);
    }
    return {
        mode: "sast",
        target: targetDir,
        filesScanned: files.length,
        totalFlagged: rawFindings.length,
        truncated,
        results,
    };
}

async function runNmap(scanPath) {
    const raw = await readFile(scanPath, "utf-8");
    const facts = parseNmap(raw);
    const analysis = await askOllama(
        "You are a defensive network triage assistant. Use ONLY the JSON facts given. Never invent open ports.",
        `Facts:\n${JSON.stringify(facts, null, 2)}\n\nReturn: 1) Summary 2) Likely reason 3) Next authorized lab check.`
    );
    return { mode: "nmap", target: scanPath, facts, analysis };
}

function toMarkdown(result) {
    if (result.mode === "nmap") {
        return `# Nmap Triage Report\n\n- Target: \`${result.target}\`\n- Host: \`${result.facts.target}\` (${result.facts.status})\n\n## Analysis\n\n${result.analysis}\n`;
    }

    const confirmed = result.results.filter((r) => r.confirmed);
    const dismissed = result.results.filter((r) => !r.confirmed);

    return [
        "# SAST Report",
        `- Target: \`${result.target}\``,
        `- Confirmed: ${confirmed.length} | Dismissed: ${dismissed.length}`,
        "",
        "## Confirmed",
        ...(confirmed.length
            ? confirmed.map((c) => `- \`${c.file}:${c.line}\` [${c.rule}] ${c.desc}`)
            : ["None."]),
        "",
        "## Dismissed",
        ...(dismissed.length
            ? dismissed.map((d) => `- \`${d.file}:${d.line}\` [${d.rule}] ${d.desc}`)
            : ["None."]),
    ].join("\n");
}

function getArg(flag) {
    const idx = process.argv.indexOf(flag);
    return idx !== -1 ? process.argv[idx + 1] : null;
}

const sastDir = getArg("--sast");
const nmapFile = getArg("--nmap");
const outFile = getArg("--out");
const sastFull = process.argv.includes("--sast-full");

if (!sastDir && !nmapFile) {
    console.log("Usage: node agent.mjs --sast ./repo [--out report.md] | --nmap ./scan.txt [--out report.json]");
    process.exit(1);
}

try {
    const result = sastDir
    ? await runSast(path.resolve(sastDir), {wholeFile: sastFull})
    : await runNmap(path.resolve(nmapFile));

    const md = toMarkdown(result);
    console.log(md);

    if (outFile) {
        const resolvedOut = path.resolve(outFile);
        const payload = resolvedOut.endsWith(".json") ? JSON.stringify(result, null, 2) : md;
        await writeFile(resolvedOut, payload, "utf-8");
        console.log(`Saved report to ${resolvedOut}`);
    }
} catch (err) {
    console.error("Error:", err.message);
    process.exit(1);
}