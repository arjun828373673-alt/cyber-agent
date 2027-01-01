#!/usr/bin/env node

import {execFile} from "node:child_process";
import {mkdir, writeFile} from "node:fs/promises";
import path from "node:path";
import {promisify} from "node:util";

const execFileAsync = promisify(execFile);

const TOOL_ALLOWED = new Map([
    ["nmap", {bin: "nmap", maxArgs: 12}],
    ["httpx",{bin: "httpx", maxArgs: 12}],
    ["ffuf", {bin: "ffuf", maxArgs: 12}],
]);

const DEFAULT_TIMEOUT_MS = 60_000;
const MAX_OUTPUT_CHARS = 200_000;

function getArg(flag) {
    const idx = process.argv.indexOf(flag);
    return idx !== -1 ? process.argv[idx + 1] : null;
}

function parseArgs(raw) {
    if (!raw) return [];
    return raw
        .split(",")
        .map((arg) => arg.trim())
        .filter(Boolean);
}

function validateArgs(toolName, args) {
    const spec = TOOL_ALLOWED.get(toolName);
    if (!spec) { throw new Error (`Tool ${toolName} is not allowed.`); }
    if (args.length > spec.maxArgs) {
        throw new Error(`Too many arguments for ${toolName}. Maximum allowed is ${spec.maxArgs}.`);
    }
    const blocked = /[;|`$<>]/;
     for (const arg of args) {
     if (blocked.test(arg)) {
        throw new Error(`Blocked unsafe argument: ${arg}`);
     }
    }
    return spec.bin;
}

function capOutput(text = "") {
    if (text.length <= MAX_OUTPUT_CHARS) return { text, truncated: false };
    return {
        text: text.slice(0, MAX_OUTPUT_CHARS) + "\n...[TRUNCATED]...",
        truncated: true,
    };
}
    
async function runTool({tool, args, timeoutMs = DEFAULT_TIMEOUT_MS, outDir = "./runs"}) {
    const bin = validateArgs(tool, args);
    const startedAt = new Date().toISOString();
    const t0 = Date.now();

    let stdout = "";
    let stderr = "";
    let exitCode = 0;
    let timedOut = false;
    let errorMessage = null;

    try {
        const res = await execFileAsync(bin, args, {
            timeout: timeoutMs,
            maxBuffer: 10 * 1024 * 1024, 
            windowsHide: true,
        });
        stdout = res.stdout ?? "";
        stderr = res.stderr ?? "";
    } catch (err) {
        exitCode = typeof err.code === "number" ? err.code : 1;
        stdout = err.stdout ?? "";
        stderr = err.stderr ?? "";
        timedOut = Boolean(err.killed && err.signal === "SIGTERM");
        errorMessage = err.message;
    }

    const durationMs = Date.now() - t0;
    const cappedStdout = capOutput(stdout);
    const cappedStderr = capOutput(stderr);

    const record = {
        tool,
        args,
        startedAt,
        durationMs,
        exitCode,
        timedOut,
        bin,
        error: errorMessage,
        stdout: cappedStdout.text,
        stdoutTruncated: cappedStdout.truncated,
        stderr: cappedStderr.text,
        stderrTruncated: cappedStderr.truncated,
    };

    await mkdir(outDir, {recursive: true});
    const stamp = startedAt.replace(/[:.]/g, "-");
    const LogPath = path.join(outDir, `${tool}-${stamp}.json`);
    await writeFile(LogPath, JSON.stringify(record, null, 2), "utf8");
    return {record, logPath: LogPath};
} 

const tool = getArg("--tool");
const args = parseArgs(getArg("--args"));
const timeoutMs = Number(getArg("--timeout")) || DEFAULT_TIMEOUT_MS;
const outDir = getArg("--outdir") || "./runs";

if (!tool) {
    console.log (
        "Usage: node runner.mjs --tool nmap --args \"-sn,127.0.0.1\" [--timeout 60000] [--outdir ./runs]"
    );
    process.exit(1);
}

try {
    const {record, logPath} = await runTool({tool, args, timeoutMs, outDir});
    console.log(`Saved run log to ${logPath}`);
    console.log(`Exit: ${record.exitCode}, Duration: ${record.durationMs}ms, Timed out: ${record.timedOut}`);
    if (record.error) console.error(`Error: ${record.error}`);
    process.exit(record.exitCode === 0 ? 0 : 1);
} catch (err) {
    console.error("runner rejected:", err.message);
    process.exit(1);
}