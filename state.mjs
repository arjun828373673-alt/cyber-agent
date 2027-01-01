#!/usr/bin/env node

import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { loadState, saveState, upsertFinding} from "./state.mjs";

export function hashKey(parts) {
    return createHash("sha256")
        .update(parts.join("|"))
        .digest("hex")
        .slice(0, 16);
}

export async function loadState(statePath = "./state.json") {
    try {
        const raw = await readFile(statePath, "utf8");
        const parsed = JSON.parse(raw);
        return{
            version: 1,
            updatedAt: parsed.updatedAt || null,
            runs: Array.isArray(parsed.runs) ? parsed.runs : [],
            seenFindings: parsed.seenFindings && typeof parsed.seenFindings === "object" ? parsed.seenFindings : {},
            targets: parsed.targets && typeof parsed.targets === "object" ? parsed.targets : {},
        };
    } catch {
        return {
            version: 1,
            updatedAt: null,
            runs: [],
            seenFindings: {},
            targets: {},
        };
    }
}

export async function saveState(state, statePath = "./state.json") {
    const next = {
        ...state,
        updatedAt: new Date().toISOString(),
    };
    await mkdir(path.dirname(path.resolve(statePath)), {recursive: true});
    await writeFile(statePath, JSON.stringify(next, null, 2), "utf8");
    return next;
}

export async function recordToolRun(state, logPath) {
    const raw = await readFile(logPath, "utf8");
    const log = JSON.parse(raw);
    const key = hashKey([log.tool, ...(log.args || []), log.startedAt || ""]);
    
    if (!state.runs.some((r) => r.id === key)) {
        state.runs.push({
            id: key,
            logPath,
            tool: log.tool,
            args: log.args || [],
            exitCode: log.exitCode,
            timedOut: Boolean(log.timedOut),
            startedAt: log.startedAt,
        });
    }

    const targetKey = (log.args || []).find((a) => !a.startsWith("-")) || "unknown";
    state.targets[targetKey] = {
        lastSeen: log.startedAt || new Date().toISOString(),
        lastTool: log.tool,
        lastExitCode: log.exitCode,
    };
    return {state, runId: key};
}

export function upsertFinding(state, finding, verdict = {}) {
    const key = hashKey([
        finding.file || "",
        String(finding.line || ""),
        finding.rule || "",
        (finding.code || "").trim(),
    ]);

    const prev = state.seenFindings[key];
    state.seenFindings[key] = {
        key, 
        file: finding.file,
        line: finding.line,
        rule: finding.rule,
        confirmed: Boolean(verdict.confirmed),
        checks: (prev?.checks || 0) + 1,
        lastCheckedAt: new Date().toISOString(),
    };

    return { key, isDuplicate: Boolean(prev) };
}
