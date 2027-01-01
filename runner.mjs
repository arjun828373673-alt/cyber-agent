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

function getArg(flag) {}
