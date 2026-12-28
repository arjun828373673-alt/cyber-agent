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
    ["eval",]
]