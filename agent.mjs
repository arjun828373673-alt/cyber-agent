import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCAN_FILE = path.join(__dirname, "scan.txt");
const MODEL = "llama3"
const OLLAMA_URL = "http://localhost:11434/api/generate";

