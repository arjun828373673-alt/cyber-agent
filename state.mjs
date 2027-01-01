#!/usr/bin/env node

import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

export function hashKey(parts) {
    return createHash("sha256")
        .update(parts.join("|"))
        .digest("hex")
        .slice(0, 16);
}

