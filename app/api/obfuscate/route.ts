import { NextRequest, NextResponse } from "next/server";
import zlib from "node:zlib";
import path from "node:path";
import { obfuscatePythonCode } from "@/lib/obfuscate";
import { makeV5Schema } from "@/lib/v5/schema";
import { INTERPRETER_SRC_B64 } from "@/lib/v5/interpreter_src";
import {
    assertSourceSyntaxCoverage,
    createCompileAndPackCode,
    discoverPythons,
    runPython,
    selectTargetPythons,
} from "@/scripts/multi_marshal.mjs";
import { createRateLimiter, clientIp } from "@/lib/rateLimit";

// ---------------------------------------------------------------------------
// Route config
// ---------------------------------------------------------------------------

export const runtime = "nodejs";
export const maxDuration = 180;

/** Refuse pathologically large inputs upfront (both to avoid DoS and because
 *  the obfuscator's own complexity becomes quadratic above this). */
const MAX_SOURCE_BYTES = 1_000_000;

/** JSON escaping can double the size of ordinary source (newlines, quotes). */
const MAX_BODY_BYTES = 2 * MAX_SOURCE_BYTES + 1024;

/** Each run keeps about one core busy, and the host has four to share. */
const MAX_CONCURRENT_RUNS = 2;

/** Per-subprocess wall-clock caps. `next start` does not enforce maxDuration,
 *  so these are what stops a hung Python. */
const BUILD_IR_TIMEOUT_MS = 45_000;
const LZMA_TIMEOUT_MS = 20_000;

const BUILD_IR_PATH = path.join(process.cwd(), "lib/v5/build_ir.py");

const LZMA_COMPRESS_SNIPPET = [
    "import sys, lzma",
    "sys.stdout.buffer.write(",
    "    lzma.compress(sys.stdin.buffer.read(),",
    "                  preset=9 | lzma.PRESET_EXTREME))",
].join("\n");

/** Per-IP rate limit. One obfuscation is 1–30 s of CPU work, so this is
 *  primarily DoS defense, not abuse-pricing. Override via env without redeploy. */
const RATE_LIMIT_CAPACITY = Number(process.env.PYGUARD_RL_CAPACITY ?? 10);
const RATE_LIMIT_WINDOW_MS = Number(process.env.PYGUARD_RL_WINDOW_MS ?? 60_000);

const rateLimit = createRateLimiter({
    capacity: RATE_LIMIT_CAPACITY,
    windowMs: RATE_LIMIT_WINDOW_MS,
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type PyInfo = { bin: string; major: number; minor: number };
type ErrorKind = "syntax" | "python" | "internal" | "rate_limit";

function jsonError(
    status: number,
    message: string,
    kind: ErrorKind = "internal",
    extraHeaders?: Record<string, string>,
) {
    return NextResponse.json(
        { error: message, kind },
        { status, headers: extraHeaders },
    );
}

/** Minimal env for Python subprocesses: PATH to locate shared libs and
 *  the explicit PYGUARD_* knobs the build script reads. Anything else in
 *  the Node process env (secrets, deploy tokens, oauth client IDs) is not
 *  the subprocess's business. */
function subprocessEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
    // NODE_ENV is included so the declared NodeJS.ProcessEnv type is satisfied;
    // the Python subprocess does not read it.
    const base: Record<string, string> = {
        PATH: process.env.PATH ?? "",
        NODE_ENV: process.env.NODE_ENV ?? "production",
    };
    if (process.env.LANG) base.LANG = process.env.LANG;
    if (process.env.LC_ALL) base.LC_ALL = process.env.LC_ALL;
    return { ...base, ...extra } as NodeJS.ProcessEnv;
}

function makeLzmaCompressor(pyBin: string): (b: Uint8Array) => Promise<Uint8Array> {
    return async (bytes) => {
        const r = await runPython(pyBin, ["-c", LZMA_COMPRESS_SNIPPET], {
            input: Buffer.from(bytes),
            encoding: "buffer",
            env: subprocessEnv({}),
            timeout: LZMA_TIMEOUT_MS,
        });
        if (r.timedOut) {
            throw new Error("lzma compress timed out");
        }
        if (r.error) {
            throw new Error(`lzma compress failed: ${r.stderr?.toString()}`);
        }
        return Uint8Array.from(r.stdout);
    };
}

/** Normalize Python's `SyntaxError: (...)` traceback to something the UI can
 *  render without the `<stdin>` / `<unknown>` noise. */
function formatPyError(stderr: string): { message: string; kind: ErrorKind } {
    const lines = stderr
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
    const last = lines[lines.length - 1] || "build_ir failed";
    const isSyntax = /^(SyntaxError|IndentationError|TabError)\b/.test(last);
    return {
        message: last.replace(/\(<(?:unknown|stdin)>,\s*/, "("),
        kind: isSyntax ? "syntax" : "python",
    };
}

/** Reads the request body, or returns null once it passes MAX_BODY_BYTES. */
async function readBody(req: NextRequest): Promise<string | null> {
    if (!req.body) return "";
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of req.body as unknown as AsyncIterable<Uint8Array>) {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) return null;
        chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf-8");
}

function parseSource(body: unknown): string | NextResponse {
    if (typeof body !== "object" || body === null) {
        return jsonError(400, "invalid JSON body");
    }
    const source = (body as { source?: unknown }).source;
    if (typeof source !== "string" || !source.trim()) {
        return jsonError(400, "source required");
    }
    if (Buffer.byteLength(source, "utf-8") > MAX_SOURCE_BYTES) {
        return jsonError(413, `source exceeds ${MAX_SOURCE_BYTES} bytes`);
    }
    return source;
}

// ---------------------------------------------------------------------------
// Toolchain discovery (cached for the lifetime of the Node process)
// ---------------------------------------------------------------------------
//
// The cache is intentionally racy: two concurrent cold-start requests may
// both run discoverPythons(), but they will converge on the same result and
// the overwrite is a harmless last-write-wins. Adding a mutex buys nothing.

let cachedPythons: PyInfo[] | null = null;

const INTERPRETER_SOURCE = zlib
    .inflateRawSync(Buffer.from(INTERPRETER_SRC_B64, "base64"))
    .toString("utf8");
let packedInterpreter: Uint8Array | null = null;

function getPythons(): PyInfo[] {
    if (cachedPythons) return cachedPythons;
    const found = discoverPythons() as PyInfo[];
    if (found.length === 0) {
        throw new Error("no CPython toolchains discovered on server");
    }
    cachedPythons = selectTargetPythons(found) as PyInfo[];
    return cachedPythons;
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/** Clients with a run in progress. */
const running = new Set<string>();

function internalError(message: string, detail: unknown) {
    console.error(`[pyguard] ${message}:`, detail);
    return jsonError(500, message);
}

export async function POST(req: NextRequest) {
    // 0. Rate-limit before doing anything expensive.
    const ip = clientIp(req.headers);
    const rl = rateLimit(ip);
    const rlHeaders: Record<string, string> = {
        "X-RateLimit-Limit": String(RATE_LIMIT_CAPACITY),
        "X-RateLimit-Remaining": String(rl.remaining),
        "X-RateLimit-Reset": String(Math.ceil(rl.resetAt / 1000)),
    };
    if (!rl.allowed) {
        const retryAfter = Math.max(1, Math.ceil((rl.resetAt - Date.now()) / 1000));
        return jsonError(429, "rate limit exceeded", "rate_limit", {
            ...rlHeaders,
            "Retry-After": String(retryAfter),
        });
    }

    // 1. Validate input
    let body: unknown;
    try {
        const text = await readBody(req);
        if (text === null) {
            return jsonError(413, `source exceeds ${MAX_SOURCE_BYTES} bytes`);
        }
        body = JSON.parse(text);
    } catch {
        return jsonError(400, "invalid JSON body");
    }
    const maybeSource = parseSource(body);
    if (maybeSource instanceof NextResponse) return maybeSource;

    // 2. One run per client, and a small cap overall
    if (running.has(ip) || running.size >= MAX_CONCURRENT_RUNS) {
        return jsonError(
            503,
            running.has(ip)
                ? "your previous run is still going"
                : "the server is busy, try again in a moment",
            "rate_limit",
            { ...rlHeaders, "Retry-After": "5" },
        );
    }
    running.add(ip);
    try {
        return await obfuscate(maybeSource, rlHeaders);
    } finally {
        running.delete(ip);
    }
}

async function obfuscate(source: string, headers: Record<string, string>) {
    // 3. Discover toolchains
    let pythons: PyInfo[];
    try {
        pythons = getPythons();
    } catch (e) {
        return internalError("server build toolchain missing", e);
    }
    try {
        await assertSourceSyntaxCoverage(pythons, source, "<user>");
    } catch (e) {
        return jsonError(
            400,
            e instanceof Error ? e.message : String(e),
            "syntax",
        );
    }

    // 4. Lift user source → IR with the newest discovered Python. The emitted
    //    IR is marshal-independent JSON, but parsing with the newest toolchain
    //    accepts newer source syntax when the server has that Python installed.
    const buildPython = pythons[pythons.length - 1].bin;
    const schema = makeV5Schema();
    const ir = await runPython(buildPython, [BUILD_IR_PATH], {
        input: source,
        env: subprocessEnv({ PYGUARD_V5_SCHEMA: JSON.stringify(schema) }),
        timeout: BUILD_IR_TIMEOUT_MS,
    });
    if (ir.timedOut) {
        return jsonError(504, "build_ir timed out", "internal");
    }
    if (ir.error) {
        const { message, kind } = formatPyError(ir.stderr || "");
        return jsonError(400, message, kind);
    }
    if (!ir.stdout || !ir.stdout.trim()) {
        return jsonError(500, "build_ir produced empty output");
    }

    let artifacts: { compressed: string; manifest: string };
    try {
        artifacts = JSON.parse(ir.stdout.trim());
    } catch (e) {
        return internalError("build_ir output invalid", e);
    }

    // 5. Produce the stub
    const compress = makeLzmaCompressor(buildPython);
    const compileAndPackCode = createCompileAndPackCode(pythons);
    let stub: string;
    try {
        packedInterpreter ??= await compress(
            await compileAndPackCode(INTERPRETER_SOURCE, "<pg_i>"),
        );
        stub = await obfuscatePythonCode(source, {
            v5IR: {
                compressed: Uint8Array.from(
                    Buffer.from(artifacts.compressed, "base64"),
                ),
                manifest: Uint8Array.from(
                    Buffer.from(artifacts.manifest, "base64"),
                ),
                schema,
            },
            interpreterSource: INTERPRETER_SOURCE,
            packedInterpreter,
            compileAndPackCode,
            compress,
        });
    } catch (e) {
        return internalError("obfuscation failed", e);
    }

    return new NextResponse(stub, {
        status: 200,
        headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-PyGuard-Targets": pythons
                .map((p) => `${p.major}.${p.minor}`)
                .join(","),
            ...headers,
        },
    });
}
