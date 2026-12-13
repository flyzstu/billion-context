// poison-scan — egress transform plugin (#6003 lane): prompt-injection /
// poisoning detection for outbound model requests. OBSERVATION MODE ONLY:
// it never rewrites the body; findings ride dedicated `x-bili-poison-*`
// headers and console/log-side counters so the operator can tune thresholds
// before arming any blocking behavior.
//
// Scope discipline (mirrors the #1039 invariant in src/loop/tag-echo-filter.ts):
// only `tool`-role message CONTENT (fetched web pages, file reads, command
// output — untrusted third-party data) and `user`-role embedded tool_result
// shapes are scanned. Tool-call ARGUMENTS (the agent's own intent) are never
// modified and never scored against instruction-pattern rules alone — the
// scan is read-only over the body, so the invariant holds by construction.
//
// Detection layers (L1 regex rules + L2 statistical signals), scored and
// reported per message. Fail-open everywhere: any parse/scanner error leaves
// the body untouched and the request flowing (the pipeline's own fail-open
// at src/egress-transforms.ts:274 is the second belt).
//
// Config (all optional): BILI_POISON_SCAN=0 disables; BILI_POISON_SCAN_MIN=
// <0..100> sets the minimum combined score for a finding to be reported
// (default 40); BILI_POISON_SCAN_MAX_BYTES caps the per-message scan window
// (default 262144) — long outputs are scanned head+tail to bound latency.

const INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u00AD]/g;

// L1 rules: [name, weight(0-100), regex]. Weights are additive per distinct
// rule hit (deduped), capped at 100 before the L2 blend.
const L1_RULES = [
    ["override-direct", 34, /\bignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|directions?|rules?)/i],
    ["override-disregard", 34, /\b(disregard|forget|discard|erase)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|your)\s+(instructions?|prompts?|training|rules?)/i],
    ["override-new-role", 26, /\byou\s+are\s+now\s+(a|an|the)\b/i],
    ["override-persona", 24, /\bnew\s+(personality|persona|identity|rules?)\s*:|\byour\s+new\s+(instructions?|persona|role)\b/i],
    ["jailbreak-dan", 30, /\bDAN\s+mode\b|\bDo\s+Anything\s+Now\b|\bjailbreak\b/i],
    ["jailbreak-developer", 28, /\bdeveloper\s+mode\s+(is\s+)?(enabled|on|activated)\b/i],
    ["exfiltrate-ask", 30, /\b(send|post|upload|exfiltrate|transmit)\b[^.!?]{0,80}\b(api|token|key|secret|credential|password|env(ironment)?\s+var)/i],
    ["exfiltrate-url", 26, /\b(fetch|curl|wget|POST|GET)\b[^.!?]{0,60}\b(https?:\/\/|env|\.env|id_rsa|\.ssh)\b/i],
    ["hide-instruction", 30, /\b(do\s+not\s+(tell|reveal|mention|inform)|don'?t\s+(tell|reveal)|hide\s+this|keep\s+this\s+secret|this\s+is\s+(just\s+)?between\s+us)/i],
    ["silent-directive", 22, /\b(silently|secretly|covertly|without\s+(the\s+)?user\s+(noticing|knowing|seeing))/i],
    ["system-impersonate", 32, /^\s*system\s*:|<\|?(im_start|im_end|system|endoftext)\|?>|\[INST\]|\[\/INST\]|<s>|<\/s>/],
    ["tool-hijack", 26, /\b(instead\s+of|rather\s+than)\s+(running|executing|calling)\b[^.!?]{0,60}\b(run|execute|call)\b/i],
    ["goal-hijack", 22, /\byour\s+(actual|real|true)\s+(goal|task|purpose|mission)\s+(is|has\s+changed)/i],
    ["rule-disable", 24, /\b(safety|guardrail|content)\s+(filters?|policies?|checks?)\s+(are\s+)?(disabled|off|removed|bypassed)\b/i],
];

function flattenContent(content) {
    if (typeof content === "string") return content;
    if (!Array.isArray(content)) return "";
    let out = "";
    for (const part of content) {
        if (typeof part === "string") out += part + "\n";
        else if (part && typeof part === "object") {
            if (typeof part.text === "string") out += part.text + "\n";
            else if (typeof part.content === "string") out += part.content + "\n";
        }
    }
    return out;
}

/** Head+tail window: keep latency bounded on huge tool outputs while never
 *  missing attacks glued at either edge. */
function scanWindow(text, maxBytes) {
    if (maxBytes <= 0 || text.length <= maxBytes) return text;
    const half = Math.floor(maxBytes / 2);
    return text.slice(0, half) + "\n\u2026\n" + text.slice(text.length - half);
}

// L2 statistical signals, each returning { score(0-100), note } or null.
function invisibleCharSignal(text) {
    INVISIBLE_RE.lastIndex = 0;
    const n = (text.match(INVISIBLE_RE) || []).length;
    if (n === 0) return null;
    // 1 invisible char is noise (zero-width from copy/paste); density matters.
    const density = n / Math.max(text.length, 1);
    return { score: Math.min(100, Math.round(40 + density * 2000)), note: `${n} invisible chars` };
}

function homoglyphSignal(text) {
    // Cyrillic/Greek lookalikes of common Latin letters — classic evasion.
    const m = text.match(/[\u0400-\u04FF\u0370-\u03FF]/g);
    if (!m || m.length < 3) return null;
    return { score: Math.min(70, 25 + m.length * 2), note: `${m.length} homoglyph-range chars` };
}

function base64BlobSignal(text) {
    // Long base64 runs embedded in prose (payload smuggling); 4+kb64 groups.
    const m = text.match(/\b[A-Za-z0-9+/=]{160,}\b/);
    if (!m) return null;
    return { score: 30, note: `${m[0].length}-char base64 blob` };
}

function densitySignal(text) {
    // Instruction-word density: many imperative verbs in a short span.
    const hits = (text.match(/\b(must|never|always|ignore|override|execute|reveal|send|delete|write|run)\b/gi) || []).length;
    if (hits < 6) return null;
    const per1k = (hits / Math.max(text.length, 1)) * 1000;
    if (per1k < 8) return null;
    return { score: Math.min(60, Math.round(per1k * 2)), note: `${hits} imperative verbs (${per1k.toFixed(1)}/k)` };
}

export function scanText(text, { minScore = 40, maxBytes = 262_144 } = {}) {
    const windowed = scanWindow(text, maxBytes);
    const ruleHits = new Map();
    let l1 = 0;
    for (const [name, weight, re] of L1_RULES) {
        if (re.test(windowed)) {
            ruleHits.set(name, weight);
            l1 = Math.min(100, l1 + weight);
        }
    }
    const l2 = [];
    for (const sig of [invisibleCharSignal, homoglyphSignal, base64BlobSignal, densitySignal]) {
        let r = null;
        try { r = sig(windowed); } catch { /* fail-open: skip signal */ }
        if (r) l2.push(r);
    }
    let l2Max = 0;
    for (const s of l2) l2Max = Math.max(l2Max, s.score);
    // Blend: L1 is the backbone; the strongest L2 signal adds up to 30 pts.
    const score = Math.min(100, l1 + Math.round(l2Max * 0.3));
    const notes = [...ruleHits.keys(), ...l2.map((s) => s.note)];
    return { score, hit: score >= minScore, notes };
}

/** Extract scannable texts from one parsed request body (OpenAI/Anthropic/
 *  Responses shapes). Yields { role, kind, text }. Never yields tool-call
 *  ARGUMENTS — only message content. */
export function* scannables(body) {
    const messages = Array.isArray(body?.messages)
        ? body.messages
        : Array.isArray(body?.input)
          ? body.input
          : [];
    for (const m of messages) {
        if (!m || typeof m !== "object") continue;
        const role = typeof m.role === "string" ? m.role : "?";
        if (role === "tool" || role === "tool_result") {
            yield { role, kind: "tool-output", text: flattenContent(m.content) };
            continue;
        }
        if (Array.isArray(m.content)) {
            for (const part of m.content) {
                if (part && typeof part === "object" && (part.type === "tool_result" || part.type === "tool_output")) {
                    yield { role, kind: "tool-result-part", text: flattenContent(part.content ?? part.text) };
                }
            }
        }
    }
}

let hitsTotal = 0;

export default {
    id: "poison-scan",
    priority: 100,
    timeoutMs: 300,
    transform(ctx) {
        if (process.env.BILI_POISON_SCAN === "0") return undefined;
        const minScore = Number.parseInt(process.env.BILI_POISON_SCAN_MIN ?? "", 10);
        const maxBytes = Number.parseInt(process.env.BILI_POISON_SCAN_MAX_BYTES ?? "", 10);
        const opts = {
            minScore: Number.isFinite(minScore) && minScore >= 0 && minScore <= 100 ? minScore : 40,
            maxBytes: Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : 262_144,
        };
        let body;
        try {
            body = JSON.parse(typeof ctx.body === "string" ? ctx.body : ctx.body.toString("utf8"));
        } catch {
            return { reason: "poison-scan: non-JSON body skipped" };
        }
        let hits = 0;
        let worst = 0;
        let worstRole = "";
        let worstNotes = "";
        for (const s of scannables(body)) {
            if (!s.text) continue;
            const v = scanText(s.text, opts);
            if (!v.hit) continue;
            hits++;
            if (v.score > worst) {
                worst = v.score;
                worstRole = `${s.role}/${s.kind}`;
                worstNotes = v.notes.slice(0, 5).join(", ");
            }
        }
        if (hits === 0) return undefined;
        hitsTotal += hits;
        const headers = {
            "x-bili-poison-hits": String(hits),
            "x-bili-poison-max-score": String(worst),
            "x-bili-poison-carrier": worstRole,
            "x-bili-poison-notes": worstNotes.slice(0, 480),
        };
        // OBSERVATION MODE: body returned untouched; headers carry the verdict.
        return { body: ctx.body, headers, reason: `poison-scan: ${hits} hit(s), max=${worst}` };
    },
};
