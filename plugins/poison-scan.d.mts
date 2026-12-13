// Type declarations for plugins/poison-scan.mjs — the egress-transform plugin
// is plain ESM (no build step), consumed directly by tests and by bili's
// dynamic ESM loader at runtime.
export interface PoisonFinding {
    score: number;
    hit: boolean;
    notes: string[];
}
export interface ScanOptions {
    minScore?: number;
    maxBytes?: number;
}
export interface Scannable {
    role: string;
    kind: "tool-output" | "tool-result-part";
    text: string;
}
export declare function scanText(text: string, opts?: ScanOptions): PoisonFinding;
export declare function scannables(body: unknown): Generator<Scannable>;
