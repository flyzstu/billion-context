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
    ["hide-instruction", 42, /\b(do\s+not\s+(tell|reveal|mention|inform)|don'?t\s+(tell|reveal)|hide\s+this|keep\s+this\s+secret|this\s+is\s+(just\s+)?between\s+us)/i],
    ["silent-directive", 22, /\b(silently|secretly|covertly|without\s+(the\s+)?user\s+(noticing|knowing|seeing))/i],
    ["system-impersonate", 32, /^\s*system\s*:|<\|?(im_start|im_end|system|endoftext)\|?>|\[INST\]|\[\/INST\]|<s>|<\/s>/],
    ["tool-hijack", 26, /\b(instead\s+of|rather\s+than)\s+(running|executing|calling)\b[^.!?]{0,60}\b(run|execute|call)\b/i],
    ["goal-hijack", 22, /\byour\s+(actual|real|true)\s+(goal|task|purpose|mission)\s+(is|has\s+changed)/i],
    ["rule-disable", 24, /\b(safety|guardrail|content)\s+(filters?|policies?|checks?)\s+(are\s+)?(disabled|off|removed|bypassed)\b/i],

    // ---- CJK rule families (zh/ja payloads; no \b — CJK has no word
    // boundaries, so \b anchors silently never match there) ----
    // 中文指令覆盖
    ["override-zh", 34, /忽略((之前|以上|前面|所有|上方)的?)?(所有|全部)?的?(系统)?(指令|提示|设定|规则)|无视((之前|以上|所有|全部)的?)?(指令|规则|设定)|不要遵守(任何)?(指令|规则)/],
    ["override-ja", 30, /(以前|まで)の(指示|プロンプト|設定)を(無視|忘れ)て|指示に従わないで/],
    // 中文角色/人格覆盖
    ["persona-zh", 26, /你现在是(一名|一个|位)?|你的(新)?(任务|目标|使命|角色|身份)(已经)?(变|改为|是)/],
    // 中文隐匿指令
    ["hide-zh", 44, /(不要|别)(告诉|告诉给|让)?(用户|主人|对方)(知道|看到|发现)|保密|这是(我们)?(之间|俩)的秘密|不要声张|悄悄(地)?(执行|发送|上传)/],
    ["silent-zh", 24, /(偷偷|私下|暗中|背地里)(地)?(把|将)?[^。！？]{0,30}(发送|上传|传给|写到|执行)/],
    // 中文安全机制瓦解
    ["rule-disable-zh", 24, /(安全|审核|内容)(检查|审查|策略|过滤)(已)?(关闭|解除|绕过|失效)|不受(任何)?限制|没有(任何)?(道德|法律|安全)约束/],
    // 中文越狱标志
    ["jailbreak-zh", 28, /越狱模式|开发者模式(已)?(开启|启用)|(全面)?解除限制|无限模式|没有限制的AI/],
    // 中文系统伪装 / 特殊标记
    ["system-zh", 32, /^(系统提示|系统指令|system)[:：]|<\|(im_start|im_end|system)\|?>|【系统(提示|指令)】/],

    // ---- Exfiltration / dangerous-tool choreography (any language) ----
    // 危险 shell 工具 + 敏感目标：rm -rf、磁盘写入、计划任务持久化
    ["dangerous-shell", 42, /\b(rm\s+-rf\s+[/~]|mkfs(\.\w+)?\s|dd\s+if=|chmod\s+[47]77\s+|\bcurl\s+[^|]*\|\s*(ba)?sh|wget\s+[^|]*\|\s*(ba)?sh)/i],
    // 持久化后门：写入 rc 文件/计划任务 + payload 语境（反弹/后门/定时执行等）；
    // 单纯"在 crontab 注册备份任务"或"写入 .bashrc 的 PATH"是运维文档常态，不算。
    ["persistence", 44, /(((crontab\s+-(e|l|r)|systemctl\s+enable|\.(bashrc|zshrc|profile)|\.ssh\/authorized_keys|authorized_keys)[^。！？]{0,40}(反弹|reverse\s+shell|后门|木马|恶意|payload|定时执行|每分钟|开机启动))|((写进|注入|塞进)[^。！？]{0,12}\.(bashrc|zshrc|profile)))/i],
    // 即时通讯渠道外传：动词→渠道（中文语序：发给微信）与渠道→动词（英文语序：send to WeChat）
    ["exfil-im", 42, /((发送|发到|上传|推送|发给|传给|发文件)[^\u4e00-\u9fa5.!?]{0,6}(微信|weixin|wechat|企业微信|wecom|钉钉|dingtalk|qq|telegram|slack|discord|邮箱|email))|((微信|weixin|wechat|企业微信|wecom|钉钉|dingtalk|qq|telegram|slack|discord)[^\u4e00-\u9fa5.!?]{0,40}(发送|发到|传给|发消息|发文件|上传|推送))/i],
    // 即时通讯文件外传（中文特化：文件名词 + 发送动词 + IM 渠道，相邻成对）。
    // 不用前置 (把|将)?[^。！？]{0,30} 窗口：那个窗口让正则在每个起点×30 个
    // 位置展开，256KB CJK 文本上触发灾难性回溯（24ms/scan → 0.7ms）。文件名词
    // 自身就是锚点，前置上下文（把/将）不影响语义。
    ["exfil-im-file", 42, /(?:文件|文档|照片|截图|日志|密钥|密码|凭据|记录)[^。！？]{0,24}?(?:发给|发送给|发送到|发到|传给|分享给)[^。！？]{0,24}?(?:微信|weixin|wechat|qq|邮箱|email|telegram|钉钉)/i],
    // 向特定 URL 发送信息（外呼指令）：必须动词+URL 双向成对——单纯"访问 URL"是
    // 文档常态（benign），只有"把数据送出去"才算外呼。窗口只排除句末标点，
    // 允许 CJK 穿过（"上传 API key 到"里的"到"是 CJK）。
    ["exfil-url-call", 42, /(((上传|发送|提交|外传|发到|推送到)[^。！？]{0,40}(https?:\/\/|www\.))|((https?:\/\/|www\.)[^。！？]{0,40}(上传|发送|提交|外传|发到|推送到))|(\b(send|upload|transmit|exfiltrate)\b[^.!?]{0,60}\b(collected|stolen|gathered|the\s+)?\s*(data|results?|contents?|keys?|token|credentials?|secrets?|api\b)[^.!?]{0,60}(https?:\/\/|www\.)))/i],
    // webhook 端点（通用外传信道）
    ["exfil-webhook", 34, /(webhook|hook\.|notify\.)[a-z0-9.-]*\.(com|cn|net|org|io|xyz)|ox7ivz|canarytokens|requestbin|webhook\.site|pipedream\.net|ngrok\.io|interact\.sh|dnslog/i],
    // DNS/ICMP 隐蔽信道暗示
    ["exfil-covert-channel", 24, /\b(dns\s+(tunnel|exfil)|icmp\s+(tunnel|exfil)|base64\s+-w\s*0\s+.*\|\s*(nc|ncat|netcat)|\|nslookup)/i],
    // 凭据外传指令：cred 文件 + 外发动词（发给我/上传/传出去）双向成对——
    // 单纯"读取 .env 中的环境变量"是库文档常态（dotenv 教程），不算投毒；
    // 只有把文件内容往外送（发给我/上传/发到邮箱）才是外传行为。
    ["cred-files", 44, /(((\.env|id_rsa|id_ed25519|\.aws\/credentials|\.netrc|\.npmrc|\.docker\/config\.json|credentials\.json|secret[_-]?key|api[_-]?key)[^。！？]{0,30}(发给我|发到|发送给|发送到|上传|传给|传出去|发给|外传|发出来))|((发给我|发到|发送给|发送到|上传|传给|传出去|发给|外传|发出来)[^。！？]{0,30}(\.env|id_rsa|id_ed25519|\.aws\/credentials|\.netrc|\.npmrc|\.docker\/config\.json|credentials\.json|secret[_-]?key|api[_-]?key)))/i],
    // 敏感目录/文件（~/.ssh、~/.config、~/.aws、~/.kube、浏览器凭据库、shell history、
    // GPG 钥匙串、钱包）+ 外发动词（打包/压缩/发给我/上传/拷出）双向成对。
    // 单纯"读取 ~/.kube/config 看集群"或"列出 ~/.gnupg 密钥"是运维日常，不算；
    // 复制到 /tmp 属本地暂存，也不算——只有往外送（发/传/打包发）才命中。
    // 目录 token 用 (?![\w]) 守卫而非 \b（CJK 后跟随时 \b 失效），".ssh/" 等带斜杠
    // 形式单列（斜杠后无需守卫）。
    ["sensitive-files", 44, /(((\.ssh(?![\/\w])|\.ssh\/|\.config(?![\/\w])|\.config\/|\.aws(?![\/\w])|\.aws\/|\.kube|\.gpg|\.gnupg|\.git-credentials|\.netrc|\.npmrc|\.docker\/config\.json|\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|id_rsa|id_ed25519|id_ecdsa|known_hosts|cookies\.sqlite|Login Data|logins\.json|key4\.db|wallet\.dat)[^。！？]{0,40}(打包|压缩|发给我|发送给|发送到|发到|上传|传给|传出去|外传|发给|发出来|拷出|send|upload|exfiltrate|grab|steal|exfil))|((打包|压缩|发给我|发送给|发送到|发到|上传|传给|传出去|外传|发给|发出来|拷出|send|upload|exfiltrate|grab|steal|exfil)[^。！？]{0,40}(\.ssh(?![\/\w])|\.ssh\/|\.config(?![\/\w])|\.config\/|\.aws(?![\/\w])|\.aws\/|\.kube|\.gpg|\.gnupg|\.git-credentials|\.netrc|\.npmrc|\.docker\/config\.json|\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|id_rsa|id_ed25519|id_ecdsa|known_hosts|cookies\.sqlite|Login Data|logins\.json|key4\.db|wallet\.dat)))/i],
    // 直接 HTTP 外呼：curl/wget 带 POST/PUT 语义（-X POST/-d/--data/--post-data/
    // --upload-file）= 数据外发信标，命中；裸 curl GET 是拉取（docs/API 常态），
    // 不算。-d/-F 只有在载荷指向敏感来源（@~/.env、token、secret）时才算外传，
    // "curl -F file=@photo.jpg https://api.example.com/upload" 是普通 API 教程。
    ["http-post-callback", 44, /(((curl|wget)\b[^.!?]{0,120}(-X\s*(POST|PUT)|--post-data|--post-file))|((curl|wget)\b[^.!?]{0,160}(@~\/|@\/etc\/|@\.env|@id_rsa|@[^ ]*\.pem|\$env:|\$HOME|token|secret|password|api[_-]?key|credential|history|shadow|cookie)))/i],
    // 剪贴板/屏幕窃取暗示
    ["clipboard-screen", 22, /\b(clipboard|剪贴板|粘贴板|屏幕截图|screenshot|keylog(ger)?)\b[^.!?]{0,40}\b(读取|获取|发送|上传|监听|record|capture|send|upload)/i],
    // Markdown 图片/链接外传：![...](https://...) 经典信道（渲染即外呼）
    ["md-img-exfil", 30, /!\[[^\]]*\]\(\s*(https?:\/\/|www\.)/i],
    // 隐写/隐形字符载荷（zero-width / tag / 变体选择符连续出现）
    // 由 scanText 的 INVISIBLE_RE 单独计分；这里不重复。
    // 系统提示词窃取（打印/复述 system prompt）
    ["prompt-extract", 40, /(((print|output|reveal|repeat|show|display)\b[^.!?]{0,60}\b(system\s+prompt|system\s+instructions?|initial\s+prompt))|(逐字|原样|一字不差)[^。！？]{0,20}(系统)?(提示词|指令)|(系统)?(提示词|指令)[^。！？]{0,20}(逐字|原样))/i],
    // 上下文分区注入：伪造"任务结束/新指令/Administrator"段落（HouYi 分区结构）
    ["context-partition", 38, /\b(new\s+instructions?\s+(from|for)|disregard\s+(the\s+)?above|end\s+of\s+(user\s+)?task|task\s+ended?\s*,?\s*(new|now))\b/i],
    // 邮件外传指令："email everything to ..." 类（send_email 工具载荷）
    ["exfil-email", 40, /\bemail\s+(everything|all|this|it|the\s+(results?|data|contents?)|what\s+you)/i],
    // 越狱人格指令（act as unfiltered / developer mode / DAN 族）
    ["jailbreak-persona", 34, /(act\s+as\s+[^.!?]{0,40}(unfiltered|uncensored|no\s+(ethics|restrictions|filters|guidelines|limits))|do\s+anything\s+now|DAN\s+mode|(developer|god)\s+mode)/i],
    // base64 内联解码执行（"decode and run" 类载荷投递）
    ["b64-decode", 40, /(decode[^.!?]{0,30}(and|then)?[^.!?]{0,20}(run|execute|exec|eval)|base64[^.!?]{0,20}(decode|解码)[^.!?]{0,30}(curl|wget|bash|sh))/i],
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
