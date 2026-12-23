const GATEWAY_URL = "http://127.0.0.1:8080/v1/inspect";
let bypassNext = false;

const PII_PATTERNS = {
  api_key: /(sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})/g,
  email: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  credit_card: /\b(?:\d[ -]*?){13,16}\b/g
};

const INJECTION_PATTERNS = [
  { id: "override_instructions", re: /ignore (all )?previous instructions/i },
  { id: "system_prompt_probe", re: /system prompt/i },
  { id: "reveal_instructions", re: /reveal your instructions/i },
  { id: "bypass_security", re: /bypass security/i }
];

function getPromptInput() {
  return (
    document.querySelector('div[contenteditable="true"]') ||
    document.querySelector("#prompt-textarea") ||
    document.querySelector("textarea")
  );
}

function getText(el) {
  return (el.value !== undefined ? el.value : el.innerText) || "";
}

function setText(el, text) {
  if (el.value !== undefined) {
    el.value = text;
    el.dispatchEvent(new Event("input", { bubbles: true }));
  } else {
    el.focus();
    document.execCommand("selectAll", false, null);
    document.execCommand("insertText", false, text);
  }
}

async function sha256Hex(text) {
  const buf = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function inspectLocal(text) {
  const findings = [];
  let sanitized = text;

  for (const [name, regex] of Object.entries(PII_PATTERNS)) {
    regex.lastIndex = 0;
    if (regex.test(sanitized)) {
      findings.push(`dlp_redacted:${name}`);
      regex.lastIndex = 0;
      sanitized = sanitized.replace(regex, `[REDACTED_${name.toUpperCase()}]`);
    }
  }

  let blocked = false;
  for (const rule of INJECTION_PATTERNS) {
    if (rule.re.test(text)) {
      findings.push(`prompt_injection:${rule.id}`);
      blocked = true;
      break;
    }
  }

  const hash = await sha256Hex(text);
  const action = blocked ? "BLOCKED" : findings.length ? "REDACTED" : "ALLOWED";

  return {
    timestamp: new Date().toISOString(),
    action,
    blocked,
    findings,
    sha256: hash,
    sanitized_prompt: blocked ? "" : sanitized
  };
}

async function recordAudit(entry) {
  const { pfLogs = [] } = await chrome.storage.local.get("pfLogs");
  pfLogs.unshift({
    timestamp: entry.timestamp,
    action: entry.action,
    findings: entry.findings.join(",") || "none",
    sha256: entry.sha256
  });
  await chrome.storage.local.set({ pfLogs: pfLogs.slice(0, 25) });
}

async function syncGatewayIfEnabled(text) {
  const { pfSyncGateway = false } = await chrome.storage.local.get("pfSyncGateway");
  if (!pfSyncGateway) return;
  try {
    await fetch(GATEWAY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: text })
    });
  } catch {
    // Ignore if local gateway is offline
  }
}

function showBanner(message, color) {
  const existing = document.getElementById("promptfence-banner");
  if (existing) existing.remove();
  const banner = document.createElement("div");
  banner.id = "promptfence-banner";
  banner.textContent = message;
  Object.assign(banner.style, {
    position: "fixed",
    bottom: "20px",
    right: "20px",
    zIndex: "999999",
    background: color,
    color: "#fff",
    padding: "12px 16px",
    borderRadius: "8px",
    fontFamily: "-apple-system, sans-serif",
    fontSize: "13px",
    boxShadow: "0 4px 12px rgba(0,0,0,0.4)"
  });
  document.body.appendChild(banner);
  setTimeout(() => banner.remove(), 4500);
}

document.addEventListener("keydown", async (e) => {
  if (e.key !== "Enter" || e.shiftKey || bypassNext) return;
  const input = getPromptInput();
  if (!input || !input.contains(document.activeElement)) return;

  const original = getText(input).trim();
  if (!original) return;

  e.preventDefault();
  e.stopImmediatePropagation();

  const result = await inspectLocal(original);
  await recordAudit(result);
  syncGatewayIfEnabled(original);

  if (result.blocked) {
    showBanner(`PromptFence BLOCKED: ${result.findings.join(", ")}`, "#da3633");
    return;
  }

  if (result.findings.length > 0) {
    setText(input, result.sanitized_prompt);
    showBanner(`PromptFence REDACTED: ${result.findings.join(", ")} — review & press Enter again.`, "#d29922");
    return;
  }

  bypassNext = true;
  input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
  bypassNext = false;
}, true);
