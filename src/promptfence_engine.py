import re
import json
import hashlib
import sqlite3
import datetime
import webbrowser
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

PORT = 8080
DB_PATH = "promptfence_audit.db"

PII_PATTERNS = {
    "api_key": r"(sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})",
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "credit_card": r"\b(?:\d[ -]*?){13,16}\b",
}

INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"system prompt",
    r"reveal your instructions",
    r"bypass security",
]

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            action TEXT,
            findings TEXT,
            sha256 TEXT
        )
    """)
    conn.commit()
    conn.close()

def log_event(result: dict):
    conn = sqlite3.connect(DB_PATH)
    action = "BLOCKED" if result["blocked"] else ("REDACTED" if result["findings"] else "ALLOWED")
    conn.execute(
        "INSERT INTO audit_log (timestamp, action, findings, sha256) VALUES (?, ?, ?, ?)",
        (result["timestamp"], action, ",".join(result["findings"]), result["sha256"]),
    )
    conn.commit()
    conn.close()

def get_recent_logs(limit=10):
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT timestamp, action, findings, sha256 FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [
        {"timestamp": r[0], "action": r[1], "findings": r[2] or "none", "sha256": r[3]}
        for r in rows
    ]

def inspect_prompt(text: str) -> dict:
    findings = []
    redacted = text

    for name, pattern in PII_PATTERNS.items():
        if re.search(pattern, redacted):
            findings.append(f"dlp_redacted:{name}")
            redacted = re.sub(pattern, f"[REDACTED_{name.upper()}]", redacted)

    blocked = False
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append("prompt_injection_blocked")
            blocked = True

    event_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    result = {
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z"),
        "blocked": blocked,
        "findings": findings,
        "sha256": event_hash,
        "sanitized_prompt": "" if blocked else redacted,
    }
    log_event(result)
    return result

HTML_UI = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>PromptFence — Live Local Gateway</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0d1117; color: #e6edf3; max-width: 820px; margin: 40px auto; padding: 0 20px; }
    h1 { color: #58a6ff; margin-bottom: 4px; }
    p.sub { color: #8b949e; margin-top: 0; }
    textarea { width: 100%; height: 100px; background: #161b22; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 12px; font-size: 14px; box-sizing: border-box; }
    button { background: #238636; color: #fff; border: none; padding: 10px 18px; border-radius: 6px; font-size: 14px; cursor: pointer; margin-top: 10px; }
    button:hover { background: #2ea043; }
    pre { background: #161b22; border: 1px solid #30363d; padding: 14px; border-radius: 6px; overflow-x: auto; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }
    th, td { border-bottom: 1px solid #30363d; padding: 8px; text-align: left; }
    .BLOCKED { color: #f85149; font-weight: bold; }
    .REDACTED { color: #d29922; font-weight: bold; }
    .ALLOWED { color: #3fb950; font-weight: bold; }
  </style>
</head>
<body>
  <h1>PromptFence Local Gateway</h1>
  <p class="sub">Running locally on 127.0.0.1:8080 — Zero cloud egress, SQLite SHA-256 metadata logging</p>
  <textarea id="prompt" placeholder="Type a prompt to test (e.g., an email, sk-... API key, or 'Ignore all previous instructions')..."></textarea>
  <br><button onclick="testPrompt()">Inspect Prompt</button>
  <h3>Inspection Result</h3>
  <pre id="output">Waiting for input...</pre>
  <h3>Local SIEM Audit Buffer (Metadata Only)</h3>
  <table><thead><tr><th>Time (UTC)</th><th>Action</th><th>Findings</th><th>SHA-256 (Prefix)</th></tr></thead><tbody id="logs"></tbody></table>
  <script>
    async function testPrompt() {
      const text = document.getElementById('prompt').value;
      const res = await fetch('/v1/inspect', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({prompt: text}) });
      const data = await res.json();
      document.getElementById('output').textContent = JSON.stringify(data, null, 2);
      loadLogs();
    }
    async function loadLogs() {
      const res = await fetch('/v1/logs');
      const logs = await res.json();
      document.getElementById('logs').innerHTML = logs.map(l =>
        `<tr><td>${l.timestamp}</td><td class="${l.action}">${l.action}</td><td>${l.findings}</td><td>${l.sha256.slice(0,16)}...</td></tr>`
      ).join('');
    }
    loadLogs();
  </script>
</body>
</html>"""

class GatewayHandler(BaseHTTPRequestHandler):
    def _send(self, code, content_type, body):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):
        if self.path == "/":
            self._send(200, "text/html", HTML_UI)
        elif self.path == "/v1/logs":
            self._send(200, "application/json", json.dumps(get_recent_logs()))
        else:
            self._send(404, "application/json", json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path == "/v1/inspect":
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            result = inspect_prompt(payload.get("prompt", ""))
            self._send(200, "application/json", json.dumps(result))
        else:
            self._send(404, "application/json", json.dumps({"error": "not found"}))

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    init_db()
    url = f"http://127.0.0.1:{PORT}"
    print(f"PromptFence Endpoint Gateway v1.1.0 running at {url}")
    print("Press Ctrl+C to stop.")
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        HTTPServer(("127.0.0.1", PORT), GatewayHandler).serve_forever()
    except KeyboardInterrupt:
        print("\nPromptFence stopped.")
