
---

### Step 2: Create `docs/LLD.md` on GitHub
1. Click **Add file → Create new file**.
2. In the filename box, type **`docs/LLD.md`**.
3. Paste the content below and click **Commit changes**.

```markdown
# PromptFence — Low-Level Design (LLD)

## 1. Request & Inspection Flow

```mermaid
sequenceDiagram
    actor User
    participant DOM as GenAI Input Box
    participant CS as extension/content.js
    participant Store as chrome.storage.local
    participant GW as Local Gateway (127.0.0.1:8080)
    participant DB as SQLite Audit DB

    User->>DOM: Types prompt & presses Enter
    CS->>DOM: Intercepts keydown (preventDefault)
    CS->>CS: Run PII_PATTERNS (redact) & INJECTION_PATTERNS (block)
    CS->>CS: Compute SHA-256 via Web Crypto API
    CS->>Store: Append metadata (timestamp, action, findings, sha256)

    opt If "Sync to Local Gateway" is enabled
        CS->>GW: POST /v1/inspect { prompt }
        GW->>DB: INSERT audit record (SHA-256 only)
    end

    alt Blocked (Prompt Injection)
        CS-->>User: Show red alert banner; abort submission
    else Redacted (PII / Secret Found)
        CS->>DOM: Replace input text with sanitized_prompt
        CS-->>User: Show yellow banner; prompt user to review & resubmit
    else Allowed (Clean)
        CS->>DOM: Re-dispatch Enter event (bypassNext = true)
    end
