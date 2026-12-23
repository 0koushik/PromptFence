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

    User->>DOM: Types prompt and presses Enter
    DOM->>CS: Intercept keydown event (preventDefault)
    activate CS
    CS->>CS: Run PII_PATTERNS (redacts API keys, emails, cards)
    CS->>CS: Run INJECTION_PATTERNS (blocks adversarial payload)
    CS->>CS: Compute SHA-256 via Web Crypto API
    CS->>Store: Save metadata (timestamp, action, findings, sha256)

    opt Sync to Local Gateway Enabled
        CS->>GW: POST /v1/inspect { prompt }
        GW->>DB: INSERT audit record (SHA-256 only)
        GW-->>CS: 200 OK Response
    end

    alt Prompt Blocked
        CS-->>User: Show red alert banner and abort submission
    else Prompt Redacted
        CS->>DOM: Replace input text with sanitized_prompt
        CS-->>User: Show yellow banner (review and press Enter)
    else Prompt Allowed
        CS->>DOM: Re-dispatch Enter event with bypassNext = true
    end
    deactivate CS
