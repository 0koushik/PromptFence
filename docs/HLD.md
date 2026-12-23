# PromptFence — High-Level Design (HLD)

## 1. Executive Summary
**PromptFence** is a local-first, zero-cloud-egress Data Loss Prevention (DLP) and prompt-injection guardrail for Generative AI web applications (`chatgpt.com`, `gemini.google.com`, `claude.ai`). It prevents sensitive data (API keys, PII, payment data) and adversarial prompt-injection payloads from leaving the endpoint without routing corporate traffic through third-party cloud proxies.

## 2. Design Principles
* **Zero-Cloud Egress:** All inspection, redaction, blocking, and cryptographic hashing run 100% locally on the user's device.
* **Privacy-Preserving Auditing:** Only SHA-256 prompt hashes, timestamps, actions, and rule IDs are logged—raw prompt text is never persisted.
* **Modular Deployment:** Works standalone in the browser with optional local endpoint gateway syncing and enterprise MDM policy templates.
* **Fail-Safe Operations:** Local gateway sync is strictly opt-in and non-blocking if the local daemon is offline.

## 3. System Context & Architecture

```mermaid
flowchart LR
    User([Endpoint User]) --> Browser[Chrome / Chromium Browser]

    subgraph Endpoint ["User Endpoint (Zero-Cloud Egress)"]
        direction TB
        Ext["PromptFence Chrome Extension<br/>(Manifest V3 Content Script + Popup)"]
        LocalStore[("chrome.storage.local<br/>(Recent Audit Metadata)")]
        Gateway["PromptFence Local Gateway<br/>(127.0.0.1:8080 - Python/Binary)"]
        SQLite[("Local SQLite SIEM Buffer<br/>(SHA-256 Metadata Only)")]

        Browser --> Ext
        Ext --> LocalStore
        Ext -. "Optional Sync (POST /v1/inspect)" .-> Gateway
        Gateway --> SQLite
    end

    MDM["Enterprise MDM<br/>(Intune / Jamf Pro Templates)"] -. "Policy & Fleet Rollout" .-> Endpoint
    Ext -- "Sanitized / Allowed Prompts Only" --> GenAI["External GenAI Platforms<br/>(ChatGPT, Gemini, Claude)"]
