[# PromptFence

**Endpoint-Based Deep Security Gateway for AI**  
Zero-trust, on-device AI governance for macOS, Windows, iOS, and Android—without routing employee prompts through a centralized cloud proxy.

## Why PromptFence?
Traditional cloud-proxy AI security introduces latency, high egress bills, and a single bottleneck for sensitive data—while mobile AI traffic often bypasses inspection. **PromptFence** moves inspection directly to the endpoint:

- **Desktop (macOS & Windows):** Local background daemons intercept browser AI, IDE copilots, and desktop AI apps via OS Network Extensions / localhost proxies.
- **Mobile (iOS & Android):** Enforced natively through MDM-pushed Per-App VPN profiles (Jamf Pro `.mobileconfig` and Microsoft Intune Work Profile `VpnService`).
- **On-Device Inspection:** Local DLP (PII & secret redaction) and prompt-injection filtering execute in milliseconds before traffic leaves the device.
- **Privacy-First Telemetry:** Audit events are buffered in an encrypted SQLite ring buffer, SHA-256 hashed, and forwarded as lightweight compliance metadata over mTLS 1.3 to your SIEM (Splunk, Sentinel, Chronicle)—never raw sensitive payloads.

## Repository Roadmap
- `macos/` — C++/Swift daemon & Network Extension architecture
- `windows/` — Rust service (ETW + WFP) architecture
- `mdm/` — Jamf Pro (macOS/iOS) & Microsoft Intune (Windows/Android) policy templates
- `validation/` — Garak adversarial testing playbook & sample logs
- `.github/workflows/` — Automated CI build pipelines for `.pkg` and `.msi` packages

## Architecture
![PromptFence Architecture](architecture.png)
- **High-Level & Low-Level Schematics:** Covers Desktop Daemons, Mobile MDM Enforcement, Local Inspection Pipeline, and mTLS SIEM Forwarding.
](https://github.com/0koushik/PromptFence/blob/main/README.md])
