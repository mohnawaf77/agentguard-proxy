# AgentGuard Proxy

![TypeScript](https://img.shields.io/badge/TypeScript-007ACC?style=flat&logo=typescript&logoColor=white)
![Node](https://img.shields.io/badge/node-18+-brightgreen?style=flat)
![Encryption](https://img.shields.io/badge/encryption-AES--256--GCM-blue?style=flat)
![License](https://img.shields.io/badge/license-MIT-green?style=flat)
![Status](https://img.shields.io/badge/status-beta-orange?style=flat)

> The open-source proxy core of [AgentGuard](https://agent-guard.dev) — a credential vault for AI agents.

Instead of giving your AI agents real API keys, you give them a token. This proxy validates the token, decrypts the real credential using dual-key encryption, injects it into the request, forwards to the target API, and logs the call. **The agent never sees the real key.**

---

## The problem this solves

```
❌ Before AgentGuard
─────────────────────────────────────────────────────────────
Your Agent  ──────────────────────────────────►  OpenAI API
            Authorization: Bearer sk-prod-...
                         ↑
              Real key exposed in agent context.
              One prompt injection and it's gone.


✅ After AgentGuard
─────────────────────────────────────────────────────────────
Your Agent  ──────►  AgentGuard Proxy  ──────►  OpenAI API
            token +                  real key
            credential_id +          injected
            master_key               here
                         ↑
              Agent never sees the real key. Ever.
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Your AI Agent                        │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           │  POST proxy.agent-guard.dev/{path}
                           │  X-AgentGuard-Token:       <token>
                           │  X-AgentGuard-Credential:  <cred_id>
                           │  X-AgentGuard-Master-Key:  <master_key>
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    AgentGuard Proxy                         │
│                                                             │
│  1. SHA-256 hash token → lookup agent in Firestore         │
│  2. Verify agent is active (not revoked)                    │
│  3. Fetch encrypted credential blob                         │
│  4. Decrypt: combinedKey = masterKey XOR vaultKey           │
│  5. Strip X-AgentGuard-* headers                            │
│  6. Inject: Authorization: Bearer <real_key>                │
│  7. Forward request to target API                           │
│  8. Log call async (agentId, method, status, duration)      │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           │  Real API key injected
                           │  Original request forwarded
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│              Target API (OpenAI, Stripe, etc.)              │
└─────────────────────────────────────────────────────────────┘
```

---

## Dual-key encryption

The core trust model. Credentials are encrypted with a key derived from **two independent keys**:

```
┌─────────────────────┐     ┌─────────────────────┐
│   Key A (Master)    │     │   Key B (Vault)      │
│                     │     │                      │
│  Held by YOU        │     │  Held by AgentGuard  │
│  Lives in browser   │     │  GCP Secret Manager  │
│  + agent only       │     │                      │
└──────────┬──────────┘     └──────────┬───────────┘
           │                           │
           └─────────────┬─────────────┘
                         │
                    Key A XOR Key B
                         │
                         ▼
              ┌─────────────────────┐
              │   Combined Key      │
              │   AES-256-GCM       │
              │   Encrypt/Decrypt   │
              └─────────────────────┘
```

**Neither party can decrypt credentials alone — ever.** Not AgentGuard, not an attacker who breaches our servers. Decryption only happens at request time when both keys are present simultaneously. The plaintext exists in memory only for the duration of the request.

```typescript
// Encryption (browser, Web Crypto API)
const combinedKeyBytes = new Uint8Array(32);
for (let i = 0; i < 32; i++) {
  combinedKeyBytes[i] = masterKeyBytes[i] ^ vaultKeyBytes[i];
}
// → encrypt with AES-256-GCM

// Decryption (this proxy, Node.js crypto)
const combinedKey = Buffer.alloc(32);
for (let i = 0; i < 32; i++) {
  combinedKey[i] = masterKeyBytes[i] ^ vaultKeyBytes[i];
}
// → decrypt with AES-256-GCM
```

---

## Usage

Replace your direct API calls with proxy calls:

**Python**
```python
# Before — dangerous
requests.post("https://api.openai.com/v1/chat/completions",
    headers={"Authorization": "Bearer sk-prod-..."},
    json=payload
)

# After — safe
requests.post("https://proxy.agent-guard.dev/v1/chat/completions",
    headers={
        "X-AgentGuard-Token":      "your_agent_token",
        "X-AgentGuard-Credential": "your_credential_id",
        "X-AgentGuard-Master-Key": "your_master_key",
    },
    json=payload
)
```

**Node.js**
```javascript
// Before — dangerous
await fetch("https://api.openai.com/v1/chat/completions", {
    headers: { "Authorization": "Bearer sk-prod-..." },
    body: JSON.stringify(payload)
});

// After — safe
await fetch("https://proxy.agent-guard.dev/v1/chat/completions", {
    headers: {
        "X-AgentGuard-Token":      "your_agent_token",
        "X-AgentGuard-Credential": "your_credential_id",
        "X-AgentGuard-Master-Key": "your_master_key",
    },
    body: JSON.stringify(payload)
});
```

---

## Error reference

| Status | Code | Meaning |
|--------|------|---------|
| `401` | `unauthorized` | Missing headers or invalid/revoked token |
| `401` | `master_key_required` | v2 credential requires `X-AgentGuard-Master-Key` header |
| `403` | `forbidden` | Credential does not belong to this agent |
| `404` | `not_found` | Credential ID not found |
| `429` | `rate_limited` | Too many requests from this agent |
| `500` | `decryption_failed` | Wrong master key or corrupted blob |
| `502` | `bad_gateway` | Upstream API unreachable |

---

## Encrypted blob format

```
base64( iv[12 bytes] + authTag[16 bytes] + ciphertext[n bytes] )
```

Credentials created via the AgentGuard dashboard are tagged `encryptionVersion: v2` (dual-key). Legacy `v1` credentials (vault key only) remain supported for backwards compatibility.

---

## Stack

- **Runtime:** Node.js 18+ / TypeScript
- **Framework:** Express
- **Database:** Firestore (Firebase Admin SDK)
- **Secrets:** GCP Secret Manager
- **Encryption:** AES-256-GCM, SHA-256

---

## Hosted version

The fully managed version with dashboard, audit logs, credential UI, and agent management is at [agent-guard.dev](https://agent-guard.dev). Free to start, no credit card required.

---

## Security considerations

AgentGuard's proxy is designed with security as the core primitive. That said, here are the known tradeoffs and considerations any serious user should understand:

**TLS is a hard dependency**
The master key travels as a request header (`X-AgentGuard-Master-Key`) on every proxied call. This means TLS is non-negotiable — never call the proxy over plain HTTP. The hosted version at `proxy.agent-guard.dev` enforces HTTPS exclusively. Additionally, never log raw request headers in your agent or any middleware sitting between your agent and the proxy — the master key would be visible in those logs.

**XOR key derivation requires both keys to be random**
The combined encryption key is derived as `masterKey XOR vaultKey`. XOR-based key combination is a standard split-key cryptography technique, but its security fully depends on both keys being independently and cryptographically random. In the hosted version, the vault key is generated by GCP Secret Manager (cryptographically secure) and the master key is generated via `window.crypto.getRandomValues` (also cryptographically secure). If you generate your own master key, ensure it is 32 bytes of cryptographically random data — a weak or predictable master key undermines the entire model.

**Rate limiting is handled by the hosted layer**
The open-source proxy includes a `rateLimiter` middleware reference, but the full implementation lives in the hosted infrastructure. If you self-host this proxy, you will need to implement your own rate limiting to prevent abuse.

**GCP-specific dependencies**
The hosted version uses GCP Secret Manager for vault key storage and Firestore as the database. Self-hosting on AWS or Azure would require adapting these two integrations — the encryption and proxy logic itself is cloud-agnostic.

**The decrypted key exists in memory only**
The real API key is decrypted at request time, used to build the outbound request, and never written to disk, logs, or any persistent store. The log entry written to Firestore contains only metadata — agentId, method, target URL, status code, and duration. The plaintext credential is never logged.

## License

MIT