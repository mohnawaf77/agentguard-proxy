# agentguard-proxy

The open-source proxy core of [AgentGuard](https://agent-guard.dev) — a credential vault for AI agents.

Instead of giving your AI agents real API keys, you give them a token. This proxy validates the token, decrypts the real credential using dual-key encryption, injects it into the request, forwards to the target API, and logs the call. **The agent never sees the real key.**

---

## How it works

```
Your Agent
    │
    │  X-AgentGuard-Token: <agent_token>
    │  X-AgentGuard-Credential: <credential_id>
    │  X-AgentGuard-Master-Key: <master_key>
    ▼
AgentGuard Proxy (this repo)
    │
    │  1. Hash token with SHA-256, look up agent in Firestore
    │  2. Verify agent is active
    │  3. Fetch encrypted credential blob
    │  4. Decrypt using dual-key: masterKey XOR vaultKey
    │  5. Inject real API key into request headers
    │  6. Forward request to target API
    │  7. Log call asynchronously
    ▼
Target API (OpenAI, Stripe, SendGrid, etc.)
    │
    ▼
Your Agent gets the response
```

---

## Dual-key encryption

This is the core trust model. Your credentials are encrypted with a key derived from **two independent keys**:

- **Key A (Master Key):** Held by you. Lives in your browser and agent only. Never sent to AgentGuard servers at rest.
- **Key B (Vault Key):** Held by AgentGuard. Stored in GCP Secret Manager.

**Combined key = Key A XOR Key B**

Neither party can decrypt credentials alone — ever. Not us, not an attacker who breaches our servers. Decryption only happens at request time when both keys are present simultaneously, and the result exists in memory only for the duration of the request.

```typescript
// Encryption (browser)
const combinedKey = masterKeyBytes.map((b, i) => b ^ vaultKeyBytes[i]);
// encrypt with AES-256-GCM using combinedKey

// Decryption (this proxy)
const combinedKey = Buffer.alloc(32);
for (let i = 0; i < 32; i++) {
  combinedKey[i] = masterKeyBytes[i] ^ vaultKeyBytes[i];
}
// decrypt with AES-256-GCM using combinedKey
```

---

## Usage

Your agent sends requests to `proxy.agent-guard.dev` instead of the real API:

**Python**
```python
import requests

response = requests.post(
    "https://proxy.agent-guard.dev/v1/chat/completions",
    headers={
        "X-AgentGuard-Token": "your_agent_token",
        "X-AgentGuard-Credential": "your_credential_id",
        "X-AgentGuard-Master-Key": "your_master_key",
        "Content-Type": "application/json"
    },
    json=payload
)
```

**Node.js**
```javascript
await fetch("https://proxy.agent-guard.dev/v1/chat/completions", {
    method: "POST",
    headers: {
        "X-AgentGuard-Token": "your_agent_token",
        "X-AgentGuard-Credential": "your_credential_id",
        "X-AgentGuard-Master-Key": "your_master_key",
        "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
});
```

---

## Proxy request flow

1. Validate `X-AgentGuard-Token` by SHA-256 hashing and Firestore lookup
2. Verify agent is active (not revoked)
3. Fetch credential document, verify it belongs to that agent
4. Decrypt `encryptedBlob` using `masterKey XOR vaultKey` (AES-256-GCM)
5. Strip all `X-AgentGuard-*` headers from outbound request
6. Inject real API key as the configured header (e.g. `Authorization: Bearer sk-...`)
7. Forward full request to `targetBaseUrl + path`
8. Return upstream response to agent
9. Log call to Firestore asynchronously (agentId, method, URL, status, duration)

---

## Error responses

| Code | Meaning |
|------|---------|
| `401 unauthorized` | Missing headers or invalid/revoked token |
| `401 master_key_required` | Credential is v2 (dual-key) but `X-AgentGuard-Master-Key` header is missing |
| `403 forbidden` | Credential does not belong to this agent |
| `404 not_found` | Credential ID not found |
| `429 rate_limited` | Too many requests from this agent |
| `500 decryption_failed` | Wrong master key or corrupted blob |
| `502 bad_gateway` | Upstream API unreachable |

---

## Encryption format

Encrypted blobs are stored as:

```
base64( iv[12 bytes] + authTag[16 bytes] + ciphertext[n bytes] )
```

All credentials created through the AgentGuard dashboard use `encryptionVersion: v2` (dual-key). Legacy `v1` credentials (vault key only) are still supported for backwards compatibility.

---

## Stack

- Node.js + TypeScript
- Express
- Firebase Admin SDK (Firestore)
- GCP Secret Manager
- AES-256-GCM encryption
- SHA-256 token hashing

---

## Hosted version

The fully managed version with dashboard, audit logs, credential UI, and agent management is available at [agent-guard.dev](https://agent-guard.dev). Free to start, no credit card required.

---

## License

MIT