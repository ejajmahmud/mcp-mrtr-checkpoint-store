# MCP MRTR Checkpoint Store ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP MRTR Checkpoint Store Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-mrtr-checkpoint-store/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-mrtr-checkpoint-store?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-mrtr-checkpoint-store/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP MRTR Checkpoint Store** is a production-ready developer tool and connector: Manages Multi Round-Trip Request pause and resume state cursors using HMAC-SHA256 signatures, TTL expiration, step transitions, and replay protection.

---

## 🚀 Problem Statement

Stateless MCP servers cannot hold in-memory session state across Multi Round-Trip Requests such as elicitation or OAuth confirmations; unsigned or unversioned client cursors expose workflows to tampering, stale replay attacks, and out-of-order step transitions.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Pause["Server Pause MRTR"] --> Issue["Issue Signed Cursor"]
    Issue --> Client["Stateless Client Round-Trip"]
    Client --> Verify["HMAC-SHA256 + TTL Verify"]
    Verify --> Replay["Nonce & Idempotency Check"]
    Replay --> FSM["Step Transition Gate"]
    FSM --> Next["Next Signed Cursor / Complete"]
```

---

## 📊 Performance Benchmarks

| Metric | Raw Base64 Cursor | Unsigned Redis Key | MCP MRTR Checkpoint Store | Improvement |
|---|---|---|---|---|
| Tamper Resistance | 0% forged freely | Key guessable | HMAC-SHA256 constant-time | **Cryptographic integrity** |
| Replay Protection | None | Manual lock | Nonce + idempotency cache | **Safe retry semantics** |
| Server Memory State | Sticky session | External DB required | Stateless signed token | **Zero-affinity scaling** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_mrtr_checkpoint_store
```

### Python API

```python
from mcp_mrtr_checkpoint_store import (
    MrtrCheckpointPolicy,
    MrtrCheckpointStore,
)

policy = MrtrCheckpointPolicy(
    default_ttl_seconds=600,
    allowed_transitions={"gather_params": ("await_confirm",), "await_confirm": ("execute",)},
)
store = MrtrCheckpointStore(secret_key="super-secret-signing-key", policy=policy)
cursor = store.issue_checkpoint("wf-101", step="gather_params", state_data={"env": "staging"})
resumed = store.resume_checkpoint(
    cursor,
    next_step="await_confirm",
    patch_data={"approved_by": "ops"},
    idempotency_key="idem-1",
)
print(resumed.next_step, resumed.state_data, resumed.replayed)
```

### CLI Usage

```bash
mcp-mrtr-checkpoint-store --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
