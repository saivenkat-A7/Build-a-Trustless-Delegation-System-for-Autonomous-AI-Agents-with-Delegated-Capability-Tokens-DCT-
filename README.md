# Trustless Delegation System for Autonomous AI Agents
## Delegated Capability Tokens (DCT)

> **Status:** Implementation complete — ready for deployment to Base Sepolia testnet.

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [System Layers](#system-layers)
4. [Security Properties](#security-properties)
5. [Project Structure](#project-structure)
6. [Quick Start](#quick-start)
7. [Deployed Contract Addresses](#deployed-contract-addresses)
8. [API Reference](#api-reference)
9. [Threat Model](#threat-model)
10. [Tools & Standards](#tools--standards)

---

## Overview

Modern multi-agent AI systems (CrewAI, AutoGen, MetaGPT) suffer from a foundational security gap: **there is no principled model for how authority flows between agents.** When an orchestrator spawns a sub-agent, it either hands over its credentials wholesale — creating a single point of compromise — or gives the child an unrelated key with no cryptographic lineage.

**DCT solves this** by combining:

- **Eclipse Biscuit** — off-chain, cryptographically unforgeable capability tokens that can only narrow scope as they propagate downstream.
- **On-chain Lineage Registry** — a Solidity contract that makes revocation O(1) for the entire downstream tree with a single write.
- **ERC-7710 Enforcement Layer** — validates four sequential checks before any agent action executes on-chain.
- **TLSNotary Attestation** — MPC-based proof that an agent actually called the declared external API, preventing fabrication.
- **On-chain Trust Scoring** — logarithmic reputation that gates delegation depth, requiring sustained good behavior rather than a single burst of activity.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                          ORCHESTRATOR AGENT                                  │
│                     (root Ed25519 keypair + root Biscuit token)              │
└────────────────────────────┬─────────────────────────────────────────────────┘
                             │  attenuate + delegate
                             ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                    LAYER 1 — OFF-CHAIN TOKEN LAYER                           │
│                        Eclipse Biscuit / Ed25519                             │
│                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────┐     │
│  │  Block 0 (Authority)          Block 1..N (Attenuation)              │     │
│  │  ┌─────────────────────┐      ┌─────────────────────────────┐       │     │
│  │  │ agent_id("orch-001")│      │ child_agent_id("inv-001")   │       │     │
│  │  │ allowed_scope("r:*") │─────▶│ child_scope("read:invoices") │      │     │
│  │  │ max_depth(4)        │      │ check if time($t) < expiry  │       │     │
│  │  │ check time < expiry │      │ check depth < max_depth     │       │     │
│  │  │ signed by root key  │      │ signed by child Ed25519 key │       │     │
│  │  └─────────────────────┘      └─────────────────────────────┘       │     │
│  └─────────────────────────────────────────────────────────────────────┘     │
│  • Scope can ONLY narrow (cryptographic monotonicity — append-only blocks)   │
│  • Offline verification against root public key — no server round-trip       │
└────────────────────────────┬─────────────────────────────────────────────────┘
                             │  register lineage
                             ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                  LAYER 2 — ON-CHAIN LINEAGE REGISTRY                         │
│                        Solidity / Base Sepolia                               │
│                                                                              │
│   root (depth=0) ──► alice (depth=1) ──► bob (depth=2) ──► carol (depth=3)  │
│                                                                              │
│   revoke(alice)  → isActive(carol) walks: carol→bob→alice(REVOKED) → false  │
│   Single write; O(MAX_DEPTH=8); no recursion; no gas bomb                   │
└────────────────────────────┬─────────────────────────────────────────────────┘
                             │  enforce at execution
                             ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│               LAYER 3 — ENFORCEMENT LAYER (ERC-7710 / ERC-4337)              │
│                                                                              │
│   redeemDelegation(delegation, action)                                       │
│                                                                              │
│   ① isActive(agent)          ← lineage validity (cheapest, read-only)        │
│      ↓ fail → revert LineageInvalid                                          │
│   ② _verifyBiscuit(delegation, agent)  ← token signature vs root pub key    │
│      ↓ fail → revert BiscuitInvalid                                          │
│   ③ _scopePermits(delegation, action)  ← Datalog policy evaluation          │
│      ↓ fail → revert ScopeViolation                                          │
│   ④ _verifyTLSProof(agent, proofHash)  ← on-chain commitment check          │
│      ↓ fail → revert ProofNotCommitted                                       │
│      ↓ pass → execute action → update trust score                           │
└────────────────────────────┬─────────────────────────────────────────────────┘
                             │  verify action proof
                             ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                  LAYER 4 — TLSNOTARY ATTESTATION                             │
│                           MPC over TLS                                       │
│                                                                              │
│  Agent ──initSession──► Notary                                               │
│  Agent ──tlsRequest───► Notary ──HTTPS──► Target API                         │
│  Agent ◄──proof(url, method, status, body_hash, sig)── Notary               │
│  Agent ──commitProofHash(hash) ──────────────────────► LineageRegistry       │
│  Agent ──redeemDelegation(delegation, action) ───────► EnforcementLayer      │
│                                                                              │
│  The notary never sees plaintext. Proof attests only to:                     │
│  URL · HTTP method · status code · SHA-256(request body) · SHA-256(response)│
└────────────────────────────┬─────────────────────────────────────────────────┘
                             │  update score
                             ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                    LAYER 5 — TRUST SCORING                                   │
│                         On-chain reputation                                  │
│                                                                              │
│  Score │ Max Depth │ Status                                                  │
│  ──────┼───────────┼────────────────────                                     │
│  0–499 │     1     │ Untrusted / new agent                                   │
│  500–999│    3     │ Established agent                                       │
│  1000–1999│  5     │ Trusted agent                                           │
│  2000+ │     8     │ Fully trusted agent (MAX_DEPTH)                         │
│                                                                              │
│  Growth: Δ = SUCCESS_DELTA × log₂(score+1) / LOG_SCALE  (logarithmic)      │
│  Slash:  score -= VIOLATION_SLASH on any scope violation or bad attestation  │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## System Layers

### Layer 1 — Off-Chain Token Layer (`off-chain/biscuit_layer.py`)

| Function | Description |
|---|---|
| `generate_child_keypair()` | Generate ephemeral Ed25519 keypair for a child agent |
| `mint_root_token(...)` | Mint a root Biscuit token with identity, scope, depth, and TTL |
| `attenuate_token(...)` | Append a narrowing block — child cannot widen scope |
| `verify_token(...)` | Offline verification against root public key only |

**Key design decisions:**
- Each block is signed by the adding agent's keypair — cryptographic monotonicity
- `max_depth` fact is embedded in the token itself, not just the registry
- Scope expressed as Datalog facts, enabling compositional policy evaluation
- No token exchange server required — root public key is sufficient for full chain verification

### Layer 2 — On-Chain Lineage Registry (`contracts/LineageRegistry.sol`)

| Function | Description |
|---|---|
| `register(agent, parent)` | Register agent with parent relationship; reverts if depth > `MAX_DEPTH = 8` |
| `revoke(agent)` | Mark agent revoked; caller must be agent or direct parent |
| `isActive(agent)` | Walk lineage to root; O(8); returns false if any ancestor revoked |
| `depthOf(agent)` | Return agent's depth in the tree |
| `commitProofHash(hash)` | Pre-commit TLSNotary proof hash (must precede `redeemDelegation`) |

**Cascade revocation without recursion:** When `revoke(parent)` is called, no child records are updated. Instead, `isActive()` walks up the tree at read time. Because `MAX_DEPTH = 8` is a hard constant, the walk is O(8) — bounded, predictable gas cost, no matter how many children the revoked node has.

### Layer 3 — Enforcement Layer (`contracts/EnforcementLayer.sol`)

Implements the ERC-7710 `IDelegationManager` interface. Called by the ERC-4337 UserOperation bundler.

**Four sequential checks:**
1. **Lineage validity** — `isActive(agent)` on the registry
2. **Token signature** — root public key hash verification
3. **Scope validation** — Datalog policy against the requested action
4. **TLSNotary attestation** — committed proof hash check

Failure at any step reverts with a structured custom error identifying exactly which check failed.

### Layer 4 — TLSNotary Attestation (`off-chain/tlsnotary_client.py`)

| Function | Description |
|---|---|
| `init_tlsnotary_session(notary_url)` | Start an MPC-TLS session with the notary |
| `execute_notarized_request(...)` | Make HTTPS request via notary; receive cryptographic proof |
| `commit_proof_hash(...)` | Hash proof and commit on-chain (must be in separate tx) |

The two-transaction requirement (commit in tx N, redeem in tx N+1) prevents an agent from constructing a delegation that post-hoc matches a proof it already holds.

### Layer 5 — Trust Scoring (`contracts/TrustScorer.sol`)

| Function | Description |
|---|---|
| `onSuccess(agent)` | Logarithmic score increment (called by EnforcementLayer) |
| `onViolation(agent)` | Flat slash; floor is 0 |
| `scoreOf(agent)` | Raw score |
| `maxDelegationDepth(agent)` | Allowed depth based on tier |

Logarithmic growth prevents rapid authority inflation by new agents — reaching the maximum tier requires sustained operation, not a single burst.

---

## Security Properties

| Property | Layer | Mechanism |
|---|---|---|
| **Scope can only narrow** | Off-chain token | Biscuit attenuation is cryptographically append-only |
| **Cascade revocation** | On-chain registry | Single write; `isActive` walk bounded by `MAX_DEPTH` |
| **No credential leakage** | Off-chain token | Children receive attenuated tokens, never parent private keys |
| **Action attributability** | TLSNotary | Proof binds executed API call to agent identity |
| **Authority gating** | Trust scorer | Score tier caps delegation depth |
| **Depth bomb prevention** | Registry + token | `MAX_DEPTH = 8` enforced at both layers |
| **Replay prevention** | Enforcement layer | Proof commitment and redemption in separate transactions |
| **Sybil resistance** | Trust scorer | Logarithmic growth prevents rapid authority accumulation |

---

## Project Structure

```
dct-system/
├── contracts/
│   ├── LineageRegistry.sol      # Layer 2: On-chain delegation lineage + revocation
│   ├── TrustScorer.sol          # Layer 5: On-chain reputation scoring
│   └── EnforcementLayer.sol     # Layer 3: ERC-7710 enforcement hook
│
├── off-chain/
│   ├── biscuit_layer.py         # Layer 1: Biscuit token mint / attenuate / verify
│   └── tlsnotary_client.py      # Layer 4: TLSNotary session + proof commitment
│
├── scripts/
│   └── deploy.js                # Hardhat deployment script (all contracts)
│
├── test/
│   └── dct.test.js              # Hardhat test suite (register, revoke, cascade, trust)
│
├── hardhat.config.js            # Hardhat config (Solidity 0.8.24, Base Sepolia)
├── package.json                 # Node.js dependencies
├── requirements.txt             # Python dependencies
├── .env.example                 # Environment variable template
└── README.md                    # This file
```

---

## Quick Start

### Prerequisites

- Node.js ≥ 18, npm ≥ 9
- Python ≥ 3.11
- A funded wallet on [Base Sepolia](https://www.coinbase.com/faucets/base-ethereum-sepolia-faucet)

### 1. Install dependencies

```bash
# Solidity / Hardhat
npm install

# Python off-chain layer
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env with your private key, RPC URL, and BaseScan API key
```

### 3. Run tests

```bash
npx hardhat test
```

Expected output:
```
LineageRegistry
  register()
    ✓ registers a root agent with zero parent
    ✓ registers a child agent under a registered parent
    ✓ reverts if parent is not registered
    ✓ reverts if agent is already registered
    ✓ emits Registered event with correct args
    ✓ enforces MAX_DEPTH = 8
  revoke()
    ✓ allows agent to revoke itself
    ✓ allows parent to revoke child
    ✓ reverts if caller is not agent or parent
    ✓ emits Revoked event
  isActive()
    ✓ returns true for active root agent
    ✓ returns false for unregistered agent
    ✓ returns false when agent itself is revoked
    ✓ cascade: returns false for child when parent is revoked
    ✓ cascade: deep chain revocation propagates
  Proof Commitment
    ✓ stores and retrieves proof hash commitments
    ✓ emits ProofCommitted event

TrustScorer
  ✓ returns BASE_SCORE for uninitialized agent
  ✓ increments score on success (logarithmic growth)
  ✓ slashes score on violation
  ✓ score floor is 0 after violation
  ✓ returns depth=1 for new agent (score < 500)
  ✓ returns correct depth tiers based on score
  ✓ reverts onSuccess from non-enforcer

EnforcementLayer
  ✓ rejects if agent lineage is inactive (check ①)
  ✓ rejects if root pub key hash mismatch (check ②)
  ✓ rejects if proof not committed (check ④)
  ✓ succeeds when all checks pass
```

### 4. Deploy to Base Sepolia

```bash
npx hardhat run scripts/deploy.js --network baseSepolia
```

Deployment info is saved to `deployments.json`.

### 5. Run off-chain demo

```bash
# Biscuit token layer demo
python3 off-chain/biscuit_layer.py

# TLSNotary client demo
python3 off-chain/tlsnotary_client.py
```

---

## Deployed Contract Addresses

> Update this section after deploying to Base Sepolia.

| Contract | Address | BaseScan |
|---|---|---|
| `LineageRegistry` | *deploy to populate* | [View](https://sepolia.basescan.org) |
| `TrustScorer` | *deploy to populate* | [View](https://sepolia.basescan.org) |
| `EnforcementLayer` | *deploy to populate* | [View](https://sepolia.basescan.org) |

Network: **Base Sepolia** (Chain ID: 84532)

---

## API Reference

### LineageRegistry

```solidity
function register(address agent, address parent) external;
// Reverts: AlreadyRegistered | ParentNotRegistered | ExceedsMaxDepth

function revoke(address agent) external;
// Reverts: AgentNotRegistered | NotAuthorized

function isActive(address agent) public view returns (bool);
// O(MAX_DEPTH) walk — no unbounded loops

function depthOf(address agent) public view returns (uint8);

function commitProofHash(bytes32 proofHash) external;

function hasCommittedProof(address agent, bytes32 proofHash) external view returns (bool);

event Registered(address indexed agent, address indexed parent, uint8 depth);
event Revoked(address indexed agent, address indexed revokedBy);
event ProofCommitted(address indexed agent, bytes32 indexed proofHash);
```

### TrustScorer

```solidity
function onSuccess(address agent) external onlyEnforcer;
// Δ = SUCCESS_DELTA × log₂(score+1) / LOG_SCALE

function onViolation(address agent) external onlyEnforcer;
// score -= VIOLATION_SLASH; floor = 0

function scoreOf(address agent) external view returns (uint256);

function maxDelegationDepth(address agent) external view returns (uint8);
// 0–499 → 1 | 500–999 → 3 | 1000–1999 → 5 | 2000+ → 8
```

### EnforcementLayer

```solidity
function redeemDelegation(
    bytes calldata delegation,  // ABI-encoded DelegationPayload
    Action calldata action      // { target, value, data }
) external returns (bytes memory);
// Reverts: LineageInvalid | BiscuitInvalid | ScopeViolation | ProofNotCommitted
```

### Python Off-Chain API

```python
# biscuit_layer.py
generate_child_keypair() -> KeyPair
mint_root_token(issuer_keypair, agent_id, allowed_scopes, max_depth, ttl_seconds) -> str
attenuate_token(parent_token_b64, root_public_key, child_agent_id, narrowed_scopes, ttl_seconds) -> str
verify_token(token_b64, root_public_key, requested_resource, requested_operation) -> bool

# tlsnotary_client.py
init_tlsnotary_session(notary_url) -> str
execute_notarized_request(session_id, target_url, method, headers, body, notary_url) -> TLSProof
commit_proof_hash(proof, agent_address, registry_contract, web3, private_key) -> str
```

---

## Threat Model

| Threat | Mitigation |
|---|---|
| Compromised sub-agent tries to escalate scope | Biscuit attenuation is cryptographically sealed — escalation requires forging the parent's Ed25519 signature |
| Attacker tries to revoke a legitimate agent | Registry requires caller to be the agent itself or its direct registered parent |
| Agent claims to have called an API it did not call | TLSNotary proof is required and committed before execution; enforcement layer rejects missing or mismatched proofs |
| Orchestrator delegates too deeply to untrusted agent | Trust score gates max delegation depth — low-score agents cannot receive deep delegation regardless of token contents |
| Registry traversal causes unbounded gas costs | `MAX_DEPTH = 8` makes all lineage walks O(8) regardless of tree shape |
| Replay attack: agent reuses a valid proof | `commitProofHash` and `redeemDelegation` must occur in separate transactions |
| New agent rapidly accumulates authority (Sybil) | Logarithmic score growth; reaching the top tier requires sustained operation |

---

## Tools & Standards

| Layer | Tool / Standard | Purpose |
|---|---|---|
| Off-chain tokens | Eclipse Biscuit + Ed25519 | Attenuation + Datalog policy evaluation |
| Delegation interface | ERC-7710 | Standardized delegation redemption at execution layer |
| Agent identity | ERC-8004 | On-chain agent registration and discovery |
| Account abstraction | ERC-4337 | UserOperation validation and bundler pipeline |
| Action attestation | TLSNotary | MPC-based API call proofs without a trusted intermediary |
| Smart contracts | Solidity 0.8.24 | Registry, enforcement hook, trust scorer |
| Network | Base Sepolia | Testnet deployment target |
| Delegation framework | MetaMask Delegation Toolkit | ERC-7710 reference implementation and tooling |
| Dev tooling | Hardhat + ethers.js v6 | Compile, test, deploy |
| Python crypto | biscuit-python + cryptography | Off-chain token operations |

---

## License

MIT — see individual files for headers.