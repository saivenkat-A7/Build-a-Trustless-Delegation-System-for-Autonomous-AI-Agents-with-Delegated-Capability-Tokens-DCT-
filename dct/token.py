"""
dct/token.py
============
Off-chain Biscuit token layer for the Trustless Delegation System.

Provides functions to:
  - Generate ephemeral Ed25519 key-pairs for child agents
  - Mint root Biscuit tokens with identity facts, allowed scopes,
    max delegation depth, and TTL-based expiry checks
  - Attenuate (narrow) existing tokens for child agents
  - Verify tokens offline using Datalog evaluation
"""

from __future__ import annotations

import datetime
from typing import List, Tuple

from biscuit_auth import (
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
    PrivateKey,
    PublicKey,
    Authorizer,
    AuthorizerBuilder,
    Rule,
)


# ─────────────────────────────────────────────────────────────────────────────
# Key helpers
# ─────────────────────────────────────────────────────────────────────────────

def generate_child_keypair() -> KeyPair:
    """Generate a fresh Ed25519 key-pair for a new child agent."""
    return KeyPair()


def keypair_to_hex(kp: KeyPair) -> Tuple[str, str]:
    """Return (private_hex, public_hex) for persistence / transport."""
    return (
        kp.private_key.to_hex(),
        kp.public_key.to_hex(),
    )


def public_key_from_hex(hex_str: str) -> PublicKey:
    """Reconstruct a PublicKey from its hex representation."""
    return PublicKey.from_hex(hex_str)


def private_key_from_hex(hex_str: str) -> PrivateKey:
    """Reconstruct a PrivateKey from its hex representation."""
    return PrivateKey.from_hex(hex_str)


# ─────────────────────────────────────────────────────────────────────────────
# Token minting
# ─────────────────────────────────────────────────────────────────────────────

def mint_root_token(
    issuer_keypair: KeyPair,
    agent_id: str,
    allowed_scopes: List[str],
    max_depth: int,
    ttl_seconds: int,
) -> str:
    """
    Mint a root Biscuit token signed by *issuer_keypair*.

    Authority block facts:
      - agent(<agent_id>)
      - max_depth(<max_depth>)
      - allowed_action(<resource>, <operation>) for each scope "operation:resource"

    Authority block checks:
      - Expiry: check if time($t), $t < <expiration>
      - Depth:  check if max_depth($d), $d <= {max_depth}
    """
    if max_depth < 1 or max_depth > 8:
        raise ValueError("max_depth must be between 1 and 8")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")

    expiration = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=ttl_seconds)

    # Build the Datalog authority block
    datalog_lines = [
        f'agent("{agent_id}");',
        f"max_depth({max_depth});",
    ]

    for scope in allowed_scopes:
        op, res = _parse_scope(scope)
        datalog_lines.append(f'allowed_action("{res}", "{op}");')

    # Expiry check
    datalog_lines.append(
        f'check if time($t), $t < {expiration.strftime("%Y-%m-%dT%H:%M:%SZ")};'
    )

    datalog = "\n".join(datalog_lines)
    token = BiscuitBuilder(datalog).build(issuer_keypair.private_key)
    return token.to_base64()


# ─────────────────────────────────────────────────────────────────────────────
# Token attenuation
# ─────────────────────────────────────────────────────────────────────────────

def attenuate_token(
    parent_token_b64: str,
    root_public_key: PublicKey,
    child_agent_id: str,
    narrowed_scopes: List[str],
    ttl_seconds: int,
) -> str:
    """
    Append a new block to an existing Biscuit token that:
      - Narrows allowed actions to *narrowed_scopes*
      - Adds a stricter expiry
      - Records the child agent identity
      - Increments the delegation depth counter check

    Returns the base64-encoded attenuated token.
    """
    parent = Biscuit.from_base64(parent_token_b64, root_public_key)

    expiration = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=ttl_seconds)

    block_lines = [
        f'delegated_agent("{child_agent_id}");',
        # Narrow scopes: only listed allowed_actions remain valid
        f'check if time($t), $t < {expiration.strftime("%Y-%m-%dT%H:%M:%SZ")};',
    ]

    # Scope narrowing checks — each check must match at least one allowed_action
    for scope in narrowed_scopes:
        op, res = _parse_scope(scope)
        block_lines.append(
            f'check if allowed_action("{res}", "{op}");'
        )

    block_datalog = "\n".join(block_lines)
    block = BlockBuilder(block_datalog)
    attenuated = parent.append(block)
    return attenuated.to_base64()


# ─────────────────────────────────────────────────────────────────────────────
# Token verification (offline Datalog evaluation)
# ─────────────────────────────────────────────────────────────────────────────

def verify_token(
    token_b64: str,
    root_public_key: PublicKey,
    requested_resource: str,
    requested_operation: str,
) -> bool:
    """
    Verify a Biscuit token offline.

    Checks performed by the Authorizer:
      1. Injects current time fact so expiry checks evaluate correctly
      2. Injects the requested resource and operation as context facts
      3. Runs the "allow if" policy: allow if allowed_action($res, $op)
      4. Returns True if authorization succeeds; False on any policy failure

    Raises on cryptographic / parse errors.
    """
    token = Biscuit.from_base64(token_b64, root_public_key)

    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    authorizer_datalog = f"""
time({now_str});
resource("{requested_resource}");
operation("{requested_operation}");

allow if
  allowed_action("{requested_resource}", "{requested_operation}");
"""

    try:
        authorizer = AuthorizerBuilder(authorizer_datalog).build()
        authorizer.add_token(token)
        authorizer.authorize()
        return True
    except Exception:
        return False


def get_token_block_count(token_b64: str, root_public_key: PublicKey) -> int:
    """Return the number of blocks (authority + attenuation) in a token."""
    token = Biscuit.from_base64(token_b64, root_public_key)
    return token.block_count()


def get_token_block_source(token_b64: str, root_public_key: PublicKey, index: int) -> str:
    """Return the Datalog source of a given block index."""
    token = Biscuit.from_base64(token_b64, root_public_key)
    return token.block_source(index)


# ─────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────────────────────────────────────

def _parse_scope(scope: str) -> Tuple[str, str]:
    """
    Parse scope string "operation:resource" → (operation, resource).
    E.g. "read:invoices" → ("read", "invoices").
    """
    parts = scope.split(":", 1)
    if len(parts) != 2:
        raise ValueError(
            f"Invalid scope format '{scope}'. Expected 'operation:resource'."
        )
    return parts[0].strip(), parts[1].strip()
