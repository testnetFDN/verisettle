"""Cart Mandate construction and terms binding (cart-mandate.md).

Two independent hashes protect a VeriSettle payment:

  * `terms_hash`  = keccak256(canonical JSON of the off-chain terms) — stored
    on HSK Chain in MandateRegistry and re-checked by `verifyTerms` before a
    mandate is signed. This is the on-chain binding of what the receiver asked
    for.
  * `cart_hash`   = SHA-256(canonical JSON of `cart_mandate.contents`) — goes
    into the ES256K JWT (`merchant_authorization`) and pins the exact mandate
    HSP will settle.

A mandate is only issued when the two agree with the registered terms.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from eth_utils import keccak

from hsp import canonical_json

# HSK Chain mainnet (docs.hskchain.net / HSP onboarding.md)
HSK_CHAIN_ID = 177
HSK_USDC = "0x054ed45810DbBAb8B27668922D110669c9D88D0a"  # 6 decimals, EIP-3009
HSK_USDT = "0xf1b50ed67a9e2cc94ad3c477779e2d4cbfff9029"  # 6 decimals, Permit2
HSK_RPC = "https://mainnet.hsk.xyz"
HSK_EXPLORER = "https://hsk.blockscout.com"


@dataclass
class PaymentTerms:
    """The receiving agent's payment terms."""

    terms_id: str
    receiver: str  # payee address (HSP pay_to)
    token: str  # token contract
    amount: str  # decimal string, e.g. "10.00"
    expiry: str  # RFC 3339, e.g. "2026-12-04T12:00:00Z"
    agent_id: str  # receiver agent identifier
    service: str  # what is being paid for
    conditions: dict = field(default_factory=dict)  # e.g. oracle/attestation refs

    def canonical(self) -> str:
        return canonical_json(self.__dict__)

    def terms_hash(self) -> bytes:
        return keccak(text=self.canonical())

    def expiry_unix(self) -> int:
        from datetime import datetime, timezone

        dt = datetime.fromisoformat(self.expiry.replace("Z", "+00:00"))
        return int(dt.astimezone(timezone.utc).timestamp())


def cart_hash(contents: dict) -> str:
    """SHA-256 over canonical JSON of `cart_mandate.contents` (hex)."""
    return hashlib.sha256(canonical_json(contents).encode("utf-8")).hexdigest()


def build_cart_mandate(
    terms: PaymentTerms,
    payment_request_id: str,
    merchant_name: str,
    merchant_authorization: str,
    display_items: list | None = None,
    cart_expiry: str | None = None,
) -> dict:
    """Assemble the HSP Cart Mandate body (cart-mandate.md).

    The `method_data` entry is derived from the registered terms so the
    on-chain binding and the mandate cannot drift apart.
    """
    contents = {
        "id": terms.terms_id,
        "user_cart_confirmation_required": True,
        "payment_request": {
            "method_data": [
                {
                    "supported_methods": "https://www.x402.org/",
                    "data": {
                        "x402Version": 2,
                        "network": "hashkey",
                        "chain_id": HSK_CHAIN_ID,
                        "contract_address": terms.token,
                        "pay_to": terms.receiver,
                        "coin": "USDC",
                    },
                }
            ],
            "details": {
                "id": payment_request_id,
                "display_items": display_items
                or [
                    {
                        "label": terms.service,
                        "amount": {"currency": "USD", "value": terms.amount},
                    }
                ],
                "total": {
                    "label": "Total",
                    "amount": {"currency": "USD", "value": terms.amount},
                },
            },
        },
        "cart_expiry": cart_expiry or terms.expiry,
        "merchant_name": merchant_name,
    }
    return {
        "contents": contents,
        "merchant_authorization": merchant_authorization,
    }


def verify_mandate_against_terms(mandate: dict, terms: PaymentTerms) -> list[str]:
    """Return a list of mismatches (empty == mandate matches the terms).

    Called by the Payment Agent *before* submitting the order. This is the
    guard that makes a mandate unforgeable relative to the registered terms.
    """
    problems = []
    contents = mandate.get("contents", {})
    if contents.get("id") != terms.terms_id:
        problems.append(f"contents.id {contents.get('id')!r} != terms {terms.terms_id!r}")
    if contents.get("cart_expiry") != terms.expiry:
        problems.append(
            f"cart_expiry {contents.get('cart_expiry')!r} != terms expiry {terms.expiry!r}"
        )
    md = (
        contents.get("payment_request", {})
        .get("method_data", [{}])[0]
        .get("data", {})
    )
    if md.get("chain_id") != HSK_CHAIN_ID:
        problems.append(f"chain_id {md.get('chain_id')!r} != {HSK_CHAIN_ID}")
    if md.get("pay_to", "").lower() != terms.receiver.lower():
        problems.append(f"pay_to {md.get('pay_to')!r} != terms receiver {terms.receiver!r}")
    if md.get("contract_address", "").lower() != terms.token.lower():
        problems.append(f"contract {md.get('contract_address')!r} != terms token {terms.token!r}")
    total = contents.get("payment_request", {}).get("details", {}).get("total", {})
    if str(total.get("amount", {}).get("value")) != str(terms.amount):
        problems.append(f"total {total.get('amount', {}).get('value')!r} != terms amount {terms.amount!r}")
    # JWT cart_hash must equal the mandate contents hash
    jwt = mandate.get("merchant_authorization", "")
    if jwt.count(".") == 2:
        from hsp import decode_jwt

        claims = decode_jwt(jwt)["claims"]
        if claims.get("cart_hash") != cart_hash(contents):
            problems.append("JWT cart_hash != SHA256(canonical contents)")
    else:
        problems.append("merchant_authorization is not a JWT")
    return problems


def new_payment_request_id(prefix: str = "PAY-REQ") -> str:
    return f"{prefix}-{int(time.time())}-{int(time.time() * 1000) % 1000}"
