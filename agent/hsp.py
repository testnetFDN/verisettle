"""HSP (HashKey Merchant) client: canonical JSON, HMAC-SHA256 request signing,
ES256K JWT (merchant_authorization), and the Merchant API envelope.

References:
  - https://hashkey-merchant.github.io/docs/en/authentication.md
  - https://hashkey-merchant.github.io/docs/en/api-reference.md
  - https://hashkey-merchant.github.io/docs/en/appendix.md
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any

import requests
from eth_keys import keys as eth_keys
from eth_utils import keccak

# secp256k1 group order (for low-s normalisation)
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# HSP base URLs (see api-reference.md)
HSP_ENDPOINTS = {
    "qa": "https://merchant-qa.hashkeymerchant.com",
    "staging": "https://merchant-stg.hashkeymerchant.com",
    "prod": "https://hsp.hashkey.com",
}


# --------------------------------------------------------------------------
# Canonical JSON (appendix.md) — deterministic serialisation for hashing.
# --------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    """RFC-8785-style canonical JSON: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def body_hash(body: Any) -> str:
    """HMAC body hash: SHA-256 over canonical JSON, or "" when no body."""
    if body is None:
        return ""
    return sha256_hex(canonical_json(body).encode("utf-8"))


# --------------------------------------------------------------------------
# ES256K JWT (authentication.md)
# --------------------------------------------------------------------------
def b64url(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    import base64

    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def es256k_sign(signing_input: bytes, private_key: bytes) -> bytes:
    """Sign the SHA-256 of `signing_input` with secp256k1; return raw r||s."""
    digest = hashlib.sha256(signing_input).digest()
    pk = eth_keys.PrivateKey(private_key)
    sig = pk.sign_msg_hash(digest)
    r = sig.r.to_bytes(32, "big")
    s = sig.s
    if s > _SECP256K1_N // 2:  # low-s normalisation (EIP-2)
        s = _SECP256K1_N - s
    return r + s.to_bytes(32, "big")


def es256k_verify(signing_input: bytes, signature: bytes, public_key: bytes) -> bool:
    if len(signature) != 64:
        return False
    digest = hashlib.sha256(signing_input).digest()
    pub = eth_keys.PublicKey(public_key)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    sig = eth_keys.Signature(vrs=(0, r, s))
    try:
        return pub.verify_msg_hash(digest, sig)
    except Exception:
        return False


def make_merchant_jwt(
    cart_hash_hex: str,
    merchant_name: str,
    private_key: bytes,
    ttl_seconds: int = 3600,
) -> str:
    """Build the ES256K `merchant_authorization` JWT (authentication.md)."""
    header = {"alg": "ES256K", "typ": "JWT"}
    now = int(time.time())
    claims = {
        "iss": merchant_name,
        "sub": merchant_name,
        "aud": "HashkeyMerchant",
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": f"JWT-{now}-{uuid.uuid4().hex[:12]}",
        "cart_hash": cart_hash_hex,
    }
    signing_input = (
        b64url(canonical_json(header).encode())
        + "."
        + b64url(canonical_json(claims).encode())
    ).encode()
    signature = es256k_sign(signing_input, private_key)
    return signing_input.decode() + "." + b64url(signature)


def decode_jwt(token: str) -> dict:
    header_b64, claims_b64, sig_b64 = token.split(".")
    return {
        "header": json.loads(b64url_decode(header_b64)),
        "claims": json.loads(b64url_decode(claims_b64)),
        "signing_input": f"{header_b64}.{claims_b64}".encode(),
        "signature": b64url_decode(sig_b64),
    }


# --------------------------------------------------------------------------
# HMAC request signing (authentication.md)
# --------------------------------------------------------------------------
def sign_request(
    method: str,
    path: str,
    query: str,
    body: Any,
    app_secret: str,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict:
    ts = str(int(time.time()) if timestamp is None else timestamp)
    nonce = nonce or uuid.uuid4().hex
    message = "\n".join(
        [method.upper(), path, query or "", body_hash(body), ts, nonce]
    )
    sig = hmac.new(
        app_secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return {
        "X-App-Key": None,  # filled by caller
        "X-Signature": sig,
        "X-Timestamp": ts,
        "X-Nonce": nonce,
    }


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------
@dataclass
class HspClient:
    app_key: str
    app_secret: str
    merchant_private_key: bytes
    merchant_name: str
    env: str = "qa"

    def __post_init__(self):
        self.base = HSP_ENDPOINTS[self.env]

    @property
    def public_key(self) -> bytes:
        return eth_keys.PrivateKey(self.merchant_private_key).public_key.to_bytes()

    def public_key_pem(self) -> str:
        from eth_keys.datatypes import PublicKey

        pub = PublicKey(self.public_key)
        # SPKI DER for an secp256k1 key, PEM wrapped.
        der = bytes.fromhex(
            "3056301006072a8648ce3d020106052b8104000a034200"
        ) + self.public_key
        import base64

        b64 = base64.b64encode(der).decode()
        lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
        return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"

    def _headers(
        self, method: str, path: str, query: str, body: Any
    ) -> dict:
        h = sign_request(method, path, query, body, self.app_secret)
        h["X-App-Key"] = self.app_key
        h["Content-Type"] = "application/json"
        return h

    def create_order(
        self,
        cart_mandate: dict,
        redirect_url: str | None = None,
        timeout: int = 20,
    ) -> dict:
        """POST /api/v1/merchant/orders — one-time order (api-reference.md)."""
        path = "/api/v1/merchant/orders"
        body = {"cart_mandate": cart_mandate}
        if redirect_url:
            body["redirect_url"] = redirect_url
        r = requests.post(
            self.base + path,
            json=body,
            headers=self._headers("POST", path, "", body),
            timeout=timeout,
        )
        return {"status": r.status_code, "json": _json(r)}

    def query_payment(self, payment_request_id: str, timeout: int = 20) -> dict:
        """GET /api/v1/merchant/payments?payment_request_id=... (one query)."""
        path = "/api/v1/merchant/payments"
        query = f"payment_request_id={payment_request_id}"
        r = requests.get(
            self.base + path + "?" + query,
            headers=self._headers("GET", path, query, None),
            timeout=timeout,
        )
        return {"status": r.status_code, "json": _json(r)}


def _json(r: requests.Response) -> Any:
    try:
        return r.json()
    except Exception:
        return {"raw": r.text}


def generate_merchant_keypair() -> bytes:
    """Generate a fresh secp256k1 (ES256K) private key."""
    return os.urandom(32)
