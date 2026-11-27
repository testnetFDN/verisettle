"""Offline HSP mock server — lets the full VeriSettle flow run without
merchant credentials. Implements the documented Merchant API surface:
  POST /api/v1/merchant/orders
  GET  /api/v1/merchant/payments?payment_request_id=...
plus a test-only state-advance hook.

Signature/JWT/cart_hash are verified exactly as the real gateway would.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from hsp import (
    body_hash,
    canonical_json,
    decode_jwt,
    es256k_verify,
)

STATE_ORDER = [
    "payment-required",
    "payment-submitted",
    "payment-verified",
    "payment-processing",
    "payment-included",
    "payment-safe",
    "payment-finalized",
]


class MockHsp:
    def __init__(self, app_key: str, app_secret: str, merchant_public_key: bytes):
        self.app_key = app_key
        self.app_secret = app_secret
        self.merchant_public_key = merchant_public_key
        self.payments: dict[str, dict] = {}
        self.seen_nonces: set[tuple[str, str]] = set()

    # -- verification ------------------------------------------------------
    def _verify_hmac(self, method, path, query, raw_body, headers) -> str | None:
        if headers.get("X-App-Key") != self.app_key:
            return "bad app key"
        ts = headers.get("X-Timestamp", "")
        try:
            if abs(int(ts) - int(time.time())) > 300:
                return "timestamp skew"
        except ValueError:
            return "bad timestamp"
        nonce = headers.get("X-Nonce", "")
        key = (self.app_key, nonce)
        if key in self.seen_nonces:
            return "replayed nonce"
        self.seen_nonces.add(key)
        body = json.loads(raw_body) if raw_body else None
        message = "\n".join(
            [method.upper(), path, query or "", body_hash(body), ts, nonce]
        )
        expected = hmac.new(
            self.app_secret.encode(), message.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, headers.get("X-Signature", "")):
            return "bad signature"
        return None

    def _verify_jwt(self, mandate: dict) -> str | None:
        token = mandate.get("merchant_authorization", "")
        try:
            parts = decode_jwt(token)
        except Exception:
            return "malformed JWT"
        if parts["header"].get("alg") != "ES256K":
            return "alg must be ES256K"
        claims = parts["claims"]
        if claims.get("aud") != "HashkeyMerchant":
            return "bad aud"
        if int(claims.get("exp", 0)) < int(time.time()):
            return "JWT expired"
        if not es256k_verify(
            parts["signing_input"], parts["signature"], self.merchant_public_key
        ):
            return "bad JWT signature"
        contents = mandate.get("contents", {})
        want = hashlib.sha256(canonical_json(contents).encode()).hexdigest()
        if claims.get("cart_hash") != want:
            return "cart_hash mismatch"
        return None

    # -- handlers ----------------------------------------------------------
    def create_order(self, body: dict) -> dict:
        mandate = body.get("cart_mandate") or {}
        err = self._verify_jwt(mandate)
        if err:
            return {"code": 10002, "msg": f"Unauthorized: {err}", "data": {}}
        contents = mandate["contents"]
        prid = contents["payment_request"]["details"]["id"]
        if prid in self.payments:
            return {"code": 10004, "msg": "Conflict: duplicate payment_request_id", "data": {}}
        terms_id = contents["id"]
        if any(p["content_id"] == terms_id for p in self.payments.values()):
            return {"code": 40001, "msg": "Invalid mandate state: cart_mandate_id reused", "data": {}}
        payment = {
            "content_id": terms_id,
            "payment_request_id": prid,
            "request_id": f"req_{uuid.uuid4().hex[:12]}",
            "flow_id": uuid.uuid4().hex,
            "app_key": self.app_key,
            "status": "payment-required",
            "status_reason": None,
            "pay_amount": contents["payment_request"]["details"]["total"]["amount"]["value"],
            "token": "USDC",
            "token_address": contents["payment_request"]["method_data"][0]["data"]["contract_address"],
            "to_pay_address": contents["payment_request"]["method_data"][0]["data"]["pay_to"],
            "chain": f"eip155:{contents['payment_request']['method_data'][0]['data']['chain_id']}",
            "network": contents["payment_request"]["method_data"][0]["data"]["network"],
            "extra_protocol": "eip3009",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tx_signature": None,
        }
        self.payments[prid] = payment
        return {
            "code": 0,
            "msg": "success",
            "data": {
                "payment_request_id": prid,
                "payment_url": f"https://pay.mock-hashkey.local/flow/{payment['flow_id']}",
                "multi_pay": False,
            },
        }

    def query_payment(self, prid: str) -> dict:
        p = self.payments.get(prid)
        if not p:
            return {"code": 10003, "msg": "Not found", "data": {}}
        return {"code": 0, "msg": "success", "data": p}

    def advance(self, prid: str, fail: bool = False) -> dict:
        p = self.payments.get(prid)
        if not p:
            return {"code": 10003, "msg": "Not found", "data": {}}
        if p["status"] == "payment-finalized":
            return {"code": 0, "msg": "already finalized", "data": p["status"]}
        idx = STATE_ORDER.index(p["status"])
        nxt = "payment-failed" if fail else STATE_ORDER[min(idx + 1, len(STATE_ORDER) - 1)]
        p["status"] = nxt
        if nxt == "payment-included":
            p["tx_signature"] = "0x" + hashlib.sha256(prid.encode()).hexdigest()
        return {"code": 0, "msg": "advanced", "data": p["status"]}


def serve(mock: MockHsp, port: int = 18901) -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, obj, code=200):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n) if n else b""
            if u.path == "/_test/advance":
                q = parse_qs(u.query)
                self._send(mock.advance(q["payment_request_id"][0], q.get("fail", ["0"])[0] == "1"))
                return
            if u.path != "/api/v1/merchant/orders":
                self._send({"code": 10003, "msg": "Not found", "data": {}}, 404)
                return
            err = mock._verify_hmac(
                "POST", u.path, u.query, raw, dict(self.headers)
            )
            if err:
                self._send({"code": 10002, "msg": f"Unauthorized: {err}", "data": {}}, 401)
                return
            body = json.loads(raw) if raw else {}
            out = mock.create_order(body)
            self._send(out, 200 if out["code"] == 0 else 400)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path != "/api/v1/merchant/payments":
                self._send({"code": 10003, "msg": "Not found", "data": {}}, 404)
                return
            err = mock._verify_hmac(
                "GET", u.path, u.query, b"", dict(self.headers)
            )
            if err:
                self._send({"code": 10002, "msg": f"Unauthorized: {err}", "data": {}}, 401)
                return
            q = parse_qs(u.query)
            prid = q.get("payment_request_id", [None])[0]
            if not prid:
                self._send({"code": 10001, "msg": "Invalid parameters", "data": {}}, 400)
                return
            self._send(mock.query_payment(prid))

    httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd
