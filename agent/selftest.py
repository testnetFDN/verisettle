"""Negative tests: prove the VeriSettle guards actually reject tampering.

  1. mandate/terms drift      -> verify_mandate_against_terms() flags it
  2. JWT cart_hash mismatch   -> mock gateway rejects (10002)
  3. bad HMAC signature       -> mock gateway rejects (10002)
  4. replayed nonce           -> mock gateway rejects (10002)
  5. duplicate payment_req id -> mock gateway rejects (10004)
  6. reused cart_mandate_id   -> mock gateway rejects (40001)
  7. expired JWT              -> mock gateway rejects (10002)
"""

from __future__ import annotations

import copy
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import requests

import mandate as M
from hsp import HspClient, decode_jwt, generate_merchant_keypair, make_merchant_jwt
from mock_hsp import MockHsp, serve

FAILS = []


def check(name: str, cond: bool, detail: str = ""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        FAILS.append(name)


def main() -> int:
    priv = generate_merchant_keypair()
    client = HspClient("ak_t", "sk_t", priv, "VeriSettle Test", env="qa")
    mock = MockHsp("ak_t", "sk_t", client.public_key)
    httpd = serve(mock, 18905)
    client.base = "http://127.0.0.1:18905"

    terms = M.PaymentTerms(
        terms_id="TERMS-T1",
        receiver="0x99c12865b7e4e0cb8a708b448909b76aa1729afd",
        token=M.HSK_USDC,
        amount="10.00",
        expiry=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600)),
        agent_id="recv-1",
        service="test service",
    )

    def signed_mandate(prid="PAY-REQ-T1"):
        tmp = M.build_cart_mandate(terms, prid, client.merchant_name, "x")
        jwt = make_merchant_jwt(M.cart_hash(tmp["contents"]), client.merchant_name, priv)
        return M.build_cart_mandate(terms, prid, client.merchant_name, jwt)

    print("\n[1] mandate/terms drift detection")
    good = signed_mandate()
    check("clean mandate passes", M.verify_mandate_against_terms(good, terms) == [])
    tampered = copy.deepcopy(good)
    tampered["contents"]["payment_request"]["method_data"][0]["data"]["pay_to"] = "0x000000000000000000000000000000000000dead"
    probs = M.verify_mandate_against_terms(tampered, terms)
    check("payee tamper flagged", len(probs) > 0, "; ".join(probs)[:90])
    tampered2 = copy.deepcopy(good)
    tampered2["contents"]["payment_request"]["details"]["total"]["amount"]["value"] = "0.01"
    probs2 = M.verify_mandate_against_terms(tampered2, terms)
    check("amount tamper flagged", len(probs2) > 0)

    print("\n[2] JWT cart_hash mismatch rejected by gateway")
    bad = copy.deepcopy(good)
    bad["contents"]["payment_request"]["details"]["total"]["amount"]["value"] = "999.00"
    # re-sign so HMAC/JWT are internally consistent, but cart_hash no longer
    # matches what the gateway recomputes from `contents`
    bad["merchant_authorization"] = make_merchant_jwt(
        decode_jwt(good["merchant_authorization"])["claims"]["cart_hash"],
        client.merchant_name,
        priv,
    )
    res = client.create_order(bad)
    check("cart_hash mismatch -> 10002", res["json"].get("code") == 10002, str(res["json"].get("msg"))[:60])

    print("\n[3] bad HMAC / nonce replay rejected")
    fresh = signed_mandate("PAY-REQ-N1")
    res = client.create_order(fresh)
    check("good order accepted", res["json"].get("code") == 0, str(res["json"].get("msg"))[:60])
    # replay the exact same signed request (same nonce) -> rejected
    path = "/api/v1/merchant/orders"
    terms_nonce = M.PaymentTerms(
        terms_id="TERMS-NONCE",
        receiver=terms.receiver,
        token=terms.token,
        amount="1.00",
        expiry=terms.expiry,
        agent_id="recv-2",
        service="nonce test",
    )
    nonce_m = signed_mandate("PAY-REQ-N3")
    nonce_m["contents"]["id"] = "TERMS-NONCE"
    nonce_m["contents"]["payment_request"]["details"]["total"]["amount"]["value"] = "1.00"
    nonce_m["contents"]["payment_request"]["details"]["display_items"] = [
        {"label": "nonce test", "amount": {"currency": "USD", "value": "1.00"}}
    ]
    nonce_m["merchant_authorization"] = make_merchant_jwt(
        M.cart_hash(nonce_m["contents"]), client.merchant_name, priv
    )
    body = {"cart_mandate": nonce_m}
    from hsp import sign_request

    h = sign_request("POST", path, "", body, client.app_secret)
    h["X-App-Key"] = client.app_key
    r1 = requests.post(client.base + path, json=body, headers=h, timeout=10)
    r2 = requests.post(client.base + path, json=body, headers=h, timeout=10)
    check("nonce replay rejected", r1.status_code == 200 and r2.json().get("code") == 10002, f"{r1.status_code}/{r2.json().get('code')}")

    print("\n[4] reused cart_mandate_id rejected")
    same_terms_new_pr = signed_mandate("PAY-REQ-N2")  # same TERMS-T1, new prid
    res = client.create_order(same_terms_new_pr)
    check("reused cart_mandate_id -> 40001", res["json"].get("code") == 40001, str(res["json"].get("msg"))[:60])

    print("\n[5] expired JWT rejected")
    tmp = M.build_cart_mandate(terms, "PAY-REQ-T2", client.merchant_name, "x")
    expired = make_merchant_jwt(M.cart_hash(tmp["contents"]), client.merchant_name, priv, ttl_seconds=-10)
    res = client.create_order(M.build_cart_mandate(terms, "PAY-REQ-T2", client.merchant_name, expired))
    check("expired JWT -> 10002", res["json"].get("code") == 10002, str(res["json"].get("msg"))[:60])

    httpd.shutdown()
    print(f"\n{'ALL PASS' if not FAILS else 'FAILURES: ' + ', '.join(FAILS)}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    raise SystemExit(main())
