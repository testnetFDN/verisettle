"""Settlement finality watcher (cart-mandate.md#payment-state-machine).

HSP payment states:
  payment-required -> payment-submitted -> payment-verified ->
  payment-processing -> payment-included -> payment-safe -> payment-finalized
                                                     \-> payment-failed
  (payment-included / payment-safe may also go to payment-failed)

`payment-finalized` is the only state at which VeriSettle attests on-chain.
A regression in the state rank (e.g. safe -> processing) is treated as a
reorganisation signal and surfaced, not silently ignored.
"""

from __future__ import annotations

import time

TERMINAL = {"payment-finalized", "payment-failed"}

RANK = {
    "payment-required": 0,
    "payment-submitted": 1,
    "payment-verified": 2,
    "payment-processing": 3,
    "payment-included": 4,
    "payment-safe": 5,
    "payment-finalized": 6,
    "payment-failed": -1,
}


class FinalityTimeout(Exception):
    pass


class PaymentFailed(Exception):
    pass


def wait_finalized(
    client,
    payment_request_id: str,
    timeout: int = 600,
    poll: float = 5.0,
    on_state=None,
) -> dict:
    """Poll until the payment reaches `payment-finalized` (or fails).

    Returns the final payment record. Raises FinalityTimeout / PaymentFailed.
    """
    deadline = time.time() + timeout
    last_rank = -1
    last_state = None
    record = None
    while time.time() < deadline:
        res = client.query_payment(payment_request_id)
        if res["status"] != 200:
            raise RuntimeError(f"query failed: {res}")
        data = (res["json"] or {}).get("data") or {}
        record = data if isinstance(data, dict) else (data[0] if data else {})
        state = record.get("status", "payment-required")
        if on_state:
            on_state(state, record)
        rank = RANK.get(state, -2)
        if rank < last_rank and state not in TERMINAL:
            print(f"  ! reorg signal: {last_state} -> {state}")
        last_rank, last_state = rank, state
        if state == "payment-finalized":
            return record
        if state == "payment-failed":
            raise PaymentFailed(f"payment failed: {record.get('status_reason')}")
        time.sleep(poll)
    raise FinalityTimeout(
        f"not finalized within {timeout}s (last={last_state})"
    )
