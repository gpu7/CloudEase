"""Stripe Checkout for the CloudEase form.

Live mode stays off unless ``CLOUDEASE_STRIPE_LIVE`` is ``1`` or ``true``.
Until then a live secret key is refused before any request. Tests replace
``_request``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

API = "https://api.stripe.com"
SECRET_ENV = "CLOUDEASE_STRIPE_SECRET_KEY"
PRICE_ENV = "CLOUDEASE_STRIPE_PRICE_ID"
WEBHOOK_ENV = "CLOUDEASE_STRIPE_WEBHOOK_SECRET"
LIVE_ENV = "CLOUDEASE_STRIPE_LIVE"
PRICE_CENTS = 700
CHECKOUT_SUBMIT_MESSAGE = (
    "CloudEase is $7/month and renews monthly until you cancel. "
    "Cancel anytime from Manage billing on your dashboard. "
    "By subscribing you agree to the Terms of Service."
)
SIGNATURE_TOLERANCE = 300
_ACTIVE = frozenset({"active", "trialing"})
_GRACE = frozenset({"past_due", "unpaid", "incomplete"})
_REFUND_TYPES = frozenset(
    {
        "charge.refunded",
        "refund.created",
        "refund.updated",
        "refund.failed",
    }
)
_DISPUTE_TYPES = frozenset(
    {
        "charge.dispute.created",
        "charge.dispute.updated",
        "charge.dispute.closed",
        "charge.dispute.funds_withdrawn",
        "charge.dispute.funds_reinstated",
    }
)
_SESSION_ID = re.compile(r"cs_[A-Za-z0-9_]+")
_SUBSCRIPTION_ID = re.compile(r"sub_[A-Za-z0-9_]+")
_CUSTOMER_ID = re.compile(r"cus_[A-Za-z0-9_]+")


class BillingError(Exception):
    """A Stripe setup or response problem that should be shown."""


@dataclass(frozen=True)
class SubscriptionChange:
    user_id: str
    customer_id: str
    subscription_id: str
    plan: str


def live_mode() -> bool:
    return os.environ.get(LIVE_ENV, "").strip().lower() in {"1", "true"}


def secret_key() -> str:
    key = os.environ.get(SECRET_ENV, "").strip()
    if live_mode():
        if not key.startswith(("sk_live_", "rk_live_")):
            raise BillingError(
                "Live mode accepts only a live secret key (sk_live_... or rk_live_...)."
            )
        return key
    if not key:
        raise BillingError(
            "Set CLOUDEASE_STRIPE_SECRET_KEY to a Stripe test secret key (sk_test_...)."
        )
    if key.startswith(("sk_live_", "rk_live_")):
        raise BillingError("Refusing a live Stripe key. Use a test key (sk_test_...).")
    if not key.startswith("sk_test_"):
        raise BillingError("Stripe secret key must start with sk_test_.")
    return key


def webhook_secret() -> str:
    secret = os.environ.get(WEBHOOK_ENV, "").strip()
    if not secret:
        raise BillingError(
            "Set CLOUDEASE_STRIPE_WEBHOOK_SECRET to the whsec_ value "
            "from stripe listen."
        )
    return secret


def create_checkout(
    user_id: int,
    success_url: str,
    cancel_url: str,
    *,
    email: str = "",
    customer_id: str = "",
) -> str:
    key = secret_key()
    # Stripe Tax is not enabled. automatic_tax is omitted until the Stripe
    # Dashboard has an origin address and tax registrations. Turning it on
    # before that makes Checkout fail. The pricing page and dashboard do
    # not say that tax may be added.
    fields = {
        "mode": "subscription",
        "client_reference_id": str(user_id),
        "success_url": success_url,
        "cancel_url": cancel_url,
        "line_items[0][quantity]": "1",
        "custom_text[submit][message]": CHECKOUT_SUBMIT_MESSAGE,
    }
    # An existing customer gets the receipt on that record. A new one gets
    # the address so Stripe can email it. Empty values send neither.
    if customer_id:
        fields["customer"] = customer_id
    elif email:
        fields["customer_email"] = email
    price = os.environ.get(PRICE_ENV, "").strip()
    if price and not price.startswith("price_"):
        raise BillingError("CLOUDEASE_STRIPE_PRICE_ID must start with price_.")
    if live_mode() and not price:
        raise BillingError(
            "Set CLOUDEASE_STRIPE_PRICE_ID to a live price id (price_...)."
        )
    if price:
        fields["line_items[0][price]"] = price
    else:
        fields["line_items[0][price_data][currency]"] = "usd"
        fields["line_items[0][price_data][unit_amount]"] = str(PRICE_CENTS)
        fields["line_items[0][price_data][recurring][interval]"] = "month"
        fields["line_items[0][price_data][product_data][name]"] = "CloudEase"
    created = _request("POST", "/v1/checkout/sessions", key, fields)
    url = str(created.get("url") or "")
    if not url.startswith("https://"):
        raise BillingError("Stripe did not return a Checkout URL.")
    return url


def retrieve_checkout(session_id: str) -> dict:
    if _SESSION_ID.fullmatch(session_id):
        return _request("GET", f"/v1/checkout/sessions/{session_id}", secret_key())
    raise BillingError("Checkout session id must start with cs_.")


def retrieve_subscription(subscription_id: str) -> dict:
    if _SUBSCRIPTION_ID.fullmatch(subscription_id):
        return _request("GET", f"/v1/subscriptions/{subscription_id}", secret_key())
    raise BillingError("Subscription id must start with sub_.")


def create_portal(customer_id: str, return_url: str) -> str:
    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise BillingError("No Stripe customer is stored for this account.")
    created = _request(
        "POST",
        "/v1/billing_portal/sessions",
        secret_key(),
        {"customer": customer_id, "return_url": return_url},
    )
    url = str(created.get("url") or "")
    if not url.startswith("https://"):
        raise BillingError("Stripe did not return a billing portal URL.")
    return url


def change_from_checkout(session: dict) -> SubscriptionChange | None:
    if session.get("mode") != "subscription":
        return None
    if session.get("status") != "complete" or session.get("payment_status") != "paid":
        return None
    user_id, customer_id, subscription_id = _checkout_ids(session)
    return SubscriptionChange(user_id, customer_id, subscription_id, "active")


def plan_from_subscription(subscription: dict) -> str:
    status = str(subscription.get("status") or "")
    if status in _ACTIVE:
        return "active"
    if status in _GRACE:
        return "grace"
    return "inactive"


def verify_webhook(payload: bytes, header: str, now: float | None = None) -> dict:
    secret = webhook_secret()
    if not header:
        raise BillingError("Missing Stripe-Signature header.")
    timestamps: list[str] = []
    signatures: list[str] = []
    for item in header.split(","):
        key, sep, value = item.strip().partition("=")
        if not sep:
            continue
        if key == "t":
            timestamps.append(value)
        elif key == "v1":
            signatures.append(value)
    if not timestamps or not signatures:
        raise BillingError("Stripe-Signature header is not valid.")
    try:
        stamp = int(timestamps[0])
    except ValueError as exc:
        raise BillingError("Stripe-Signature header is not valid.") from exc
    current = time.time() if now is None else now
    if abs(current - stamp) > SIGNATURE_TOLERANCE:
        raise BillingError("Stripe webhook timestamp is too old.")
    signed = f"{stamp}.".encode() + payload
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    if not _signature_matches(expected, signatures):
        raise BillingError("Stripe webhook signature does not match.")
    try:
        event = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise BillingError("Stripe webhook body is not JSON.") from exc
    if not isinstance(event, dict):
        raise BillingError("Stripe webhook body is not JSON.")
    return event


def change_from_event(event: dict) -> SubscriptionChange | None:
    kind = str(event.get("type") or "")
    data = event.get("data")
    obj = data.get("object") if isinstance(data, dict) else None
    if not isinstance(obj, dict):
        return None
    if kind == "checkout.session.completed":
        return change_from_checkout(obj)
    if kind == "customer.subscription.deleted":
        return SubscriptionChange(
            "",
            _stripe_id(obj.get("customer")),
            _stripe_id(obj.get("id")),
            "inactive",
        )
    if kind == "customer.subscription.updated":
        return SubscriptionChange(
            "",
            _stripe_id(obj.get("customer")),
            _stripe_id(obj.get("id")),
            plan_from_subscription(obj),
        )
    return None


def event_notice(event: dict) -> tuple[str, str] | None:
    """Name a refund or dispute. The type is one of the known event names.

    The stored plan is left unchanged. A refund can be partial, and a
    dispute can be won. Subscription events already set grace or inactive.
    """
    kind = str(event.get("type") or "")
    if kind in _REFUND_TYPES:
        return "stripe_refund", kind
    if kind in _DISPUTE_TYPES:
        return "stripe_dispute", kind
    return None


def _event_object(event: dict) -> dict | None:
    data = event.get("data")
    obj = data.get("object") if isinstance(data, dict) else None
    if not isinstance(obj, dict):
        return None
    return obj


def event_customer_id(event: dict) -> str:
    """Stripe customer id on the event object, when the payload has one."""
    obj = _event_object(event)
    if obj is None:
        return ""
    return _stripe_id(obj.get("customer"))


def event_amount_cents(event: dict) -> int | None:
    """Refunded cents on a charge, otherwise the object amount. No Stripe call."""
    obj = _event_object(event)
    if obj is None:
        return None
    kind = str(event.get("type") or "")
    if kind == "charge.refunded":
        raw = obj.get("amount_refunded")
        if raw is None:
            raw = obj.get("amount")
    else:
        raw = obj.get("amount")
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return None
    return raw


def _stripe_id(value: object) -> str:
    if isinstance(value, dict):
        return str(value.get("id") or "")
    return str(value or "")


def _checkout_ids(session: dict) -> tuple[str, str, str]:
    return (
        str(session.get("client_reference_id") or ""),
        _stripe_id(session.get("customer")),
        _stripe_id(session.get("subscription")),
    )


def _signature_matches(expected: str, signatures: list[str]) -> bool:
    for item in signatures:
        if len(item) == len(expected) and hmac.compare_digest(expected, item):
            return True
    return False


def _stripe_message(raw: str) -> str:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return ""
    error = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(error, dict):
        return str(error.get("message") or "")
    return ""


def _request(
    method: str, path: str, key: str, body: dict[str, str] | None = None
) -> dict:
    # Only https://api.stripe.com and the four Stripe paths this module calls.
    url = _stripe_url(method, path)
    data = None
    headers = {"Authorization": f"Bearer {key}"}
    if body is not None:
        data = urllib.parse.urlencode(body).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        message = _stripe_message(detail) or f"Stripe returned HTTP {exc.code}."
        raise BillingError(message) from exc
    except urllib.error.URLError as exc:
        raise BillingError(f"Could not reach Stripe: {exc.reason}") from exc
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise BillingError("Stripe returned a response that was not JSON.") from exc
    if not isinstance(parsed, dict):
        raise BillingError("Stripe returned a response that was not JSON.")
    return parsed


def _stripe_url(method: str, path: str) -> str:
    """Return one allowlisted Stripe URL, or reject the request."""
    if method == "POST" and path == "/v1/checkout/sessions":
        url = f"{API}/v1/checkout/sessions"
    elif method == "POST" and path == "/v1/billing_portal/sessions":
        url = f"{API}/v1/billing_portal/sessions"
    elif method == "GET":
        url = _stripe_object_url(path)
    else:
        raise BillingError("Stripe request path is not valid.")
    parts = urllib.parse.urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.hostname != "api.stripe.com"
        or parts.port not in (None, 443)
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or parts.path != path
    ):
        raise BillingError("Stripe request path is not valid.")
    return url


def _stripe_object_url(path: str) -> str:
    for prefix, pattern in (
        ("/v1/checkout/sessions/", r"cs_[A-Za-z0-9_]+"),
        ("/v1/subscriptions/", r"sub_[A-Za-z0-9_]+"),
    ):
        if path.startswith(prefix):
            object_id = path[len(prefix) :]
            # The id cannot add another path, query, or host.
            if re.fullmatch(pattern, object_id):
                return API + prefix + object_id
            break
    raise BillingError("Stripe request path is not valid.")
