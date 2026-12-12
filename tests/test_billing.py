import hashlib
import hmac
import http.client
import io
import json
import os
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self
from urllib.error import HTTPError
from urllib.parse import urlencode

import pytest

import accounts
import billing
import deploy

PASSWORD = "s3cret-pass"
SECRET = "sk_test_example"
WEBHOOK = "whsec_test"
CHECKOUT_URL = "https://checkout.stripe.com/c/pay/cs_test_session"
PORTAL_URL = "https://billing.stripe.com/p/session/test_portal"
SUCCESS_URL = "http://127.0.0.1:8765/billing/return?session_id={CHECKOUT_SESSION_ID}"
CANCEL_URL = "http://127.0.0.1:8765/account"
CUSTOMER = "cus_test_ada"
SUBSCRIPTION = "sub_test_ada"
SESSION = "cs_test_ada"


@pytest.fixture(autouse=True)
def _block_stripe_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("tests must not call Stripe")

    monkeypatch.setattr(billing.urllib.request, "urlopen", blocked)


def _store(tmp_path: Path) -> accounts.AccountStore:
    return accounts.AccountStore(tmp_path / "accounts.sqlite")


def _cookie(token: str) -> str:
    return f"{accounts.COOKIE_NAME}={token}"


def _body(fields: dict[str, str], session: str = "") -> str:
    payload = dict(fields)
    payload[accounts.CSRF_FIELD] = accounts.issue_csrf(session)
    return urlencode(payload)


def _user(store: accounts.AccountStore, token: str) -> tuple[int, str]:
    user = store.user_for_token(token)
    assert user is not None
    return user


def _account_message(page: str) -> str:
    return page.split("<p>", 3)[3].split("</p>", 1)[0]


def _login_message(page: str) -> str:
    return page.split("<p>", 2)[2].split("</p>", 1)[0]


def _registered(tmp_path: Path) -> tuple[accounts.AccountStore, str, int]:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD)
    user_id, _username = _user(store, token)
    return store, token, user_id


def _sign(payload: str, secret: str, stamp: int) -> str:
    digest = hmac.new(
        secret.encode(),
        f"{stamp}.".encode() + payload.encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"t={stamp},v1={digest}"


def _post_webhook(
    store: accounts.AccountStore,
    event: dict,
    *,
    secret: str = WEBHOOK,
    stamp: int | None = None,
    signature: str | None = None,
) -> tuple[int, str]:
    payload = json.dumps(event)
    header = signature
    if header is None:
        header = _sign(payload, secret, int(time.time()) if stamp is None else stamp)
    status, page, _headers = deploy.ui_request(
        "POST",
        "/stripe/webhook",
        payload,
        None,
        store,
        signature=header,
    )
    return status, page


def test_live_and_missing_keys_do_not_call_stripe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []

    def fake_request(*_args: object, **_kwargs: object) -> dict:
        calls.append(_args)
        return {}

    monkeypatch.setattr(billing, "_request", fake_request)
    monkeypatch.delenv(billing.PRICE_ENV, raising=False)
    for key in ("sk_live_secret", "rk_live_secret"):
        monkeypatch.setenv(billing.SECRET_ENV, key)
        with pytest.raises(billing.BillingError, match="live Stripe key"):
            billing.create_checkout(1, SUCCESS_URL, CANCEL_URL)
    monkeypatch.setenv(billing.SECRET_ENV, "pk_test_example")
    with pytest.raises(billing.BillingError, match="sk_test_"):
        billing.secret_key()
    monkeypatch.delenv(billing.SECRET_ENV, raising=False)
    with pytest.raises(billing.BillingError, match="CLOUDEASE_STRIPE_SECRET_KEY"):
        billing.create_checkout(1, SUCCESS_URL, CANCEL_URL)
    assert calls == []


def test_checkout_redirects_to_stripe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)
    monkeypatch.delenv(billing.PRICE_ENV, raising=False)
    seen: dict[str, object] = {}

    def fake_request(
        method: str, path: str, key: str, body: dict[str, str] | None = None
    ) -> dict:
        seen["method"] = method
        seen["path"] = path
        seen["key"] = key
        seen["body"] = body
        return {"url": CHECKOUT_URL}

    monkeypatch.setattr(billing, "_request", fake_request)
    status, page, headers = deploy.ui_request(
        "POST",
        "/billing/checkout",
        urlencode({}),
        _cookie(token),
        store,
    )
    assert status == 403
    assert accounts.CSRF_EXPIRED in page
    assert seen == {}

    status, _page, headers = deploy.ui_request(
        "POST",
        "/billing/checkout",
        _body({}, token),
        _cookie(token),
        store,
    )
    assert status == 303
    assert dict(headers)["Location"] == CHECKOUT_URL
    assert seen["method"] == "POST"
    assert seen["path"] == "/v1/checkout/sessions"
    assert seen["key"] == SECRET
    body = seen["body"]
    assert isinstance(body, dict)
    assert body["mode"] == "subscription"
    assert body["client_reference_id"] == str(user_id)
    assert body["success_url"] == SUCCESS_URL
    assert body["cancel_url"] == CANCEL_URL
    assert body["line_items[0][quantity]"] == "1"
    assert body["line_items[0][price_data][currency]"] == "usd"
    assert body["line_items[0][price_data][unit_amount]"] == "700"
    assert body["line_items[0][price_data][recurring][interval]"] == "month"
    assert body["line_items[0][price_data][product_data][name]"] == "CloudEase"
    assert body["custom_text[submit][message]"] == billing.CHECKOUT_SUBMIT_MESSAGE
    assert "consent_collection" not in body
    assert "automatic_tax" not in body
    assert "line_items[0][price]" not in body
    assert "customer_email" not in body
    assert "customer" not in body


def test_checkout_can_use_a_price_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)
    seen: dict[str, object] = {}

    def fake_request(
        _method: str, _path: str, _key: str, body: dict[str, str] | None = None
    ) -> dict:
        seen["body"] = body
        return {"url": CHECKOUT_URL}

    monkeypatch.setattr(billing, "_request", fake_request)
    monkeypatch.setenv(billing.PRICE_ENV, "not-a-price")
    with pytest.raises(billing.BillingError, match="price_"):
        billing.create_checkout(1, SUCCESS_URL, CANCEL_URL)
    assert seen == {}

    monkeypatch.setenv(billing.PRICE_ENV, "price_test_monthly")
    assert billing.create_checkout(4, SUCCESS_URL, CANCEL_URL) == CHECKOUT_URL
    body = seen["body"]
    assert isinstance(body, dict)
    assert body["line_items[0][price]"] == "price_test_monthly"
    assert "line_items[0][price_data][unit_amount]" not in body
    assert body["client_reference_id"] == "4"


def test_checkout_uses_a_replaced_price_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)
    calls: list[dict[str, str]] = []

    def fake_request(
        _method: str, _path: str, _key: str, body: dict[str, str] | None = None
    ) -> dict:
        assert body is not None
        calls.append(body)
        return {"url": CHECKOUT_URL}

    monkeypatch.setattr(billing, "_request", fake_request)
    monkeypatch.setenv(billing.PRICE_ENV, "price_old")
    assert billing.create_checkout(1, SUCCESS_URL, CANCEL_URL) == CHECKOUT_URL
    monkeypatch.setenv(billing.PRICE_ENV, "price_new")
    assert billing.create_checkout(1, SUCCESS_URL, CANCEL_URL) == CHECKOUT_URL
    assert calls[0]["line_items[0][price]"] == "price_old"
    assert calls[1]["line_items[0][price]"] == "price_new"


def test_live_key_on_the_form_stays_on_the_account_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.SECRET_ENV, "sk_live_secret")
    monkeypatch.delenv(billing.PRICE_ENV, raising=False)

    def fake_request(*_args: object, **_kwargs: object) -> dict:
        raise AssertionError("live key must not call Stripe")

    monkeypatch.setattr(billing, "_request", fake_request)
    status, page, headers = deploy.ui_request(
        "POST",
        "/billing/checkout",
        _body({}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert headers == []
    assert _account_message(page) == (
        "Refusing a live Stripe key. Use a test key (sk_test_...)."
    )
    assert store.plan_for(user_id).status == "trial"


def test_live_mode_uses_a_live_key_and_price(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(billing.LIVE_ENV, "1")
    monkeypatch.delenv(billing.PRICE_ENV, raising=False)
    calls: list[tuple[object, ...]] = []

    def fake_request(*args: object, **_kwargs: object) -> dict:
        calls.append(args)
        return {"url": CHECKOUT_URL}

    monkeypatch.setattr(billing, "_request", fake_request)
    monkeypatch.setenv(billing.SECRET_ENV, "sk_test_example")
    with pytest.raises(billing.BillingError, match="sk_live_"):
        billing.create_checkout(1, SUCCESS_URL, CANCEL_URL)
    monkeypatch.setenv(billing.SECRET_ENV, "rk_live_secret")
    with pytest.raises(billing.BillingError, match="CLOUDEASE_STRIPE_PRICE_ID"):
        billing.create_checkout(1, SUCCESS_URL, CANCEL_URL)
    monkeypatch.setenv(billing.SECRET_ENV, "sk_live_example")
    with pytest.raises(billing.BillingError, match="CLOUDEASE_STRIPE_PRICE_ID"):
        billing.create_checkout(1, SUCCESS_URL, CANCEL_URL)
    assert calls == []

    monkeypatch.setenv(billing.PRICE_ENV, "price_live_monthly")
    assert billing.create_checkout(4, SUCCESS_URL, CANCEL_URL) == CHECKOUT_URL
    assert calls[0][2] == "sk_live_example"
    body = calls[0][3]
    assert isinstance(body, dict)
    assert body["line_items[0][price]"] == "price_live_monthly"
    assert "line_items[0][price_data][unit_amount]" not in body
    monkeypatch.setenv(billing.SECRET_ENV, "rk_live_secret")
    assert billing.create_checkout(4, SUCCESS_URL, CANCEL_URL) == CHECKOUT_URL
    assert calls[1][2] == "rk_live_secret"
    restricted = calls[1][3]
    assert isinstance(restricted, dict)
    assert restricted["line_items[0][price]"] == "price_live_monthly"
    monkeypatch.setenv(billing.LIVE_ENV, "true")
    assert billing.live_mode() is True
    monkeypatch.setenv(billing.LIVE_ENV, "0")
    assert billing.live_mode() is False


def test_plan_label_names_the_trial_and_the_price() -> None:
    soon = datetime.now(UTC) + timedelta(days=6, hours=2)
    ends = soon.strftime("%Y-%m-%d %H:%M:%S UTC")
    trial = accounts.Plan(status="trial", trial_ends=ends, expired=False)
    assert (
        accounts.plan_label(trial)
        == "Your trial: 6 days left. Subscribe to keep deploying."
    )
    one = datetime.now(UTC) + timedelta(days=1, hours=2)
    one_ends = one.strftime("%Y-%m-%d %H:%M:%S UTC")
    assert (
        accounts.plan_label(
            accounts.Plan(status="trial", trial_ends=one_ends, expired=False)
        )
        == "Your trial: 1 day left. Subscribe to keep deploying."
    )
    short = datetime.now(UTC) + timedelta(hours=3)
    short_ends = short.strftime("%Y-%m-%d %H:%M:%S UTC")
    assert (
        accounts.plan_label(
            accounts.Plan(status="trial", trial_ends=short_ends, expired=False)
        )
        == "Your trial: less than 1 day left. Subscribe to keep deploying."
    )
    unread = accounts.Plan(status="trial", trial_ends="not-a-date", expired=False)
    assert (
        accounts.plan_label(unread) == "Your trial is on. Subscribe to keep deploying."
    )
    past = accounts.Plan(
        status="trial", trial_ends="2000-01-01 00:00:00 UTC", expired=False
    )
    assert accounts.plan_label(past) == "Your trial ended. Subscribe to keep deploying."
    ended = accounts.Plan(status="inactive", trial_ends=ends, expired=True)
    assert (
        accounts.plan_label(ended) == "Your trial ended. Subscribe to keep deploying."
    )
    active = accounts.Plan(status="active", trial_ends="", expired=False)
    assert accounts.plan_label(active) == "Active. $7/month."
    inactive = accounts.Plan(status="inactive", trial_ends="", expired=False)
    assert accounts.plan_label(inactive) == "Inactive."
    grace = accounts.Plan(
        status="active",
        trial_ends="",
        expired=False,
        grace_until=ends,
    )
    assert accounts.plan_label(grace) == (
        "Your last payment did not go through. You can still deploy for 6 days."
    )
    one_grace = accounts.Plan(
        status="active",
        trial_ends="",
        expired=False,
        grace_until=one_ends,
    )
    assert accounts.plan_label(one_grace) == (
        "Your last payment did not go through. You can still deploy for 1 day."
    )
    short_grace = accounts.Plan(
        status="active",
        trial_ends="",
        expired=False,
        grace_until=short_ends,
    )
    assert accounts.plan_label(short_grace) == (
        "Your last payment did not go through. "
        "You can still deploy for less than 1 day."
    )
    paused = accounts.Plan(
        status="inactive",
        trial_ends="",
        expired=False,
        grace_until="2000-01-01 00:00:00 UTC",
    )
    assert accounts.plan_label(paused) == (
        "Your payment is still unpaid. Deploys are paused."
    )
    assert "Stripe" not in accounts.plan_label(trial)
    assert "Stripe" not in accounts.plan_label(active)
    assert "Stripe" not in accounts.plan_label(grace)


def test_return_activates_only_a_paid_session_for_this_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    before = store.plan_for(user_id)
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)
    session = {
        "mode": "subscription",
        "status": "complete",
        "payment_status": "paid",
        "client_reference_id": str(user_id),
        "customer": CUSTOMER,
        "subscription": SUBSCRIPTION,
    }

    def fake_request(
        method: str, path: str, _key: str, body: dict[str, str] | None = None
    ) -> dict:
        assert method == "GET"
        assert path == f"/v1/checkout/sessions/{SESSION}"
        assert body is None
        return session

    monkeypatch.setattr(billing, "_request", fake_request)
    status, page, _headers = deploy.ui_request(
        "GET",
        "/billing/return?session_id=not-a-session",
        "",
        _cookie(token),
        store,
    )
    assert status == 400
    assert _account_message(page) == "Checkout session id must start with cs_."
    assert store.plan_for(user_id) == before

    session["client_reference_id"] = "999"
    status, page, headers = deploy.ui_request(
        "GET",
        f"/billing/return?session_id={SESSION}",
        "",
        _cookie(token),
        store,
    )
    assert status == 400
    assert headers == []
    assert _account_message(page) == "Checkout did not complete for this account."
    assert store.plan_for(user_id) == before

    session["client_reference_id"] = str(user_id)
    session["payment_status"] = "unpaid"
    status, page, _headers = deploy.ui_request(
        "GET",
        f"/billing/return?session_id={SESSION}",
        "",
        _cookie(token),
        store,
    )
    assert status == 400
    assert _account_message(page) == "Checkout did not complete for this account."
    assert store.plan_for(user_id) == before

    session["payment_status"] = "paid"
    status, _page, headers = deploy.ui_request(
        "GET",
        f"/billing/return?session_id={SESSION}",
        "",
        _cookie(token),
        store,
    )
    assert status == 303
    assert dict(headers)["Location"] == "/account"
    plan = store.plan_for(user_id)
    assert plan.status == "active"
    assert plan.stripe_customer_id == CUSTOMER
    assert plan.trial_ends == ""
    assert store.stripe_ids(user_id) == (CUSTOMER, SUBSCRIPTION)
    assert store.can_deploy(user_id)


def test_portal_redirects_when_a_customer_is_stored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    calls: list[object] = []

    def fake_request(*args: object, **_kwargs: object) -> dict:
        calls.append(args)
        return {"url": PORTAL_URL}

    monkeypatch.setattr(billing, "_request", fake_request)
    status, page, headers = deploy.ui_request(
        "GET", "/billing/portal", "", _cookie(token), store
    )
    assert status == 400
    assert headers == []
    assert _account_message(page) == (
        "No Stripe subscription is stored for this account yet."
    )
    assert calls == []

    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)
    status, _page, headers = deploy.ui_request(
        "GET", "/billing/portal", "", _cookie(token), store
    )
    assert status == 303
    assert dict(headers)["Location"] == PORTAL_URL
    assert calls[0][0] == "POST"
    assert calls[0][1] == "/v1/billing_portal/sessions"
    assert calls[0][3] == {"customer": CUSTOMER, "return_url": CANCEL_URL}

    def fail(*_args: object, **_kwargs: object) -> dict:
        raise billing.BillingError("No such customer")

    monkeypatch.setattr(billing, "_request", fail)
    status, page, headers = deploy.ui_request(
        "GET", "/billing/portal", "", _cookie(token), store
    )
    assert status == 400
    assert headers == []
    assert _account_message(page) == "No such customer"
    assert store.plan_for(user_id).status == "active"


def test_active_plan_hides_subscribe_and_shows_manage_billing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    connection = sqlite3.connect(store.path)
    connection.execute(
        "UPDATE users SET stripe_subscription_id = '' WHERE id = ?",
        (user_id,),
    )
    connection.commit()
    connection.close()

    def fail(*_args: object, **_kwargs: object) -> dict:
        raise AssertionError("a customer without a subscription is not polled")

    monkeypatch.setattr(billing, "_request", fail)
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert '<a href="/billing/portal">Manage billing</a>' in page
    assert ">Subscribe</button>" not in page
    assert 'name="plan"' not in page

    status, page, headers = deploy.ui_request(
        "POST",
        "/billing/checkout",
        _body({}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert headers == []
    assert _account_message(page) == "This account already has an active plan."

    monkeypatch.setenv("CLOUDEASE_PLAN_OVERRIDE", "1")
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert 'name="plan" value="trial"' in page
    assert ">Subscribe</button>" not in page
    assert "Manage billing" not in page


def test_webhook_activates_and_rejects_a_bad_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    event = {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "mode": "subscription",
                "status": "complete",
                "payment_status": "paid",
                "client_reference_id": str(user_id),
                "customer": CUSTOMER,
                "subscription": SUBSCRIPTION,
            }
        },
    }
    status, page = _post_webhook(store, event)
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id).status == "active"
    assert store.stripe_ids(user_id) == (CUSTOMER, SUBSCRIPTION)

    store.set_plan(user_id, "trial")
    assert store.stripe_ids(user_id) == (CUSTOMER, SUBSCRIPTION)
    before = store.plan_for(user_id)
    payload = json.dumps(event)
    stamp = int(time.time())
    status, page, _headers = deploy.ui_request(
        "POST",
        "/stripe/webhook",
        payload,
        None,
        store,
        signature=f"t={stamp},v1={'0' * 64}",
    )
    assert status == 400
    assert page == "Stripe webhook signature does not match."
    assert store.plan_for(user_id) == before

    status, page, _headers = deploy.ui_request(
        "POST", "/stripe/webhook", payload, None, store, signature=""
    )
    assert status == 400
    assert page == "Missing Stripe-Signature header."

    status, page = _post_webhook(
        store, event, stamp=int(time.time()) - billing.SIGNATURE_TOLERANCE - 1
    )
    assert status == 400
    assert page == "Stripe webhook timestamp is too old."
    assert store.plan_for(user_id) == before

    monkeypatch.delenv(billing.WEBHOOK_ENV, raising=False)
    status, page = _post_webhook(store, event, signature="t=1,v1=abc")
    assert status == 400
    assert "CLOUDEASE_STRIPE_WEBHOOK_SECRET" in page
    assert store.plan_for(user_id) == before


def test_webhook_ignores_unknown_users_and_other_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _token, user_id = _registered(tmp_path)
    before = store.plan_for(user_id)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    status, page = _post_webhook(
        store,
        {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "mode": "subscription",
                    "status": "complete",
                    "payment_status": "paid",
                    "client_reference_id": "999",
                    "customer": "cus_missing",
                    "subscription": SUBSCRIPTION,
                }
            },
        },
    )
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id) == before

    status, page = _post_webhook(
        store, {"type": "invoice.paid", "data": {"object": {"id": "in_test"}}}
    )
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id) == before

    payload = "not-json"
    status, page, _headers = deploy.ui_request(
        "POST",
        "/stripe/webhook",
        payload,
        None,
        store,
        signature=_sign(payload, WEBHOOK, int(time.time())),
    )
    assert status == 400
    assert page == "Stripe webhook body is not JSON."


def test_deleted_subscription_blocks_deploy_and_keeps_destroy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    site = tmp_path / "notes"
    site.mkdir()
    monkeypatch.setattr(deploy.Path, "home", lambda: tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    store.record_deploy(
        user_id,
        "notes",
        os.path.realpath(site),
        "https://d111.cloudfront.net",
    )
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    deploy_id = store.list_deploys(user_id)[0].id
    calls: list[str] = []

    def fake_deploy(_folder: Path, **_kwargs: object) -> str:
        calls.append("deploy")
        return "https://d111.cloudfront.net"

    def fake_destroy(_folder: Path, **_kwargs: object) -> None:
        calls.append("destroy")

    monkeypatch.setattr(deploy, "deploy", fake_deploy)
    monkeypatch.setattr(deploy, "destroy", fake_destroy)
    status, page = _post_webhook(
        store,
        {
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": SUBSCRIPTION,
                    "customer": CUSTOMER,
                    "status": "active",
                }
            },
        },
    )
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id).status == "inactive"
    assert store.can_deploy(user_id) is False
    assert store.stripe_ids(user_id) == (CUSTOMER, SUBSCRIPTION)

    status, form, _headers = deploy.ui_request(
        "POST",
        "/",
        _body({"folder": str(site), "waf": "1"}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert form.split('id="plan-block">', 1)[1].split("</p>", 1)[0] == (
        accounts.INACTIVE_MESSAGE
    )
    status, page, _headers = deploy.ui_request(
        "POST",
        "/redeploy",
        _body({"deploy_id": str(deploy_id)}, token),
        _cookie(token),
        store,
    )
    assert status == 400
    assert _account_message(page) == accounts.INACTIVE_MESSAGE
    status, page, _headers = deploy.ui_request(
        "POST",
        "/destroy",
        _body({"deploy_id": str(deploy_id)}, token),
        _cookie(token),
        store,
    )
    assert status == 200
    assert page.split('id="confirm-site">', 1)[1].split("</p>", 1)[0] == "notes"
    assert calls == []


def test_subscription_update_uses_the_stored_customer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    status, page = _post_webhook(
        store,
        {
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": SUBSCRIPTION,
                    "customer": {"id": CUSTOMER},
                    "status": "past_due",
                }
            },
        },
    )
    assert status == 200
    assert page == "ok"
    plan = store.plan_for(user_id)
    assert plan.status == "active"
    assert plan.grace_until
    assert store.can_deploy(user_id) is True
    assert "did not go through" in accounts.plan_label(plan)
    assert billing.plan_from_subscription({"status": "trialing"}) == "active"
    assert billing.plan_from_subscription({"status": "unpaid"}) == "grace"
    assert billing.plan_from_subscription({"status": "incomplete"}) == "grace"
    assert billing.plan_from_subscription({"status": "past_due"}) == "grace"
    assert billing.plan_from_subscription({"status": "canceled"}) == "inactive"
    assert (
        billing.plan_from_subscription({"status": "incomplete_expired"}) == "inactive"
    )


def test_account_page_polls_a_stored_subscription(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    calls: list[str] = []

    def fake_request(
        _method: str, path: str, _key: str, _body: dict[str, str] | None = None
    ) -> dict:
        calls.append(path)
        return {"id": SUBSCRIPTION, "customer": CUSTOMER, "status": "canceled"}

    monkeypatch.setattr(billing, "_request", fake_request)
    status, _page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert calls == []
    assert store.plan_for(user_id).status == "trial"

    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    monkeypatch.delenv(billing.SECRET_ENV, raising=False)
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert calls == []
    assert store.plan_for(user_id).status == "active"
    assert "Could not" not in page

    monkeypatch.setenv(billing.SECRET_ENV, SECRET)

    def fail(
        _method: str, _path: str, _key: str, _body: dict[str, str] | None = None
    ) -> dict:
        raise billing.BillingError("Could not reach Stripe: timed out")

    monkeypatch.setattr(billing, "_request", fail)
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert store.plan_for(user_id).status == "active"
    assert "Could not reach Stripe" not in page

    monkeypatch.setattr(billing, "_request", fake_request)
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    assert calls == [f"/v1/subscriptions/{SUBSCRIPTION}"]
    plan = store.plan_for(user_id)
    assert plan.status == "inactive"
    assert page.split('id="plan">', 1)[1].split("</p>", 1)[0] == accounts.plan_label(
        plan
    )
    assert '<a href="/billing/portal">Manage billing</a>' in page
    assert ">Subscribe</button>" in page


def test_request_path_must_stay_on_the_stripe_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rejected = (
        ("GET", "/v1/subscriptions/sub_test?expand=1"),
        ("GET", "/v1/subscriptions/../../admin"),
        ("GET", "v1/subscriptions/sub_test"),
        ("GET", "/v1/charges"),
        ("GET", "/v1/customers/cus_test_ada"),
        ("GET", "/v1/checkout/sessions/cs_test_ada/extra"),
        ("POST", "/v1/subscriptions/sub_test_ada"),
        ("GET", "https://evil.example/v1/checkout/sessions"),
        ("POST", "/v1/checkout/sessions?x=1"),
    )
    for method, path in rejected:
        with pytest.raises(
            billing.BillingError, match="Stripe request path is not valid."
        ):
            billing._request(method, path, SECRET)

    seen: list[str] = []

    class _Response(io.BytesIO):
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    def fake_urlopen(
        request: billing.urllib.request.Request, timeout: int = 15
    ) -> _Response:
        assert timeout == 15
        seen.append(request.full_url)
        return _Response(b'{"id": "ok"}')

    monkeypatch.setattr(billing.urllib.request, "urlopen", fake_urlopen)
    assert billing._request("GET", f"/v1/checkout/sessions/{SESSION}", SECRET) == {
        "id": "ok"
    }
    assert billing._request("GET", f"/v1/subscriptions/{SUBSCRIPTION}", SECRET) == {
        "id": "ok"
    }
    assert billing._request("POST", "/v1/checkout/sessions", SECRET, {}) == {"id": "ok"}
    assert billing._request("POST", "/v1/billing_portal/sessions", SECRET, {}) == {
        "id": "ok"
    }
    assert seen == [
        f"https://api.stripe.com/v1/checkout/sessions/{SESSION}",
        f"https://api.stripe.com/v1/subscriptions/{SUBSCRIPTION}",
        "https://api.stripe.com/v1/checkout/sessions",
        "https://api.stripe.com/v1/billing_portal/sessions",
    ]


def test_stripe_http_error_uses_the_stripe_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = b'{"error":{"message":"No such customer"}}'

    def fake_urlopen(_request: object, timeout: int = 15) -> None:
        assert timeout == 15
        raise HTTPError(
            "https://api.stripe.com/v1/billing_portal/sessions",
            400,
            "Bad Request",
            None,
            io.BytesIO(raw),
        )

    monkeypatch.setattr(billing.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(billing.BillingError, match="No such customer"):
        billing._request(
            "POST",
            "/v1/billing_portal/sessions",
            SECRET,
            {"customer": CUSTOMER},
        )


def test_webhook_header_is_read_from_the_http_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    event = {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "mode": "subscription",
                "status": "complete",
                "payment_status": "paid",
                "client_reference_id": str(user_id),
                "customer": CUSTOMER,
                "subscription": SUBSCRIPTION,
            }
        },
    }
    payload = json.dumps(event)
    server = deploy.make_server("127.0.0.1", 0, accounts=store)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request(
            "POST",
            "/stripe/webhook",
            body=payload.encode(),
            headers={"Stripe-Signature": _sign(payload, WEBHOOK, int(time.time()))},
        )
        response = conn.getresponse()
        body = response.read().decode()
        status = response.status
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert status == 200
    assert body == "ok"
    assert store.plan_for(user_id).status == "active"


def test_logged_out_billing_pages_ask_for_login(tmp_path: Path) -> None:
    store = _store(tmp_path)
    status, page, _headers = deploy.ui_request(
        "POST", "/billing/checkout", _body({}), None, store
    )
    assert status == 200
    assert _login_message(page) == "Log in to see your account."
    status, page, _headers = deploy.ui_request(
        "GET", "/billing/return?session_id=cs_test_ada", "", None, store
    )
    assert status == 200
    assert _login_message(page) == "Log in to see your account."
    status, page, _headers = deploy.ui_request(
        "GET", "/billing/portal", "", None, store
    )
    assert status == 200
    assert _login_message(page) == "Log in to see your account."


def test_empty_stripe_ids_do_not_clear_a_stored_customer(tmp_path: Path) -> None:
    store, _token, user_id = _registered(tmp_path)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    store.set_stripe_billing(
        user_id, customer_id="", subscription_id="", plan="inactive"
    )
    assert store.stripe_ids(user_id) == (CUSTOMER, SUBSCRIPTION)
    assert store.plan_for(user_id).status == "inactive"
    assert store.plan_for(user_id).trial_ends == ""
    assert store.plan_for(user_id).grace_until == ""


def _grace_at(store: accounts.AccountStore, user_id: int, when: str) -> None:
    connection = sqlite3.connect(store.path)
    connection.execute(
        "UPDATE users SET billing_grace_until = ? WHERE id = ?",
        (when, user_id),
    )
    connection.commit()
    connection.close()


def test_checkout_sends_the_customer_email(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _store(tmp_path)
    token = store.register("ada", PASSWORD, PASSWORD, "Ada@Example.com")
    user_id, _name = _user(store, token)
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)
    seen: dict[str, object] = {}

    def fake_request(
        _method: str, _path: str, _key: str, body: dict[str, str] | None = None
    ) -> dict:
        seen["body"] = body
        return {"url": CHECKOUT_URL}

    monkeypatch.setattr(billing, "_request", fake_request)
    status, _page, _headers = deploy.ui_request(
        "POST",
        "/billing/checkout",
        _body({}, token),
        _cookie(token),
        store,
    )
    assert status == 303
    body = seen["body"]
    assert isinstance(body, dict)
    assert body["customer_email"] == "Ada@Example.com"
    assert "customer" not in body

    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id="",
        plan="inactive",
    )
    status, _page, _headers = deploy.ui_request(
        "POST",
        "/billing/checkout",
        _body({}, token),
        _cookie(token),
        store,
    )
    assert status == 303
    again = seen["body"]
    assert isinstance(again, dict)
    assert again["customer"] == CUSTOMER
    assert "customer_email" not in again


def test_duplicate_webhook_does_not_overwrite_a_later_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )

    def event(event_id: str, status: str) -> dict:
        return {
            "id": event_id,
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": SUBSCRIPTION,
                    "customer": CUSTOMER,
                    "status": status,
                }
            },
        }

    status, page = _post_webhook(store, event("evt_past", "past_due"))
    assert status == 200
    assert page == "ok"
    first = store.plan_for(user_id)
    assert first.status == "active"
    assert first.grace_until
    assert store.can_deploy(user_id) is True
    status, page = _post_webhook(store, event("evt_past_again", "past_due"))
    assert status == 200
    assert store.plan_for(user_id).grace_until == first.grace_until
    status, page = _post_webhook(store, event("evt_past", "past_due"))
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id).grace_until == first.grace_until

    status, page = _post_webhook(store, event("evt_paid", "active"))
    assert status == 200
    assert store.plan_for(user_id).status == "active"
    assert store.plan_for(user_id).grace_until == ""
    status, page = _post_webhook(store, event("evt_past", "unpaid"))
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id).status == "active"
    assert store.plan_for(user_id).grace_until == ""


def test_event_notice_names_refunds_and_disputes() -> None:
    refunds = (
        "charge.refunded",
        "refund.created",
        "refund.updated",
        "refund.failed",
    )
    disputes = (
        "charge.dispute.created",
        "charge.dispute.updated",
        "charge.dispute.closed",
        "charge.dispute.funds_withdrawn",
        "charge.dispute.funds_reinstated",
    )
    for kind in refunds:
        assert billing.event_notice({"type": kind}) == ("stripe_refund", kind)
    for kind in disputes:
        assert billing.event_notice({"type": kind}) == ("stripe_dispute", kind)
    assert billing.event_notice({"type": "customer.subscription.updated"}) is None


def test_refund_and_dispute_events_stay_on_the_current_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    store, _token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    charge = "ch_secret_refund_91"
    refund = {
        "id": "evt_refund",
        "type": "charge.refunded",
        "data": {
            "object": {
                "id": charge,
                "customer": CUSTOMER,
                "amount": 4242,
            }
        },
    }
    status, page = _post_webhook(store, refund)
    assert status == 200
    assert page == "ok"
    logged = capsys.readouterr().err
    assert "CloudEase event=stripe_refund type=charge.refunded" in logged
    assert charge not in logged
    assert CUSTOMER not in logged
    assert "4242" not in logged
    assert store.plan_for(user_id).status == "active"
    status, page = _post_webhook(store, refund)
    assert status == 200
    assert page == "ok"
    assert capsys.readouterr().err == ""

    dispute = {
        "id": "evt_dispute",
        "type": "charge.dispute.created",
        "data": {
            "object": {"id": "dp_secret_dispute", "charge": charge, "amount": 4242}
        },
    }
    status, page = _post_webhook(store, dispute)
    assert status == 200
    logged = capsys.readouterr().err
    assert "CloudEase event=stripe_dispute type=charge.dispute.created" in logged
    assert "dp_secret_dispute" not in logged
    assert charge not in logged
    assert store.plan_for(user_id).status == "active"
    assert store.stripe_event_seen("evt_refund") is True
    assert store.stripe_event_seen("evt_dispute") is True


def test_failed_webhook_apply_is_not_claimed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _token, user_id = _registered(tmp_path)
    monkeypatch.setenv(billing.WEBHOOK_ENV, WEBHOOK)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    calls = {"n": 0}
    real = store.set_stripe_billing

    def fail_once(*args: object, **kwargs: object) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.Error("disk")
        real(*args, **kwargs)

    monkeypatch.setattr(store, "set_stripe_billing", fail_once)
    event = {
        "id": "evt_fail",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": SUBSCRIPTION,
                "customer": CUSTOMER,
                "status": "canceled",
            }
        },
    }
    status, page = _post_webhook(store, event)
    assert status == 500
    assert page == "unavailable"
    assert "disk" not in page
    assert store.stripe_event_seen("evt_fail") is False
    assert store.plan_for(user_id).status == "active"
    status, page = _post_webhook(store, event)
    assert status == 200
    assert page == "ok"
    assert store.plan_for(user_id).status == "inactive"
    assert store.stripe_event_seen("evt_fail") is True


def test_grace_allows_deploys_until_it_ends(tmp_path: Path) -> None:
    store, _token, user_id = _registered(tmp_path)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    store.set_plan(user_id, "trial")
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="grace",
    )
    trial = store.plan_for(user_id)
    assert trial.status == "trial"
    assert trial.grace_until
    assert store.can_deploy(user_id) is True
    _grace_at(store, user_id, "2000-01-01 00:00:00 UTC")
    still = store.plan_for(user_id)
    assert still.status == "trial"
    assert still.grace_until == ""
    assert store.can_deploy(user_id) is True

    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="grace",
    )
    open_grace = store.plan_for(user_id)
    assert open_grace.status == "active"
    assert store.can_deploy(user_id) is True
    _grace_at(store, user_id, "2000-01-01 00:00:00 UTC")
    closed = store.plan_for(user_id)
    assert closed.status == "inactive"
    assert closed.grace_until == "2000-01-01 00:00:00 UTC"
    assert store.can_deploy(user_id) is False
    assert accounts.plan_label(closed) == (
        "Your payment is still unpaid. Deploys are paused."
    )


def test_account_poll_gives_past_due_a_grace_period(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, token, user_id = _registered(tmp_path)
    store.set_stripe_billing(
        user_id,
        customer_id=CUSTOMER,
        subscription_id=SUBSCRIPTION,
        plan="active",
    )
    monkeypatch.setenv(billing.SECRET_ENV, SECRET)

    def fake_request(
        _method: str, path: str, _key: str, _body: dict[str, str] | None = None
    ) -> dict:
        assert path == f"/v1/subscriptions/{SUBSCRIPTION}"
        return {"id": SUBSCRIPTION, "customer": CUSTOMER, "status": "past_due"}

    monkeypatch.setattr(billing, "_request", fake_request)
    status, page, _headers = deploy.ui_request(
        "GET", "/account", "", _cookie(token), store
    )
    assert status == 200
    plan = store.plan_for(user_id)
    assert plan.status == "active"
    assert plan.grace_until
    assert store.can_deploy(user_id) is True
    assert "did not go through" in page
    assert "Manage billing" in page
    assert "Subscribe" not in page
