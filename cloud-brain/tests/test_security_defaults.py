"""Checks that the service is closed until it is configured."""
import httpx
import pytest
from fastapi import HTTPException

from api import auth
from services import billing


@pytest.mark.asyncio
@pytest.mark.parametrize("configured", ["", "short", "xarex-admin-secret", "change-me-admin-secret"])
async def test_admin_is_closed_without_a_private_secret(monkeypatch, configured):
    monkeypatch.setattr(auth.settings, "ADMIN_SECRET", configured)
    with pytest.raises(HTTPException):
        await auth.get_admin(configured or "x")


@pytest.mark.asyncio
async def test_private_admin_secret_works(monkeypatch):
    monkeypatch.setattr(auth.settings, "ADMIN_SECRET", "a-long-private-value-123")
    assert await auth.get_admin("a-long-private-value-123")


PAID = {"billpaymentStatus": "1", "billpaymentAmount": "999999.00", "billExternalReferenceNo": "XRX-1"}


@pytest.mark.asyncio
@pytest.mark.parametrize("rows,expected", [([], False), ([{**PAID, "billpaymentStatus": "3"}], False), ([{**PAID, "billpaymentAmount": "0.01"}], False), ([{**PAID, "billExternalReferenceNo": "other"}], False), ([PAID], True), ("No data", False)])
async def test_payment_is_confirmed_with_the_provider(monkeypatch, rows, expected):
    async def post(self, url, **kwargs):
        return httpx.Response(200, json=rows, request=httpx.Request("POST", url))
    monkeypatch.setattr(billing.settings, "TOYYIBPAY_SECRET_KEY", "x")
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    assert await billing.toyyibpay_bill_is_paid("abc123") is expected


def test_other_websites_are_not_allowed_by_default():
    origins = type(auth.settings).model_fields["CORS_ORIGINS"].default
    assert "*" not in origins and "null" not in origins


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "10.0.0.5", "169.254.169.254", "::1"])
def test_private_addresses_are_blocked(host):
    from services.net_guard import is_public_host
    assert not is_public_host(host)


@pytest.mark.asyncio
async def test_link_checker_cannot_reach_this_machine():
    from services.link_analyzer import analyze_url
    result = await analyze_url("http://127.0.0.1:1/")
    assert result["checks"]["reachable"]["ok"] is False
    assert "public address" in result["checks"]["reachable"]["error"]
