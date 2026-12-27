"""Outgoing web requests that cannot be pointed at this machine or its private network.

Users supply addresses (webhooks, links, hostnames). Without this check they could
make the server call internal services. Each address is resolved once, checked, and
then used for the connection, so a changing DNS answer cannot get around the check.
"""
import asyncio
import ipaddress
import socket

import httpx

from config import settings


class BlockedAddress(httpx.RequestError, OSError):
    """The address is private, local or cannot be used."""


def public_ip(host: str, port: int | None = None) -> str:
    """Return a public IP for host, or raise BlockedAddress."""
    try:
        infos = socket.getaddrinfo(host.strip("[]"), port or 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise BlockedAddress(f"Could not resolve {host}") from exc
    ips = [info[4][0] for info in infos]
    if not settings.ALLOW_PRIVATE_TARGETS:
        for ip in ips:
            address = ipaddress.ip_address(ip.split("%")[0])
            address = getattr(address, "ipv4_mapped", None) or address
            if not address.is_global or address.is_multicast:
                raise BlockedAddress(f"{host} is not a public address")
    return ips[0]


def is_public_host(host: str) -> bool:
    try:
        public_ip(host)
        return True
    except BlockedAddress:
        return False


class GuardedTransport(httpx.AsyncHTTPTransport):
    """Checks every request, including each step of a redirect."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme not in {"http", "https"}:
            raise BlockedAddress("Only http and https are allowed")
        host = request.url.host
        ip = await asyncio.to_thread(public_ip, host, request.url.port)
        request.extensions = {**request.extensions, "sni_hostname": host}
        request.url = request.url.copy_with(host=ip)
        return await super().handle_async_request(request)
