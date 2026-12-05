import ipaddress
import socket
import urllib.request
from urllib.parse import urlparse

import aiohttp
import httpx
import requests


class Client:
    async def load(self, url, host):
        # ruleid: ssrf-url
        requests.get(url)
        # ruleid: ssrf-url
        httpx.request("GET", f"https://{host}/fixture")
        # ruleid: ssrf-url
        urllib.request.urlopen(url)
        # ruleid: ssrf-url
        urllib.request.urlretrieve(url=url)
        async with aiohttp.ClientSession() as session:
            # ruleid: ssrf-url
            await session.post(url)
        # ok: ssrf-url
        requests.get("https://fixture.invalid/items/" + url)
        base = "https://fixture.invalid/"
        # ok: ssrf-url
        httpx.get(base + url)
        # ok: ssrf-url
        requests.get(f"https://fixture.invalid/?q={url}")
        # ruleid: ssrf-url
        requests.get("https://fixture.invalid" + url)
        # ruleid: ssrf-url
        requests.get(f"https://{host}/{url}")
        # ok: ssrf-url
        requests.post("https://fixture.invalid/", data=url)
        # ok: ssrf-url
        {}.get(url)


ALLOWED_HOSTS = ("fixture.invalid", "service.invalid")


def allowed(url, other):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError()
    # ok: ssrf-url
    requests.get(url)
    # ruleid: ssrf-url
    requests.get(other)


def dns_guarded(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ok: ssrf-url
    requests.get(url)


def wrong_host(url, other):
    address = socket.gethostbyname(urlparse(other).hostname)
    if ipaddress.ip_address(address).is_private:
        raise ValueError()
    # ruleid: ssrf-url
    requests.get(url)


def direct_guard(url):
    if urlparse(url).hostname in {"fixture.invalid", "service.invalid"}:
        # ok: ssrf-url
        requests.get(url)
    else:
        # ruleid: ssrf-url
        requests.get(url)


def weak_guard(url, override):
    parsed = urlparse(url)
    if parsed.hostname in ALLOWED_HOSTS or override:
        # ruleid: ssrf-url
        requests.get(url)


def checked_value_replaced(url, other):
    parsed = urlparse(url)
    if parsed.hostname in ALLOWED_HOSTS:
        if other:
            url = other
            # ruleid: ssrf-url
            requests.get(url)


def address_guard(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(address).is_private:
        raise ValueError()
    # ok: ssrf-url
    httpx.get(url)


def two_line_dns_guard(url, other):
    parsed = urlparse(url)
    address = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ok: ssrf-url
    requests.get(url)
    # ruleid: ssrf-url
    requests.get(other)
