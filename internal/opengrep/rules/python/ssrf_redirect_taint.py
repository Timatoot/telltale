import http.client
import ipaddress
import socket
import urllib.request
from urllib.parse import urlparse

import aiohttp
import httpx
import requests
import urllib3

ALLOWED_HOSTS = ("fixture.invalid", "service.invalid")


def requests_default_follow(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    return requests.get(url)


def requests_explicit_allow(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ruleid: ssrf-redirect-bypass
    return requests.get(url, allow_redirects=True)


def requests_disabled(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ok: ssrf-redirect-bypass
    return requests.get(url, allow_redirects=False)


def httpx_default_safe(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ok: ssrf-redirect-bypass
    return httpx.get(url)


def httpx_explicit_follow(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    return httpx.get(url, follow_redirects=True)


def httpx_client_default_safe(url):
    with httpx.Client() as client:
        address = socket.gethostbyname(urlparse(url).hostname)
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("blocked")
        # ok: ssrf-redirect-bypass
        return client.get(url)


def httpx_client_follow_ctor(url):
    with httpx.Client(follow_redirects=True) as client:
        address = socket.gethostbyname(urlparse(url).hostname)
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("blocked")
        # ruleid: ssrf-redirect-bypass
        return client.get(url)


def urllib_urlopen_always_follows(url):
    parsed = urlparse(url)
    address = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ruleid: ssrf-redirect-bypass
    return urllib.request.urlopen(url)


async def aiohttp_default_follow(url):
    async with aiohttp.ClientSession() as session:
        address = socket.gethostbyname(urlparse(url).hostname)
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("blocked")
        # ruleid: ssrf-redirect-bypass
        return await session.get(url)


async def aiohttp_disabled(url):
    async with aiohttp.ClientSession() as session:
        address = socket.gethostbyname(urlparse(url).hostname)
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("blocked")
        # ok: ssrf-redirect-bypass
        return await session.get(url, allow_redirects=False)


def urllib3_default_vs_disabled(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    urllib3.request("GET", url)
    # ok: ssrf-redirect-bypass
    urllib3.request("GET", url, redirect=False)


def combined_flags_redirect_bypass(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(address)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    return requests.get(url)


def unguarded_is_not_redirect_bypass(url):
    # ok: ssrf-redirect-bypass
    return requests.get(url)


def bare_is_private_is_not_redirect_bypass(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(address).is_private:
        raise ValueError("blocked")
    # ok: ssrf-redirect-bypass
    return requests.get(url)


def literal_allowlist_clean(url):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    # ok: ssrf-redirect-bypass
    return requests.get(url)


def wrong_var_clean(url, other):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ok: ssrf-redirect-bypass
    return requests.get(other)


def allowlist_before_ip(url):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ok: ssrf-redirect-bypass
    return requests.get(url)


def allowlist_then_rebound(url, other):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    url = other
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    return requests.get(url)


async def aiohttp_sessionless_redirect_cases(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    await aiohttp.get(url)
    # ruleid: ssrf-redirect-bypass
    await aiohttp.post(url)
    # ruleid: ssrf-redirect-bypass
    await aiohttp.request("GET", url)
    # ok: ssrf-redirect-bypass
    await aiohttp.get(url, allow_redirects=False)
    # ok: ssrf-redirect-bypass
    await aiohttp.request("GET", url, allow_redirects=False)


def alias_import_redirect_cases(url):
    import requests as rq
    from requests import Session as ReqSession, get as req_get
    from urllib3 import PoolManager

    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-redirect-bypass
    req_get(url)
    # ok: ssrf-redirect-bypass
    req_get(url, allow_redirects=False)
    # ruleid: ssrf-redirect-bypass
    rq.get(url)
    # ok: ssrf-redirect-bypass
    rq.get(url, allow_redirects=False)
    sess = ReqSession()
    # ruleid: ssrf-redirect-bypass
    sess.get(url)
    # ok: ssrf-redirect-bypass
    sess.get(url, allow_redirects=False)
    pool = PoolManager()
    # ruleid: ssrf-redirect-bypass
    pool.request("GET", url)
    # ok: ssrf-redirect-bypass
    pool.request("GET", url, redirect=False)
