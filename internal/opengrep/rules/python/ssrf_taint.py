import http.client
import ipaddress
import os
import socket
import urllib.request
from urllib.parse import quote, urlparse

import aiohttp
import curl_cffi.requests
import httpx
import pycurl
import requests
import urllib3
from playwright.sync_api import sync_playwright


class Client:
    def __init__(self):
        self.session = requests.Session()
        self.client = httpx.AsyncClient()
        self.pool = urllib3.PoolManager()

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
        # ruleid: ssrf-url
        self.session.get(url)
        # ruleid: ssrf-url
        await self.client.post(url)
        # ruleid: ssrf-url
        self.pool.request("GET", url)
        # ruleid: ssrf-url
        urllib3.request("GET", url)
        # ruleid: ssrf-url
        urllib3.PoolManager().request("GET", url)
        # ruleid: ssrf-url
        http.client.HTTPSConnection(host)
        c = pycurl.Curl()
        # ruleid: ssrf-url
        c.setopt(pycurl.URL, url)
        # ruleid: ssrf-url
        curl_cffi.requests.get(url)
        with sync_playwright() as p:
            page = p.chromium.launch().new_page()
            # ruleid: ssrf-url
            page.goto(url)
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


def dns_guarded_no_redirects(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ok: ssrf-url
    requests.get(url, allow_redirects=False)


def dns_guarded_httpx_default(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ok: ssrf-url
    httpx.get(url)


def dns_guarded_httpx_typed_param(url, client: httpx.Client):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ok: ssrf-url
    client.get(url)


class SafeHttpxService:
    client = httpx.Client()

    def fetch(self, url):
        address = socket.gethostbyname(urlparse(url).hostname)
        if not ipaddress.ip_address(address).is_global:
            return
        # ok: ssrf-url
        return self.client.get(url)


def dns_guarded_requests_default_redirect(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ruleid: ssrf-url
    requests.get(url)


def dns_guarded_httpx_follow_redirects(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ruleid: ssrf-url
    httpx.get(url, follow_redirects=True)


def dns_guarded_combined_flags(url):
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
    # ok: ssrf-url
    httpx.get(url)


def dns_guarded_incomplete_flags(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(address)
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        raise ValueError("blocked")
    # ruleid: ssrf-url
    httpx.get(url)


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


def bare_is_private_rejected(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(address).is_private:
        raise ValueError()
    # ruleid: ssrf-url
    httpx.get(url)


def two_line_dns_guard(url, other):
    parsed = urlparse(url)
    address = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(address).is_global:
        return
    # ok: ssrf-url
    requests.get(url, allow_redirects=False)
    # ruleid: ssrf-url
    requests.get(other, allow_redirects=False)


def single_host(url, other):
    if urlparse(url).hostname != "127.0.0.1":
        raise ValueError()
    # ok: ssrf-url
    requests.get(url)
    # ruleid: ssrf-url
    requests.get(other)


def single_host_branch(url, override):
    parsed = urlparse(url)
    if parsed.hostname == "127.0.0.1":
        # ok: ssrf-url
        requests.get(url)
    if parsed.hostname == "127.0.0.1" or override:
        # ruleid: ssrf-url
        requests.get(url)


def single_host_rebound(url, other):
    if urlparse(url).hostname != "127.0.0.1":
        raise ValueError()
    url = other
    # ruleid: ssrf-url
    requests.get(url)


BASE_API = "http://127.0.0.1/api/v1"


def constant_fstring(value):
    # ok: ssrf-url
    requests.get(f"{BASE_API}/search?q={value}")
    # ruleid: ssrf-url
    requests.get(f"http://{value}/search")


def shadowed_base(BASE_API, value):
    # ruleid: ssrf-url
    requests.get(f"{BASE_API}/search?q={value}")


def constant_fstring_many(value, count):
    # ok: ssrf-url
    requests.get(f"{BASE_API}/search?q={value}&count={count}")


def incomplete_constant_authority(value):
    base = "http://127.0.0.1"
    # ruleid: ssrf-url
    requests.get(f"{base}{value}")


def rebound_constant_base(value, host):
    base = BASE_API
    base = host
    # ruleid: ssrf-url
    requests.get(f"{base}/search?q={value}")


def constant_lookup(key):
    query = "SELECT value FROM records WHERE id = ?"
    row = db.execute(query, (key,)).fetchone()
    # ok: ssrf-url
    requests.get(row["value"])
    # ruleid: ssrf-url
    requests.get(key)


def fixed_relative_base(item, host):
    with httpx.Client(base_url="https://fixture.invalid") as client:
        # ok: ssrf-url
        client.get(f"/v1/items/{item}")
        # ok: ssrf-url
        client.get("/v1/items/" + item)
        # ruleid: ssrf-url
        client.get(f"//{host}/v1")
        # ruleid: ssrf-url
        client.get(f"{item}/v1")
    with httpx.Client(base_url=host) as client:
        # ruleid: ssrf-url
        client.get(f"/v1/items/{item}")


async def fixed_async_base(item):
    async with httpx.AsyncClient(base_url="https://fixture.invalid") as client:
        # ok: ssrf-url
        await client.get(f"/v1/items/{item}")


DEFAULT_API = "https://fixture.invalid"
ENV_BASE = os.environ.get("API_URL", DEFAULT_API).rstrip("/")


def _api() -> str:
    return os.environ.get("API_URL", DEFAULT_API).rstrip("/")


async def helper_env_base(chain_id, address):
    async with httpx.AsyncClient(base_url=_api()) as c:
        # ok: ssrf-url
        await c.get(f"/v1/contract/{chain_id}/{address}")
        # ok: ssrf-url
        await c.get(f"/v1.0/contract/{chain_id}/{address}")
        # ok: ssrf-url
        await c.get(f"/contract?address={address}")
        # ok: ssrf-url
        await c.request("GET", f"/v1/contract/{chain_id}/{address}")
        # ok: ssrf-url
        await c.get("/v1/contract/{}".format(address))
        # ok: ssrf-url
        await c.get("/v1/contract/%s" % address)
        path = f"/v1/contract/{chain_id}/{address}"
        # ok: ssrf-url
        await c.get(path)


async def helper_defined_after(item):
    async with httpx.AsyncClient(base_url=_api_after()) as c:
        # ok: ssrf-url
        await c.get(f"/v1/items/{item}")
    async with aiohttp.ClientSession(base_url=_api_multiline()) as session:
        # ok: ssrf-url
        await session.get(f"/v1/items/{item}")


def _api_after() -> str:
    """Configured base URL."""
    return os.getenv("API_URL") or "https://fixture.invalid"


def _api_multiline() -> str:
    url = os.environ.get("API_URL", "https://fixture.invalid")
    return url.rstrip("/")


async def env_const_base(item):
    async with httpx.AsyncClient(base_url=ENV_BASE) as c:
        # ok: ssrf-url
        await c.get(f"/v1/items/{item}")
    async with httpx.AsyncClient(base_url=os.environ["API_URL"]) as c:
        # ok: ssrf-url
        await c.get(f"/v1/items/{item}")


class FixedBaseClient:
    def __init__(self):
        self.http = httpx.AsyncClient(base_url=_api())

    async def fetch(self, item, host):
        # ok: ssrf-url
        await self.http.get(f"/v1/items/{item}")
        # ruleid: ssrf-url
        await self.http.get(f"//{host}/v1")


async def unsafe_relative_paths(item, host):
    async with httpx.AsyncClient(base_url=_api()) as c:
        # ruleid: ssrf-url
        await c.get(f"/{item}")
        # ruleid: ssrf-url
        await c.get(f"//{host}/v1")
        # ruleid: ssrf-url
        await c.get(f"/../{item}")
        # ruleid: ssrf-url
        await c.get(f"{item}/v1")
        # ruleid: ssrf-url
        await c.get(item)


def _api_param(host):
    return host


def helper_takes_arg(host, item):
    with httpx.Client(base_url=_api_param(host)) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


def closure_shadow_api(host, item):
    def _api():
        return host

    with httpx.Client(base_url=_api()) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


def param_shadow_api(_api, item):
    with httpx.Client(base_url=_api()) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


def param_shadow_env(ENV_BASE, item):
    with httpx.Client(base_url=ENV_BASE) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


def _api_dynamic():
    return get_untrusted_url()


def _api_branching(flag=False):
    if flag:
        return get_untrusted_url()
    return "https://fixture.invalid"


def dynamic_helper_base(item):
    with httpx.Client(base_url=_api_dynamic()) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url=_api_branching()) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


def env_tainted_fallback(host, item, override):
    with httpx.Client(base_url=os.environ.get("API_URL", host)) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url=os.getenv("API_URL") or host) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url=os.getenv("API_URL", "https://fixture.invalid") or host) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url=os.getenv("API_URL") + host) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url=host or "https://fixture.invalid") as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url=host if override else "https://fixture.invalid") as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")
    with httpx.Client(base_url="https://fixture.invalid") as c:
        # ruleid: ssrf-url
        c.get(host + ("/v1/items/" + item))
        # ruleid: ssrf-url
        c.get(host + "/v1/items/{}".format(item))


def reassigned_with_client(host, item):
    with httpx.Client(base_url="https://fixture.invalid") as client:
        client = httpx.Client(base_url=host)
        # ruleid: ssrf-url
        client.get(f"/v1/items/{item}")


def mutated_base_url(host, item):
    client = httpx.Client(base_url="https://fixture.invalid")
    client.base_url = host
    # ruleid: ssrf-url
    client.get(f"/v1/items/{item}")


def reassigned_path(item, host, override):
    with httpx.Client(base_url=_api()) as c:
        path = f"/v1/items/{item}"
        if override:
            path = host
        # ruleid: ssrf-url
        c.get(path)


MOD_SESSION = httpx.Client(base_url="https://fixture.invalid")


def mod_session_safe(item):
    # ok: ssrf-url
    MOD_SESSION.get(f"/v1/items/{item}")


def shadowed_mod_session(host, item):
    with httpx.Client(base_url=host) as MOD_SESSION:
        # ruleid: ssrf-url
        MOD_SESSION.get(f"/v1/items/{item}")


def nested_with_shadow(host, item):
    with httpx.Client(base_url="https://fixture.invalid") as client:
        with httpx.Client(base_url=host) as client:
            # ruleid: ssrf-url
            client.get(f"/v1/items/{item}")


def conditional_path_taint(item, host, flag):
    with httpx.Client(base_url=_api()) as c:
        if flag:
            path = f"/v1/items/{item}"
        else:
            path = host
        # ruleid: ssrf-url
        c.get(path)


class ReboundFieldClient:
    def __init__(self):
        self.http = httpx.AsyncClient(base_url="https://fixture.invalid")

    def override(self, host):
        self.http.base_url = host

    async def fetch(self, item):
        # ruleid: ssrf-url
        await self.http.get(f"/v1/items/{item}")


class ReassignedFieldClient:
    def __init__(self):
        self.http = httpx.AsyncClient(base_url="https://fixture.invalid")

    def override(self, host):
        self.http = httpx.AsyncClient(base_url=host)

    async def fetch(self, item):
        # ruleid: ssrf-url
        await self.http.get(f"/v1/items/{item}")


class ClsAttrReassigned:
    http = httpx.AsyncClient(base_url="https://fixture.invalid")

    def override(self, host):
        self.http = httpx.AsyncClient(base_url=host)

    async def fetch(self, item):
        # ruleid: ssrf-url
        await self.http.get(f"/v1/items/{item}")


def rebind_mod_session(host, item):
    MOD_SESSION = httpx.Client(base_url=host)
    # ruleid: ssrf-url
    MOD_SESSION.get(f"/v1/items/{item}")


def bypass_cross_arg(item, host):
    with httpx.Client(base_url="https://fixture.invalid") as c:
        # ruleid: ssrf-url
        c.request("/v1/x/" + item, host)
        # ruleid: ssrf-url
        c.request("/v1/x/" + item, url=host)
        # ruleid: ssrf-url
        c.post(host, "/v1/items/" + item)
        # ruleid: ssrf-url
        c.post(host, "/v1/items/{}".format(item))
        # ruleid: ssrf-url
        c.post(host, "/v1/items/%s" % item)


def bypass_fstring_compound(item, host, override):
    with httpx.Client(base_url="https://fixture.invalid") as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}" if not override else host)
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}" and host)
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}".replace("/v1/items/", host))
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}".lstrip("/v1/items/"))
        path = f"/v1/items/{item}" if not override else host
        # ruleid: ssrf-url
        c.get(path)
        # ruleid: ssrf-url
        c.get(f"/\\{host}/v1")
        # ruleid: ssrf-url
        c.get(f"/@{host}/v1")


class ReassignedInInit:
    def __init__(self, host, use_custom=False):
        self.http = httpx.AsyncClient(base_url="https://fixture.invalid")
        if use_custom:
            self.http = httpx.AsyncClient(base_url=host)

    async def fetch(self, item):
        # ruleid: ssrf-url
        await self.http.get(f"/v1/items/{item}")


class ReverseClsAttrReassigned:
    def override(self, host):
        self.http = httpx.AsyncClient(base_url=host)

    async def fetch(self, item):
        # ruleid: ssrf-url
        await self.http.get(f"/v1/items/{item}")

    http = httpx.AsyncClient(base_url="https://fixture.invalid")


def same_fn_with_shadow(host, item):
    client = httpx.Client(base_url="https://fixture.invalid")
    with httpx.Client(base_url=host) as client:
        # ruleid: ssrf-url
        client.get(f"/v1/items/{item}")


def augmented_env_base(host, item):
    base = os.environ.get("API_URL", "https://fixture.invalid")
    base += host
    with httpx.Client(base_url=base) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


def param_shadow_lit(DEFAULT_API, item):
    with httpx.Client(base_url=DEFAULT_API) as c:
        # ruleid: ssrf-url
        c.get(f"/v1/items/{item}")


class StrippedHelperFieldClient:
    def __init__(self):
        self.http = httpx.AsyncClient(base_url=_api().rstrip("/"))

    async def fetch(self, item):
        # ok: ssrf-url
        await self.http.get(f"/v1/items/{item}")


async def aiohttp_sessionless_and_aliases(url, item):
    import aiohttp as ah
    import requests as rq
    from aiohttp import ClientSession as AioSession
    from httpx import AsyncClient as HxAsyncClient
    from pycurl import Curl, URL
    from requests import Session as ReqSession, get as req_get
    from urllib3 import PoolManager

    # ruleid: ssrf-url
    await aiohttp.get(url)
    # ruleid: ssrf-url
    await aiohttp.post(url)
    # ruleid: ssrf-url
    await aiohttp.request("GET", url)
    # ruleid: ssrf-url
    await ah.request("POST", url=url)
    # ok: ssrf-url
    await aiohttp.get("https://fixture.invalid/items/" + item)
    # ruleid: ssrf-url
    req_get(url)
    # ruleid: ssrf-url
    rq.get(url)
    sess = ReqSession()
    # ruleid: ssrf-url
    sess.post(url)
    async with AioSession() as aio_s:
        # ruleid: ssrf-url
        await aio_s.get(url)
    async with HxAsyncClient(base_url="https://fixture.invalid") as hx_c:
        # ok: ssrf-url
        await hx_c.get(f"/v1/items/{item}")
        # ruleid: ssrf-url
        await hx_c.get(url)
    pool = PoolManager()
    # ruleid: ssrf-url
    pool.request("GET", url)
    curl = Curl()
    # ruleid: ssrf-url
    curl.setopt(URL, url)


async def aiohttp_sessionless_ip_guarded(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ok: ssrf-url
    return await aiohttp.get(url, allow_redirects=False)


async def aiohttp_sessionless_ip_guarded_default_redirect(url):
    address = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("blocked")
    # ruleid: ssrf-url
    return await aiohttp.request("GET", url)


def from_requests_import_get(url):
    from requests import get

    # ruleid: ssrf-url
    return get(url)


SSRF_CONFIGURED_BASE = os.environ.get("SSRF_TEST_BASE", "https://fixture.invalid")


def encoded_path_segment(environment_id):
    # ok: ssrf-url
    requests.get(f"{SSRF_CONFIGURED_BASE}/environments/{quote(environment_id, safe='')}")
    # ok: ssrf-url
    requests.get(SSRF_CONFIGURED_BASE + "/environments/" + quote(environment_id, safe=""))


def encoded_whole_url_still_unsafe(environment_id):
    # ruleid: ssrf-url
    requests.get(quote(environment_id, safe=""))
    # ruleid: ssrf-url
    requests.get(f"https://{quote(environment_id, safe='')}")


def unencoded_path_and_tainted_base_still_unsafe(base_url, environment_id):
    # ruleid: ssrf-url
    requests.get(f"{base_url}/environments/{environment_id}")
    # ruleid: ssrf-url
    requests.get(f"{base_url}/environments/{quote(environment_id, safe='')}")
