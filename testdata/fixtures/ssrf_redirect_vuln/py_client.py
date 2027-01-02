import urllib3


class ApiClient:
    def fetch(self, target: str) -> str:
        resp = urllib3.request("GET", target)
        return str(resp.status)
