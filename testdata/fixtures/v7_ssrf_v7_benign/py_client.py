import requests


class SafeApiClient:
    def fetch(self, target: str) -> str:
        return requests.get(target, allow_redirects=False).text
