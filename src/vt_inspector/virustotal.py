import base64
import os

import httpx

from .iocs import normalize_ioc

VT_BASE = os.getenv(
    "VT_API_BASE",
    "https://www.virustotal.com/api/v3"
)

class VirusTotalError(Exception):
    pass


class VirusTotalClient:
    def __init__(self, api_key=None):
        self.api_key = api_key or os.getenv("VT_API_KEY")
        if not self.api_key:
            raise VirusTotalError("VT_API_KEY is not configured")

    @staticmethod
    def url_id(url):
        return base64.urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("ascii").rstrip("=")

    async def lookup(self, kind, indicator):
        kind = str(kind).lower()
        if kind == "hash":
            detected_kind, indicator = normalize_ioc(indicator, "auto")
            if detected_kind not in ("md5", "sha1", "sha256"):
                raise ValueError("VirusTotal file lookups require an MD5, SHA-1, or SHA-256 hash")
        elif kind in ("md5", "sha1", "sha256", "url", "ip", "domain"):
            _, indicator = normalize_ioc(indicator, kind)

        endpoints = {
            "hash": f"files/{indicator}",
            "md5": f"files/{indicator}",
            "sha1": f"files/{indicator}",
            "sha256": f"files/{indicator}",
            "url": f"urls/{self.url_id(indicator)}",
            "ip": f"ip_addresses/{indicator}",
            "domain": f"domains/{indicator}"
        }

        if kind not in endpoints:
            raise ValueError("Unsupported VirusTotal lookup type")

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(20.0, connect=5.0),
                follow_redirects=False
            ) as client:
                response = await client.get(
                    f"{VT_BASE}/{endpoints[kind]}",
                    headers={"x-apikey": self.api_key}
                )

            if response.status_code == 401:
                raise VirusTotalError("Invalid API key")

            if response.status_code == 403:
                raise VirusTotalError("API access forbidden")

            if response.status_code == 404:
                raise VirusTotalError("Indicator not found")

            if response.status_code == 429:
                raise VirusTotalError("VirusTotal rate limit exceeded")

            response.raise_for_status()
            return response.json()

        except httpx.TimeoutException as exc:
            raise VirusTotalError("VirusTotal request timed out") from exc
        except httpx.HTTPError as exc:
            raise VirusTotalError(
                f"VirusTotal network error: {exc}"
            ) from exc
