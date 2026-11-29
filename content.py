import ipaddress
import socket

import requests
from bs4 import BeautifulSoup as bs
from requests.adapters import HTTPAdapter
from urllib.parse import urljoin, urlparse
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util.connection import create_connection

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; PhishDetector/1.0)"}
MAX_REDIRECTS = 5
MAX_HTML_BYTES = 50_000


class UnsafeDestinationError(ValueError):
    pass


def validate_url(url: str) -> None:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise UnsafeDestinationError("URL is malformed") from exc

    if parsed.scheme not in ("http", "https") or not hostname:
        raise UnsafeDestinationError("Only valid HTTP and HTTPS URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeDestinationError("URLs containing credentials are not allowed")

    hostname = hostname.rstrip(".").lower()
    if hostname == "localhost" or hostname.endswith((".localhost", ".local")):
        raise UnsafeDestinationError("Local hostnames are not allowed")

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise UnsafeDestinationError("URL points to a non-public IP address")

    expected_port = 443 if parsed.scheme == "https" else 80
    if port not in (None, expected_port):
        raise UnsafeDestinationError("Only standard HTTP and HTTPS ports are allowed")


def _public_addresses(host: str, port: int) -> list[str]:
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            raise
        addresses = {
            ipaddress.ip_address(result[4][0].split("%", 1)[0])
            for result in results
        }

    if not addresses or any(not address.is_global for address in addresses):
        raise UnsafeDestinationError("URL points to a non-public IP address")
    return [str(address) for address in sorted(addresses, key=lambda item: (item.version, int(item)))]


class _PinnedConnectionMixin:
    def __init__(self, *args, pinned_ip: str, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        # Connect to the checked address while retaining the original host for TLS and Host.
        return create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
            source_address=self.source_address,
            socket_options=self.socket_options,
        )


class _PinnedHTTPConnection(_PinnedConnectionMixin, HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedConnectionMixin, HTTPSConnection):
    pass


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PublicHTTPAdapter(HTTPAdapter):
    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        validate_url(request.url)
        parsed = urlparse(request.url)

        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise UnsafeDestinationError("URL contains an invalid port") from exc

        if proxies:
            raise UnsafeDestinationError("Proxy connections are not allowed")

        pinned_ip = _public_addresses(parsed.hostname, port)[0]
        pool_kwargs = {"pinned_ip": pinned_ip}
        if parsed.scheme == "https":
            _, tls_kwargs = self.build_connection_pool_key_attributes(request, verify, cert)
            pool_kwargs.update(tls_kwargs)
            pool_kwargs.update({
                "server_hostname": parsed.hostname,
                "assert_hostname": parsed.hostname,
            })

        pool_type = _PinnedHTTPSConnectionPool if parsed.scheme == "https" else _PinnedHTTPConnectionPool
        return pool_type(parsed.hostname, port=port, **pool_kwargs)


def fetch_page(url: str, timeout: int = 5) -> dict:
    validate_url(url)
    result = {
        "reachable": False,
        "final_url": url,
        "redirect_count": 0,
        "tls_valid": False,
        "status_code": 0,
        "html": "",
    }
    try:
        with requests.Session() as session:
            session.trust_env = False
            adapter = _PublicHTTPAdapter()
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            current_url = url

            for redirects in range(MAX_REDIRECTS + 1):
                response = session.get(
                    current_url,
                    headers=HEADERS,
                    timeout=timeout,
                    allow_redirects=False,
                    verify=True,
                    stream=True,
                )
                result.update({
                    "reachable": True,
                    "final_url": current_url,
                    "redirect_count": redirects,
                    "uses_https": urlparse(current_url).scheme == "https",
                    "status_code": response.status_code,
                })

                location = response.headers.get("Location")
                if response.is_redirect and location and redirects < MAX_REDIRECTS:
                    current_url = urljoin(current_url, location)
                    response.close()
                    continue

                body = bytearray()
                for chunk in response.iter_content(chunk_size=8192):
                    body.extend(chunk[:MAX_HTML_BYTES - len(body)])
                    if len(body) >= MAX_HTML_BYTES:
                        break
                encoding = response.encoding or "utf-8"
                try:
                    result["html"] = body.decode(encoding, errors="replace")
                except LookupError:
                    result["html"] = body.decode("utf-8", errors="replace")
                response.close()
                break
    except requests.exceptions.SSLError:
        result["uses_https"] = False
        result["reachable"] = True
    except (requests.RequestException, socket.gaierror):
        return result
    return result

def content_features(page: dict) -> dict:
    html = page.get('html', "")
    soup = bs(html, 'html.parser') if html else None

    features = {
        "redirected_cross_domain": False,
        "redirect_count": page.get("redirect_count", 0),
        "has_password_field": False,
        "form_action_offsite": False,
        "favicon_offsite": False,
        "low_link_ratio": False,
        "has_copyright": False,
        "disabled_right_click": False,
    }

    if not soup:
        return features

    orig_domain = urlparse(page['final_url']).netloc

    if soup.find('input', {'type': 'password'}):
        features['has_password_field'] = True

    for form in soup.find_all('form'):
        action = form.get('action', '')
        if action and urlparse(urljoin(page['final_url'], action)).netloc != orig_domain:
            features['form_action_offsite'] = True
            break

    favicon_tag = soup.find('link', rel=lambda r: r and 'icon' in r)
    if favicon_tag:
        href = favicon_tag.get("href", "")
        fav_domain = urlparse(urljoin(page["final_url"], href)).netloc
        if fav_domain and fav_domain != orig_domain:
            features["favicon_offsite"] = True

    all_links = soup.find_all("a", href=True)
    if all_links:
        offsite = sum(
            1 for a in all_links
            if urlparse(urljoin(page["final_url"], a["href"])).netloc not in ("", orig_domain)
        )
        features["low_link_ratio"] = (offsite / len(all_links)) > 0.70

    if "©" in html or "copyright" in html.lower():
        features["has_copyright"] = True

    if "contextmenu" in html.lower() and "return false" in html.lower():
        features["disabled_right_click"] = True

    return features
	
	
def content_score(features: dict) -> float:
    score = 0.0
    if features["has_password_field"]:       score += 0.10
    if features["form_action_offsite"]:      score += 0.35
    if features["favicon_offsite"]:          score += 0.15
    if features["low_link_ratio"]:           score += 0.20
    if features["redirect_count"] > 2:       score += 0.10
    if features["disabled_right_click"]:     score += 0.15
    return min(score, 1.0)
