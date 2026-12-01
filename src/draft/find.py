"""Get the Sigma rule a defender pointed at: a local path, or a GitHub URL.

Turning "the okta mfa one" into a path is the agent's job (it can search the checkout); DRAFT only needs the
file. A GitHub URL is fetched read-only and kept under ~/.draft/rules/, and the run records where it came from.
"""

from __future__ import annotations

import re
from pathlib import Path

from .home import home

_GITHUB_BLOB = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/(?:blob|raw)/(.+)$")
_ALLOWED_HOSTS = ("https://raw.githubusercontent.com/", "https://gist.githubusercontent.com/")


class RuleNotFound(Exception):
    pass


def raw_url(url: str) -> str:
    """github.com/<owner>/<repo>/blob/<ref>/<path> → raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>."""
    url = url.split("?")[0].split("#")[0]
    m = _GITHUB_BLOB.match(url)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    if url.startswith(_ALLOWED_HOSTS):
        return url
    raise RuleNotFound(f"only GitHub URLs are fetched (github.com/…/blob/…, raw.githubusercontent.com/…): {url}")


def fetch(url: str, timeout_s: float = 30.0) -> Path:
    import httpx
    raw = raw_url(url)
    name = raw.rsplit("/", 1)[-1]
    if not name.endswith((".yml", ".yaml")):
        raise RuleNotFound(f"{url} is not a .yml Sigma rule")
    try:
        r = httpx.get(raw, timeout=timeout_s, follow_redirects=False)
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise RuleNotFound(f"could not fetch {raw}: {e}") from e
    out = home() / "rules" / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(r.text)
    return out


def find_rule(ref: str) -> tuple[Path, str | None]:
    """(local file, source URL or None)."""
    ref = ref.strip().strip("'\"")
    if ref.startswith(("http://", "https://")):
        return fetch(ref), ref
    p = Path(ref).expanduser()
    if p.is_file():
        return p, None
    raise RuleNotFound(f"{ref} is not a file. Give a path to a Sigma rule .yml or a GitHub URL to one")
