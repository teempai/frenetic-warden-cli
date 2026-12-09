"""Stateless HTTP client and secure OS keyring token storage for the `warden` CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx

DEFAULT_API_URL = "https://api.freneticsecurity.com"
_KEYRING_SERVICE = "frenetic-warden-platform"
_KEYRING_USER = "api-token"


class WardenAPIError(RuntimeError):
    """Raised when the Control Plane API returns an HTTP error."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(f"HTTP {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


class TokenStore:
    """Stores the opaque `fwd_live_...` CLI token in OS keyring with 0o600 file fallback."""

    def __init__(self, config_dir: Path | None = None) -> None:
        self.config_dir = config_dir or (Path.home() / ".config" / "frenetic-warden")
        self.token_file = self.config_dir / "session.json"

    def save_token(self, token: str, *, api_url: str) -> str:
        """Persist token securely; returns storage backend label ('keyring' or 'file')."""
        if not os.environ.get("WARDEN_DISABLE_KEYRING"):
            try:
                import keyring

                keyring.set_password(_KEYRING_SERVICE, f"{_KEYRING_USER}:{api_url}", token)
                self._write_meta(api_url=api_url, backend="keyring")
                return "keyring"
            except Exception:
                pass
        self._write_meta(api_url=api_url, backend="file", token=token)
        return "file"

    def load_token(self, *, api_url: str) -> str | None:
        env_tok = os.environ.get("WARDEN_API_TOKEN", "").strip()
        if env_tok and api_url.rstrip("/") == os.environ.get("WARDEN_API_URL", DEFAULT_API_URL).rstrip("/"):
            return env_tok
        if not os.environ.get("WARDEN_DISABLE_KEYRING"):
            try:
                import keyring

                val = keyring.get_password(_KEYRING_SERVICE, f"{_KEYRING_USER}:{api_url}")
                if val:
                    return val.strip()
            except Exception:
                pass
        if self.token_file.is_file():
            try:
                data = json.loads(self.token_file.read_text(encoding="utf-8"))
                tok = str(data.get("token") or "").strip()
                if tok and data.get("api_url", "").rstrip("/") == api_url.rstrip("/"):
                    return tok
            except Exception:
                pass
        return None

    def clear_token(self, *, api_url: str) -> None:
        if not os.environ.get("WARDEN_DISABLE_KEYRING"):
            try:
                import keyring

                keyring.delete_password(_KEYRING_SERVICE, f"{_KEYRING_USER}:{api_url}")
            except Exception:
                pass
        if self.token_file.is_file():
            try:
                meta = json.loads(self.token_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return
            if meta.get("api_url", "").rstrip("/") == api_url.rstrip("/"):
                self.token_file.unlink(missing_ok=True)

    def _write_meta(self, *, api_url: str, backend: str, token: str = "") -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.config_dir, 0o700)
        payload: dict[str, Any] = {"api_url": api_url, "backend": backend}
        if token:
            payload["token"] = token
        fd = os.open(self.token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(payload, indent=2).encode("utf-8"))
        finally:
            os.close(fd)


class WardenAPIClient:
    """Thin synchronous API client talking strictly to the Control Plane API."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        token: str | None = None,
        token_store: TokenStore | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.api_url = (api_url or os.environ.get("WARDEN_API_URL") or DEFAULT_API_URL).rstrip("/")
        self.token_store = token_store or TokenStore()
        self._explicit_token = token
        self._http = http_client

    def _get_token(self) -> str | None:
        return self._explicit_token or self.token_store.load_token(api_url=self.api_url)

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        require_auth: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        headers = {"Accept": "application/json", "User-Agent": "frenetic-warden-cli"}
        if require_auth:
            tok = self._get_token()
            if not tok:
                raise WardenAPIError(401, "Not logged in. Run `warden login` first.")
            headers["Authorization"] = f"Bearer {tok}"

        url = f"{self.api_url}{path}"
        owns = self._http is None
        client = self._http or httpx.Client(timeout=timeout)
        try:
            resp = client.request(method, url, headers=headers, json=json_body, params=params)
        finally:
            if owns:
                client.close()

        if resp.status_code >= 400:
            try:
                detail = str(resp.json().get("detail") or resp.text)
            except Exception:
                detail = resp.text[:300]
            raise WardenAPIError(resp.status_code, detail)
        return resp.json()

    def resolve_repo_id(self, repo_ref: str) -> str:
        """Accept either a repo UUID or `owner/repo` slug and resolve to its UUID."""
        data = self.request("GET", "/v1/repos")
        for r in data.get("repos") or []:
            if r["id"] == repo_ref or r["github_slug"].lower() == repo_ref.lower():
                return str(r["id"])
        raise WardenAPIError(404, f"Repository {repo_ref!r} not found in active workspace.")

    def resolve_infra_target_id(self, target_ref: str) -> str:
        """Accept an infra target UUID, target_key, or display name and resolve to its UUID."""
        data = self.request("GET", "/v1/infra/targets")
        ref_low = target_ref.strip().lower()
        for t in data.get("targets") or []:
            if (
                str(t.get("id") or "") == target_ref
                or str(t.get("target_key") or "").lower() == ref_low
                or str(t.get("name") or "").lower() == ref_low
            ):
                return str(t["id"])
        raise WardenAPIError(404, f"Infrastructure target {target_ref!r} not found in active workspace.")

    def resolve_fix_id(self, fix_ref: str) -> str:
        """Accept either a full fix UUID or an unambiguous short prefix (>=6 chars) and resolve to UUID."""
        cleaned = fix_ref.strip()
        try:
            return str(UUID(cleaned))
        except ValueError:
            pass
        prefix = cleaned.lower()
        if len(prefix) < 6:
            raise WardenAPIError(
                400,
                f"Fix ID prefix {fix_ref!r} is too short; pass at least 6 characters or the full UUID.",
            )
        data = self.request("GET", "/v1/fixes")
        matches = [
            str(fx["id"])
            for fx in (data.get("fixes") or [])
            if str(fx.get("id") or "").lower().startswith(prefix)
        ]
        if not matches:
            raise WardenAPIError(404, f"Fix {fix_ref!r} not found in active workspace.")
        if len(matches) > 1:
            sample = ", ".join(m[:12] for m in matches[:4])
            raise WardenAPIError(
                409,
                f"Fix ID prefix {fix_ref!r} matched {len(matches)} fixes ({sample}); provide more characters.",
            )
        return matches[0]
