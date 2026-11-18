"""Read-only GitHub App collector. Tokens remain in memory and API redirects are never followed."""
from __future__ import annotations

import http.client
import json
import os
import re
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import quote
from typing import Any, Optional


class GitHubCollectorError(RuntimeError):
    pass


class GitHubAppCollector:
    HOST = "api.github.com"
    API_VERSION = "2022-11-28"

    def __init__(self, *, app_id: Optional[str] = None, private_key: Optional[str] = None):
        self.app_id = (app_id if app_id is not None else os.environ.get("COMPLYGUARD_GITHUB_APP_ID", "")).strip()
        key_value = private_key if private_key is not None else os.environ.get("COMPLYGUARD_GITHUB_PRIVATE_KEY", "")
        self.private_key = key_value.replace("\\n", "\n").strip()
        self._connection: Optional[http.client.HTTPSConnection] = None

    @staticmethod
    def _segment(value: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", value) or value in {".", ".."}:
            raise ValueError("Invalid GitHub repository identifier")
        return quote(value, safe="-_.")

    def _app_jwt(self) -> str:
        if not self.app_id or not self.private_key:
            raise GitHubCollectorError("GitHub App credentials are not configured")
        try:
            import jwt
            now = int(time.time())
            return jwt.encode({"iat": now - 30, "exp": now + 8 * 60, "iss": self.app_id},
                              self.private_key, algorithm="RS256")
        except Exception as error:
            raise GitHubCollectorError("GitHub App credentials could not create a signed request") from error

    def _request_json(self, method: str, path: str, *, token: str, payload: Optional[dict[str, Any]] = None,
                      allow_not_found: bool = False) -> tuple[Any, int]:
        if not path.startswith("/app/") and not path.startswith("/repos/"):
            raise GitHubCollectorError("GitHub API path is outside the read-only collector scope")
        if len(path) > 1200 or "\r" in path or "\n" in path:
            raise GitHubCollectorError("GitHub API path is invalid")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
        connection = http.client.HTTPSConnection(self.HOST, timeout=12, context=ssl.create_default_context())
        try:
            connection.request(method, path, body=body, headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": self.API_VERSION,
                "User-Agent": "ComplyGuard-AI-Evidence-Collector",
                "Content-Type": "application/json",
            })
            response = connection.getresponse()
            content = response.read(1_000_001)
            if len(content) > 1_000_000:
                raise GitHubCollectorError("GitHub returned an oversized metadata response")
            if response.status == 404 and allow_not_found:
                return None, response.status
            if response.status < 200 or response.status >= 300:
                # Do not surface provider error bodies: they may contain integration identifiers.
                raise GitHubCollectorError(f"GitHub API returned HTTP {response.status}")
            try:
                result = json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as error:
                raise GitHubCollectorError("GitHub returned invalid JSON") from error
            return result, response.status
        except (OSError, http.client.HTTPException, TimeoutError) as error:
            raise GitHubCollectorError("GitHub could not be reached") from error
        finally:
            connection.close()

    def scan(self, *, installation_id: int, owner: str, repo: str) -> dict[str, Any]:
        if not isinstance(installation_id, int) or isinstance(installation_id, bool) or installation_id < 1:
            raise ValueError("Invalid GitHub installation id")
        owner_segment, repo_segment = self._segment(owner), self._segment(repo)
        app_token = self._app_jwt()
        installation, _ = self._request_json(
            "POST", f"/app/installations/{installation_id}/access_tokens", token=app_token,
            payload={"repositories": [repo], "permissions": {"contents": "read", "administration": "read"}},
        )
        token = installation.get("token") if isinstance(installation, dict) else None
        if not isinstance(token, str) or len(token) < 20:
            raise GitHubCollectorError("GitHub did not issue an installation token")
        prefix = f"/repos/{owner_segment}/{repo_segment}"
        metadata, _ = self._request_json("GET", prefix, token=token)
        branch = metadata.get("default_branch") if isinstance(metadata, dict) else None
        full_name = metadata.get("full_name") if isinstance(metadata, dict) else None
        if not isinstance(branch, str) or not branch or len(branch) > 200 or str(full_name).casefold() != f"{owner}/{repo}".casefold():
            raise GitHubCollectorError("GitHub repository identity could not be verified")
        branch_segment = quote(branch, safe="-_.")
        commits, _ = self._request_json("GET", f"{prefix}/commits?per_page=1&sha={branch_segment}", token=token)
        if (not isinstance(commits, list) or not commits or not isinstance(commits[0].get("sha"), str)
                or not re.fullmatch(r"[0-9a-fA-F]{40,64}", commits[0]["sha"])):
            raise GitHubCollectorError("GitHub did not return a repository revision")
        tree, _ = self._request_json("GET", f"{prefix}/git/trees/{commits[0]['sha']}?recursive=1", token=token)
        if not isinstance(tree, dict) or tree.get("truncated") or not isinstance(tree.get("tree"), list):
            raise GitHubCollectorError("GitHub repository tree was truncated or invalid; no absence claim was recorded")
        paths = {str(item.get("path", "")) for item in tree["tree"] if isinstance(item, dict)}
        files = {filename: filename in paths for filename in ("MODEL_CARD.md", "SECURITY.md")}
        protection, protection_status = self._request_json(
            "GET", f"{prefix}/branches/{branch_segment}/protection", token=token, allow_not_found=True,
        )
        protected = protection_status == 200
        if protected and not isinstance(protection, dict):
            raise GitHubCollectorError("GitHub returned invalid branch protection metadata")
        return {
            "source": "GitHub App repository metadata",
            "repository": full_name,
            "repository_url": f"https://github.com/{owner}/{repo}",
            "default_branch": branch,
            "commit_sha": commits[0]["sha"],
            "files": files,
            "branch_protection": {
                "enabled": protected,
                "required_pull_request_reviews": bool((protection or {}).get("required_pull_request_reviews")) if protected else False,
                "required_status_checks": bool((protection or {}).get("required_status_checks")) if protected else False,
            },
            "permission_scope": "Read-only repository metadata, contents, and branch protection",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "review_status": "PENDING_HUMAN_REVIEW",
            "limitations": [
                "A missing file or branch-protection response is a repository observation, not a compliance conclusion.",
                "The collector reads repository metadata and a path-only Git tree; it does not fetch file contents or secret values.",
            ],
        }
