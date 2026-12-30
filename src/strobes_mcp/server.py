"""Strobes MCP server — assets, findings and engagements.

Query and manage the Strobes platform from any MCP host: search assets and
vulnerabilities with the Strobes query language, triage findings, comment, and
create assets / findings / engagements. Browser sign-in is shared with the
Strobes CLI. Companion to strobes-agents-mcp (AI agents & workspaces).
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import os
import re
import time
from collections import OrderedDict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin
from typing import Annotated, Any, Literal, Optional

import httpx
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import Field

from . import __version__, auth, render
from . import queries as Q
from .api import ENV_INCOMPLETE, NOT_SIGNED_IN, AuthError, StrobesAPI, StrobesError
from .config import (ConfigError, Profile, clear_login, list_profiles, resolve_profile,
                     set_current_profile)

log = logging.getLogger("strobes_mcp")
_sleep = asyncio.sleep  # indirection so tests can fast-forward polling

INSTRUCTIONS = """\
Strobes is a vulnerability / exposure management platform. These tools read and
manage its assets, findings (vulnerabilities) and engagements (assessments).

Start with `strobes_whoami`. If it says you're not signed in, call `strobes_login`,
show the user the link and code, then call `strobes_login_status` until approved.

Searching: `list_assets` / `list_findings` / `list_engagements` take a DjangoQL
`search_query`: `severity = 5 and state in (0, 1)` (open criticals), `cvss >= 7 and
exploit_available = "true"`, `title ~ "sql"` (contains), `asset.id = 12`,
`asset_tags = "prod"`, `type = 1` (web assets). Strings in quotes, yes/no flags are
strings, relations use dots, no `like`. Codes: severity 1=info…5=critical; finding state
0=new 1=active 2=resolved 3=duplicate 4=not applicable 5=committed 6=accepted risk
7=won't fix; asset type 1=web 2=mobile 3=network 4=cloud 7=code repo. Prefer the
`severity` / `state` / `open_only` / `type` parameters over writing codes by hand;
`strobes_reference` has every table and more examples.

Changes are real: `update_findings` and `update_assets` apply to EVERY record their
query matches — check the match with `list_findings` / `list_assets` first and confirm
with the user.

Custom fields: the create and update tools for assets, findings and engagements take
`custom_fields` as {slug: value}. Slugs are org-specific: call `list_custom_fields` first
for the slugs, types and allowed options, never guess. Updates merge: fields you don't send are kept.

Reports: pick a template with `list_report_templates`, then `generate_report` returns an
`export_id`; poll `get_report` until status is finished and share its `download_url`.
"""

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True,
                     openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                        openWorldHint=True)
WRITE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                   idempotentHint=True, openWorldHint=True)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                              idempotentHint=True, openWorldHint=True)

SearchQuery = Annotated[Optional[str], Field(description=(
    "DjangoQL filter, e.g. 'cvss >= 7 and exploit_available = \"true\"', 'title ~ \"sql\"', "
    "'asset.id = 12'. Omit for all."))]
Page = Annotated[int, Field(ge=1)]
PageSize = Annotated[int, Field(ge=1, le=100)]
CustomFields = Annotated[Optional[dict[str, Any]], Field(description=(
    "Custom-field values by slug, e.g. {\"risk_owner\": \"payments\", \"go_live\": "
    "\"2027-01-31\"}. Slugs are org-specific: get them, and the allowed options, "
    "from list_custom_fields. Choices take the option label, multiple choice a list, user fields a user id "
    "or list of ids."))]


# --------------------------------------------------------------------------
# session state
# --------------------------------------------------------------------------
class Session:
    """Per-process credentials, API clients and the in-flight browser login."""

    def __init__(self) -> None:
        self.profile_override: str | None = None
        self.login: auth.DeviceLogin | None = None
        self.login_task: asyncio.Task | None = None
        # Clients are shared by concurrent requests, so they are never closed while
        # the process runs (closing one could break another request mid-call); the
        # cache is bounded and evicted clients are just dropped.
        self._clients: OrderedDict[tuple, StrobesAPI] = OrderedDict()

    def profile(self, ctx: Context | None = None) -> Profile:
        hdr = _request_profile(ctx)
        if hdr is not None:
            return hdr
        if os.getenv("STROBES_MCP_REQUIRE_HEADER_AUTH"):
            raise AuthError("This server needs per-request credentials: send "
                            "`Authorization: Bearer <Strobes MasterKey>` plus "
                            "`X-Strobes-Url` and `X-Strobes-Organization-Id` headers.")
        return resolve_profile(self.profile_override)

    def api(self, ctx: Context | None = None) -> StrobesAPI:
        p = self.profile(ctx)
        if not p.complete:
            msg = ENV_INCOMPLETE if p.source == "env-incomplete" else NOT_SIGNED_IN
            if self.login and self.login.status == "pending":
                msg = ("Sign-in is in progress — ask the user to approve it at "
                       f"{self.login.verification_url} (code {self.login.user_code}), "
                       "then call `strobes_login_status`.")
            raise AuthError(msg)
        key = (p.graphql_url, p.master_key, p.org_id, p.verify_tls, p.tenant_host)
        client = self._clients.get(key)
        if client is None or client.closed:
            client = StrobesAPI(p)
            self._clients[key] = client
            while len(self._clients) > MAX_CLIENTS:
                _retire(self._clients.popitem(last=False)[1])
        else:
            self._clients.move_to_end(key)
        return client

    def reset_clients(self) -> None:
        """Forget cached clients (after sign-in/out). In-flight calls keep theirs."""
        old, self._clients = self._clients, OrderedDict()
        for c in old.values():
            _retire(c)


MAX_CLIENTS = 64
RETIRE_GRACE_SECONDS = 1800  # longer than any single tool call (max wait is 1800s)


def _retire(client: StrobesAPI) -> None:
    """Close a dropped client later, once calls still using it have finished."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    loop.call_later(RETIRE_GRACE_SECONDS,
                    lambda: loop.create_task(client.aclose()) if not loop.is_closed() else None)
SESSION = Session()


def _http_request(ctx: Context | None) -> Any:
    """The HTTP request behind this tool call, or None over stdio / in-memory."""
    if ctx is None:
        return None
    try:
        return ctx.request_context.request
    except (AttributeError, ValueError, LookupError):
        return None


def _local_only(ctx: Context | None, what: str) -> None:
    """Refuse host-affecting operations to remote (HTTP) clients.

    Over HTTP the stored login belongs to the machine running the server, not to
    the caller — a remote client must not sign it in/out, switch it, or read files
    from its disk.
    """
    if os.getenv("STROBES_MCP_LOCAL_HTTP") and not os.getenv("STROBES_MCP_REQUIRE_HEADER_AUTH"):
        return
    if _http_request(ctx) is not None or os.getenv("STROBES_MCP_TRANSPORT", "stdio") != "stdio":
        raise ToolError(f"{what} is only available when the server runs locally over stdio. "
                        "Remote clients authenticate per request (Authorization: Bearer "
                        "<MasterKey>); sign the host in with `strobes-agents-mcp login`.")


def _env_only_profile() -> Profile:
    """Deployment defaults from env vars only (no stored login)."""
    from .config import _env, _env_base_url, _env_bool

    p = Profile(base_url=_env_base_url() or "",
                org_id=_env("STROBES_ORGANIZATION_ID", "STROBES_ORG_ID", "STROBES_AI_ORG_ID") or "",
                deployment=_env("STROBES_AI_DEPLOYMENT") or "",
                tenant_host=_env("STROBES_TENANT_HOST"))
    tls = _env_bool("STROBES_VERIFY_TLS")
    p.verify_tls = False if _env_bool("STROBES_INSECURE") else (True if tls is None else tls)
    return p


def _allowed_url(url: str, server: Profile) -> bool:
    """Which Strobes URLs a remote client may point this server at (anti-SSRF)."""
    from fnmatch import fnmatch
    from urllib.parse import urlparse

    u = urlparse(url if "://" in url else f"https://{url}")
    host = (u.hostname or "").lower()
    if not host:
        return False
    patterns = [x.strip().lower() for x in os.getenv(
        "STROBES_MCP_ALLOWED_URLS", "*.strobes.co,strobes.co").split(",") if x.strip()]
    if server.host:
        patterns.append(server.host.lower())
    if u.scheme != "https" and host != (server.host or "").lower():
        return False
    return any(fnmatch(host, pat) for pat in patterns)


def _request_profile(ctx: Context | None) -> Profile | None:
    """Credentials sent by a remote client as HTTP headers (streamable-http mode).

    Accepted: ``Authorization: Bearer <MasterKey>`` (or ``X-Strobes-Api-Key``),
    ``X-Strobes-Organization-Id`` and ``X-Strobes-Url``. Missing pieces fall back
    to the server's own configuration.
    """
    req = _http_request(ctx)
    headers = getattr(req, "headers", None)
    if not headers:
        return None
    key = headers.get("x-strobes-api-key")
    authz = headers.get("authorization") or ""
    if not key and authz.lower().startswith(("bearer ", "token ")):
        key = authz.split(None, 1)[1].strip()
    if not key:
        return None
    if os.getenv("STROBES_MCP_REQUIRE_HEADER_AUTH"):
        # never expose the host's stored login (URL/org) — only what the operator
        # configured for the deployment via env
        server = _env_only_profile()
    else:
        server = resolve_profile(SESSION.profile_override)
    url = (headers.get("x-strobes-url") or "").strip()
    if url:
        if not _allowed_url(url, server):
            raise AuthError(f"X-Strobes-Url {url!r} isn't an allowed Strobes URL for this "
                            "server (https and *.strobes.co by default; the operator can "
                            "extend STROBES_MCP_ALLOWED_URLS).")
        p = Profile(base_url=url, verify_tls=server.verify_tls)
    else:
        # single-tenant deployment: the operator configured the URL
        p = Profile(base_url=server.base_url, deployment=server.deployment,
                    verify_tls=server.verify_tls, tenant_host=server.tenant_host)
    p.name = "request"
    p.master_key = key
    p.org_id = headers.get("x-strobes-organization-id") or (server.org_id if not url else "")
    p.workspace_id = headers.get("x-strobes-workspace-id") or None
    p.source = "request"
    return p


def tool(annotations: ToolAnnotations, title: str | None = None):
    """Register an async tool; turn API failures into clean MCP tool errors."""

    def deco(fn):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            try:
                result = await fn(*args, **kwargs)
                if isinstance(result, dict):
                    # compact JSON text (the SDK default pretty-prints, ~30% more
                    # tokens) plus the same data as structuredContent
                    text = json.dumps(result, ensure_ascii=False, separators=(",", ":"),
                                      default=str)
                    return CallToolResult(content=[TextContent(type="text", text=text)],
                                          structuredContent=result)
                return result
            except ToolError:
                raise
            except (StrobesError, ConfigError, auth.LoginError) as e:
                raise ToolError(str(e)) from e
            except httpx.HTTPError as e:
                raise ToolError(f"Network error talking to Strobes: {e}") from e

        return mcp.tool(annotations=annotations, title=title)(wrapper)

    return deco


mcp = FastMCP("strobes", instructions=INSTRUCTIONS, website_url="https://strobes.co")
mcp._mcp_server.version = __version__  # report our version, not the SDK's


# --------------------------------------------------------------------------
# sign-in & session
# --------------------------------------------------------------------------
async def _poll_login_forever(login: auth.DeviceLogin) -> None:
    await auth.wait_for_login(login)  # never raises; failures land in login.status
    if login.status == "approved":
        # use the profile just signed in to, even if it isn't the file's default
        SESSION.profile_override = login.profile
        SESSION.reset_clients()


@tool(WRITE, "Sign in to Strobes")
async def strobes_login(
    ctx: Context,
    url: Annotated[Optional[str], Field(
        description="Strobes URL, e.g. https://acme.strobes.co. Defaults to the URL you're "
                    "signed in to, else https://app.strobes.co (org is picked in the browser).")] = None,
    profile: Annotated[Optional[str], Field(
        description="Profile name to save the sign-in under (default: current profile).")] = None,
    web_url: Annotated[Optional[str], Field(
        description="Web app URL for the approval page if it differs from the API host "
                    "(local dev only, e.g. http://localhost:3000).")] = None,
    open_browser: Annotated[bool, Field(
        description="Open the sign-in page in the local browser.")] = True,
) -> dict[str, Any]:
    """Start a browser sign-in (device flow, like `strobes login`).

    Returns a link and a short code. Show both to the user and ask them to approve
    in the browser (they pick the organization and an optional default
    workspace), then call `strobes_login_status`. Credentials are saved to the
    profile store shared with the Strobes CLI.
    """
    _local_only(ctx, "Signing in")
    current = resolve_profile(profile or SESSION.profile_override)
    name = profile or current.name
    if SESSION.login_task and not SESSION.login_task.done():
        SESSION.login_task.cancel()
    fallback = current if current.base_url else resolve_profile(SESSION.profile_override)
    default_url = current.login_url or (fallback.web_url if fallback.base_url else None)
    login = await auth.start_login(url or default_url, profile=name,
                                   verify_tls=fallback.verify_tls, web_url=web_url,
                                   launch_browser=open_browser)
    SESSION.login = login
    SESSION.login_task = asyncio.create_task(_poll_login_forever(login))
    out = login.public()
    out["next_step"] = (
        f"Ask the user to open {login.verification_url}, check the code "
        f"{login.user_code} matches, pick the organization and click Authorize. "
        "Then call strobes_login_status.")
    return out


@tool(RO, "Check sign-in progress")
async def strobes_login_status(
    ctx: Context,
    wait_seconds: Annotated[int, Field(ge=0, le=300, description=(
        "Wait up to this long for the user to finish approving."))] = 60,
) -> dict[str, Any]:
    """Status of the browser sign-in started by `strobes_login`
    (pending / approved / denied / expired)."""
    _local_only(ctx, "Sign-in status")
    login = SESSION.login
    if login is None:
        p = SESSION.profile(ctx)
        return {"status": "signed_in" if p.complete else "not_started",
                **({"profile": p.name, "email": p.email} if p.complete else {})}
    deadline = time.monotonic() + wait_seconds
    while login.status == "pending" and time.monotonic() < deadline:
        left = int(deadline - time.monotonic())
        await ctx.report_progress(wait_seconds - left, wait_seconds,
                                  f"Waiting for approval (code {login.user_code})")
        await asyncio.sleep(min(2.0, max(0.2, deadline - time.monotonic())))
    out = login.public()
    if login.status == "pending":
        out["next_step"] = "Still waiting for the user — call strobes_login_status again."
    elif login.status == "approved":
        out["next_step"] = "Signed in. Call strobes_whoami or list_findings."
    return out


@tool(RO, "Who am I / connection status")
async def strobes_whoami(ctx: Context) -> dict[str, Any]:
    """Show the active Strobes connection (URL, organization, user) and verify it
    works. Call this first."""
    p = SESSION.profile(ctx)
    remote = p.source == "request" or _http_request(ctx) is not None
    out: dict[str, Any] = {"server_version": __version__, **p.redacted()}
    if remote:
        out.pop("profile", None)
    if not p.complete:
        out.update(signed_in=False, next_step=NOT_SIGNED_IN)
        if not remote:
            out["profiles"] = list_profiles()
        return render.compact(out)
    api = SESSION.api(ctx)
    try:
        data = await api.graphql(Q.ASSETS, {"org": p.org_id, "size": 1}, op="allAssets")
        out.update(signed_in=True, connected=True,
                   has_assets=bool((data.get("allAssets") or {}).get("objects")))
    except AuthError as e:
        out.update(signed_in=False, connected=False, error=str(e))
    profiles = [] if remote else list_profiles()
    if len(profiles) > 1:
        out["profiles"] = profiles
    return render.compact(out)


@tool(WRITE_IDEMPOTENT, "Switch Strobes profile")
async def strobes_use_profile(
    ctx: Context,
    profile: Annotated[str, Field(description="Profile name (see strobes_whoami → profiles).")],
    persist: Annotated[bool, Field(description="Also make it the default for the CLI and "
                                               "future sessions.")] = False,
) -> dict[str, Any]:
    """Switch to another signed-in Strobes organization/profile."""
    _local_only(ctx, "Switching profiles")
    names = {p["profile"] for p in list_profiles()}
    if profile not in names:
        raise ToolError(f"No profile named {profile!r}. Known: {', '.join(sorted(names)) or 'none'}. "
                        "Use strobes_login with profile=... to add one.")
    if persist:
        set_current_profile(profile)
    SESSION.profile_override = profile
    return resolve_profile(profile).redacted()


@tool(DESTRUCTIVE, "Sign out of Strobes")
async def strobes_logout(
    ctx: Context,
    profile: Annotated[Optional[str], Field(description="Profile to sign out (default: current).")] = None,
) -> dict[str, Any]:
    """Forget the stored API key for a profile (also signs the Strobes CLI out of it).
    The key itself stays valid on the server; revoke it in Settings → API access."""
    _local_only(ctx, "Signing out")
    name = profile or resolve_profile(SESSION.profile_override).name
    removed = clear_login(name)
    SESSION.reset_clients()
    return {"profile": name, "signed_out": removed}




# --------------------------------------------------------------------------
# reference data (from the Strobes models; codes are what the API takes/returns)
# --------------------------------------------------------------------------
SEVERITY = {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}
FINDING_STATE = {0: "new", 1: "active", 2: "resolved", 3: "duplicate", 4: "not_applicable",
                 5: "committed", 6: "accepted_risk", 7: "wont_fix"}
FINDING_LEVEL = {1: "code", 2: "web", 3: "mobile", 4: "network", 5: "cloud", 6: "package"}
ASSET_TYPE = {0: "unknown", 1: "web", 2: "mobile", 3: "network", 4: "cloud", 5: "website",
              6: "api_service", 7: "code_repo", 8: "web_server", 9: "db_server",
              10: "container", 11: "container_image", 12: "firewall", 13: "router",
              14: "switch", 15: "network_hub", 16: "printer", 17: "generic_server",
              18: "wireless_access_point", 19: "mail_server", 20: "dns_server",
              21: "dhcp_server", 22: "endpoint", 23: "network_storage", 24: "vm"}
SENSITIVITY = {0: "none", 1: "low", 2: "medium", 3: "high", 4: "critical"}
EXPOSURE = {1: "high", 2: "medium", 3: "low"}
ENGAGEMENT_STATE = {1: "new", 2: "in_progress", 4: "completed", 5: "retest_requested",
                    6: "finished", 7: "on_hold"}
ENGAGEMENT_PARENT_STATE = {0: "open", 1: "closed", 2: "on_hold"}
REPORT_STATUS = {0: "pending", 1: "in_progress", 2: "finished", 3: "failed"}

SeverityName = Literal["info", "low", "medium", "high", "critical"]
StateName = Literal["new", "active", "resolved", "duplicate", "not_applicable", "committed",
                    "accepted_risk", "wont_fix"]
LevelName = Literal["code", "web", "mobile", "network", "cloud", "package"]
_rev = lambda d: {v: k for k, v in d.items()}  # noqa: E731


def _label(table: dict[int, str], code: Any) -> Any:
    try:
        return table.get(int(code), code)
    except (TypeError, ValueError):
        return code


def _and(*parts: str | None) -> str | None:
    parts = [p.strip() for p in parts if p and p.strip()]
    if not parts:
        return None
    return " and ".join(f"({p})" if " or " in p.lower() else p for p in parts)


def _in(field: str, codes: list[int]) -> str:
    return f"{field} = {codes[0]}" if len(codes) == 1 else f"{field} in ({', '.join(map(str, codes))})"


def _code(table: dict[int, str], name: str | None) -> int | None:
    return None if name is None else _rev(table)[name]


def _show_custom_fields(out: dict[str, Any]) -> None:
    """The API calls custom-field values `fields`; tools call them `custom_fields`."""
    out["custom_fields"] = out.pop("fields", None)


def _check_custom_fields(fields: dict[str, Any] | None) -> None:
    """Refuse input the API would silently ignore and still report as a success."""
    if fields is None:
        return
    if not fields:
        raise ToolError("custom_fields must have at least one field.")
    empty = [k for k, v in fields.items() if v is None or v == "" or v == []]
    if empty:
        raise ToolError(f"Strobes can't clear custom fields through the API: {', '.join(empty)}. "
                        "Leave them out, or clear them in the web app.")


_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _was_saved(sent: Any, got: Any) -> bool:
    """Whether a record's value is the one sent, allowing for how Strobes stores it:
    option casing, numeric strings, booleans as text. Dates and user fields come back
    in another shape, so those only need to be present."""
    if got is None:
        return False
    if isinstance(got, bool):
        return str(sent).strip().lower() == str(got).lower()
    if (want := _number(sent)) is not None and (have := _number(got)) is not None:
        return want == have
    if isinstance(got, str) and isinstance(sent, str):
        return bool(_ISO_DATE.fullmatch(got)) or sent.strip().lower() == got.strip().lower()
    if isinstance(got, list) and all(isinstance(v, str) for v in got):
        want_list = sent.split(",") if isinstance(sent, str) else sent
        if isinstance(want_list, list) and all(isinstance(v, str) for v in want_list):
            return {v.strip().lower() for v in want_list} == {v.strip().lower() for v in got}
    return True


def _unsaved_fields(sent: dict[str, Any] | None, records: list[dict[str, Any]]) -> dict[str, Any]:
    """Warn about values a saved record doesn't hold: the API can drop them silently."""
    missing = [k for k, v in (sent or {}).items()
               if not all(_was_saved(v, (r.get("custom_fields") or {}).get(k.strip()))
                          for r in records)]
    if not missing:
        return {}
    return {"custom_fields_not_saved": missing,
            "note": "These fields don't hold the value sent; the record shows what they hold "
                    "now. Check them with list_custom_fields: the slug may be wrong, the field "
                    "inactive, or the value not an option."}


def _paged(key: str, rows: list[Any], node: dict[str, Any], page: int) -> dict[str, Any]:
    out: dict[str, Any] = {key: rows, "count": len(rows), "page": page}
    if node.get("totalCount") is not None:
        out["total"] = node["totalCount"]
    if node.get("hasNext"):
        out["next_page"] = page + 1
    return out


def _asset(a: dict[str, Any] | None) -> dict[str, Any]:
    if not a:
        return {}
    out = render.snake_keys(a)
    _show_custom_fields(out)
    out["type"] = _label(ASSET_TYPE, a.get("type"))
    if "sensitivity" in a:
        out["sensitivity"] = _label(SENSITIVITY, a.get("sensitivity"))
    if "exposed" in a:
        out["exposure"] = _label(EXPOSURE, out.pop("exposed", None))
    if isinstance(a.get("tags"), list):
        out["tags"] = [t.get("name") for t in a["tags"] if isinstance(t, dict)]
    return render.compact(out)


def _finding(b: dict[str, Any] | None) -> dict[str, Any]:
    if not b:
        return {}
    out = render.snake_keys(b)
    _show_custom_fields(out)
    out["severity"] = _label(SEVERITY, b.get("severity"))
    out["state"] = _label(FINDING_STATE, b.get("state"))
    out["level"] = _label(FINDING_LEVEL, out.pop("bug_level", None))
    if isinstance(b.get("bugTags"), list):
        out["tags"] = [t.get("name") for t in b["bugTags"] if isinstance(t, dict)]
        out.pop("bug_tags", None)
    if isinstance(out.get("cve"), list):
        out["cve"] = [c.get("cve_id") for c in out["cve"] if isinstance(c, dict)] or None
    if isinstance(out.get("cwe"), list):
        out["cwe"] = [f"CWE-{c.get('cwe_id')}: {c.get('type')}" for c in out["cwe"]
                      if isinstance(c, dict)] or None
    for k in ("description", "mitigation", "steps_to_reproduce", "evidence"):
        if isinstance(out.get(k), str):
            out[k] = render.truncate(out[k], 6000)
    return render.compact(out)


def _user_name(u: Any) -> str | None:
    if not isinstance(u, dict):
        return None
    return u.get("email") or " ".join(filter(None, [u.get("firstName"), u.get("lastName")])) or None


def _engagement(e: dict[str, Any] | None) -> dict[str, Any]:
    if not e:
        return {}
    out = render.snake_keys(e)
    _show_custom_fields(out)
    custom = e.get("customStatus")
    if isinstance(custom, dict) and custom.get("status"):
        out["state"] = custom["status"]
        cid = str(custom.get("id") or "")
        out["custom_status_id"] = int(cid) if cid.isdigit() else cid or None
    else:
        out["state"] = _label(ENGAGEMENT_STATE, e.get("state"))
    out.pop("custom_status", None)
    out["parent_state"] = _label(ENGAGEMENT_PARENT_STATE, e.get("parentState"))
    assignees = e.get("assignees")
    if isinstance(assignees, list):
        out["assigned_to"] = [_user_name(u) for u in assignees if _user_name(u)]
    out["created_by"] = _user_name(e.get("createdBy"))
    return render.compact(out)


def _report(r: dict[str, Any] | None, web_url: str) -> dict[str, Any]:
    if not r:
        return {}
    out = render.snake_keys(r)
    out["status"] = _label(REPORT_STATUS, r.get("status"))
    out.pop("user", None)
    out["created_by"] = _user_name(r.get("user"))
    template = r.get("template") or {}
    out["template"] = template.get("templateName")
    out["template_id"] = template.get("id")
    file = out.pop("file", None)
    out["download_url"] = urljoin(web_url + "/", file) if file else None
    return render.compact(out)


def _template(t: dict[str, Any] | None) -> dict[str, Any]:
    if not t:
        return {}
    out = render.snake_keys(t)
    if "name" in out:
        out["template_name"] = out.pop("name")
    out.pop("html", None)
    out["built_in"] = int(out.get("id") or 0) <= 0
    return render.compact(out)


HTML_LIMIT = 20000
_NOISE = re.compile(r"<(style|script)\b.*?</\1\s*>", re.S | re.I)
_DATA_URI = re.compile(r"data:[\w/+.-]+;base64,[A-Za-z0-9+/=\s]+")


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.parts.append(" ".join(data.split()))


def _clipped(text: str) -> dict[str, Any]:
    return {"truncated": len(text) > HTML_LIMIT, "content": render.truncate(text, HTML_LIMIT)}


def _template_markup(html: str) -> str:
    return _DATA_URI.sub("data:…", _NOISE.sub("", html)).strip()


def _page_text(html: str) -> str:
    parser = _Text()
    parser.feed(_NOISE.sub("", html))
    parser.close()
    return "\n".join(parser.parts)


def _comment(c: dict[str, Any] | None) -> dict[str, Any]:
    if not c:
        return {}
    out = render.snake_keys(c)
    out.pop("commented_by", None)
    out["by"] = _user_name(c.get("commentedBy"))
    return render.compact(out)


@tool(RO, "Strobes reference codes")
async def strobes_reference() -> dict[str, Any]:
    """Numeric codes Strobes uses in queries and filters: severities, finding states
    and levels, asset types / sensitivity / exposure, engagement states, plus query
    language examples. No API call."""
    return {
        "finding_severity": SEVERITY, "finding_state": FINDING_STATE,
        "finding_level": FINDING_LEVEL, "asset_type": ASSET_TYPE,
        "asset_sensitivity": SENSITIVITY, "asset_exposure": EXPOSURE,
        "engagement_state": ENGAGEMENT_STATE,
        "query_examples": [
            'severity >= 4 and state in (0, 1)        # open high/critical',
            'cvss >= 7 and exploit_available = "true"',
            'title ~ "sql"                            # contains (no `like`)',
            'asset.id = 12   /   asset.name ~ "payments"',
            'finding_tags = "pci"   /   asset_tags = "prod"',
            'due_date < "2027-01-01"',
            'id in (101, 102)                         # exact set, for update_findings',
            'type = 1 and exposed = 1                 # internet-facing web assets',
            'sensitivity >= 3   /   risk_score >= 70'],
        "syntax": ("DjangoQL: = != > >= < <=, ~ (contains), !~, in (...), and/or, quoted "
                   "strings/dates, yes/no flags are strings (\"true\"), relations via dots."),
    }


@tool(RO, "List custom fields")
async def list_custom_fields(
    ctx: Context,
    object: Annotated[Literal["asset", "finding", "engagement"], Field(description=(
        "Which object's custom fields to list."))],
) -> dict[str, Any]:
    """The custom fields this organization defines for assets, findings or engagements:
    slug, name, type, allowed options and whether it's required. Call it before setting
    `custom_fields`. Fields with `editable: false` are filled in by Strobes."""
    api = SESSION.api(ctx)
    rows = (await api.graphql(Q.CUSTOM_FIELDS, {"org": api.profile.org_id,
                                                "module": object.upper()},
                              op="customFields"))["customFields"] or []
    fields = [render.compact({
        "slug": f.get("slug"), "name": f.get("name"), "description": f.get("description"),
        "type": f.get("fieldType"), "options": render.loads(f.get("options")),
        "required": f.get("isRequired"), "editable": f.get("isEditable")}) for f in rows]
    return {"object": object, "custom_fields": fields, "count": len(fields)}


# --------------------------------------------------------------------------
# assets
# --------------------------------------------------------------------------
@tool(RO, "List assets")
async def list_assets(
    ctx: Context,
    search_query: SearchQuery = None,
    type: Annotated[Optional[list[int]], Field(description=(
        "Asset type codes (1=web, 2=mobile, 3=network, 4=cloud, 7=code repo; see "
        "strobes_reference)."))] = None,
    order_by: Annotated[Optional[list[str]], Field(description=(
        "Sort fields, '-' for descending, e.g. ['-risk_score'].")) ] = None,
    page: Page = 1,
    page_size: PageSize = 25,
) -> dict[str, Any]:
    """List / search assets (applications, hosts, cloud resources, repos …)."""
    api = SESSION.api(ctx)
    q = _and(search_query, _in("type", type) if type else None)
    node = (await api.graphql(Q.ASSETS, {"org": api.profile.org_id, "q": q, "page": page,
                                         "size": page_size, "order": order_by},
                              op="allAssets"))["allAssets"] or {}
    return _paged("assets", [_asset(a) for a in node.get("objects") or []], node, page)


@tool(RO, "Get an asset")
async def get_asset(
    ctx: Context,
    asset_id: Annotated[int, Field(description="Numeric asset id.")],
) -> dict[str, Any]:
    """Full detail for one asset."""
    api = SESSION.api(ctx)
    objs = (await api.graphql(Q.ASSET_GET, {"org": api.profile.org_id, "q": f"id = {int(asset_id)}"},
                              op="allAssets"))["allAssets"]["objects"] or []
    if not objs:
        raise ToolError(f"No asset with id {asset_id}.")
    out = _asset(objs[0])
    out["web_url"] = api.profile.app_url(f"assets/{asset_id}")
    return out


@tool(WRITE, "Create an asset")
async def create_asset(
    ctx: Context,
    name: Annotated[str, Field(description="Asset name.")],
    type: Annotated[int, Field(description="Asset type code: 1=web, 2=mobile, 3=network, "
                                           "4=cloud, 7=code repo (see strobes_reference).")],
    url: Annotated[Optional[str], Field(description="URL (web / code assets).")] = None,
    hostname: Annotated[Optional[str], Field(description="Hostname (network assets).")] = None,
    ipaddress: Annotated[Optional[str], Field(description="IP address (network assets).")] = None,
    sensitivity: Annotated[int, Field(ge=0, le=4, description=(
        "Business sensitivity: 0=none, 1=low, 2=medium, 3=high, 4=critical."))] = 2,
    exposure: Annotated[int, Field(ge=1, le=3, description=(
        "Exposure: 1=high (internet-facing), 2=medium, 3=low."))] = 2,
    tags: Annotated[Optional[list[str]], Field(description="Tag names.")] = None,
    cloud_type: Annotated[Optional[int], Field(description="Cloud provider type code.")] = None,
    custom_fields: CustomFields = None,
) -> dict[str, Any]:
    """Create an asset in the organization."""
    _check_custom_fields(custom_fields)
    api = SESSION.api(ctx)
    p = (await api.graphql(Q.CREATE_ASSET, {
        "org": api.profile.org_id, "name": name, "type": type, "url": url,
        "hostname": hostname, "ip": ipaddress, "sensitivity": sensitivity,
        "exposed": exposure, "tags": tags, "cloudType": cloud_type,
        "customFields": custom_fields},
        op="createAsset"))["createAsset"] or {}
    asset = _asset(p.get("asset"))
    return {"created": asset, **_unsaved_fields(custom_fields, [asset])}


MAX_BULK = 200

AllowMany = Annotated[bool, Field(description=(
    f"Required when the query matches more than {MAX_BULK} records."))]


async def _match(api: StrobesAPI, document: str, root: str, noun: str, search_query: str,
                 allow_many: bool) -> None:
    """Check what a bulk update would touch: refuse empty queries, no matches, and more
    than MAX_BULK matches unless allowed."""
    if not search_query.strip():
        raise ToolError(f"search_query must not be empty (it would match every {noun[:-1]}).")
    node = (await api.graphql(document, {"org": api.profile.org_id, "q": search_query,
                                         "size": MAX_BULK}, op=root))[root] or {}
    if not node.get("objects"):
        raise ToolError(f"No {noun} match {search_query!r}; nothing changed.")
    if node.get("hasNext") and not allow_many:
        raise ToolError(f"{search_query!r} matches more than {MAX_BULK} {noun}. Narrow it, "
                        "or pass allow_many=true after confirming with the user.")


def _custom_fields_result(rows: list[dict[str, Any]], fields: dict[str, Any], list_tool: str,
                          payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Report a custom-field update. The API returns the saved records for up to 100
    matches, and nothing for larger ones, which it applies in the background."""
    payload = payload or {}
    if payload.get("queued") or not rows:
        out: dict[str, Any] = {"status": "queued", "note": (
            "Too many matches to update at once: Strobes is applying this in the background. "
            f"Check a few records shortly (see {list_tool}).")}
        if payload.get("matchedCount") is not None:
            out["matched"] = payload["matchedCount"]
        return out
    out = {"applied": len(rows), "updated": rows[:50], **_unsaved_fields(fields, rows)}
    if len(rows) > 50:
        out["truncated"] = True
    return out


@tool(DESTRUCTIVE, "Update assets (custom fields)")
async def update_assets(
    ctx: Context,
    search_query: Annotated[str, Field(description=(
        "Which assets to change, ideally an exact set: 'id = 42', 'id in (1, 2, 3)'. "
        "Every match is updated — check it with list_assets first."))],
    custom_fields: CustomFields,
    allow_many: AllowMany = False,
) -> dict[str, Any]:
    """Set custom-field values on every asset matching `search_query`. Other fields keep
    their values. (The Strobes API can't edit an asset's built-in attributes.)"""
    _check_custom_fields(custom_fields or {})
    api = SESSION.api(ctx)
    await _match(api, Q.ASSET_IDS, "allAssets", "assets", search_query, allow_many)
    op = "bulkUpdateAssetCustomFieldMutation"
    p = (await api.graphql(Q.ASSET_CUSTOM_FIELDS, {
        "org": api.profile.org_id, "q": search_query, "fields": custom_fields}, op=op))[op] or {}
    return _custom_fields_result([_asset(a) for a in p.get("asset") or []], custom_fields,
                                 "get_asset")


# --------------------------------------------------------------------------
# findings
# --------------------------------------------------------------------------
def _finding_query(search_query: str | None, severity: list[str] | None,
                   state: list[str] | None, open_only: bool) -> str | None:
    sev = _in("severity", [_code(SEVERITY, s) for s in severity]) if severity else None
    if state:
        st = _in("state", [_code(FINDING_STATE, s) for s in state])
    elif open_only:
        st = "state in (0, 1)"
    else:
        st = None
    return _and(search_query, sev, st)


@tool(RO, "List findings")
async def list_findings(
    ctx: Context,
    search_query: SearchQuery = None,
    severity: Annotated[Optional[list[SeverityName]], Field(description="Only these severities.")] = None,
    state: Annotated[Optional[list[StateName]], Field(description="Only these states.")] = None,
    open_only: Annotated[bool, Field(description=(
        "Only new/active findings (ignored when `state` is given)."))] = False,
    order_by: Annotated[Optional[list[str]], Field(description=(
        "Sort fields, '-' for descending, e.g. ['-severity', '-cvss'].")) ] = None,
    page: Page = 1,
    page_size: PageSize = 25,
) -> dict[str, Any]:
    """List / search findings (vulnerabilities, misconfigurations …) across the
    organization. Use get_finding for description, evidence and remediation."""
    api = SESSION.api(ctx)
    q = _finding_query(search_query, severity, state, open_only)
    node = (await api.graphql(Q.BUGS, {"org": api.profile.org_id, "q": q, "page": page,
                                       "size": page_size, "order": order_by},
                              op="allBugs"))["allBugs"] or {}
    out = _paged("findings", [_finding(b) for b in node.get("objects") or []], node, page)
    if q:
        out["query"] = q
    return out


@tool(RO, "Get a finding")
async def get_finding(
    ctx: Context,
    finding_id: Annotated[int, Field(description="Numeric finding id.")],
) -> dict[str, Any]:
    """Full detail for one finding: description, steps to reproduce, evidence,
    mitigation, CVE/CWE, scores, asset and engagements."""
    api = SESSION.api(ctx)
    objs = (await api.graphql(Q.BUG_GET, {"org": api.profile.org_id, "q": f"id = {int(finding_id)}"},
                              op="allBugs"))["allBugs"]["objects"] or []
    if not objs:
        raise ToolError(f"No finding with id {finding_id}.")
    out = _finding(objs[0])
    out["web_url"] = api.profile.app_url(f"findings/{finding_id}")
    return out


LEVEL_FIELD = {1: "code", 2: "web", 3: "mobile", 4: "network", 5: "cloud", 6: "package"}


@tool(WRITE, "Create a finding")
async def create_finding(
    ctx: Context,
    title: Annotated[str, Field(description="Finding title.")],
    description: Annotated[str, Field(description="What the issue is (markdown).")],
    level: Annotated[LevelName, Field(description="Finding level (category).")],
    asset_ids: Annotated[list[int], Field(min_length=1, description=(
        "Asset id(s) the finding affects (see list_assets)."))],
    severity: Annotated[Optional[SeverityName], Field(description="Severity.")] = None,
    mitigation: Annotated[Optional[str], Field(description="How to fix it.")] = None,
    steps_to_reproduce: Annotated[Optional[str], Field()] = None,
    evidence: Annotated[Optional[str], Field()] = None,
    cve: Annotated[Optional[list[str]], Field(description="e.g. ['CVE-2021-44228'].")] = None,
    cwe: Annotated[Optional[list[int]], Field(description="e.g. [79].")] = None,
    cvss_v3: Annotated[Optional[float], Field(ge=0, le=10)] = None,
    tags: Annotated[Optional[list[str]], Field()] = None,
    engagement_id: Annotated[Optional[str], Field(description="Attach to an engagement (UUID).")] = None,
    details: Annotated[Optional[dict[str, Any]], Field(description=(
        "Level-specific details. Web findings need {\"affected_endpoints\": "
        "[\"https://host/path\"]} (plus optional request/response)."))] = None,
    custom_fields: CustomFields = None,
) -> dict[str, Any]:
    """Report a new finding against one or more assets."""
    lvl = _code(FINDING_LEVEL, level)
    if lvl == 2 and not (details or {}).get("affected_endpoints"):
        raise ToolError("Web findings need details={'affected_endpoints': ['https://host/path']}.")
    _check_custom_fields(custom_fields)
    api = SESSION.api(ctx)
    variables: dict[str, Any] = {
        "org": api.profile.org_id, "title": title, "description": description, "level": lvl,
        "severity": _code(SEVERITY, severity), "assets": asset_ids,
        "mitigation": mitigation, "steps": steps_to_reproduce, "evidence": evidence,
        "cves": cve, "cwes": cwe, "tags": tags, "engagement": engagement_id,
        "cvssV3": cvss_v3,
        "customFields": json.dumps(custom_fields) if custom_fields else None}
    if lvl == 2:
        # Web.request / Web.response are non-null text columns the serializer requires
        details = {"request": "", "response": "", **(details or {})}
    if details is not None:
        variables[LEVEL_FIELD[lvl]] = json.dumps(details)
    p = (await api.graphql(Q.BUG_CREATE, variables, op="bugCreate"))["bugCreate"] or {}
    finding = _finding(p.get("bug"))
    return {"created": finding, **_unsaved_fields(custom_fields, [finding])}


@tool(DESTRUCTIVE, "Update findings (state / severity / custom fields)")
async def update_findings(
    ctx: Context,
    search_query: Annotated[str, Field(description=(
        "Which findings to change, ideally an exact set: 'id = 42', 'id in (1, 2, 3)'. "
        "Every match is updated — check it with list_findings first."))],
    state: Annotated[Optional[StateName], Field(description="New state.")] = None,
    severity: Annotated[Optional[SeverityName], Field(description="New severity.")] = None,
    custom_fields: CustomFields = None,
    allow_many: AllowMany = False,
    confirm_seconds: Annotated[int, Field(ge=0, le=60, description=(
        "Strobes applies state and severity updates in the background; re-check for up to this long "
        "and report which findings actually changed."))] = 10,
) -> dict[str, Any]:
    """Change the state (e.g. resolved, accepted_risk, not_applicable) and/or severity,
    or set custom-field values, on every finding matching `search_query`. Update custom
    fields in a separate call from state and severity."""
    if state is None and severity is None and custom_fields is None:
        raise ToolError("Give at least one of `state`, `severity` or `custom_fields`.")
    if custom_fields is not None and (state is not None or severity is not None):
        # two API calls: the second could match different findings, or fail half-way
        raise ToolError("Update custom_fields in a separate call from state / severity.")
    _check_custom_fields(custom_fields)
    api = SESSION.api(ctx)
    org = api.profile.org_id
    await _match(api, Q.BUG_IDS, "allBugs", "findings", search_query, allow_many)
    if custom_fields is not None:
        op = "bugBulkUpdateCustomFields"
        p = (await api.graphql(Q.BUG_CUSTOM_FIELDS, {
            "org": org, "q": search_query, "fields": custom_fields}, op=op))[op] or {}
        return _custom_fields_result([_finding(b) for b in p.get("bugs") or []], custom_fields,
                                     "get_finding", p)
    want_state = _code(FINDING_STATE, state)
    want_sev = _code(SEVERITY, severity)
    p = (await api.graphql(Q.BUG_BULK_UPDATE, {
        "org": org, "q": search_query, "state": want_state, "severity": want_sev},
        op="bugBulkUpdate"))["bugBulkUpdate"] or {}
    ids = [int(b["id"]) for b in p.get("bugs") or [] if b.get("id")]
    out: dict[str, Any] = {"submitted": len(ids)}

    def done(b: dict[str, Any]) -> bool:
        return ((want_state is None or b.get("state") == want_state)
                and (want_sev is None or b.get("severity") == want_sev))

    current: list[dict[str, Any]] = []
    deadline = time.monotonic() + confirm_seconds
    probe_ids = ids[:MAX_BULK]
    while probe_ids:
        q = f"id in ({', '.join(map(str, probe_ids))})"
        current = (await api.graphql(Q.BUGS, {"org": org, "q": q, "page": 1,
                                              "size": len(probe_ids)},
                                     op="allBugs"))["allBugs"]["objects"] or []
        if all(done(b) for b in current) or time.monotonic() >= deadline:
            break
        await _sleep(2)
    applied = [b for b in current if done(b)]
    pending = [b for b in current if not done(b)]
    out["applied"] = len(applied)
    if pending:
        out["pending"] = [_finding(b) for b in pending[:50]]
        out["note"] = ("Not applied yet. Strobes runs bulk updates in the background — check "
                       "again shortly with list_findings. If they never change, your org may "
                       "require approval for state changes (an approval request was created "
                       "for an approver), or the server's background workers aren't running.")
    else:
        out["updated"] = [_finding(b) for b in applied[:50]]
    if len(ids) > 50:
        out["truncated"] = True
    return out


@tool(WRITE, "Comment on a finding")
async def add_finding_comment(
    ctx: Context,
    finding_id: Annotated[int, Field(description="Numeric finding id.")],
    comment: Annotated[str, Field(description="Comment text (markdown).")],
    internal: Annotated[bool, Field(description=(
        "Internal-only note (honoured for org owners/managers)."))] = False,
) -> dict[str, Any]:
    """Add a comment to a finding."""
    api = SESSION.api(ctx)
    p = (await api.graphql(Q.ADD_BUG_COMMENT, {"org": api.profile.org_id, "bug": int(finding_id),
                                              "comment": comment, "internal": internal},
                           op="addBugComment"))["addBugComment"] or {}
    return {"comment": _comment(p.get("comment"))}


@tool(RO, "List comments")
async def list_comments(
    ctx: Context,
    finding_id: Annotated[Optional[int], Field(description="Comments on this finding.")] = None,
    engagement_id: Annotated[Optional[str], Field(description="Comments on this engagement.")] = None,
    page: Page = 1,
    page_size: PageSize = 25,
) -> dict[str, Any]:
    """Comments on a finding or an engagement."""
    if (finding_id is None) == (engagement_id is None):
        raise ToolError("Give exactly one of finding_id or engagement_id.")
    api = SESSION.api(ctx)
    node = (await api.graphql(Q.COMMENTS, {"org": api.profile.org_id, "bug": finding_id,
                                           "eng": engagement_id, "page": page,
                                           "size": page_size},
                              op="allComments"))["allComments"] or {}
    rows = [_comment(c) for c in node.get("objects") or []]
    out: dict[str, Any] = {"comments": rows, "total": node.get("totalCount")}
    if node.get("hasNext"):
        out["next_page"] = page + 1
    return out


# --------------------------------------------------------------------------
# engagements
# --------------------------------------------------------------------------
@tool(RO, "List engagements")
async def list_engagements(
    ctx: Context,
    search_query: SearchQuery = None,
    order_by: Annotated[Optional[list[str]], Field(description="e.g. ['-created'].")] = None,
    page: Page = 1,
    page_size: PageSize = 25,
) -> dict[str, Any]:
    """List engagements (pentests, assessments, AI pentests)."""
    api = SESSION.api(ctx)
    node = (await api.graphql(Q.ENGAGEMENTS, {"org": api.profile.org_id, "q": search_query,
                                              "page": page, "size": page_size,
                                              "order": order_by},
                              op="allEngagements"))["allEngagements"] or {}
    return _paged("engagements", [_engagement(e) for e in node.get("objects") or []], node, page)


@tool(WRITE, "Create an engagement")
async def create_engagement(
    ctx: Context,
    name: Annotated[str, Field(description="Engagement name.")],
    scheduled_date: Annotated[str, Field(description="Start date, YYYY-MM-DD.")],
    delivery_date: Annotated[str, Field(description="Delivery date, YYYY-MM-DD.")],
    subscribed_services: Annotated[list[str], Field(min_length=1, description=(
        "Services in scope, e.g. ['agentic:web-app']."))],
    is_self_managed: Annotated[bool, Field(description="Self-managed (no vendor).")] = True,
    assessment_data: Annotated[Optional[dict[str, Any]], Field(description=(
        "Per-service scope (assets / search queries), as in the web app."))] = None,
    executive_summary: Annotated[Optional[str], Field()] = None,
    plans: Annotated[int, Field(ge=1)] = 1,
    custom_fields: CustomFields = None,
) -> dict[str, Any]:
    """Create an engagement (security assessment)."""
    _check_custom_fields(custom_fields)
    api = SESSION.api(ctx)
    p = (await api.graphql(Q.CREATE_ENGAGEMENT, {
        "org": api.profile.org_id, "name": name, "scheduled": scheduled_date,
        "delivery": delivery_date, "services": subscribed_services, "plans": plans,
        "selfManaged": is_self_managed,
        "assessment": json.dumps(assessment_data) if assessment_data is not None else None,
        "summary": executive_summary, "fields": json.dumps(custom_fields or {}),
        "documents": []},
        op="createEngagement"))["createEngagement"] or {}
    engagement = _engagement(p.get("engagement"))
    return {"created": engagement, **_unsaved_fields(custom_fields, [engagement])}


EngagementStateName = Literal["new", "in_progress", "completed", "retest_requested", "finished", "on_hold"]


@tool(WRITE, "Update an engagement (state / custom fields)")
async def update_engagement(
    ctx: Context,
    engagement_id: Annotated[str, Field(description="Engagement UUID.")],
    state: Annotated[Optional[EngagementStateName], Field(description=(
        "New built-in state. Give this or custom_status_id, not both."))] = None,
    custom_status_id: Annotated[Optional[int], Field(description=(
        "Id of one of the organization's custom engagement statuses, as "
        "`custom_status_id` on an engagement already in it. Give this or state, not both."))] = None,
    custom_fields: CustomFields = None,
) -> dict[str, Any]:
    """Change an engagement's state — to a built-in state (e.g. in_progress, completed,
    finished, on_hold) or one of the organization's custom statuses — and/or set its
    custom-field values."""
    if state is not None and custom_status_id is not None:
        raise ToolError("Give state or custom_status_id, not both.")
    if state is None and custom_status_id is None and custom_fields is None:
        raise ToolError("Give at least one of state, custom_status_id or custom_fields.")
    _check_custom_fields(custom_fields)
    api = SESSION.api(ctx)
    variables: dict[str, Any] = {
        "org": api.profile.org_id,
        "id": engagement_id,
        "state": _code(ENGAGEMENT_STATE, state),
        "customStatus": custom_status_id,
    }
    document = Q.UPDATE_ENGAGEMENT
    if custom_fields is not None:
        document = Q.UPDATE_ENGAGEMENT_FIELDS
        variables["fields"] = json.dumps(custom_fields)
    p = (await api.graphql(document, variables,
                           op="updateEngagement"))["updateEngagement"] or {}
    eng = p.get("engagement")
    if isinstance(eng, list):
        eng = eng[0] if eng else None
    engagement = _engagement(eng)
    return {"updated": engagement, **_unsaved_fields(custom_fields, [engagement])}


@tool(WRITE, "Comment on an engagement")
async def add_engagement_comment(
    ctx: Context,
    engagement_id: Annotated[str, Field(description="Engagement UUID.")],
    comment: Annotated[str, Field(description="Comment text (markdown).")],
) -> dict[str, Any]:
    """Add a comment to an engagement."""
    api = SESSION.api(ctx)
    p = (await api.graphql(Q.ADD_ENGAGEMENT_COMMENT, {"org": api.profile.org_id,
                                                     "eng": engagement_id, "comment": comment},
                           op="addEngagementComment"))["addEngagementComment"] or {}
    return {"comment": _comment(p.get("comment"))}


TemplateId = Annotated[int, Field(description=(
    "Template id from `list_report_templates`; built-in templates have ids <= 0."))]
FindingQuery = Annotated[Optional[str], Field(description=(
    "DjangoQL filter choosing the findings in the report, e.g. 'severity = 5 and "
    "state in (0, 1)'. Omit for every finding you can see."))]
AssetQuery = Annotated[Optional[str], Field(description=(
    "DjangoQL filter choosing the assets in the report, e.g. 'asset_tags = \"prod\"'."))]
CustomData = Annotated[Optional[dict[str, Any]], Field(description=(
    "Values for the template's custom fields, as {'custom': {field: value}}."))]


async def _built_in_templates(api: StrobesAPI) -> list[dict[str, Any]]:
    data = await api.graphql(Q.DEFAULT_TEMPLATES, {"org": api.profile.org_id},
                             op="defaultTemplates")
    return [_template(t) for t in data.get("defaultTemplates") or []]


@tool(RO, "List report templates")
async def list_report_templates(
    ctx: Context,
    search_query: Annotated[Optional[str], Field(description=(
        "DjangoQL filter on custom templates, e.g. 'template_name ~ \"pentest\"'."))] = None,
    include_built_in: Annotated[bool, Field(description=(
        "Also list Strobes' built-in templates (first page only)."))] = True,
    page: Page = 1,
    page_size: PageSize = 25,
) -> dict[str, Any]:
    """List the report templates you can generate reports from: Strobes' built-in
    templates and the organization's custom ones."""
    api = SESSION.api(ctx)
    node = (await api.graphql(Q.TEMPLATES, {"org": api.profile.org_id, "q": search_query,
                                            "page": page, "size": page_size},
                              op="allTemplates"))["allTemplates"] or {}
    out: dict[str, Any] = {"custom": [_template(t) for t in node.get("objects") or []],
                           "custom_total": node.get("totalCount"), "page": page}
    if include_built_in and page == 1:
        out["built_in"] = await _built_in_templates(api)
    if node.get("hasNext"):
        out["next_page"] = page + 1
    return out


@tool(RO, "Get a report template")
async def get_report_template(
    ctx: Context,
    template_id: TemplateId,
    include_html: Annotated[bool, Field(description=(
        "Include the template's HTML markup (styles and embedded fonts removed)."))] = False,
) -> dict[str, Any]:
    """Get one report template: its name, type and custom fields (and HTML for custom
    templates)."""
    api = SESSION.api(ctx)
    if template_id <= 0:
        for t in await _built_in_templates(api):
            if t.get("id") == template_id:
                return t
        raise ToolError(f"No built-in report template with id {template_id}.")
    rows = (await api.graphql(Q.TEMPLATE_DETAIL, {"org": api.profile.org_id,
                                                  "id": template_id},
                              op="allTemplates"))["allTemplates"] or {}
    rows = rows.get("objects") or []
    if not rows:
        raise ToolError(f"Report template {template_id} not found (or not visible to you).")
    out = _template(rows[0])
    if include_html and rows[0].get("html"):
        clipped = _clipped(_template_markup(rows[0]["html"]))
        out["html"] = clipped["content"]
        out["html_truncated"] = clipped["truncated"]
    return out


@tool(RO, "Preview a report")
async def preview_report(
    ctx: Context,
    template_id: TemplateId,
    report_name: Annotated[str, Field(min_length=1, description="Report title.")],
    finding_query: FindingQuery = None,
    asset_query: AssetQuery = None,
    custom_data: CustomData = None,
) -> dict[str, Any]:
    """Render a report without generating or saving it and return its text (title,
    summary, findings), to check its content before calling `generate_report`."""
    api = SESSION.api(ctx)
    html = (await api.graphql(Q.PREVIEW_REPORT, {
        "org": api.profile.org_id, "template": template_id, "name": report_name,
        "q": finding_query, "aq": asset_query,
        "custom": json.dumps(custom_data) if custom_data is not None else None},
        op="previewReport", timeout=300)).get("previewReport") or ""
    clipped = _clipped(_page_text(html))
    return {"template_id": template_id, "text": clipped["content"],
            "truncated": clipped["truncated"], "html_length": len(html)}


@tool(WRITE, "Generate a report")
async def generate_report(
    ctx: Context,
    template_id: TemplateId,
    report_name: Annotated[str, Field(min_length=1, description="Report title.")],
    finding_query: FindingQuery = None,
    asset_query: AssetQuery = None,
    engagement_id: Annotated[Optional[str], Field(description=(
        "Engagement UUID, for engagement reports."))] = None,
    custom_data: CustomData = None,
    password: Annotated[Optional[str], Field(description=(
        "PDF password; required when the organization enforces report passwords."))] = None,
) -> dict[str, Any]:
    """Start generating a report from a template. It renders in the background: poll
    `get_report` with the returned export_id until status is finished, then use its
    download_url. The report also appears under Reports in Strobes."""
    api = SESSION.api(ctx)
    p = (await api.graphql(Q.GENERATE_REPORT, {
        "org": api.profile.org_id, "template": template_id, "name": report_name,
        "q": finding_query, "aq": asset_query, "engagement": engagement_id,
        "custom": json.dumps(custom_data) if custom_data is not None else None,
        "password": password}, op="generateReport"))["generateReport"] or {}
    return render.compact({"export_id": p.get("exportId"), "status": "pending",
                           "message": p.get("reports"),
                           "password_protected": p.get("passwordRequired")})


@tool(RO, "List reports")
async def list_reports(
    ctx: Context,
    search_query: Annotated[Optional[str], Field(description=(
        "DjangoQL filter, e.g. 'report_name ~ \"Q3\"'. Omit for all."))] = None,
    page: Page = 1,
    page_size: PageSize = 25,
) -> dict[str, Any]:
    """List generated reports you can see, newest first, with their status and download
    links."""
    api = SESSION.api(ctx)
    node = (await api.graphql(Q.REPORTS, {"org": api.profile.org_id, "q": search_query,
                                          "page": page, "size": page_size},
                              op="allReports"))["allReports"] or {}
    rows = [_report(r, api.profile.web_url) for r in node.get("objects") or []]
    out: dict[str, Any] = {"reports": rows, "count": len(rows),
                           "total": node.get("totalCount"), "page": page}
    if node.get("hasNext"):
        out["next_page"] = page + 1
    return out


@tool(RO, "Get a report")
async def get_report(
    ctx: Context,
    export_id: Annotated[str, Field(description=(
        "The report's export_id, from `generate_report` or `list_reports`."))],
) -> dict[str, Any]:
    """Get a report's status (pending, in_progress, finished, failed) and, once finished,
    its download_url."""
    api = SESSION.api(ctx)
    r = (await api.graphql(Q.DOWNLOAD_REPORT, {"org": api.profile.org_id, "id": export_id},
                           op="downloadReport"))["downloadReport"]
    return _report(r, api.profile.web_url)


# --------------------------------------------------------------------------
# prompts
# --------------------------------------------------------------------------
@mcp.prompt(title="Triage open findings")
def triage_findings(scope: str = "critical and high severity") -> str:
    """Walk through open findings and propose triage decisions."""
    return (
        f"Triage the open Strobes findings ({scope}).\n"
        "1. strobes_whoami (sign in with strobes_login if needed).\n"
        "2. list_findings(open_only=true, severity=[...], order_by=['-severity','-cvss']); "
        "narrow with search_query, e.g. 'exploit_available = \"true\"'.\n"
        "3. For the top items, get_finding and judge exploitability, exposure and fix.\n"
        "4. Propose per finding: keep / resolved / accepted_risk / not_applicable / duplicate, "
        "with a one-line reason. Do NOT call update_findings until I approve the list.")


@mcp.prompt(title="Asset risk summary")
def asset_risk_summary(asset: str) -> str:
    """Risk brief for one asset."""
    return (
        f"Give me a risk summary for the Strobes asset '{asset}': find it with list_assets "
        "(search_query 'name ~ \"<name>\"', or get_asset if it's an id), then list_findings "
        "with search_query 'asset.id = <id>' and open_only=true. Summarize exposure, the worst "
        "open issues with severity and fix, and what to do first.")


def build(transport: str = "stdio") -> FastMCP:
    os.environ["STROBES_MCP_TRANSPORT"] = transport
    return mcp
