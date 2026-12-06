"""The daemon: sole owner of upstream tokens, and a pass-through proxy for local MCP clients.

The one place it reads MCP is a missing login: see Daemon.stand_in.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import json
import logging
import os
import resource
import secrets
import signal
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import aiohttp
from aiohttp import web

from . import oauth
from .config import Config, Paths, client_token, write_private

log = logging.getLogger("mcpd")

TOKEN_HEADER = "X-Mcpd-Token"
MAX_BODY = 32 * 1024 * 1024
LOGIN_TTL_S = 600
REFRESH_EARLY_S = 60
MAINTAIN_EVERY_S = 60
MAINTAIN_AHEAD_S = 600
RETRY_AFTER_S = 20
FILE_LIMIT = 8192
REMEMBER_LIMIT = 8 * 1024 * 1024
# What a client asks while it connects. A stand-in answers these from the upstream's last real answers.
REMEMBERED = {"initialize", "tools/list", "prompts/list", "resources/list", "resources/templates/list"}
SESSION_HEADER = "Mcp-Session-Id"
HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
DROP_REQUEST = HOP | {"host", "authorization", "content-length", "accept-encoding", "cookie", "origin"}
DROP_RESPONSE = HOP | {"content-length", "content-encoding", "www-authenticate", "set-cookie"}


class NeedsLogin(Exception):
    pass


class Unavailable(Exception):
    pass


class Store:
    """One JSON file keyed by upstream, written only by the daemon, replaced atomically on every change."""

    def __init__(self, path: Path, lost: str):
        self.path = path
        try:
            self.data: dict[str, dict] = json.loads(path.read_text())
        except FileNotFoundError:
            self.data = {}
        except ValueError:
            # Keep the damaged file for inspection instead of crash-looping under launchd.
            aside = path.with_name(f"{path.name}.corrupt-{int(time.time())}")
            path.rename(aside)
            log.error("unreadable %s moved to %s; %s", path.name, aside.name, lost)
            self.data = {}

    def get(self, name: str) -> dict:
        return dict(self.data.get(name) or {})

    def put(self, name: str, record: dict) -> None:
        self.data[name] = record
        write_private(self.path, json.dumps(self.data, indent=1, sort_keys=True).encode())


@dataclass
class Pending:
    name: str
    verifier: str
    auth: dict
    client: dict
    created: float


class Daemon:
    def __init__(self, config: Config, paths: Paths, *, host: str = "127.0.0.1"):
        self.config = config
        self.paths = paths
        self.host = host
        self.port = config.port
        self.store = Store(paths.tokens, "every upstream needs login")
        self.handshakes = Store(
            paths.handshakes, "a missing login fails new connections until each upstream is seen again"
        )
        self.secret = client_token(paths)
        self.locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self.pending: dict[str, Pending] = {}
        self.failed_at: dict[str, float] = {}
        self.session: aiohttp.ClientSession | None = None
        self.runner: web.AppRunner | None = None
        self.maintainer: asyncio.Task | None = None

    # lifecycle

    async def start(self) -> None:
        self.session = aiohttp.ClientSession(
            # Each terminal holds a stream per upstream; the default 100-connection pool hangs the 101st.
            connector=aiohttp.TCPConnector(limit=0),
            timeout=aiohttp.ClientTimeout(total=None, sock_connect=15),
            headers={"User-Agent": "mcpd/0.1"},
        )
        self.runner = web.AppRunner(self.app(), access_log=None, handler_cancellation=True)
        await self.runner.setup()
        site = web.TCPSite(self.runner, self.host, self.port)
        await site.start()
        self.port = self.runner.addresses[0][1]
        if self.host == "127.0.0.1" and self.config.port:
            # Browsers may resolve the localhost callback to ::1 first.
            try:
                await web.TCPSite(self.runner, "::1", self.port).start()
            except OSError:
                pass
        self.maintainer = asyncio.create_task(self.maintain())
        log.info("listening on %s:%s with %d upstreams", self.host, self.port, len(self.config.upstreams))

    async def stop(self) -> None:
        if self.maintainer:
            self.maintainer.cancel()
        if self.runner:
            await self.runner.cleanup()
        if self.session:
            await self.session.close()

    def app(self) -> web.Application:
        app = web.Application(client_max_size=MAX_BODY, middlewares=[self.guard])
        app.router.add_get("/callback", self.callback)
        app.router.add_get("/_mcpd/status", self.status_route)
        app.router.add_post("/_mcpd/login/{name}", self.login_route)
        app.router.add_post("/_mcpd/logout/{name}", self.logout_route)
        app.router.add_route("*", "/{name}", self.proxy)
        return app

    @web.middleware
    async def guard(self, request: web.Request, handler):
        # A web page can reach 127.0.0.1 through DNS rebinding; it cannot fake Host or add our header.
        if request.host not in {f"{h}:{self.port}" for h in ("127.0.0.1", "localhost", "[::1]")}:
            return web.json_response({"error": "forbidden_host"}, status=403)
        if not (request.method == "GET" and request.path == "/callback"):
            given = request.headers.get(TOKEN_HEADER, "")
            if not hmac.compare_digest(given.encode(), self.secret.encode()):
                return web.json_response({"error": "mcpd_token_required"}, status=401)
        return await handler(request)

    # tokens

    def record(self, name: str) -> dict:
        record = self.store.get(name)
        return record if record.get("url") == self.config.upstreams[name] else {}

    def update(self, name: str, **fields) -> None:
        record = self.record(name) or {"url": self.config.upstreams[name]}
        record.update(fields, updated_at=time.time())
        self.store.put(name, record)

    def needs_login(self, name: str, reason: str, *, forget_client: bool = False) -> NeedsLogin:
        """Only for a dead grant; call with the upstream's lock held."""
        log.warning("%s needs login: %s", name, reason)
        fields = {"client": None} if forget_client else {}
        self.update(name, tokens=None, state="needs_login", error=reason, **fields)
        return NeedsLogin(reason)

    async def access_token(self, name: str) -> str:
        record = self.record(name)
        tokens = record.get("tokens")
        if not tokens or record.get("state") == "needs_login":
            raise NeedsLogin(record.get("error") or "Not logged in")
        expires_at = tokens.get("expires_at")
        if expires_at and expires_at - REFRESH_EARLY_S <= time.time():
            try:
                await self.refresh(name, tokens["access_token"])
            except Unavailable:
                if expires_at <= time.time():
                    raise
                return tokens["access_token"]  # still valid for a few seconds
            tokens = self.record(name)["tokens"]
        return tokens["access_token"]

    async def refresh(self, name: str, stale: str) -> None:
        # Shielded: a client hanging up must not cancel a refresh between rotation and persisting it.
        await asyncio.shield(self.refresh_locked(name, stale))

    async def refresh_locked(self, name: str, stale: str) -> None:
        """One refresh per upstream at a time; callers holding an older token reuse the result."""
        async with self.locks[name]:
            record = self.record(name)
            tokens = record.get("tokens")
            if not tokens:
                raise NeedsLogin(record.get("error") or "Not logged in")
            if tokens["access_token"] != stale:
                return
            if not tokens.get("refresh_token"):
                raise self.needs_login(name, "Server issued no refresh token")
            if time.time() - self.failed_at.get(name, 0) < RETRY_AFTER_S:
                # Waiters behind a failed refresh fail fast instead of each hitting the endpoint.
                raise Unavailable(record.get("error") or "Refresh failed recently")
            try:
                fresh = await oauth.refresh(
                    self.session, record["auth"], record["client"], tokens["refresh_token"]
                )
            except oauth.OAuthError as exc:
                if exc.permanent:
                    dead_client = exc.code in ("invalid_client", "unauthorized_client")
                    raise self.needs_login(
                        name, f"Refresh rejected ({exc.code})", forget_client=dead_client
                    ) from exc
                log.warning("%s refresh failed, keeping tokens: %s", name, exc)
                self.failed_at[name] = time.time()
                self.update(name, state="error", error=str(exc))
                raise Unavailable(str(exc)) from exc
            self.failed_at.pop(name, None)
            fresh["refresh_token"] = fresh.get("refresh_token") or tokens["refresh_token"]
            # Persist before any request uses it, so a rotated refresh token is never lost.
            self.update(name, tokens=fresh, state="ok", error=None, refreshed_at=time.time())
            log.info("%s refreshed", name)

    async def maintain(self) -> None:
        """Refreshes ahead of expiry so idle upstreams stay logged in."""
        while True:
            for name in self.config.upstreams:
                record = self.record(name)
                tokens = record.get("tokens") or {}
                expires_at = tokens.get("expires_at")
                if record.get("state") == "needs_login" or not expires_at:
                    continue
                if expires_at - MAINTAIN_AHEAD_S <= time.time():
                    try:
                        await self.refresh(name, tokens["access_token"])
                    except (NeedsLogin, Unavailable):
                        pass
                    except Exception:
                        log.exception("%s background refresh crashed", name)
            await asyncio.sleep(MAINTAIN_EVERY_S)

    # proxy

    async def proxy(self, request: web.Request) -> web.StreamResponse:
        name = request.match_info["name"]
        url = self.config.upstreams.get(name)
        if url is None:
            return web.json_response({"error": "unknown_upstream", "upstream": name}, status=404)
        body = await request.read()
        message = rpc_message(request, body)
        asked = message if message and answer_key(message) else None
        headers = {
            k: v for k, v in request.headers.items() if k.lower() not in DROP_REQUEST | {"x-mcpd-token"}
        }
        try:
            for attempt in (1, 2):
                token = await self.access_token(name)
                try:
                    upstream = await self.session.request(
                        request.method,
                        url + (f"?{request.query_string}" if request.query_string else ""),
                        headers=headers | {"Authorization": f"Bearer {token}"},
                        data=body or None,
                        allow_redirects=False,
                    )
                except (aiohttp.ClientError, TimeoutError) as exc:
                    return web.json_response(
                        {"error": "upstream_unreachable", "message": type(exc).__name__}, status=502
                    )
                if upstream.status != 401:
                    return await self.relay(request, upstream, asked)
                upstream.release()
                if attempt == 1:
                    await self.refresh(name, token)
        except NeedsLogin as exc:
            return self.stand_in(name, request, message, str(exc)) or self.login_required(name, str(exc))
        except Unavailable as exc:
            return web.json_response({"error": "refresh_unavailable", "message": str(exc)}, status=502)
        # A 401 right after a refresh may be scope- or server-specific; never discard the
        # refresh token for it. A dead grant shows up as a permanent refresh error instead.
        return web.json_response(
            {"error": "upstream_rejected_token", "message": f"{name} rejected a freshly refreshed token"},
            status=502,
        )

    def login_message(self, name: str, reason: str) -> str:
        return f"mcpd: {name} needs login ({reason}). Run `mcpd login {name}` or use Switchboard."

    def login_required(self, name: str, reason: str) -> web.Response:
        # 503, not 401: a 401 would send the client into its own OAuth flow against mcpd.
        return web.json_response(
            {"error": "login_required", "upstream": name, "message": self.login_message(name, reason)},
            status=503,
        )

    def handshake(self, name: str) -> dict:
        record = self.handshakes.get(name)
        return record if record.get("url") == self.config.upstreams[name] else {}

    def remember(self, name: str, asked: dict, upstream: aiohttp.ClientResponse, body: bytes) -> None:
        """Keeps the upstream's answer to a connect-time request for stand_in."""
        key = answer_key(asked)
        record = self.handshake(name)
        fresh = {"url": self.config.upstreams[name]}
        if key == "initialize" and SESSION_HEADER in upstream.headers:
            # A stand-in cannot issue this upstream's session id, so its client could never call it.
            if not record.get("stateful"):
                self.handshakes.put(name, fresh | {"stateful": True})
            return
        if record.get("stateful") and key != "initialize":
            return
        result = rpc_result(body, upstream.content_type, asked["id"])
        answers = record.get("answers") or {}
        if result is None or answers.get(key) == result:
            return
        self.handshakes.put(name, fresh | {"answers": answers | {key: result}})

    def stand_in(
        self, name: str, request: web.Request, message: dict | None, reason: str
    ) -> web.Response | None:
        """Answers for a logged-out upstream so the client stays connected and only tool calls fail.

        A client that gets a 503 while it connects gives the server up for its whole session, and
        `mcpd login` cannot bring that session back. So the connect-time requests get the upstream's
        last real answers, and a tool call returns the login message as its result. After the login,
        requests reach the upstream again with no reconnect. Only for upstreams that issue no session id.
        """
        answers = self.handshake(name).get("answers") or {}
        if "initialize" not in answers:
            return None
        if request.method != "POST":
            return web.Response(status=405, headers={"Allow": "POST"})  # no event stream, no session to end
        if message is None:
            return None
        if "id" not in message:
            return web.Response(status=202)
        text = self.login_message(name, reason)
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        key = answer_key(message)
        if key in answers:
            reply["result"] = answers[key]
        elif message["method"] == "ping":
            reply["result"] = {}
        elif message["method"] == "tools/call":
            reply["result"] = {"content": [{"type": "text", "text": text}], "isError": True}
        else:
            reply["error"] = {"code": -32000, "message": text}
        return web.json_response(reply)

    async def relay(
        self, request: web.Request, upstream: aiohttp.ClientResponse, asked: dict | None = None
    ) -> web.StreamResponse:
        response = web.StreamResponse(status=upstream.status, reason=upstream.reason)
        for key, value in upstream.headers.items():
            if key.lower() not in DROP_RESPONSE:
                response.headers.add(key, value)
        kept = bytearray() if asked and upstream.status == 200 else None
        try:
            await response.prepare(request)
            async for chunk in upstream.content.iter_any():
                await response.write(chunk)
                if kept is not None:
                    kept += chunk
                    if len(kept) > REMEMBER_LIMIT:
                        kept = None
        except aiohttp.ClientPayloadError as exc:
            # Servers drop long-lived event streams; the client reconnects. Other bodies stay truncated.
            if response.content_type != "text/event-stream":
                raise
            log.debug("%s ended its event stream early: %s", request.match_info["name"], exc)
        finally:
            upstream.release()
        await response.write_eof()
        if kept is not None:
            self.remember(request.match_info["name"], asked, upstream, bytes(kept))
        return response

    # login

    @property
    def redirect_uri(self) -> str:
        return f"http://localhost:{self.port}/callback"

    async def begin_login(self, name: str) -> str:
        auth = await oauth.discover(self.session, self.config.upstreams[name])
        client = (
            await oauth.published_client(self.session, auth, self.redirect_uri)
            or self.record(name).get("client")
            or {}
        )
        if (
            client.get("registration_endpoint") != auth["registration_endpoint"]
            or client.get("redirect_uri") != self.redirect_uri
        ):
            client = await oauth.register(self.session, auth, self.redirect_uri)
        now = time.time()
        self.pending = {k: p for k, p in self.pending.items() if now - p.created < LOGIN_TTL_S}
        state = secrets.token_urlsafe(24)
        verifier, challenge = oauth.pkce()
        self.pending[state] = Pending(name, verifier, auth, client, now)
        return oauth.authorize_url(auth, client, state=state, challenge=challenge)

    async def callback(self, request: web.Request) -> web.Response:
        pending = self.pending.pop(request.query.get("state", ""), None)
        if pending is None or time.time() - pending.created >= LOGIN_TTL_S:
            return page("Login link expired", "Start the login again from Switchboard or `mcpd login`.", 400)
        if "error" in request.query or "code" not in request.query:
            reason = request.query.get("error_description") or request.query.get("error") or "no code"
            return page(f"{pending.name}: login failed", reason, 400)
        try:
            tokens = await oauth.exchange(
                self.session,
                pending.auth,
                pending.client,
                code=request.query["code"],
                verifier=pending.verifier,
            )
        except oauth.OAuthError as exc:
            return page(f"{pending.name}: login failed", str(exc), 502)
        async with self.locks[pending.name]:
            self.update(
                pending.name,
                auth=pending.auth,
                client=pending.client,
                tokens=tokens,
                state="ok",
                error=None,
                login_at=time.time(),
            )
        log.info("%s logged in", pending.name)
        return page(
            f"{pending.name}: logged in", "You can close this tab. Every agent session shares this login."
        )

    # control

    def status(self) -> dict:
        upstreams = []
        for name, url in self.config.upstreams.items():
            record = self.record(name)
            tokens = record.get("tokens") or {}
            upstreams.append(
                {
                    "name": name,
                    "url": url,
                    "local_url": f"http://127.0.0.1:{self.port}/{name}",
                    "state": record.get("state") if record.get("state") and tokens else "needs_login",
                    "error": record.get("error"),
                    "expires_at": tokens.get("expires_at"),
                    "refreshable": bool(tokens.get("refresh_token")),
                    "login_at": record.get("login_at"),
                    "refreshed_at": record.get("refreshed_at"),
                }
            )
        return {
            "schema_version": 1,
            "daemon": "running",
            "pid": os.getpid(),
            "port": self.port,
            "checked_at": time.time(),
            "upstreams": upstreams,
        }

    async def status_route(self, _request: web.Request) -> web.Response:
        return web.json_response(self.status())

    async def login_route(self, request: web.Request) -> web.Response:
        name = request.match_info["name"]
        if name not in self.config.upstreams:
            return web.json_response({"error": "unknown_upstream"}, status=404)
        try:
            url = await self.begin_login(name)
        except oauth.OAuthError as exc:
            return web.json_response({"error": "login_unavailable", "message": str(exc)}, status=502)
        return web.json_response({"url": url})

    async def logout_route(self, request: web.Request) -> web.Response:
        name = request.match_info["name"]
        if name not in self.config.upstreams:
            return web.json_response({"error": "unknown_upstream"}, status=404)
        async with self.locks[name]:
            # The registration goes too: the next login registers again, with today's client name and redirect.
            self.update(name, tokens=None, client=None, state="needs_login", error="Logged out")
        return web.json_response({"ok": True})


def rpc_message(request: web.Request, body: bytes) -> dict | None:
    """The single JSON-RPC request or notification in a POST body; None for anything else."""
    if request.method != "POST":
        return None
    try:
        message = json.loads(body)
    except ValueError:
        return None
    return message if isinstance(message, dict) and isinstance(message.get("method"), str) else None


def answer_key(message: dict) -> str | None:
    """Where a connect-time request's answer is remembered; list pages are kept per cursor."""
    if message["method"] not in REMEMBERED or "id" not in message:
        return None
    params = message.get("params")
    cursor = params.get("cursor") if isinstance(params, dict) else None
    return f"{message['method']}#{cursor}" if cursor else message["method"]


def rpc_result(body: bytes, content_type: str, message_id) -> dict | None:
    """The result for message_id in an upstream answer, sent as JSON or as an event stream."""
    try:
        text = body.decode()
    except UnicodeDecodeError:
        return None
    candidates = [text]
    if content_type == "text/event-stream":
        candidates = [
            "\n".join(line[5:].removeprefix(" ") for line in event.split("\n") if line.startswith("data:"))
            for event in text.replace("\r\n", "\n").split("\n\n")
        ]
    for candidate in candidates:
        try:
            answer = json.loads(candidate)
        except ValueError:
            continue
        if (
            isinstance(answer, dict)
            and answer.get("id") == message_id
            and isinstance(answer.get("result"), dict)
        ):
            return answer["result"]
    return None


def page(title: str, text: str, status: int = 200) -> web.Response:
    body = (
        "<!doctype html><meta charset=utf-8><title>mcpd</title>"
        "<body style='font:16px system-ui;margin:4rem auto;max-width:36rem'>"
        f"<h1 style='font-size:1.4rem'>{html.escape(title)}</h1><p>{html.escape(text)}</p>"
    )
    return web.Response(text=body, content_type="text/html", status=status)


def raise_file_limit() -> None:
    """launchd starts agents with a 256-file soft limit; every held client stream costs two sockets."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < FILE_LIMIT:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(FILE_LIMIT, hard), hard))


async def serve(config: Config, paths: Paths) -> None:
    raise_file_limit()
    daemon = Daemon(config, paths)
    await daemon.start()
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        # launchd stops with SIGTERM; let in-flight refreshes persist before exiting.
        loop.add_signal_handler(sig, stopping.set)
    try:
        await stopping.wait()
    finally:
        await daemon.stop()
