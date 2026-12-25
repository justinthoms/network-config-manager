# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Refuse large request bodies before they are read into memory.

NCM only receives small JSON. Without a limit, anyone who can open the page could fill
the server's memory with one request, without an account.
"""
import json

LIMIT = 2 * 1024 * 1024          # signed-in requests
LIMIT_ANON = 64 * 1024           # no token: only the sign-in form
_LOGIN = "/api/auth/login"


class _TooLarge(Exception):
    pass


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        signed_in = (b"authorization" in headers or b"x-api-key" in headers) and scope.get("path") != _LOGIN
        limit, seen, started = LIMIT if signed_in else LIMIT_ANON, 0, False

        async def refuse():
            body = json.dumps({"detail": "The request is too large"}).encode()
            await send({"type": "http.response.start", "status": 413, "headers": [
                (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]})
            await send({"type": "http.response.body", "body": body})

        length = headers.get(b"content-length", b"")
        if length.isdigit() and int(length) > limit:
            return await refuse()

        async def limited():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    raise _TooLarge
            return msg

        async def watched(msg):
            nonlocal started
            started = True
            await send(msg)

        try:
            await self.app(scope, limited, watched)
        except _TooLarge:
            if not started:
                await refuse()
