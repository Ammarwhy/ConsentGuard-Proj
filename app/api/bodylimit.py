"""
Request body size limit, enforced before the body is parsed (code-review finding on H6).

Starlette's multipart parser reads the entire upload (spooling it to disk) before a route handler runs,
so a size check inside the handler is too late. This middleware refuses a request as soon as it is known
to be too big: up front from Content-Length, or while streaming for chunked bodies without a length.
"""

from fastapi import HTTPException
from fastapi.responses import JSONResponse

from app.config import Settings

ImportPath = "/api/submissions/import"
MultipartOverheadBytes = 16 * 1024  # room for multipart boundaries and part headers around the file

TooLargeDetail = {"ErrorCode": "ERR_BODY_TOO_LARGE", "Message": "Request body is too large."}


def LimitForPath(Path):
    return Settings.MAX_IMPORT_BYTES + MultipartOverheadBytes if Path == ImportPath else Settings.MAX_REQUEST_BYTES


class BodySizeLimitMiddleware:
    def __init__(self, App):
        self.App = App

    async def __call__(self, Scope, Receive, Send):
        if Scope["type"] != "http":
            await self.App(Scope, Receive, Send)
            return

        Limit = LimitForPath(Scope["path"])
        Headers = dict(Scope.get("headers") or [])
        DeclaredLength = Headers.get(b"content-length")
        if DeclaredLength is not None:
            try:
                TooBig = int(DeclaredLength) > Limit
            except ValueError:
                TooBig = True  # an unparseable length is refused rather than trusted
            if TooBig:
                await JSONResponse(status_code=413, content={"detail": TooLargeDetail})(Scope, Receive, Send)
                return

        BytesSeen = 0

        async def LimitedReceive():
            nonlocal BytesSeen
            Message = await Receive()
            if Message["type"] == "http.request":
                BytesSeen += len(Message.get("body", b""))
                if BytesSeen > Limit:
                    # Raised while the body is being read, so parsing stops here (handled as a normal 413)
                    raise HTTPException(status_code=413, detail=TooLargeDetail)
            return Message

        await self.App(Scope, LimitedReceive, Send)
