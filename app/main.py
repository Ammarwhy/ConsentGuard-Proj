#FastAPI Main Application entry point where we mount API routes, template rendering, and error handlers.


from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from slowapi.errors import RateLimitExceeded

from app.api.routes import ApiRouter
from app.api.ratelimit import ApiLimiter
from app.api.bodylimit import BodySizeLimitMiddleware
from app.repo.database import InitializeDatabase
from app.api.dependencies import GetCurrentUser
from app.services import ServiceError
from app.engine.rules import CheckRolePermission

AppFolder = Path(__file__).resolve().parent
TemplatesFolder = AppFolder / "ui" / "templates"
StaticFolder = AppFolder / "ui" / "static"

Templates = Jinja2Templates(directory=str(TemplatesFolder))

@asynccontextmanager
async def Lifespan(App):
    # Create or upgrade the database schema before the first request (replaces the deprecated on_event, bug L4)
    InitializeDatabase()
    yield


# Initialize FastAPI app
Application = FastAPI(
    lifespan=Lifespan,
    title="ConsentGuard",
    description="Privacy-enforcing research data collection platform",
    version="1.0.0"
)

# Mount static files folder
Application.mount("/static", StaticFiles(directory=str(StaticFolder)), name="static")

# Mount API router
Application.include_router(ApiRouter)

# Oversized request bodies are refused before they are read or parsed
Application.add_middleware(BodySizeLimitMiddleware)

# Rate limiting (bug H3)
Application.state.limiter = ApiLimiter


@Application.exception_handler(RateLimitExceeded)
async def RateLimitHandler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(
        status_code=429,
        content={"detail": {"ErrorCode": "ERR_RATE_LIMIT", "Message": "Too many requests. Slow down and try again."}}
    )


# Business-rule refusals from the service layer become JSON errors with a stable ErrorCode
@Application.exception_handler(ServiceError)
async def ServiceErrorHandler(request: Request, exc: ServiceError):
    return JSONResponse(status_code=exc.StatusCode, content={"detail": exc.ToDetail()})


# Validation errors list the failing fields and why, but never echo the submitted values back
# (FastAPI's default response includes the raw input, e.g. a rejected password)
@Application.exception_handler(RequestValidationError)
async def ValidationErrorHandler(request: Request, exc: RequestValidationError):
    Fields = [
        {"Field": ".".join(str(Part) for Part in Item["loc"] if Part not in ("body", "query")), "Problem": Item["msg"]}
        for Item in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={"detail": {"ErrorCode": "ERR_VALIDATION", "Message": "Invalid input: " + ", ".join(F["Field"] or "request" for F in Fields), "Fields": Fields}}
    )


# Generic safe error handler that masks raw stack traces (Defends Threat 12)
@Application.exception_handler(Exception)
async def GlobalExceptionHandler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"ErrorCode": "ERR_INTERNAL_500", "Message": "An internal server error occurred."}
    )


# UI Routes
# Pages use the same permission table as the API (app/engine/rules.py), so the navigation bar only shows
# what a role can use, and a page is not even rendered for a user who lacks its permission.

def UserCan(ActiveUser, Action):
    return bool(ActiveUser) and CheckRolePermission(ActiveUser.get("Role"), Action)["Decision"] == "ALLOW"


Templates.env.globals["Can"] = UserCan


def RenderPage(request: Request, TemplateName, RequiredAction=None):
    ActiveUser = GetCurrentUser(request)
    if RequiredAction and not ActiveUser:
        return RedirectResponse("/login", status_code=303)
    if RequiredAction and not UserCan(ActiveUser, RequiredAction):
        return Templates.TemplateResponse(request=request, name="forbidden.html", context={"User": ActiveUser}, status_code=403)
    return Templates.TemplateResponse(request=request, name=TemplateName, context={"User": ActiveUser})


@Application.get("/", response_class=HTMLResponse)
def IndexPage(request: Request):
    return RenderPage(request, "index.html")


@Application.get("/login", response_class=HTMLResponse)
def LoginPage(request: Request):
    return RenderPage(request, "login.html")


@Application.get("/dashboard", response_class=HTMLResponse)
def DashboardPage(request: Request):
    return RenderPage(request, "dashboard.html", "VIEW")


@Application.get("/consent", response_class=HTMLResponse)
def ConsentPage(request: Request):
    return RenderPage(request, "consent.html", "CONSENT")


@Application.get("/submit", response_class=HTMLResponse)
def SubmitPage(request: Request):
    return RenderPage(request, "submit.html", "SUBMIT")


@Application.get("/audit", response_class=HTMLResponse)
def AuditPage(request: Request):
    return RenderPage(request, "audit.html", "AUDIT")
