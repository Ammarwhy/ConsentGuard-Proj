#FastAPI Main Application entry point where we mount API routes and error handlers.


from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.routes import ApiRouter
from app.repo.database import InitializeDatabase

@asynccontextmanager
async def Lifespan(App):
    # Create or upgrade the database schema before the first request
    InitializeDatabase()
    yield


# Initialize FastAPI app
Application = FastAPI(
    lifespan=Lifespan,
    title="ConsentGuard",
    description="Privacy-enforcing research data collection platform",
    version="1.0.0"
)

# Mount API router
Application.include_router(ApiRouter)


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
