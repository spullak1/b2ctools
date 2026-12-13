"""
main.py
-------
Python BFF for the EFM SPA.

Endpoints:
  GET  /api/profile          Returns profile for the authenticated user.
  GET  /health               Liveness probe.
  *    /api/invites*         Invitation service (see invite_routes.py)      [NEW]
  POST /api/b2c/validate-hint  Called from the B2C invite journey (optional) [NEW]

Auth:
  Every /api/* request must carry a valid B2C access_token as:
    Authorization: Bearer <token>

  The token is issued by B2C policy B2C_1A_SignIn, scoped to this
  BFF's client_id, and must contain the `oid` claim.
"""

import logging
import os
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from auth import get_current_user_oid
from config import Settings, get_settings
from graph_client import fetch_user_profile,update_mfa_phone
from models import UserProfile,PhoneUpdateRequest
from invite_routes import router as invite_router, invite_error_response   # NEW
from invites import InviteError                                            # NEW
import re
from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

def get_log_level(value, default=logging.INFO):
    return getattr(logging, value, default)
def diagnose_logging():
    root = logging.getLogger()

    print("\n========== LOGGING DIAGNOSTICS ==========")

    print("ROOT LEVEL:", logging.getLevelName(root.level))
    print("ROOT HANDLERS:", len(root.handlers))

    for handler in root.handlers:
        print(
            "ROOT HANDLER:",
            type(handler).__name__,
            "LEVEL:",
            logging.getLevelName(handler.level),
            "FILTERS:",
            len(handler.filters)
        )

    for name in [
        "main",
        "invite_routes",
        "invites",
        "auth",
        "graph_client"
    ]:
        log = logging.getLogger(name)

        print(
            f"{name}: "
            f"level={logging.getLevelName(log.level)}, "
            f"effective={logging.getLevelName(log.getEffectiveLevel())}, "
            f"propagate={log.propagate}, "
            f"disabled={log.disabled}, "
            f"handlers={len(log.handlers)}"
        )

        log.info("INFO TEST from %s", name)

    print("========================================\n")

def configure_logging():

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)-8s %(name)s - %(message)s"
    )

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(get_log_level(APP_LOG_LEVEL))
    console_handler.setFormatter(formatter)

    # File handler
    file_handler = logging.FileHandler(
        LOG_FILE,
        encoding="utf-8"
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)

    # Root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)

    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
        handler.close()

    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)

    # Uvicorn loggers
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):

        uv_logger = logging.getLogger(name)

        uv_logger.handlers.clear()
        uv_logger.propagate = True

        uv_logger.setLevel(
            min(
                get_log_level(UVICORN_LOG_LEVEL),
                get_log_level(UVICORN_FILE_LEVEL)
            )
        )

# Project root
BASE_DIR = Path(__file__).resolve().parent.parent

# Logs directory
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "bff.log"
# Environment logging levels
APP_LOG_LEVEL = os.getenv("LOG_LEVEL", "DEBUG").upper()
UVICORN_LOG_LEVEL = os.getenv("UVICORN_LOG_LEVEL", "INFO").upper()
UVICORN_FILE_LEVEL = os.getenv("UVICORN_FILE_LEVEL", "DEBUG").upper()
configure_logging()
diagnose_logging()

# Suppress noisy third-party debug logs
logging.getLogger("watchfiles").setLevel(logging.WARNING)
logging.getLogger("watchfiles.main").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)
logger.debug("DEBUG logging enabled")
logger.info("Application logging initialized")

# E.164 US format guard — SPA normalises, BFF double-checks
_E164_US = re.compile(r"^\+1\d{10}$")

# ── CORS — allow only the SPA origin ─────────────────────────────────────────
settings = get_settings()

app = FastAPI(
    title="EFM BFF",
    description="Backend-For-Frontend: profile proxy between SPA and Graph API",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "OPTIONS","POST","PATCH"],
    allow_headers=["Authorization", "Content-Type","x-correlation-id"],
)

import time

@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.perf_counter()
    logger.info(
        "REQUEST START method=%s path=%s",
        request.method,
        request.url.path
    )
    try:
        response = await call_next(request)

        duration = (time.perf_counter() - start_time) * 1000

        logger.info(
            "REQUEST END method=%s path=%s status=%s duration=%.2fms",
            request.method,
            request.url.path,
            response.status_code,
            duration
        )

        return response

    except Exception:
        logger.exception(
            "REQUEST FAILED method=%s path=%s",
            request.method,
            request.url.path
        )
        raise

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError
):
    logger.error(
        "422 VALIDATION ERROR path=%s errors=%s",
        request.url.path,
        exc.errors()
    )

    return JSONResponse(
        status_code=422,
        content={"detail": exc.errors()}
    )

# ── Invitation service (NEW) ──────────────────────────────────────────────────
app.include_router(invite_router)


@app.exception_handler(InviteError)
async def invite_exception_handler(request: Request, exc: InviteError):
    return invite_error_response(exc)


# ── Global error handler ──────────────────────────────────────────────────────
@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error"},
    )


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get(
    "/api/profile",
    response_model=UserProfile,
    summary="Get authenticated user's profile",
    responses={
        401: {"description": "Missing or invalid B2C token"},
        404: {"description": "User not found in AAD"},
        500: {"description": "Graph API or internal error"},
    },
)
async def get_profile(
    oid: str = Depends(get_current_user_oid),
    settings: Settings = Depends(get_settings),
) -> UserProfile:
    """
    1. Bearer token validated by `get_current_user_oid` → oid extracted.
    2. BFF acquires its own Graph token (client credentials).
    3. Fetches user object + MFA phone from Graph.
    4. Returns unified profile to SPA.
    """
    logger.info("Profile fetch for oid=%s", oid)
    try:
        profile = await fetch_user_profile(oid, settings)
    except Exception as exc:
        logger.exception("Graph error for oid=%s: %s", oid, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to fetch profile from directory",
        )
    return profile

@app.patch(
    "/api/profile/phone",
    summary="Update authenticated user's MFA mobile phone",
    responses={
        204: {"description": "Phone updated successfully"},
        400: {"description": "Invalid phone number format"},
        401: {"description": "Missing or invalid B2C token"},
        502: {"description": "Graph update failed — rolled back"},
    },
    status_code=204,
)
async def update_phone(
    body:     PhoneUpdateRequest,
    oid:      str = Depends(get_current_user_oid),
    settings: Settings = Depends(get_settings),
):
    """
    1. Validates E.164 US format (+1XXXXXXXXXX).
    2. Reads current phone from Graph (for rollback reference).
    3. Writes new phone via PUT/POST to Authentication Methods API.
    4. Verifies write landed; if not — rolls back and returns 502.
    5. Returns 204 No Content → SPA proceeds to loginRedirect(SignInMFA).
    """
    if not _E164_US.match(body.phone_number):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="phone_number must be in E.164 US format: +1XXXXXXXXXX",
        )

    logger.info("Phone update requested for oid=%s", oid)
    try:
        await update_mfa_phone(oid, body.phone_number, settings)
    except Exception as exc:
        logger.exception("Phone update failed for oid=%s: %s", oid, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to update phone in directory — change was rolled back",
        )

# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    logger.debug("DEBUG logging enabled")
    logger.info("Application starting")
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True, log_config=None,access_log=True)
