"""
Rate limiting for sensitive endpoints (bug H3), using slowapi.
Limits come from config so tests can raise them. The client IP is the rate-limit key.
"""

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import Settings

ApiLimiter = Limiter(key_func=get_remote_address)

LoginLimit = Settings.LOGIN_RATE_LIMIT
SensitiveLimit = Settings.SENSITIVE_RATE_LIMIT
