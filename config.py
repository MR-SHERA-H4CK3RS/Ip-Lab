"""Settings, all read from environment variables."""
import os
import secrets


def _int(name, default, low, high):
    value = int(os.getenv(name, default))
    if not low <= value <= high:
        raise SystemExit(f"{name} must be between {low} and {high}")
    return value


PORT = _int("PORT", 5000, 1, 65535)
# 0 = trust no forwarding headers. 1 = one local ngrok agent.
TRUSTED_PROXY_COUNT = _int("TRUSTED_PROXY_COUNT", 0, 0, 1)
# Proxy mode is always bound to loopback, whatever HOST says.
HOST = "127.0.0.1" if TRUSTED_PROXY_COUNT else os.getenv("HOST", "127.0.0.1")
NGROK_API_URL = os.getenv("NGROK_API_URL", "http://127.0.0.1:4040/api/tunnels")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")  # under 10 chars: admin disabled
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
COOKIE_SECURE = os.getenv("COOKIE_SECURE", str(TRUSTED_PROXY_COUNT)) == "1"
