"""
All tunable settings of the tunnel (data plane) and the web panel (control plane).

v2: every value can be overridden with an environment variable named
VPN_<SETTING>, so the same checkout can be pointed at another server or
hardened for a deployment without editing code, e.g.

    VPN_SERVER_IP=203.0.113.7 VPN_TUNNEL_PSK='long random secret' python3 client.py --mode proxy
"""
import os


def _env(name: str, default, cast=str):
    raw = os.environ.get(f"VPN_{name}")
    if raw is None or raw == "":
        return default
    try:
        return cast(raw)
    except ValueError:
        raise SystemExit(f"[config] VPN_{name}={raw!r} is not a valid {cast.__name__}")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(f"VPN_{name}")
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


# --- Network -----------------------------------------------------------------

SERVER_IP = _env("SERVER_IP", "192.168.56.101")

BIND_IP = _env("BIND_IP", "0.0.0.0")
SERVER_PORT = _env("SERVER_PORT", 4444, int)
LISTEN_BACKLOG = _env("LISTEN_BACKLOG", 64, int)

TUN_NAME = _env("TUN_NAME", "tun0")
MTU = _env("MTU", 1400, int)

VPN_SUBNET_PREFIX = "10.8.0."
VPN_CIDR = 24
SERVER_TUN_IP = "10.8.0.1"

CLIENT_IP_POOL_START = 2
CLIENT_IP_POOL_END = 254

PROXY_LISTEN_HOST = _env("PROXY_LISTEN_HOST", "127.0.0.1")
PROXY_LISTEN_PORT = _env("PROXY_LISTEN_PORT", 1080, int)


# --- Secure transport (v2) ---------------------------------------------------

# "aead"   -> v2: ephemeral DH (RFC 3526 group 14) authenticated with TUNNEL_PSK,
#             HKDF-SHA256 key schedule, SHAKE-256 stream cipher + BLAKE2b MAC,
#             per-direction sequence numbers (replay / reorder / tamper proof).
# "caesar" -> v1 legacy cipher, kept only for comparison demos.
CIPHER_SUITE = _env("CIPHER_SUITE", "aead")
DEFAULT_TUNNEL_PSK = "aurora-lab-psk-change-me-in-production"
TUNNEL_PSK = _env("TUNNEL_PSK", DEFAULT_TUNNEL_PSK)

# Accept v1-style (Caesar, no handshake) clients on a v2 server.
ALLOW_LEGACY_CLIENTS = _env_bool("ALLOW_LEGACY_CLIENTS", False)

CIPHER_SHIFT_KEY = 47  # legacy Caesar suite only

# Largest plaintext carried by one frame. Bigger messages are split into
# numbered fragments and reassembled by the receiver (0 disables it).
FRAGMENT_SIZE = _env("FRAGMENT_SIZE", 4096, int)

# Hard cap on a single record on the wire (DoS protection for the length prefix).
MAX_RECORD_SIZE = 1024 * 1024 + 64

# Keep-alive: the client pings after this many idle seconds and either side
# declares the peer dead after HEARTBEAT_TIMEOUT seconds without any frame.
HEARTBEAT_INTERVAL = _env("HEARTBEAT_INTERVAL", 10.0, float)
HEARTBEAT_TIMEOUT = _env("HEARTBEAT_TIMEOUT", 35.0, float)


# --- Proxy-mode multiplexing (v2) ---------------------------------------------

MUX_ENABLED = _env_bool("MUX_ENABLED", True)
MUX_CHUNK_SIZE = _env("MUX_CHUNK_SIZE", 16 * 1024, int)
MUX_INITIAL_WINDOW = _env("MUX_INITIAL_WINDOW", 256 * 1024, int)
MUX_MAX_STREAMS = _env("MUX_MAX_STREAMS", 512, int)


# --- Load balancer (v2) -------------------------------------------------------

LB_BIND_IP = _env("LB_BIND_IP", "0.0.0.0")
LB_PORT = _env("LB_PORT", 4443, int)
# Comma-separated "host:vpn_port:web_port" entries.
LB_BACKENDS = _env("LB_BACKENDS", "192.168.56.101:4444:8080")
LB_HEALTH_INTERVAL = _env("LB_HEALTH_INTERVAL", 5.0, float)


# --- Accounts / AAA -----------------------------------------------------------

VALID_USERS = {
    "student": "changeme123",
}

CLIENT_USERNAME = _env("CLIENT_USERNAME", "student")
CLIENT_PASSWORD = _env("CLIENT_PASSWORD", "changeme123")

AUTH_TIMEOUT = _env("AUTH_TIMEOUT", 10, int)

# Brute-force protection (tunnel auth and web login).
AUTH_MAX_FAILURES = _env("AUTH_MAX_FAILURES", 5, int)
AUTH_FAILURE_WINDOW = _env("AUTH_FAILURE_WINDOW", 300, int)
AUTH_LOCKOUT_SECONDS = _env("AUTH_LOCKOUT_SECONDS", 60, int)

DB_PATH = _env("DB_PATH", "vpn_service.db")

DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = _env("ADMIN_PASSWORD", "ChangeMeAdmin123")

DEFAULT_QUOTA_BYTES = 2 * 1024 * 1024 * 1024

DEFAULT_RATE_LIMIT_BPS = 512 * 1024

# Usage counters are kept in memory on the hot path and flushed to SQLite
# at this interval (v1 issued several SQLite commits per packet).
ACCOUNTING_FLUSH_INTERVAL = _env("ACCOUNTING_FLUSH_INTERVAL", 1.0, float)

# Firewall rules are cached on the hot path; in-process edits invalidate the
# cache instantly, edits from another process are picked up within this TTL.
FIREWALL_CACHE_TTL = _env("FIREWALL_CACHE_TTL", 2.0, float)


# --- Web panel ------------------------------------------------------------------

# When left at this placeholder, the panel generates a random secret on first
# start and persists it next to the database (.jwt_secret).
JWT_SECRET_KEY = _env("JWT_SECRET", "change-this-secret-in-real-deployment-8f3c1a9d")
JWT_ALGORITHM = "HS256"
JWT_NORMAL_SESSION_HOURS = 24
JWT_REMEMBER_ME_DAYS = 30
JWT_COOKIE_NAME = "vpn_session"

WEB_HOST = _env("WEB_HOST", "0.0.0.0")
WEB_PORT = _env("WEB_PORT", 8080, int)
# all | actions (hide the once-a-second dashboard polling) | off
WEB_ACCESS_LOG = _env("WEB_ACCESS_LOG", "actions")

# Seconds of live throughput history kept for the dashboard charts.
METRICS_HISTORY_SECONDS = 300
