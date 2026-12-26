"""Settings from the environment, and where deco-local keeps its small state files.

  DECO_HOST          the main Deco's LAN address (default 192.168.68.1, the Deco factory default)
  DECO_EMAIL         your TP-Link account email (what you log in to the Deco app with)
  DECO_PASSWORD      that account's password (DECO_ACCTPW is accepted too)
  DECO_WEB_PASSWORD  the local web interface's password, if different (it is the account password on
                     app-managed Decos)
  DECO_TIMEOUT       seconds to wait for each router reply (default 10 on the control port, 20 on the
                     web interface; the client list always gets at least SLOW_READ_TIMEOUT)
  DECO_STATE_DIR     state files (lockout, web session); default $XDG_STATE_HOME/deco-local
                     or ~/.local/state/deco-local
"""
import os

DEFAULT_HOST = "192.168.68.1"
SLOW_READ_TIMEOUT = 60.0  # s; an X20 (firmware 1.4.0) takes 29-32 s to list its clients, on both interfaces (#2)


def host() -> str:
    return os.environ.get("DECO_HOST") or DEFAULT_HOST


def credentials() -> tuple[str, str, str]:
    """(host, email, password) for the control port. Raises RuntimeError naming what is missing."""
    email = os.environ.get("DECO_EMAIL")
    password = os.environ.get("DECO_PASSWORD") or os.environ.get("DECO_ACCTPW")
    missing = [n for n, v in (("DECO_EMAIL", email), ("DECO_PASSWORD", password)) if not v]
    if missing:
        raise RuntimeError(f"set {' and '.join(missing)} (your TP-Link account login)")
    return host(), email, password


def web_password() -> str:
    pw = os.environ.get("DECO_WEB_PASSWORD") or os.environ.get("DECO_PASSWORD") or os.environ.get("DECO_ACCTPW")
    if not pw:
        raise RuntimeError("set DECO_WEB_PASSWORD or DECO_PASSWORD")
    return pw


def timeout(default: float) -> float:
    """Seconds to wait for one reply: DECO_TIMEOUT if set, else `default`."""
    raw = os.environ.get("DECO_TIMEOUT")
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = 0.0
    if not 0 < value < 3600:  # also refuses nan and inf
        raise RuntimeError(f"DECO_TIMEOUT must be a number of seconds, not {raw!r}")
    return value


def state_path(name: str) -> str:
    base = os.environ.get("DECO_STATE_DIR") or os.path.join(
        os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "deco-local")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, name)
