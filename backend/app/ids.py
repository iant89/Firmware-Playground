import secrets
import time


def new_id(prefix: str) -> str:
    return f"{prefix}{secrets.token_hex(8)}"


def now_ms() -> int:
    return time.time_ns() // 1_000_000
