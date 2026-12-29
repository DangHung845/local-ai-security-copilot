"""Offline API key authentication with user/admin roles."""
import hmac
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request

from app.core.config import get_settings


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def _configured_keys() -> list[tuple[str, Principal]]:
    """API_KEYS entries use token:subject:role, separated by commas."""
    result = []
    for entry in get_settings().api_keys.split(","):
        parts = entry.strip().split(":")
        if len(parts) == 3 and parts[0] and parts[1] and parts[2] in {"user", "admin"}:
            result.append((parts[0], Principal(parts[1], parts[2])))
    return result


async def current_principal(request: Request) -> Principal:
    token = request.headers.get("x-api-key", "")
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    matches = [(key, principal) for key, principal in _configured_keys()
               if hmac.compare_digest(token, key)]
    if not matches:
        raise HTTPException(status_code=401, detail="A valid API key is required.",
                            headers={"WWW-Authenticate": "Bearer"})
    return matches[0][1]


async def admin_principal(principal: Principal = Depends(current_principal)) -> Principal:
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail="Administrator role required.")
    return principal
