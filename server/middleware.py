import logging
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from sqlalchemy.orm import Session
from datetime import timedelta

from .database import SessionLocal
from .security import SecurityManager
from .utils import forwarded_for_header, is_trusted_proxy, resolve_client_ip

logger = logging.getLogger("zero_vault.security")

class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Skip for WebSockets - BaseHTTPMiddleware can interfere with the handshake
        if request.scope.get("type") == "websocket":
            return await call_next(request)

        client_ip = SecurityManager.get_client_ip(request)
        
        # 1. Whitelist check
        if SecurityManager.is_ip_whitelisted(client_ip):
            return await call_next(request)
        
        # 2. Block check
        db = SessionLocal()
        try:
            if SecurityManager.is_ip_blocked(db, client_ip):
                logger.warning(f"Access denied for blocked IP: {client_ip}")
                return Response(content="Access denied", status_code=403)
            
            # 3. Scanner detection
            scanner_type = SecurityManager.is_scanner_request(request)
            if scanner_type:
                logger.critical(f"Scanner detected! Type: {scanner_type}, IP: {client_ip}")
                SecurityManager.block_ip(db, client_ip, timedelta(hours=24), reason=f"Scanner Detected ({scanner_type})")
                return Response(content="Access denied", status_code=403)
        finally:
            db.close()
            
        return await call_next(request)

class ProxyHeadersMiddleware(BaseHTTPMiddleware):
    """
    Middleware to handle Trusted Proxies.
    Prevents IP spoofing by validating X-Forwarded-For headers.
    """
    async def dispatch(self, request: Request, call_next):
        if request.scope.get("type") == "websocket":
            return await call_next(request)
        forwarded_for = forwarded_for_header(request)
        if forwarded_for:
            # If request.client is None (e.g. test client), we might skip or assume trusted in dev
            requester_ip = request.client.host if request.client else "127.0.0.1"

            if is_trusted_proxy(requester_ip):
                # Rightmost hop that is not a trusted proxy; never the leftmost,
                # which the client controls (see utils.resolve_client_ip).
                client_ip = resolve_client_ip(requester_ip, forwarded_for)
                if client_ip and client_ip != requester_ip:
                    # Rewrite the client in scope so request.client.host returns the real client IP
                    request.scope["client"] = (client_ip, request.client.port if request.client else 0)
            else:
                logger.warning(f"Untrusted proxy header detected from {requester_ip}. Header ignored.")

        return await call_next(request)
