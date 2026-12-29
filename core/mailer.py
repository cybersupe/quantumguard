"""Outgoing e-mail through Zoho Mail.

Render's free plan blocks the SMTP ports, so the default is Zoho's HTTPS API:
  ZOHO_CLIENT_ID, ZOHO_CLIENT_SECRET, ZOHO_REFRESH_TOKEN, ZOHO_ACCOUNT_ID, MAIL_FROM
  ZOHO_DOMAIN (default zoho.com; zoho.in or zoho.eu if the account lives there)
On a host that allows SMTP you can set SMTP_HOST, SMTP_USER, SMTP_PASSWORD and MAIL_FROM instead.
With neither, nothing is sent and features that need e-mail say so.
"""

import html
import logging
import os
import smtplib
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage

import requests

from core import brand

logger = logging.getLogger("quantumguard")
SITE = brand.SITE
_ZOHO = ("ZOHO_CLIENT_ID", "ZOHO_CLIENT_SECRET", "ZOHO_REFRESH_TOKEN", "ZOHO_ACCOUNT_ID", "MAIL_FROM")
_SMTP = ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "MAIL_FROM")
_token = {"value": "", "expires": 0.0}
_lock = threading.Lock()
_queue = ThreadPoolExecutor(2, thread_name_prefix="mail")


def transport() -> str | None:
    if all(os.getenv(name) for name in _ZOHO):
        return "zoho"
    return "smtp" if all(os.getenv(name) for name in _SMTP) else None


def configured() -> bool:
    return transport() is not None


def _zoho_token() -> str:
    with _lock:
        if _token["expires"] < time.monotonic():
            answer = requests.post(
                f"https://accounts.{os.getenv('ZOHO_DOMAIN', 'zoho.com')}/oauth/v2/token", timeout=15,
                data={"refresh_token": os.environ["ZOHO_REFRESH_TOKEN"], "client_id": os.environ["ZOHO_CLIENT_ID"],
                      "client_secret": os.environ["ZOHO_CLIENT_SECRET"], "grant_type": "refresh_token"}).json()
            if "access_token" not in answer:
                raise RuntimeError("Zoho refused the refresh token")
            _token.update(value=answer["access_token"], expires=time.monotonic() + int(answer.get("expires_in", 3600)) - 120)
        return _token["value"]


def render(title: str, paragraphs: list[str], button: tuple[str, str] | None = None) -> str:
    """Every value is escaped: names and targets come from users."""
    body = "".join(f'<p style="margin:0 0 16px">{html.escape(p)}</p>' for p in paragraphs)
    if button:
        label, url = (html.escape(v, quote=True) for v in button)
        body += (f'<p style="margin:24px 0"><a href="{url}" style="background:#0a4fb8;color:#fff;padding:12px 20px;'
                 f'border-radius:4px;text-decoration:none;font-weight:600">{label}</a></p>'
                 f'<p style="margin:0 0 16px;font-size:13px;color:#52627a">Or open this address: {url}</p>')
    return (f'<div style="font:16px/1.6 Arial,sans-serif;color:#0e1b28;max-width:560px;margin:0 auto;padding:24px">'
            f'<p style="font-weight:700;margin:0 0 24px">QuantumGuard</p><h1 style="font-size:22px;margin:0 0 16px">'
            f'{html.escape(title)}</h1>{body}<p style="margin:32px 0 0;font-size:13px;color:#52627a">'
            f'{html.escape(brand.PRODUCT)} by {html.escape(brand.BRAND)}. {html.escape(brand.COMPANY)}, {html.escape(brand.PLACE)}</p></div>')


def send(to: str, subject: str, paragraphs: list[str], button: tuple[str, str] | None = None) -> bool:
    """Send one message. Never raises: an e-mail problem must not break the request that caused it."""
    kind = transport()
    subject = " ".join(subject.split())[:200]        # no header injection
    if kind is None or any(c in to for c in "\r\n,;"):
        logger.warning("E-mail not sent: %s", "not configured" if kind is None else "bad address")
        return False
    content = render(subject, paragraphs, button)
    try:
        if kind == "zoho":
            url = f"https://mail.{os.getenv('ZOHO_DOMAIN', 'zoho.com')}/api/accounts/{os.environ['ZOHO_ACCOUNT_ID']}/messages"
            answer = requests.post(url, timeout=20, headers={"Authorization": f"Zoho-oauthtoken {_zoho_token()}"},
                                   json={"fromAddress": os.environ["MAIL_FROM"], "toAddress": to, "subject": subject,
                                         "content": content, "mailFormat": "html"})
            if answer.status_code not in (200, 201):
                raise RuntimeError(f"HTTP {answer.status_code}")
        else:
            message = EmailMessage()
            message["From"], message["To"], message["Subject"] = os.environ["MAIL_FROM"], to, subject
            message.set_content("\n\n".join([subject, *paragraphs, *([button[1]] if button else [])]))
            message.add_alternative(content, subtype="html")
            with smtplib.SMTP_SSL(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "465")), timeout=20, context=ssl.create_default_context()) as server:
                server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
                server.send_message(message)
        return True
    except Exception as exc:
        logger.error("E-mail failed via %s: %s: %s", kind, type(exc).__name__, str(exc)[:120])
        return False


def later(to: str, subject: str, paragraphs: list[str], button: tuple[str, str] | None = None) -> None:
    """Send without making the person wait for the mail server."""
    if os.getenv("ENVIRONMENT") == "test" and not os.getenv("SMTP_HOST"):
        send(to, subject, paragraphs, button)
    elif configured():
        _queue.submit(send, to, subject, paragraphs, button)
