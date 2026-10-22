from __future__ import annotations

import asyncio
import json
import smtplib
import ssl
from email.message import EmailMessage
from urllib import error, request

from .config import Settings


class _RejectRedirects(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NotifierHub:
    def __init__(self, settings: Settings):
        self.settings = settings

    def inventory(self) -> list[dict]:
        return [
            {"channel": "webhook", "configured": bool(self.settings.alert_webhook_url)},
            {"channel": "email", "configured": bool(self.settings.smtp_host and self.settings.email_from and self.settings.email_to)},
        ]

    def _webhook(self, incident: dict) -> tuple[bool, str]:
        if not self.settings.alert_webhook_url:
            return False, "not configured"
        payload = json.dumps({"event": "campuswatch.incident.created", "organization": self.settings.organization,
                              "incident": incident}, ensure_ascii=False).encode("utf-8")
        req = request.Request(self.settings.alert_webhook_url, data=payload,
                              headers={"Content-Type": "application/json", "User-Agent": "CampusWatch/1.0"},
                              method="POST")
        try:
            opener = request.build_opener(_RejectRedirects())
            with opener.open(req, timeout=8) as response:
                return 200 <= response.status < 300, f"HTTP {response.status}"
        except error.HTTPError as exc:
            return False, f"HTTP {exc.code}"
        except Exception as exc:
            return False, type(exc).__name__

    def _email(self, incident: dict) -> tuple[bool, str]:
        s = self.settings
        if not (s.smtp_host and s.email_from and s.email_to):
            return False, "not configured"
        msg = EmailMessage()
        msg["Subject"] = f"[{incident['severity']}] {s.organization}: {incident['title']} (INC-{incident['id']})"
        msg["From"], msg["To"] = s.email_from, s.email_to
        msg.set_content("CampusWatch incident\n\n" + "\n".join(
            f"{key}: {incident.get(key, '')}" for key in
            ("rule_id", "severity", "source_ip", "actor_mac", "target", "evidence", "status", "action")
        ))
        try:
            if s.smtp_port == 465:
                with smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=8,
                                      context=ssl.create_default_context()) as client:
                    if s.smtp_user:
                        client.login(s.smtp_user, s.smtp_password)
                    client.send_message(msg)
            else:
                with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=8) as client:
                    client.ehlo()
                    client.starttls(context=ssl.create_default_context())
                    client.ehlo()
                    if s.smtp_user:
                        client.login(s.smtp_user, s.smtp_password)
                    client.send_message(msg)
            return True, "delivered"
        except Exception as exc:
            return False, type(exc).__name__

    async def send(self, incident: dict) -> list[dict]:
        channels = []
        if self.settings.alert_webhook_url:
            channels.append(("webhook", self._webhook))
        if self.settings.smtp_host and self.settings.email_from and self.settings.email_to:
            channels.append(("email", self._email))
        if not channels:
            return [{"channel": "none", "delivered": False, "detail": "No alert channel configured"}]

        async def deliver(name, fn):
            try:
                ok, detail = await asyncio.wait_for(asyncio.to_thread(fn, incident), timeout=10)
                return {"channel": name, "delivered": ok, "detail": detail}
            except Exception as exc:
                return {"channel": name, "delivered": False, "detail": type(exc).__name__}

        return await asyncio.gather(*(deliver(name, fn) for name, fn in channels))
