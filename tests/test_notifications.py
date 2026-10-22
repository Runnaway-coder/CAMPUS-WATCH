from __future__ import annotations

import ssl

import pytest

from app.config import Settings
from app.notifiers import NotifierHub


class FakeSMTP:
    def __init__(self):
        self.starttls_context = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def ehlo(self):
        return None

    def starttls(self, *, context):
        self.starttls_context = context

    def send_message(self, _message):
        return None


@pytest.mark.parametrize("port", [465, 587])
def test_smtp_uses_verified_tls_context(monkeypatch, port):
    client = FakeSMTP()
    ssl_contexts = []
    constructor = {}
    real_create_context = ssl.create_default_context

    def make_context():
        context = real_create_context()
        ssl_contexts.append(context)
        return context

    monkeypatch.setattr("app.notifiers.ssl.create_default_context", make_context)
    if port == 465:
        def smtp_ssl(*args, **kwargs):
            constructor["context"] = kwargs.get("context")
            return client
        monkeypatch.setattr("app.notifiers.smtplib.SMTP_SSL", smtp_ssl)
        monkeypatch.setattr("app.notifiers.smtplib.SMTP", lambda *a, **k: pytest.fail("plain SMTP used"))
    else:
        monkeypatch.setattr("app.notifiers.smtplib.SMTP", lambda *a, **k: client)
        monkeypatch.setattr("app.notifiers.smtplib.SMTP_SSL", lambda *a, **k: pytest.fail("implicit TLS used"))

    notifier = NotifierHub(Settings(smtp_host="mail.example.test", smtp_port=port,
                                    email_from="alerts@example.test", email_to="ops@example.test"))
    delivered, _ = notifier._email({"id": 1, "severity": "HIGH", "title": "Test"})

    assert delivered is True
    context = client.starttls_context if port != 465 else constructor["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert len(ssl_contexts) == 1
