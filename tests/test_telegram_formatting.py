from types import SimpleNamespace

import telegram_bot


def test_format_uses_html_and_escapes_dynamic_text():
    result = {
        "verdict": "Suspicious",
        "reasoning": ["Tier 2: Typosquatting detected - looks similar to 'dbs.com' <b>x</b> & more."],
        "action": "Exercise strong caution.",
    }
    url = "https://evil_site.com/a*b`c?x=1&y=<2>"
    text = telegram_bot.format_analysis_result(url, result)

    assert "**" not in text
    assert "<b>Verdict</b>: Suspicious" in text
    assert "<code>https://evil_site.com/a*b`c?x=1&amp;y=&lt;2&gt;</code>" in text
    assert "&lt;b&gt;x&lt;/b&gt; &amp; more." in text
    assert "Tier 2" not in text  # tier prefix is stripped


class FakeBot:
    def __init__(self):
        self.sent = []

    def reply_to(self, message, text, **kwargs):
        self.sent.append((text, kwargs))

    def send_message(self, chat_id, text, **kwargs):
        self.sent.append((text, kwargs))


class FakeEngine:
    def __init__(self, verdict):
        self.verdict = verdict

    def analyze_url(self, url):
        return {"verdict": self.verdict, "reasoning": [], "action": "Site appears safe."}


def run_inactive(monkeypatch, verdict):
    bot = FakeBot()
    monkeypatch.setattr(telegram_bot, "bot", bot)
    monkeypatch.setattr(telegram_bot, "engine", FakeEngine(verdict))
    message = SimpleNamespace(chat=SimpleNamespace(id=1))
    telegram_bot.handle_inactive_url(message, "http://gone.example", reply_to_mode=True)
    assert len(bot.sent) == 1
    text, kwargs = bot.sent[0]
    assert kwargs.get("parse_mode") == "HTML"
    return text


def test_offline_dangerous_domain_gets_dangerous_action(monkeypatch):
    text = run_inactive(monkeypatch, "Dangerous")
    assert "Domain is dangerous but inactive" in text


def test_offline_suspicious_domain_gets_caution(monkeypatch):
    text = run_inactive(monkeypatch, "Suspicious")
    assert "phishing attacks" in text
    assert "Exercise strong caution." in text


def test_offline_safe_domain_suggests_retry(monkeypatch):
    text = run_inactive(monkeypatch, "Safe")
    assert "check again later" in text
