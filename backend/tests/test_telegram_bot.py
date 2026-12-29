"""Telegram menu tests. All Telegram HTTP requests are mocked."""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from html.parser import HTMLParser

_tmp = tempfile.TemporaryDirectory(prefix="bbs-telegram-test-")
os.environ["BBS_RATE_LIMIT_PER_MINUTE"] = "10000"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

from app import config

# Tests must never use the application's real database or Telegram token.
_root = Path(_tmp.name)
for _name in ("data", "logs", "reports"):
    (_root / _name).mkdir()
config.settings.db_path = _root / "data" / "test.db"
config.settings.password_file = _root / "data" / "admin_password.txt"
config.settings.secret_file = _root / "data" / "secret_key.txt"

from app.database import db
from app import main, notify, telegram_bot as tb

TOKEN = "123456:TEST_TOKEN_xxxxxxxxxxxxxxxxxxxx"
OWNER = 111
STRANGER = 999


class CheckHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []

    def handle_starttag(self, tag, attrs):
        if tag not in ("b",):
            raise AssertionError(f"Unexpected HTML tag: {tag}")
        self.stack.append(tag)

    def handle_endtag(self, tag):
        if not self.stack or self.stack.pop() != tag:
            raise AssertionError("Unbalanced HTML")


class TelegramTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        db.path = str(_root / "data" / f"{self._testMethodName}.db")
        # Empty initial DB would seed a new admin in temporary storage only.
        await db.init()
        self.calls = []
        self.updates = []
        self.failures = {}
        self.concurrent_polls = 0
        self.max_concurrent_polls = 0
        self.block_poll = False
        self.uid = 100

        async def handler(request):
            method = request.url.path.rsplit("/", 1)[-1]
            payload = json.loads(request.content or b"{}")
            self.calls.append((method, payload, request.url.path))
            if method in self.failures and self.failures[method]:
                failure = self.failures[method].pop(0)
                if isinstance(failure, Exception):
                    raise failure
                code, description = failure
                return httpx.Response(code, json={"ok": False, "error_code": code, "description": description})
            if method == "getUpdates":
                self.concurrent_polls += 1
                self.max_concurrent_polls = max(self.max_concurrent_polls, self.concurrent_polls)
                try:
                    if payload.get("timeout") and self.block_poll:
                        await asyncio.Event().wait()
                    if payload.get("timeout"):
                        await asyncio.sleep(0.01)
                    offset = payload.get("offset", 0)
                    result = [u for u in self.updates if u["update_id"] >= offset]
                    return httpx.Response(200, json={"ok": True, "result": result})
                finally:
                    self.concurrent_polls -= 1
            return httpx.Response(200, json={"ok": True, "result": True})

        real_client = httpx.AsyncClient
        self.client_patch = patch(
            "httpx.AsyncClient",
            side_effect=lambda *a, **kw: real_client(*a, **{**kw, "transport": httpx.MockTransport(handler)}),
        )
        # Keep a real client factory for the local API tests.
        self.real_client = real_client
        self.client_patch.start()
        self.logs_patch = patch.object(notify, "LOGS", _root / "logs")
        self.logs_patch.start()
        (_root / "logs" / "public_url.txt").write_text("https://first.example.test")
        self.bot = tb.TelegramBot()
        self.bot_patch = patch.object(tb, "bot", self.bot)
        self.bot_patch.start()
        await db.set_setting("tg_token", TOKEN)
        await db.set_setting("tg_chat_id", str(OWNER))
        await db.set_setting("tg_enabled", "1")
        notify._sent.clear()

        self.scan = await db.create_scan("https://example.com/<x>&", "basic")
        await db.add_finding(self.scan, {
            "title": "<script>alert(1)</script> & test",
            "severity": "High", "url": "https://example.com/?a=1&b=2", "tool": "<tool>",
        })

    async def asyncTearDown(self):
        await self.bot.stop()
        self.bot_patch.stop()
        self.logs_patch.stop()
        self.client_patch.stop()

    def message(self, text, chat=OWNER):
        self.uid += 1
        return {"update_id": self.uid, "message": {
            "message_id": self.uid, "chat": {"id": chat, "first_name": "Тест"}, "text": text}}

    def callback(self, data, chat=OWNER):
        self.uid += 1
        return {"update_id": self.uid, "callback_query": {
            "id": str(self.uid), "from": {"id": chat},
            "message": {"message_id": 42, "chat": {"id": chat}},
            "data": data}}

    def sent(self):
        return [(m, p) for m, p, _ in self.calls if m in ("sendMessage", "editMessageText")]

    def assert_html(self):
        for _, p in self.sent():
            self.assertEqual(p["parse_mode"], "HTML")
            parser = CheckHTML()
            parser.feed(p["text"])
            self.assertEqual(parser.stack, [])
            self.assertIn("<b>", p["text"])
            self.assertLessEqual(len(p["text"]), 4096)

    async def wait_for(self, predicate, timeout=3):
        async def loop():
            while not predicate():
                await asyncio.sleep(0.01)
        await asyncio.wait_for(loop(), timeout)

    async def test_commands_and_callbacks(self):
        await db.complete_scan(self.scan)
        for cmd in ("start", "status", "last", "scans", "sites", "help"):
            await self.bot.handle_update(TOKEN, self.message("/" + cmd + "@testbot"))
        self.assertEqual(len(self.sent()), 6)
        menu = self.sent()[0][1]["reply_markup"]["inline_keyboard"]
        labels = [b["text"] for row in menu for b in row]
        for text in ("📊 Статус", "🕐 Последний скан", "📋 Сканы", "🌐 Сайты", "Открыть панель"):
            self.assertIn(text, labels)
        self.assertTrue(any(x.startswith("🔔 Уведомления:") for x in labels))
        self.assertIn("🛡 Оценка:", self.sent()[2][1]["text"])

        for action in ("status", "last", "scans", "sites", f"scan:{self.scan}", "help"):
            await self.bot.handle_update(TOKEN, self.callback("bb:" + action))
            method, p = self.sent()[-1]
            self.assertEqual(method, "editMessageText")
            self.assertEqual(p["message_id"], 42)
            self.assertIn("← Назад", [b["text"] for row in p["reply_markup"]["inline_keyboard"] for b in row])
        detail = next(p["text"] for m, p in self.sent()
                      if m == "editMessageText" and "Главные находки" in p["text"])
        self.assertIn("&lt;script&gt;", detail)
        self.assertNotIn("<script>", detail)

        await self.bot.handle_update(TOKEN, self.callback("bb:menu"))
        self.assertIn("BLACKBOX SCANNER", self.sent()[-1][1]["text"])
        before = await db.list_scans()
        await self.bot.handle_update(TOKEN, self.callback("bb:run"))
        await self.bot.handle_update(TOKEN, self.message("/scan https://example.com"))
        self.assertEqual(len(before), len(await db.list_scans()))
        self.assert_html()

    async def test_unauthorized_and_unconfigured(self):
        for cmd in ("/start", "/status", "/last", "/scans", "/sites", "/help"):
            await self.bot.handle_update(TOKEN, self.message(cmd, STRANGER))
        await self.bot.handle_update(TOKEN, self.callback("bb:mute", STRANGER))
        await self.bot.handle_update(TOKEN, self.callback(f"bb:scan:{self.scan}", STRANGER))
        self.assertEqual(self.calls, [])
        self.assertFalse((await notify.tg_config())["muted"])
        await db.set_setting("tg_chat_id", "")
        await self.bot.handle_update(TOKEN, self.message("/start", OWNER))
        self.assertEqual(self.calls, [])

    async def test_mute_notifications_and_rotating_url(self):
        await db.set_setting("tg_min_sev", "Low")
        await db.complete_scan(self.scan)
        async with db._conn() as conn:
            await conn.execute("UPDATE scans SET score=72, grade='C' WHERE id=?", (self.scan,))
            await conn.commit()
        f = (await db.get_findings(self.scan))[0]
        await notify.notify_finding(self.scan, "https://example.com", f)
        p = self.sent()[-1][1]
        self.assertIn("🟧 High", p["text"])
        self.assertIn("&lt;tool&gt;", p["text"])
        self.assertEqual(p["reply_markup"]["inline_keyboard"][0][0]["url"],
                         f"https://first.example.test/#report={self.scan}")

        (_root / "logs" / "public_url.txt").write_text("https://second.example.test/")
        await notify.notify_done(self.scan, "<target>", "basic", 65, {"High": 1, "Informational": 2})
        p = self.sent()[-1][1]
        self.assertIn("72/100 · C", p["text"])
        self.assertIn("&lt;target&gt;", p["text"])
        self.assertIn("⬜ Info", p["text"])
        self.assertEqual(p["reply_markup"]["inline_keyboard"][0][0]["url"],
                         f"https://second.example.test/#report={self.scan}")
        menu = await tb.main_menu()
        self.assertEqual(menu[1]["inline_keyboard"][-1][0]["url"], "https://second.example.test")

        await self.bot.handle_update(TOKEN, self.callback("bb:mute"))
        cfg = await notify.tg_config()
        self.assertTrue(cfg["muted"])
        self.assertTrue(cfg["enabled"])
        count = len(self.sent())
        await notify.notify_finding(self.scan, "x", f)
        await notify.notify_done(self.scan, "x", "basic", 1, {})
        self.assertEqual(count, len(self.sent()))
        await self.bot.handle_update(TOKEN, self.message("/status"))
        self.assertEqual(count + 1, len(self.sent()))
        await self.bot.handle_update(TOKEN, self.callback("bb:mute"))
        self.assertFalse((await notify.tg_config())["muted"])
        self.assert_html()

    async def test_status_and_site_delta(self):
        await db.complete_scan(self.scan)
        second = await db.create_scan("https://example.com/<x>&", "basic")
        await db.complete_scan(second)
        text, _ = await tb.sites_view()
        self.assertIn("📈 +", text)
        third = await db.create_scan("https://example.com/", "basic")
        await db.update_scan(third, status="running", progress=40, current_step="<step>")
        await db.create_scan("https://example.org/", "basic")
        text, _ = await tb.status_view()
        self.assertIn("▰▰▰▰▱▱▱▱▱▱ 40%", text)
        self.assertIn("В очереди: 1", text)
        self.assertIn("&lt;step&gt;", text)

    async def test_polling_restart_detection_and_offsets(self):
        self.updates.append(self.message("/start"))
        await self.bot.restart()
        await self.wait_for(lambda: any(m == "sendMessage" for m, _, _ in self.calls))
        commands = [p for m, p, _ in self.calls if m == "setMyCommands"]
        self.assertEqual([c["command"] for c in commands[0]["commands"]],
                         ["start", "links", "status", "last", "scans", "sites", "monitor", "help"])
        poll = next(p for m, p, _ in self.calls if m == "getUpdates")
        self.assertEqual(poll["timeout"], 25)
        await self.wait_for(lambda: any(m == "getUpdates" and p["offset"] > self.uid - 1
                                       for m, p, _ in self.calls))
        self.assertEqual(await notify.tg_detect_chat(TOKEN), (str(OWNER), "Тест"))

        old = self.bot.task
        await self.bot.restart()
        self.assertTrue(old.done())
        self.assertIsNot(old, self.bot.task)
        await asyncio.sleep(0.05)
        self.assertEqual(len(self.sent()), 1)

        await db.set_setting("tg_enabled", "0")
        await self.bot.restart()
        self.assertIsNone(self.bot.task)
        self.assertFalse(self.bot.status())

        # Manual detection pauses an active long poll rather than racing it.
        self.updates.clear()
        other = "654321:OTHER_TOKEN_xxxxxxxxxxxxxxxxxxxxx"
        await db.set_setting("tg_token", other)
        await db.set_setting("tg_enabled", "1")
        self.block_poll = True
        await self.bot.restart()
        await self.wait_for(lambda: self.concurrent_polls == 1)
        self.updates.append(self.message("/start", STRANGER))
        detected = await notify.tg_detect_chat(other)
        self.assertEqual(detected[0], str(STRANGER))
        self.assertLessEqual(self.max_concurrent_polls, 1)

    async def test_backoff(self):
        self.failures["getUpdates"] = [
            httpx.ConnectError("network"),
            (409, "Conflict"),
        ]
        delays = []

        async def short_backoff(failures, error):
            delays.append((failures, error.code))
            await asyncio.sleep(0)

        with patch.object(self.bot, "_backoff", side_effect=short_backoff):
            await self.bot.restart()
            await self.wait_for(lambda: self.bot.status())
        self.assertEqual(delays, [(1, 0), (2, 409)])

    async def test_no_token_startup_and_api(self):
        await db.set_setting("tg_token", "")
        with patch.object(main, "cleanup_loop", side_effect=lambda: asyncio.sleep(3600)):
            # Start and stop the real application on the temporary database.
            with patch("app.cleanup.CACHE_DIR", _root / "data" / "cache"):
                await main.startup()
                try:
                    self.assertIsNone(self.bot.task)
                    self.assertEqual(self.calls, [])
                    transport = httpx.ASGITransport(app=main.app)
                    from app.security import create_token
                    async with self.real_client(transport=transport, base_url="http://test") as c:
                        health = await c.get("/api/health")
                        self.assertEqual(health.status_code, 200)
                        headers = {"Authorization": "Bearer " + create_token("admin")}
                        r = await c.get("/api/telegram", headers=headers)
                        self.assertFalse(r.json()["menu_active"])
                        r = await c.post("/api/telegram", headers=headers, json={"token": TOKEN})
                        self.assertEqual(r.status_code, 200)
                        await self.wait_for(lambda: self.bot.status())
                        r = await c.post("/api/telegram", headers=headers, json={"enabled": False})
                        self.assertFalse(r.json()["menu_active"])
                        self.assertIsNone(self.bot.task)
                finally:
                    await main.shutdown()



class LinksTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = TelegramTests.asyncSetUp
    asyncTearDown = TelegramTests.asyncTearDown
    message = TelegramTests.message
    sent = TelegramTests.sent

    async def test_links_dispatch_and_authorization(self):
        links = tb.tg_links
        await db.set_setting("tg_chat_id", str(links.OWNER))
        with patch.object(tb, "launch_links") as launch:
            for text in ("/links", "/links@testbot", links.BUTTON):
                await self.bot.handle_update(TOKEN, self.message(text, links.OWNER))
            self.assertEqual(launch.call_count, 3)
            for text in ("/links", "/start", links.BUTTON):
                await self.bot.handle_update(TOKEN, self.message(text, STRANGER))
            self.assertEqual(launch.call_count, 3)
            self.assertEqual(self.calls, [])

            await self.bot.handle_update(TOKEN, self.message("/start", links.OWNER))
            self.assertEqual(launch.call_count, 4)
            self.assertIn("inline_keyboard", self.sent()[-1][1]["reply_markup"])

            await db.set_setting("tg_chat_id", str(STRANGER))
            await self.bot.handle_update(TOKEN, self.message("/links", STRANGER))
            await self.bot.handle_update(TOKEN, self.message(links.BUTTON, STRANGER))
            await self.bot.handle_update(TOKEN, self.message("/links", links.OWNER))
            self.assertEqual(launch.call_count, 4)

    async def test_standalone_mode_disables_embedded_polling(self):
        marker = Path(db.path).parent / "telegram-standalone"
        marker.touch()
        try:
            with patch.dict(os.environ, {"BBS_TG_STANDALONE": ""}):
                await self.bot.restart()
                self.assertIsNone(self.bot.task)
                self.assertFalse(self.bot.status())
        finally:
            marker.unlink()

        webhook = Path(db.path).parent / "telegram-webhook"
        webhook.touch()
        try:
            await self.bot.restart()
            self.assertIsNone(self.bot.task)
        finally:
            webhook.unlink()


class LinkRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.links = tb.tg_links
        self.services = []
        for key in ("scanner", "remote"):
            base = self.root / key
            (base / "logs").mkdir(parents=True)
            (base / "data").mkdir()
            (base / "logs" / "public_url.txt").write_text(f"https://{key}-old.example.test")
            (base / "logs" / "tunnel.pid").write_text("10")
            (base / "data" / "key.txt").write_text("remote-key")
            (base / "data" / "admin_password.txt").write_text("private-admin-password")
            self.services.append(self.links.Service(key, key, base))

    def tearDown(self):
        self.tmp.cleanup()

    def test_failed_tunnel_restarts_and_sends_updated_links(self):
        links = self.links
        scanner, remote = self.services
        messages = []
        restarted = []

        def restart(service):
            restarted.append(service.key)
            (service.root / "logs" / "public_url.txt").write_text(f"https://{service.key}-new.example.test")
            (service.root / "logs" / "tunnel.pid").write_text("11")
            return None

        def healthy(service, timeout=7):
            return not (service.key == "remote" and "old" in service.url())

        with patch.object(links, "ROOT", self.root), \
             patch.object(links, "services", return_value=self.services), \
             patch.object(links.Service, "healthy", healthy), \
             patch.object(links, "start_restart", side_effect=restart), \
             patch.object(links, "send", side_effect=lambda text, **kw: messages.append(text)):
            links.run_links()
        self.assertEqual(restarted, ["remote"])
        self.assertEqual(len(messages), 2)
        self.assertIn("работает", messages[0])
        self.assertIn("не отвечает", messages[0])
        self.assertIn("https://remote-new.example.test/?k=remote-key", messages[1])
        self.assertIn(scanner.url(), messages[1])
        self.assertNotIn("private-admin-password", "\n".join(messages))

    def test_recovery_timeout(self):
        links = self.links
        for service in self.services:
            service.initial_pid = service.pid()
        with patch.object(links.Service, "healthy", return_value=False), \
             patch.object(links, "start_restart", return_value=None) as restart:
            result = links.recover(self.services, wait=0)
        self.assertEqual(restart.call_count, 2)
        self.assertTrue(all(not ok for _, ok in result))


if __name__ == "__main__":
    unittest.main()
