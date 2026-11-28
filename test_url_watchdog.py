"""astrbot_plugin_url_watchdog 单元测试：SSRF 校验、真实本地 HTTP/TCP 探活、宕机防抖恢复与 SSL 临期去重。"""

import asyncio
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

from aiohttp import web

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from astrbot_plugin_url_watchdog.main import PLUGIN_VERSION, UrlWatchdogPlugin
from astrbot_plugin_url_watchdog.prober import (
    UnsafeTargetError,
    probe_target,
    validate_target,
)


class _FakeContext:
    def __init__(self) -> None:
        self.sent = []

    async def send_message(self, umo, chain):
        self.sent.append((umo, chain))


class _FakeEvent:
    def __init__(
        self,
        text: str,
        uid: str = "admin1",
        umo: str = "onebot:GroupMessage:10001",
        admin: bool = True,
    ) -> None:
        self.message_str = text
        self.unified_msg_origin = umo
        self.session = umo
        self._uid = uid
        self._admin = admin

    def get_sender_id(self):
        return self._uid

    def is_admin(self):
        return self._admin

    def chain_result(self, chain):
        return "".join(getattr(c, "text", str(c)) for c in chain)


class TestUrlWatchdog(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wd_test_")
        self.ctx = _FakeContext()
        self.plugin = UrlWatchdogPlugin(
            self.ctx,
            config={
                "allow_private_targets": True,
                "fail_threshold": 2,
                "ssl_warn_days": 14,
            },
            data_dir=self.tmp,
        )

    def tearDown(self) -> None:
        asyncio.run(self.plugin.terminate())
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_schema_covers_all_config_keys(self) -> None:
        pdir = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(pdir, "_conf_schema.json"), encoding="utf-8-sig") as f:
            schema = json.load(f)
        with open(os.path.join(pdir, "main.py"), encoding="utf-8-sig") as f:
            src = f.read()
        used = set(re.findall(r'_cfg_(?:int|bool|str)\("([^"]+)"', src))
        self.assertEqual(used, set(schema.keys()))

    def test_ssrf_validation_default_vs_opt_in(self) -> None:
        for bad in (
            "http://127.0.0.1:8686",
            "http://169.254.169.254/latest",
            "http://100.64.0.1/status",
            "http://[::ffff:127.0.0.1]:8080/health",
        ):
            with self.assertRaises(UnsafeTargetError):
                validate_target(bad, allow_private=False, resolve_dns=False)
        with self.assertRaises(UnsafeTargetError):
            validate_target("ftp://example.com", allow_private=True, resolve_dns=False)
        with self.assertRaises(UnsafeTargetError):
            validate_target("tcp://example.com", allow_private=True, resolve_dns=False)
        # 开启 allow_private 后允许监控局域网/回环服务
        t, host, port = validate_target(
            "tcp://127.0.0.1:9999", allow_private=True, resolve_dns=False
        )
        self.assertEqual((host, port), ("127.0.0.1", 9999))
        self.assertEqual(t, "tcp://127.0.0.1:9999")

    def test_real_local_http_and_tcp_probe(self) -> None:
        async def _run():
            async def _health(req):
                return web.Response(text="service_ok_v1", status=200)

            app = web.Application()
            app.router.add_get("/health", _health)
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = int(site._server.sockets[0].getsockname()[1])
            try:
                ok_res = await probe_target(
                    f"http://127.0.0.1:{port}/health",
                    keyword="service_ok",
                    expected_status=200,
                    allow_private=True,
                )
                self.assertTrue(ok_res["ok"])
                self.assertEqual(ok_res["status_code"], 200)

                bad_kw = await probe_target(
                    f"http://127.0.0.1:{port}/health",
                    keyword="NOT_FOUND",
                    allow_private=True,
                )
                self.assertFalse(bad_kw["ok"])
                self.assertIn("关键词", bad_kw["error"])

                tcp_ok = await probe_target(
                    f"tcp://127.0.0.1:{port}", allow_private=True
                )
                self.assertTrue(tcp_ok["ok"])
            finally:
                await runner.cleanup()

        asyncio.run(_run())

    def test_debounce_down_recovery_and_ssl_alert_dedup(self) -> None:
        umo = "onebot:GroupMessage:10001"
        item = self.plugin.store.add_target(
            umo, "核心API", "https://api.example.com/health"
        )

        seq = [
            {
                "ok": False,
                "status_code": 502,
                "latency_ms": 120,
                "ssl_days_left": None,
                "error": "HTTP 502",
            },
            {
                "ok": False,
                "status_code": 502,
                "latency_ms": 130,
                "ssl_days_left": None,
                "error": "HTTP 502",
            },
            {
                "ok": True,
                "status_code": 200,
                "latency_ms": 45,
                "ssl_days_left": 7,
                "error": "",
            },
            {
                "ok": True,
                "status_code": 200,
                "latency_ms": 40,
                "ssl_days_left": 7,
                "error": "",
            },
        ]
        idx = {"i": 0}

        async def _fake_probe(it):
            r = seq[idx["i"]]
            idx["i"] += 1
            return r

        self.plugin._probe_wrapper = _fake_probe

        async def _run():
            # 第 1 次失败未达阈值 2，不告警
            await self.plugin.probe_one_and_alert(umo, item, notify=True)
            self.assertEqual(len(self.ctx.sent), 0)
            self.assertEqual(item["state"], "unknown")

            # 第 2 次连续失败触发宕机告警
            await self.plugin.probe_one_and_alert(umo, item, notify=True)
            self.assertEqual(len(self.ctx.sent), 1)
            self.assertEqual(item["state"], "down")

            # 第 3 次恢复正常 + SSL 剩余 7 天 -> 触发恢复通知 + SSL 临期预警（共新增 2 条）
            await self.plugin.probe_one_and_alert(umo, item, notify=True)
            self.assertEqual(len(self.ctx.sent), 3)
            self.assertEqual(item["state"], "up")

            # 第 4 次同天仍为 7 天，SSL 预警去重不再重复刷屏
            await self.plugin.probe_one_and_alert(umo, item, notify=True)
            self.assertEqual(len(self.ctx.sent), 3)
            self.assertEqual(item["up_checks"], 2)
            self.assertEqual(item["total_checks"], 4)

        asyncio.run(_run())

    def test_commands_and_hub_protocol(self) -> None:
        st = self.plugin.hub_status()
        self.assertEqual(st["version"], PLUGIN_VERSION)

        async def _run():
            res = await self.plugin.hub_action(
                "add_target",
                {"umo": "g:1", "name": "Demo", "target": "https://example.com"},
            )
            self.assertTrue(res["ok"])
            dup = await self.plugin.hub_action(
                "add_target",
                {"umo": "g:1", "name": "Demo2", "target": "https://example.com"},
            )
            self.assertFalse(dup["ok"])
            bad_rm = await self.plugin.hub_action(
                "remove_target", {"umo": "g:1", "target_id": "bad"}
            )
            self.assertFalse(bad_rm["ok"])
            ov = await self.plugin.hub_action("get_overview", {})
            self.assertEqual(ov["data"]["total"], 1)
            rm = await self.plugin.hub_action(
                "remove_target", {"umo": "g:1", "target_id": res["data"]["id"]}
            )
            self.assertTrue(rm["ok"])

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=1)
