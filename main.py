"""AstrBot 网站 / API / TCP 端口存活与 SSL 证书监控插件（astrbot_plugin_url_watchdog）。"""

from __future__ import annotations

import asyncio
import os
import re
import time
from datetime import datetime
from typing import Any

from astrbot.api import AstrBotConfig, logger
from astrbot.api.all import MessageChain
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.message_components import Plain
from astrbot.api.star import Context, Star, StarTools

try:
    from .hub_bridge import HUB_PROTOCOL_VERSION, emit_hub_event
    from .prober import UnsafeTargetError, probe_target, validate_target
    from .storage import WatchdogStorage
except ImportError:
    from hub_bridge import HUB_PROTOCOL_VERSION, emit_hub_event
    from prober import UnsafeTargetError, probe_target, validate_target
    from storage import WatchdogStorage

PLUGIN_NAME = "astrbot_plugin_url_watchdog"
PLUGIN_AUTHOR = "云晓"
PLUGIN_DESC = (
    "网站 / API / TCP 端口存活与 SSL 证书到期监控告警，支持 SLA 统计与生态中枢运维联动"
)
PLUGIN_VERSION = "1.0.3"
PLUGIN_REPO = "https://github.com/yunxiao258/astrbot_plugin_url_watchdog"

_CMD_RE = re.compile(
    r"^[\\/／]?\s*(?:监控|watchdog|探活|站点监控)\b\s*(.*)$", re.IGNORECASE | re.DOTALL
)
_KW_FLAG_RE = re.compile(r"--(?:包含|关键词|kw|keyword)\s*=\s*(\S+)", re.IGNORECASE)
_CODE_FLAG_RE = re.compile(r"--(?:状态|status|code)\s*=\s*(\d+)", re.IGNORECASE)


def _extract_group_id(umo: str) -> str:
    s = str(umo or "")
    return s.rsplit(":", 1)[-1] if ":GroupMessage:" in s else ""


def _fmt_sla(item: dict[str, Any]) -> str:
    tot = int(item.get("total_checks", 0))
    if tot <= 0:
        return "--"
    up = int(item.get("up_checks", 0))
    return f"{up / tot * 100.0:.1f}%"


def _fmt_history_bar(hist: list[bool]) -> str:
    if not hist:
        return "⬜"
    return "".join("🟩" if ok else "🟥" for ok in hist[-10:])


class UrlWatchdogPlugin(Star):
    """网站、API 与 TCP 端口存活及 SSL 证书监控告警插件。"""

    HUB_PROTOCOL_VERSION = HUB_PROTOCOL_VERSION

    def __init__(
        self,
        context: Context,
        config: AstrBotConfig | None = None,
        data_dir: str | None = None,
    ) -> None:
        super().__init__(context)
        self.config: dict[str, Any] = config if isinstance(config, dict) else {}
        if data_dir:
            self.data_dir = os.path.abspath(data_dir)
        else:
            try:
                self.data_dir = os.path.abspath(
                    str(StarTools.get_data_dir(PLUGIN_NAME))
                )
            except Exception:
                base_data = os.path.dirname(
                    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                )
                self.data_dir = os.path.join(
                    os.path.abspath(base_data), "plugin_data", PLUGIN_NAME
                )
        self.store = WatchdogStorage(self.data_dir)
        self._loop_task: asyncio.Task | None = None
        self._running = False
        logger.info(f"【{PLUGIN_NAME}】插件初始化完成，数据目录: {self.data_dir}")

    # ==================== 配置读取 ====================

    def _cfg_int(self, key: str, default: int, min_val: int = 0) -> int:
        raw = self.config.get(key, default)
        if raw is None or isinstance(raw, bool):
            return max(min_val, default)
        try:
            return max(min_val, int(raw))
        except (TypeError, ValueError):
            return max(min_val, default)

    def _cfg_bool(self, key: str, default: bool) -> bool:
        val = self.config.get(key, default)
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return bool(val)
        s = str(val or "").strip().lower()
        if s in ("true", "1", "yes", "on"):
            return True
        if s in ("false", "0", "no", "off", ""):
            return False
        return default

    def _cfg_str(self, key: str, default: str = "") -> str:
        raw = self.config.get(key)
        return default if raw is None else str(raw).strip()

    def _is_admin(self, event: AstrMessageEvent) -> bool:
        try:
            if bool(event.is_admin()):
                return True
        except Exception:
            pass
        admins = {
            x.strip()
            for x in self._cfg_str("admin_user_ids", "").split(",")
            if x.strip()
        }
        return str(event.get_sender_id() or "").strip() in admins

    @staticmethod
    def _reply(event: AstrMessageEvent, text: str):
        return event.chain_result([Plain(text)])

    # ==================== 异步生命周期 ====================

    async def initialize(self) -> None:
        if self._loop_task is not None and not self._loop_task.done():
            return
        self._running = True
        self._loop_task = asyncio.create_task(self._watch_loop())

    async def terminate(self) -> None:
        self._running = False
        if self._loop_task is not None:
            self._loop_task.cancel()
            try:
                await self._loop_task
            except asyncio.CancelledError:
                pass
            self._loop_task = None
        self.store.save(do_fsync=True)

    async def _watch_loop(self) -> None:
        while self._running:
            interval = self._cfg_int("check_interval_seconds", 120, min_val=30)
            await asyncio.sleep(interval)
            try:
                await self.probe_all_targets()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(f"【{PLUGIN_NAME}】后台探活循环异常: {exc}")

    # ==================== 探活与告警派发 ====================

    async def _probe_wrapper(self, item: dict[str, Any]) -> dict[str, Any]:
        return await probe_target(
            item["target"],
            keyword=str(item.get("keyword", "")),
            expected_status=int(item.get("expected_status", 0)),
            timeout_seconds=self._cfg_int("timeout_seconds", 10, min_val=3),
            allow_private=self._cfg_bool("allow_private_targets", False),
        )

    async def _push(self, umo: str, text: str) -> None:
        try:
            await self.context.send_message(umo, MessageChain([Plain(text)]))
        except Exception as exc:
            logger.warning(f"【{PLUGIN_NAME}】推送告警到 {umo} 失败: {exc}")

    async def probe_one_and_alert(
        self, umo: str, item: dict[str, Any], *, notify: bool = True
    ) -> dict[str, Any]:
        prev_down_since = float(item.get("down_since", 0.0) or 0.0)
        res = await self._probe_wrapper(item)
        fail_th = self._cfg_int("fail_threshold", 2, min_val=1)
        transition = self.store.record_result(item, res, fail_threshold=fail_th)

        if notify and transition == "down":
            summary = f"站点「{item['name']}」({item['target']}) 连续 {item['consecutive_failures']} 次探测失败：{res.get('error', '未知错误')}"
            await self._push(
                umo,
                f"🚨 服务宕机告警\n"
                f"目标：#{item['id']} {item['name']}\n"
                f"地址：{item['target']}\n"
                f"原因：{res.get('error', '未知错误')}\n"
                f"连续失败：{item['consecutive_failures']} 次 ｜ 历史可用率：{_fmt_sla(item)}",
            )
            emit_hub_event(
                PLUGIN_NAME,
                "url_watchdog.down",
                {
                    "umo": umo,
                    "group_id": _extract_group_id(umo),
                    "target_id": item["id"],
                    "name": item["name"],
                    "target": item["target"],
                    "error": res.get("error", ""),
                    "consecutive_failures": item["consecutive_failures"],
                    "summary": summary,
                },
                self.context,
            )
        elif notify and transition == "recovered":
            down_dur = (
                int(max(0.0, time.time() - prev_down_since))
                if prev_down_since > 0
                else 0
            )
            summary = f"站点「{item['name']}」已恢复正常（耗时 {res.get('latency_ms', 0)}ms，持续中断约 {down_dur}s）"
            await self._push(
                umo,
                f"✅ 服务恢复通知\n"
                f"目标：#{item['id']} {item['name']}\n"
                f"地址：{item['target']}\n"
                f"恢复耗时：{res.get('latency_ms', 0)} ms ｜ 中断时长：约 {down_dur} 秒",
            )
            emit_hub_event(
                PLUGIN_NAME,
                "url_watchdog.recovered",
                {
                    "umo": umo,
                    "group_id": _extract_group_id(umo),
                    "target_id": item["id"],
                    "name": item["name"],
                    "target": item["target"],
                    "latency_ms": res.get("latency_ms", 0),
                    "summary": summary,
                },
                self.context,
            )

        # SSL 证书临期预警（每日最多提醒一次）
        ssl_days = item.get("ssl_days_left")
        warn_days = self._cfg_int("ssl_warn_days", 14, min_val=1)
        today = datetime.now().strftime("%Y-%m-%d")
        if (
            notify
            and ssl_days is not None
            and int(ssl_days) <= warn_days
            and item.get("last_ssl_alert_day") != today
        ):
            item["last_ssl_alert_day"] = today
            self.store.save()
            days_int = int(ssl_days)
            expiry_desc = (
                f"证书已过期 {abs(days_int)} 天"
                if days_int < 0
                else f"证书仅剩 {days_int} 天过期"
            )
            summary = (
                f"SSL 证书临期预警：「{item['name']}」({item['target']}) {expiry_desc}"
            )
            await self._push(
                umo,
                f"⚠️ SSL 证书临期预警\n"
                f"目标：#{item['id']} {item['name']} ({item['target']})\n"
                f"证书状态：{expiry_desc}（预警阈值 ≤ {warn_days} 天），请及时续期！",
            )
            emit_hub_event(
                PLUGIN_NAME,
                "url_watchdog.ssl_expiring",
                {
                    "umo": umo,
                    "group_id": _extract_group_id(umo),
                    "target_id": item["id"],
                    "name": item["name"],
                    "target": item["target"],
                    "ssl_days_left": int(ssl_days),
                    "summary": summary,
                },
                self.context,
            )
        return res

    async def probe_all_targets(self) -> dict[str, int]:
        targets = self.store.all_enabled_targets()
        if not targets:
            return {"checked": 0, "up": 0, "down": 0}
        sem = asyncio.Semaphore(6)
        up = 0
        down = 0

        async def _worker(umo: str, item: dict[str, Any]) -> bool:
            async with sem:
                r = await self.probe_one_and_alert(umo, item, notify=True)
                return bool(r.get("ok"))

        results = await asyncio.gather(
            *(_worker(u, it) for u, it in targets), return_exceptions=True
        )
        for r in results:
            if r is True:
                up += 1
            elif r is False:
                down += 1
        return {"checked": len(targets), "up": up, "down": down}

    # ==================== 指令处理 ====================

    @filter.command("监控", alias={"watchdog", "探活", "站点监控"}, priority=200)
    async def cmd_watchdog(self, event: AstrMessageEvent):
        """站点/API/TCP 端口存活与 SSL 证书监控指令入口"""
        raw = str(getattr(event, "message_str", "") or "").strip()
        m = _CMD_RE.match(raw)
        rest = (m.group(1) or "").strip() if m else ""
        umo = str(
            getattr(event, "unified_msg_origin", "")
            or getattr(event, "session", "")
            or "default"
        )

        if not rest or rest in ("帮助", "help", "?"):
            return self._reply(
                event,
                f"🩺 网站与服务存活监控 v{PLUGIN_VERSION}\n"
                "- /监控 添加 <名称> <https://... 或 tcp://host:port> [--包含=关键词] [--状态=200]\n"
                "- /监控 列表（或 状态）：查看监控状态、SLA 可用率、耗时与 SSL 天数\n"
                "- /监控 探活 [编号]：立即探测目标\n"
                "- /监控 证书：汇总所有 HTTPS 站点的 SSL 证书剩余天数\n"
                "- /监控 暂停 <编号> / 恢复 <编号> / 删除 <编号>",
            )

        parts = rest.split(maxsplit=1)
        sub = parts[0].lower()
        tail = parts[1].strip() if len(parts) > 1 else ""

        if sub in ("列表", "状态", "list", "status"):
            items = self.store.list_targets(umo)
            if not items:
                return self._reply(
                    event,
                    "当前会话暂无监控目标。示例：/监控 添加 官网 https://example.com",
                )
            lines = [
                f"🩺 服务监控看板（共 {len(items)} 项）：",
                "━━━━━━━━━━━━━━━━━━━━━━",
            ]
            for it in items:
                st_icon = (
                    "🟢"
                    if it.get("state") == "up"
                    else ("🔴" if it.get("state") == "down" else "⚪")
                )
                pause_s = " [已暂停]" if not it.get("enabled", True) else ""
                ssl_s = (
                    f" ｜ SSL:{it['ssl_days_left']}天"
                    if it.get("ssl_days_left") is not None
                    else ""
                )
                lines.append(
                    f"{st_icon} #{it['id']} {it['name']}{pause_s} — SLA {_fmt_sla(it)} ｜ {it.get('last_latency_ms', 0)}ms{ssl_s}\n"
                    f"   {it['target']}\n"
                    f"   近10次：{_fmt_history_bar(it.get('recent_history') or [])}"
                    + (f"  ⚠️ {it['last_error'][:50]}" if it.get("last_error") else "")
                )
            return self._reply(event, "\n".join(lines))

        if sub in ("证书", "ssl"):
            items = [
                x
                for x in self.store.list_targets(umo)
                if str(x.get("target", "")).lower().startswith("https://")
            ]
            if not items:
                return self._reply(event, "当前会话暂无 HTTPS 监控站点")
            lines = ["🔐 HTTPS 站点 SSL 证书健康报告："]
            for it in items:
                days = it.get("ssl_days_left")
                if days is None:
                    lines.append(
                        f"- #{it['id']} {it['name']}：待检测（可发送 /监控 探活 {it['id']}）"
                    )
                else:
                    icon = "🟢" if days > 30 else ("🟡" if days > 14 else "🔴")
                    lines.append(f"- {icon} #{it['id']} {it['name']}：剩余 {days} 天")
            return self._reply(event, "\n".join(lines))

        if sub in ("添加", "add", "新增"):
            if self._cfg_bool("admin_only_manage", True) and not self._is_admin(event):
                return self._reply(event, "当前配置仅限管理员管理监控目标")
            max_t = self._cfg_int("max_targets_per_session", 20, min_val=1)
            if len(self.store.list_targets(umo)) >= max_t:
                return self._reply(event, f"本会话监控目标已达上限（{max_t} 个）")
            kw = ""
            expected_code = 0
            m_kw = _KW_FLAG_RE.search(tail)
            if m_kw:
                kw = m_kw.group(1)
                tail = _KW_FLAG_RE.sub("", tail)
            m_cd = _CODE_FLAG_RE.search(tail)
            if m_cd:
                expected_code = int(m_cd.group(1))
                tail = _CODE_FLAG_RE.sub("", tail)
            toks = tail.strip().split()
            if len(toks) < 2:
                return self._reply(
                    event,
                    "用法：/监控 添加 <名称> <https://... 或 tcp://host:port> [--包含=词] [--状态=200]",
                )
            target_url = toks[-1]
            name = " ".join(toks[:-1])
            try:
                norm, _, _ = await asyncio.to_thread(
                    validate_target,
                    target_url,
                    allow_private=self._cfg_bool("allow_private_targets", False),
                    resolve_dns=not self._cfg_bool("allow_private_targets", False),
                )
            except UnsafeTargetError as sec_err:
                return self._reply(event, f"🛡️ 目标校验未通过：{sec_err}")
            for ex in self.store.list_targets(umo):
                if ex.get("target") == norm:
                    return self._reply(
                        event, f"该目标已存在于监控 #{ex['id']}「{ex['name']}」"
                    )
            item = self.store.add_target(
                umo, name, norm, keyword=kw, expected_status=expected_code
            )
            res = await self.probe_one_and_alert(umo, item, notify=False)
            st_txt = (
                f"🟢 在线 ({res['latency_ms']}ms)"
                if res["ok"]
                else f"🔴 异常 ({res['error']})"
            )
            ssl_txt = (
                f" ｜ SSL 剩余 {res['ssl_days_left']} 天"
                if res.get("ssl_days_left") is not None
                else ""
            )
            return self._reply(
                event,
                f"✅ 已添加监控 #{item['id']}「{item['name']}」\n地址：{item['target']}\n首次探活：{st_txt}{ssl_txt}",
            )

        if sub in ("探活", "检测", "立即检测", "check", "probe"):
            items = self.store.list_targets(umo)
            if not items:
                return self._reply(event, "当前会话暂无监控目标")
            if tail.isdigit():
                it = self.store.get_target(umo, int(tail))
                if not it:
                    return self._reply(event, f"未找到监控目标 #{tail}")
                res = await self.probe_one_and_alert(umo, it, notify=False)
                icon = "🟢" if res["ok"] else "🔴"
                ssl_s = (
                    f"\nSSL 证书剩余：{res['ssl_days_left']} 天"
                    if res.get("ssl_days_left") is not None
                    else ""
                )
                err_s = f"\n异常原因：{res['error']}" if res.get("error") else ""
                return self._reply(
                    event,
                    f"{icon} 即时探活结果 · #{it['id']} {it['name']}\n"
                    f"地址：{it['target']}\n"
                    f"耗时：{res['latency_ms']} ms ｜ HTTP 状态：{res['status_code'] or 'TCP'} ｜ SLA：{_fmt_sla(it)}{ssl_s}{err_s}",
                )
            enabled_items = [it for it in items if it.get("enabled", True)]
            if not enabled_items:
                return self._reply(event, "当前会话所有监控目标均已暂停")
            sem = asyncio.Semaphore(6)

            async def _probe_one(
                it: dict[str, Any],
            ) -> tuple[dict[str, Any], dict[str, Any]]:
                async with sem:
                    return it, await self.probe_one_and_alert(umo, it, notify=False)

            batch = await asyncio.gather(*(_probe_one(it) for it in enabled_items))
            lines = ["🩺 全量即时探活结果："]
            for it, res in batch:
                icon = "🟢" if res["ok"] else "🔴"
                lines.append(
                    f"{icon} #{it['id']} {it['name']} · {res['latency_ms']}ms"
                    + (f" · {res['error'][:45]}" if res.get("error") else "")
                )
            return self._reply(event, "\n".join(lines))

        if sub in ("暂停", "pause", "恢复", "resume"):
            if self._cfg_bool("admin_only_manage", True) and not self._is_admin(event):
                return self._reply(event, "当前配置仅限管理员操作监控目标")
            if not tail.isdigit():
                return self._reply(event, f"用法：/监控 {sub} <编号>")
            it = self.store.get_target(umo, int(tail))
            if not it:
                return self._reply(event, f"未找到监控目标 #{tail}")
            it["enabled"] = sub in ("恢复", "resume")
            self.store.save()
            return self._reply(
                event,
                f"✅ 监控 #{it['id']}「{it['name']}」已{'恢复' if it['enabled'] else '暂停'}",
            )

        if sub in ("删除", "del", "remove", "rm"):
            if self._cfg_bool("admin_only_manage", True) and not self._is_admin(event):
                return self._reply(event, "当前配置仅限管理员删除监控目标")
            if not tail.isdigit():
                return self._reply(event, "用法：/监控 删除 <编号>")
            rem = self.store.remove_target(umo, int(tail))
            if not rem:
                return self._reply(event, f"未找到监控目标 #{tail}")
            return self._reply(event, f"🗑️ 已删除监控 #{rem['id']}「{rem['name']}」")

        return self._reply(event, "未识别子指令，请发送 /监控 帮助 查看用法。")

    # ==================== 生态中枢标准接口 ====================

    def hub_status(self) -> dict[str, Any]:
        ov = self.store.stats_overview()
        return {
            "version": PLUGIN_VERSION,
            "status": "online",
            "metrics": {
                "监控站点": ov["total"],
                "在线": ov["up"],
                "异常": ov["down"],
                "总SLA": f"{ov['overall_sla']}%",
            },
            "actions": [
                "get_overview",
                "list_targets",
                "add_target",
                "remove_target",
                "probe_all",
            ],
        }

    async def hub_action(
        self, action: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        p = params or {}
        if action == "get_overview":
            return {"ok": True, "data": self.store.stats_overview()}
        if action == "list_targets":
            umo = str(p.get("umo", "")).strip()
            if umo:
                return {"ok": True, "data": {"targets": self.store.list_targets(umo)}}
            return {
                "ok": True,
                "data": {
                    "overview": self.store.stats_overview(),
                    "targets": self.store.targets,
                },
            }
        if action == "add_target":
            umo = str(p.get("umo", "")).strip()
            name = str(p.get("name", "")).strip()
            target = str(p.get("target", "")).strip()
            if not umo or not name or not target:
                return {"ok": False, "error": "缺少 umo / name / target"}
            try:
                expected_status = max(0, int(p.get("expected_status", 0) or 0))
            except (TypeError, ValueError):
                return {"ok": False, "error": "expected_status 必须为整数"}
            max_t = self._cfg_int("max_targets_per_session", 20, min_val=1)
            existing = self.store.list_targets(umo)
            if len(existing) >= max_t:
                return {"ok": False, "error": f"本会话监控目标已达上限（{max_t} 个）"}
            try:
                norm, _, _ = await asyncio.to_thread(
                    validate_target,
                    target,
                    allow_private=self._cfg_bool("allow_private_targets", False),
                    resolve_dns=False,
                )
            except UnsafeTargetError as exc:
                return {"ok": False, "error": str(exc)}
            for ex in existing:
                if ex.get("target") == norm:
                    return {
                        "ok": False,
                        "error": f"该目标已存在于监控 #{ex['id']}「{ex['name']}」",
                    }
            item = self.store.add_target(
                umo,
                name,
                norm,
                keyword=str(p.get("keyword", "")),
                expected_status=expected_status,
            )
            return {
                "ok": True,
                "data": {
                    "id": item["id"],
                    "name": item["name"],
                    "target": item["target"],
                },
            }
        if action == "remove_target":
            umo = str(p.get("umo", "")).strip()
            try:
                tid = int(p.get("target_id", 0) or 0)
            except (TypeError, ValueError):
                return {"ok": False, "error": "target_id 必须为整数"}
            if not umo or tid <= 0:
                return {"ok": False, "error": "缺少 umo 或 target_id"}
            rem = self.store.remove_target(umo, tid)
            return {
                "ok": bool(rem),
                "data": rem or {},
                "error": "" if rem else f"未找到监控 #{tid}",
            }
        if action == "probe_all":
            res = await self.probe_all_targets()
            return {"ok": True, "data": res}
        return {"ok": False, "error": f"不支持的动作：{action}"}
