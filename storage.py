# -*- coding: utf-8 -*-
"""网站存活监控目标与 SLA 统计持久化存储。"""

from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any


def atomic_write_json(path: str, data: Any, *, do_fsync: bool = False) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            if do_fsync:
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def safe_read_json(path: str, default: Any) -> Any:
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        return data if type(data) is type(default) else default
    except Exception:
        return default


class WatchdogStorage:
    """按会话 UMO 管理监控目标列表、SLA 可用率与连续失败状态。"""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.path = os.path.join(self.data_dir, "targets.json")
        self.targets: dict[str, list[dict[str, Any]]] = safe_read_json(self.path, {})

    def save(self, *, do_fsync: bool = False) -> None:
        atomic_write_json(self.path, self.targets, do_fsync=do_fsync)

    @staticmethod
    def _next_id(items: list[dict[str, Any]]) -> int:
        mx = 0
        for it in items:
            try:
                mx = max(mx, int(it.get("id", 0)))
            except (TypeError, ValueError):
                continue
        return mx + 1

    def list_targets(self, umo: str) -> list[dict[str, Any]]:
        return list(self.targets.get(umo, []))

    def get_target(self, umo: str, tid: int) -> dict[str, Any] | None:
        for it in self.targets.get(umo, []):
            if int(it.get("id", 0)) == int(tid):
                return it
        return None

    def add_target(
        self,
        umo: str,
        name: str,
        target: str,
        *,
        keyword: str = "",
        expected_status: int = 0,
    ) -> dict[str, Any]:
        lst = self.targets.setdefault(umo, [])
        item = {
            "id": self._next_id(lst),
            "name": name.strip()[:60],
            "target": target.strip(),
            "keyword": keyword.strip()[:80],
            "expected_status": max(0, int(expected_status)),
            "enabled": True,
            "state": "unknown",  # unknown | up | down
            "consecutive_failures": 0,
            "down_since": 0.0,
            "total_checks": 0,
            "up_checks": 0,
            "last_checked": 0.0,
            "last_latency_ms": 0,
            "last_status_code": 0,
            "last_error": "",
            "ssl_days_left": None,
            "last_ssl_alert_day": "",
            "recent_history": [],  # list[bool] 最近 20 次
        }
        lst.append(item)
        self.save()
        return item

    def remove_target(self, umo: str, tid: int) -> dict[str, Any] | None:
        lst = self.targets.get(umo, [])
        for i, it in enumerate(lst):
            if int(it.get("id", 0)) == int(tid):
                removed = lst.pop(i)
                self.save()
                return removed
        return None

    def record_result(self, item: dict[str, Any], result: dict[str, Any], *, fail_threshold: int = 2) -> str:
        """更新监控项统计并返回状态转换事件类型：'' | 'down' | 'recovered'。"""
        now = time.time()
        ok = bool(result.get("ok"))
        item["total_checks"] = int(item.get("total_checks", 0)) + 1
        item["last_checked"] = now
        item["last_latency_ms"] = int(result.get("latency_ms", 0))
        item["last_status_code"] = int(result.get("status_code", 0))
        item["last_error"] = str(result.get("error", ""))[:200]
        if result.get("ssl_days_left") is not None:
            item["ssl_days_left"] = int(result["ssl_days_left"])

        hist = list(item.get("recent_history") or [])
        hist.append(ok)
        item["recent_history"] = hist[-20:]

        prev_state = str(item.get("state", "unknown"))
        transition = ""
        if ok:
            item["up_checks"] = int(item.get("up_checks", 0)) + 1
            item["consecutive_failures"] = 0
            item["state"] = "up"
            if prev_state == "down":
                transition = "recovered"
            item["down_since"] = 0.0
        else:
            fails = int(item.get("consecutive_failures", 0)) + 1
            item["consecutive_failures"] = fails
            if fails >= max(1, int(fail_threshold)) and prev_state != "down":
                item["state"] = "down"
                item["down_since"] = now
                transition = "down"
        self.save()
        return transition

    def all_enabled_targets(self) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for umo, lst in list(self.targets.items()):
            for it in lst:
                if it.get("enabled", True):
                    out.append((umo, it))
        return out

    def stats_overview(self) -> dict[str, Any]:
        all_items = [x for v in self.targets.values() for x in v]
        up = sum(1 for x in all_items if x.get("state") == "up")
        down = sum(1 for x in all_items if x.get("state") == "down")
        total_chk = sum(int(x.get("total_checks", 0)) for x in all_items)
        up_chk = sum(int(x.get("up_checks", 0)) for x in all_items)
        sla = round(up_chk / total_chk * 100.0, 2) if total_chk > 0 else 100.0
        return {
            "total": len(all_items),
            "enabled": sum(1 for x in all_items if x.get("enabled", True)),
            "up": up,
            "down": down,
            "overall_sla": sla,
        }
