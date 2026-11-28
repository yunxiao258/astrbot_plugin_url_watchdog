"""异步 HTTP/HTTPS、TCP 端口探活与 SSL 证书到期检测引擎（含 SSRF 边界防护）。"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time
import urllib.parse
from datetime import UTC, datetime
from typing import Any

import aiohttp


class UnsafeTargetError(ValueError):
    """监控目标不合法或命中 SSRF 安全拦截时抛出。"""


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_target(
    raw_target: str, *, allow_private: bool = False, resolve_dns: bool = True
) -> tuple[str, str, int]:
    """校验监控目标，返回 (normalized_target, host, port)。支持 http://, https://, tcp://host:port。"""
    t = (raw_target or "").strip()
    if not t:
        raise UnsafeTargetError("监控目标地址不能为空")
    parsed = urllib.parse.urlparse(t)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https", "tcp"):
        raise UnsafeTargetError(
            f"仅支持 http://、https:// 或 tcp://host:port（收到 {scheme!r}）"
        )
    if parsed.username or parsed.password:
        raise UnsafeTargetError("禁止在监控地址中嵌入账号密码")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise UnsafeTargetError("缺少有效主机名")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeTargetError(f"端口号非法：{exc}") from exc
    if scheme == "tcp" and not port:
        raise UnsafeTargetError("TCP 探活必须指定端口，例如 tcp://example.com:443")
    eff_port = int(port or (443 if scheme == "https" else 80))
    if eff_port < 1 or eff_port > 65535:
        raise UnsafeTargetError(f"端口超出范围：{eff_port}")

    if not allow_private:
        if host in (
            "localhost",
            "localhost.localdomain",
            "metadata.google.internal",
        ) or host.endswith(".local"):
            raise UnsafeTargetError(
                f"默认禁止监控本机/内网域名：{host}（如需监控内网请在配置开启 allow_private_targets）"
            )
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip and _is_non_public_ip(host):
            raise UnsafeTargetError(
                f"默认禁止监控非公网 IP：{host}（如需监控内网请在配置开启 allow_private_targets）"
            )
        if resolve_dns and not is_ip:
            try:
                infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise UnsafeTargetError(f"域名解析失败（{host}）：{exc}") from exc
            for info in infos:
                if _is_non_public_ip(info[4][0]):
                    raise UnsafeTargetError(
                        f"域名 {host} 解析到非公网地址 {info[4][0]}，已拦截"
                    )

    return t, host, eff_port


async def check_ssl_days_left(
    host: str, port: int = 443, timeout_seconds: int = 8
) -> int | None:
    """非阻塞检查目标 HTTPS 站点的 SSL 证书剩余有效天数；失败返回 None。"""
    ssl_ctx = ssl.create_default_context()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host),
            timeout=max(3, int(timeout_seconds)),
        )
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj else None
            if not cert or "notAfter" not in cert:
                return None
            exp_ts = ssl.cert_time_to_seconds(cert["notAfter"])
            now_ts = datetime.now(UTC).timestamp()
            return int((exp_ts - now_ts) // 86400)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except Exception:
        return None


async def probe_target(
    target: str,
    *,
    keyword: str = "",
    expected_status: int = 0,
    timeout_seconds: int = 10,
    allow_private: bool = False,
) -> dict[str, Any]:
    """执行单次探活，返回 {ok, status_code, latency_ms, ssl_days_left, error}。"""
    t0 = time.monotonic()
    try:
        norm, host, port = await asyncio.to_thread(
            validate_target,
            target,
            allow_private=allow_private,
            resolve_dns=not allow_private,
        )
    except UnsafeTargetError as sec_err:
        return {
            "ok": False,
            "status_code": 0,
            "latency_ms": 0,
            "ssl_days_left": None,
            "error": str(sec_err),
        }

    parsed = urllib.parse.urlparse(norm)
    scheme = parsed.scheme.lower()
    tout = max(3, int(timeout_seconds))

    if scheme == "tcp":
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=tout
            )
            ms = int((time.monotonic() - t0) * 1000)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return {
                "ok": True,
                "status_code": 0,
                "latency_ms": ms,
                "ssl_days_left": None,
                "error": "",
            }
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            return {
                "ok": False,
                "status_code": 0,
                "latency_ms": ms,
                "ssl_days_left": None,
                "error": f"TCP 不可达：{exc}",
            }

    # HTTP / HTTPS 探活（逐跳校验重定向防止 SSRF，并同步更新最终站点主机与协议用于 SSL 检查）
    timeout = aiohttp.ClientTimeout(total=tout)
    headers = {"User-Agent": "AstrBot-URL-Watchdog/1.0"}
    cur_url, cur_host, cur_port, cur_scheme = norm, host, port, scheme
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for _ in range(4):
                async with session.get(
                    cur_url, headers=headers, allow_redirects=False
                ) as resp:
                    if (
                        resp.status in (301, 302, 303, 307, 308)
                        and expected_status != resp.status
                    ):
                        loc = resp.headers.get("Location", "").strip()
                        if loc:
                            nxt = urllib.parse.urljoin(cur_url, loc)
                            cur_url, cur_host, cur_port = await asyncio.to_thread(
                                validate_target,
                                nxt,
                                allow_private=allow_private,
                                resolve_dns=not allow_private,
                            )
                            cur_scheme = (
                                urllib.parse.urlparse(cur_url).scheme or ""
                            ).lower()
                            continue
                    status_code = resp.status
                    body_snippet = ""
                    if keyword:
                        raw = await resp.content.read(256 * 1024)
                        body_snippet = raw.decode(
                            resp.charset or "utf-8", errors="replace"
                        )
                    ms = int((time.monotonic() - t0) * 1000)

                    status_ok = (
                        (status_code == expected_status)
                        if expected_status > 0
                        else (200 <= status_code < 400)
                    )
                    err_msg = ""
                    if not status_ok:
                        err_msg = f"状态码异常：HTTP {status_code}" + (
                            f"（期望 {expected_status}）" if expected_status > 0 else ""
                        )
                    elif keyword and keyword not in body_snippet:
                        err_msg = f"响应正文未匹配关键词「{keyword}」"

                    ssl_days = None
                    if cur_scheme == "https" and status_ok:
                        ssl_days = await check_ssl_days_left(
                            cur_host, cur_port, timeout_seconds=min(8, tout)
                        )

                    return {
                        "ok": not bool(err_msg),
                        "status_code": status_code,
                        "latency_ms": ms,
                        "ssl_days_left": ssl_days,
                        "error": err_msg,
                    }
        return {
            "ok": False,
            "status_code": 0,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "ssl_days_left": None,
            "error": "重定向次数过多",
        }
    except Exception as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "status_code": 0,
            "latency_ms": ms,
            "ssl_days_left": None,
            "error": f"{type(exc).__name__}: {exc}",
        }
