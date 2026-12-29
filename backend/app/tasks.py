from __future__ import annotations

import asyncio
import json
import time
from typing import Optional

from .config import settings
from .database import db
from .notify import notify_done, notify_finding
from .tools import LIVE_SINK, SCAN_OPTS, run_tool, steps_for_mode, tool_available, tool_default, tool_setting_key, waves_for_mode

NO_MODULES_MESSAGE = "Для выбранного режима не включено ни одного модуля. Включите хотя бы один модуль в настройках."


class ScanManager:
    def __init__(self) -> None:
        self._queue: asyncio.Queue[int] = asyncio.Queue()
        self._workers: list[asyncio.Task] = []
        self._cancel: set[int] = set()
        self._step_tasks: dict[int, asyncio.Task] = {}
        self._running = False
        self._lock = asyncio.Lock()
        self.active_count = 0
        self.vacuuming = False

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        for _ in range(settings.max_concurrent_scans):
            self._workers.append(asyncio.create_task(self._worker()))

    async def stop(self) -> None:
        self._running = False
        for w in self._workers:
            w.cancel()
        self._workers.clear()

    async def enqueue(self, scan_id: int) -> None:
        await self._queue.put(scan_id)

    def request_cancel(self, scan_id: int) -> None:
        self._cancel.add(scan_id)
        t = self._step_tasks.get(scan_id)
        if t and not t.done():
            t.cancel()

    async def _worker(self) -> None:
        while self._running:
            scan_id = await self._queue.get()
            try:
                self.active_count += 1
                while self.vacuuming:
                    await asyncio.sleep(0.1)
                await self._run_scan(scan_id)
            except Exception as e:
                await db.update_scan(
                    scan_id, status="error", error=str(e), finished_at=_iso()
                )
                await db.add_log(scan_id, f"Критическая ошибка: {e}", "error")
            finally:
                self.active_count -= 1
                self._queue.task_done()
                self._cancel.discard(scan_id)
                self._step_tasks.pop(scan_id, None)

    async def _run_scan(self, scan_id: int) -> None:
        scan = await db.get_scan(scan_id)
        if not scan:
            return
        if scan["status"] == "canceled":
            return

        mode = scan["mode"]
        url = scan["target_url"]
        # scan options (obfuscation etc.)
        raw_ua = await db.get_setting("obfuscation_ua", "1")
        raw_delay = await db.get_setting("obfuscation_delay_ms", "0")
        raw_on = await db.get_setting("obfuscation_enabled", "0")
        try:
            power = max(1, min(3, int(await db.get_setting("scan_power", "2"))))
        except ValueError:
            power = 2
        tools = {}
        from .tools import TOOL_SETTING_IDS
        for tid in TOOL_SETTING_IDS:
            tools[tid] = (await db.get_setting(f"tool_enabled_{tid}", tool_default(tid))) == "1"
        opts = {
            "enabled": raw_on == "1",
            "delay_ms": 0,
            "user_agent": None,
            "power": power,
            "tools": tools,
            "no_cache": bool(scan.get("no_cache", 0)),
        }
        token = SCAN_OPTS.set(opts)
        try:
            waves = waves_for_mode(mode)
            SCAN_OPTS.set({})
            all_waves = waves_for_mode(mode)
        finally:
            SCAN_OPTS.reset(token)
        steps = [st for wave in waves for st in wave]
        disabled = [
            st for wave in all_waves for st in wave
            if not tools.get(tool_setting_key(st[1]), True)
        ]
        if not steps:
            message = NO_MODULES_MESSAGE
            await db.set_steps(scan_id, [(name, tool) for name, tool, _ in disabled])
            for _, tool, _ in disabled:
                await db.update_step(scan_id, tool, "disabled")
            await db.update_scan(
                scan_id, status="error", error=message, finished_at=_iso(),
                current_step=message, current_tool="", current_tool_ru="",
            )
            await db.add_log(scan_id, message, "warn")
            return
        await db.set_steps(scan_id, [(name, tool) for name, tool, _ in steps + disabled])
        for name, tool, _ in disabled:
            await db.update_step(scan_id, tool, "disabled")
        if disabled:
            await db.add_log(
                scan_id,
                "Пропущены модули, выключенные в настройках: " + ", ".join(st[0] for st in disabled),
            )
        eta = await db.get_eta(mode)
        await db.update_scan(
            scan_id,
            status="running",
            progress=0,
            eta_seconds=eta,
            current_step=steps[0][0] if steps else "",
            current_tool=steps[0][1] if steps else "",
            current_tool_ru=steps[0][2] if steps else "",
        )
        await db.add_log(scan_id, f"Старт сканирования {url} ({mode}), волн: {len(waves)}, шагов: {len(steps)}")
        if opts["no_cache"]:
            await db.add_log(scan_id, "Режим без кэша: все проверки выполняются заново")
        await db.add_log(scan_id, f"Мощность: {['', 'мягкая', 'обычная', 'жёсткая'][power]}")
        if opts["enabled"]:
            try:
                opts["delay_ms"] = max(0, min(2000, int(raw_delay or 0)))
            except ValueError:
                opts["delay_ms"] = 0
            uas = [
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
            ]
            if raw_ua == "1":
                import random
                opts["user_agent"] = random.choice(uas)
            await db.add_log(scan_id, f"Обфускация: UA={'да' if opts['user_agent'] else 'нет'}, пауза {opts['delay_ms']}мс")

        await db.audit("system", "scan_start", f"id={scan_id} url={url} mode={mode}")

        budgets = {
            "basic": settings.budget_basic,
            "advanced": settings.budget_advanced,
            "deep": settings.budget_deep,
        }
        timeouts = {
            "basic": settings.tool_timeout_basic,
            "advanced": settings.tool_timeout_advanced,
            "deep": settings.tool_timeout_deep,
        }
        budget = budgets.get(mode, settings.budget_advanced)
        tool_timeout = timeouts.get(mode, settings.tool_timeout_advanced)
        started = time.time()
        total = max(1, len(steps))
        done_steps = 0
        progress_lock = asyncio.Lock()

        async def _tool_available(tool_id: str) -> bool:
            if tool_id == "availability":
                return True
            real_tool = tool_id.replace("_deep", "").replace("_basic", "")
            if real_tool in ("paths", "headers", "cors"):
                return tool_available("curl")
            if real_tool.startswith("nuclei"):
                return tool_available("nuclei")
            if real_tool.startswith("nmap"):
                return tool_available("nmap")
            if real_tool == "zap":
                return tool_available("zap")
            if real_tool == "testssl":
                return tool_available("testssl")
            return tool_available(real_tool)

        async def _bump():
            nonlocal done_steps
            async with progress_lock:
                done_steps += 1
                pct = min(99, int(done_steps / total * 100))
                await db.update_scan(scan_id, progress=pct)

        async def _run_one(name: str, tool_id: str, explain: str, t_out: int):
            if not tools.get(tool_setting_key(tool_id), True):
                await db.update_step(scan_id, tool_id, "disabled")
                await _bump()
                return None
            await db.update_step(scan_id, tool_id, "running")
            await db.add_log(scan_id, f"▶ {name}: {explain}")
            if not await _tool_available(tool_id):
                await db.add_log(scan_id, f"Инструмент {tool_id} недоступен — шаг пропущен", "warn")
                await db.update_step(scan_id, tool_id, "skipped")
                await _bump()
                return None

            async def _sink(f: dict, _sid=scan_id):
                if await db.add_finding(_sid, f):
                    asyncio.create_task(notify_finding(_sid, url, f))
                    if f.get("severity") in ("Critical", "High"):
                        await db.add_log(
                            _sid,
                            f"⚠ {f.get('severity')}: {f.get('title')} — {f.get('url', '')}",
                            "warn",
                        )

            _tok = LIVE_SINK.set(_sink)
            _ot = SCAN_OPTS.set(opts)
            try:
                step_task = asyncio.create_task(run_tool(tool_id, url, t_out))
            finally:
                LIVE_SINK.reset(_tok)
                SCAN_OPTS.reset(_ot)

            self._step_tasks[scan_id] = step_task
            step_started = time.time()
            try:
                while True:
                    finished, _ = await asyncio.wait({step_task}, timeout=20)
                    if finished:
                        break
                    if scan_id in self._cancel:
                        step_task.cancel()
                        try:
                            await step_task
                        except Exception:
                            pass
                        raise asyncio.CancelledError()
                    el = int(time.time() - step_started)
                    await db.add_log(
                        scan_id,
                        f"… {tool_id} работает, прошло {el}с (лимит шага {t_out}с)",
                    )
                result = step_task.result()
            except asyncio.CancelledError:
                if not step_task.done():
                    step_task.cancel()
                    try:
                        await step_task
                    except Exception:
                        pass
                raise
            except Exception as e:
                await db.add_log(scan_id, f"Ошибка {tool_id}: {e}", "error")
                await db.update_step(scan_id, tool_id, "error")
                await _bump()
                return None

            if result.error:
                await db.add_log(scan_id, f"{tool_id}: {result.error}", "warn")
            for finding in result.findings:
                _added = await db.add_finding(scan_id, finding)
                if _added:
                    asyncio.create_task(notify_finding(scan_id, url, finding))
                if _added and finding.get("severity") in ("Critical", "High"):
                    await db.add_log(
                        scan_id,
                        f"⚠ {finding.get('severity')}: {finding.get('title')} — {finding.get('url', '')}",
                        "warn",
                    )
            await db.add_log(
                scan_id,
                f"✓ {name}: находок {len(result.findings)}"
                + ("" if result.ok else " (с предупреждениями)")
                + (f" (из кэша, {result.cached_min} мин назад)" if result.cached_min is not None else ""),
            )
            await db.update_step(
                scan_id, tool_id, "done" if result.ok else "error",
                cached=result.cached_min is not None,
            )
            await _bump()
            return result

        for w_idx, wave in enumerate(waves):
            if scan_id in self._cancel:
                await db.update_scan(
                    scan_id,
                    status="canceled",
                    finished_at=_iso(),
                    current_step="Отменено",
                    current_tool="",
                    current_tool_ru="",
                    progress=int(done_steps / total * 100),
                )
                await db.add_log(scan_id, "Сканирование отменено пользователем", "warn")
                return
            if time.time() - started > budget:
                await db.add_log(
                    scan_id, "Достигнут лимит времени режима — останавливаюсь", "warn"
                )
                break

            remaining = max(30, int(budget - (time.time() - started)))
            t_out = min(tool_timeout, remaining)
            labels = ", ".join(t[1] for t in wave)
            await db.update_scan(
                scan_id,
                current_step=f"Волна {w_idx + 1}/{len(waves)}",
                current_tool=wave[0][1],
                current_tool_ru=f"Параллельно: {labels}" if len(wave) > 1 else wave[0][2],
                progress=int(done_steps / total * 100),
            )
            if len(wave) > 1:
                await db.add_log(scan_id, f"⚡ Параллельная волна: {labels}")

            tasks = [
                asyncio.create_task(_run_one(name, tool_id, explain, t_out))
                for name, tool_id, explain in wave
            ]
            # keep a gather task for cancel
            gather_task = asyncio.gather(*tasks, return_exceptions=True)
            self._step_tasks[scan_id] = gather_task
            try:
                results = await gather_task
            except asyncio.CancelledError:
                for t in tasks:
                    t.cancel()
                await db.update_scan(
                    scan_id,
                    status="canceled",
                    finished_at=_iso(),
                    current_step="Отменено",
                    current_tool="",
                    current_tool_ru="",
                    progress=int(done_steps / total * 100),
                )
                await db.add_log(scan_id, "Сканирование отменено пользователем", "warn")
                return

            for (name, tool_id, _explain), result in zip(wave, results):
                if isinstance(result, asyncio.CancelledError) or scan_id in self._cancel:
                    await db.update_scan(
                        scan_id,
                        status="canceled",
                        finished_at=_iso(),
                        current_step="Отменено",
                        current_tool="",
                        current_tool_ru="",
                        progress=int(done_steps / total * 100),
                    )
                    await db.add_log(
                        scan_id,
                        f"Сканирование отменено пользователем (остановлен {tool_id})",
                        "warn",
                    )
                    return
                if isinstance(result, BaseException):
                    await db.add_log(scan_id, f"Ошибка {tool_id}: {result}", "error")
                    await db.update_step(scan_id, tool_id, "error")
            # progress already bumped per tool in _run_one

        duration = time.time() - started
        findings = await db.get_findings(scan_id)
        summary = {
            "duration_seconds": int(duration),
            "findings": len(findings),
            "by_severity": _count_sev(findings),
        }
        await db.complete_scan(
            scan_id,
            progress=100,
            finished_at=_iso(),
            current_step="Готово",
            current_tool="",
            current_tool_ru="",
            summary_json=json.dumps(summary, ensure_ascii=False),
            eta_seconds=0,
        )
        await db.update_avg_duration(mode, duration)
        await db.bump_lifetime_on_done(scan_id)
        asyncio.create_task(notify_done(scan_id, url, mode, int(duration), summary["by_severity"]))
        try:
            from . import verdict
            await verdict.enqueue(scan_id)
        except Exception:
            import logging
            logging.getLogger("uvicorn.error").exception("Не удалось поставить вердикт ИИ в очередь")
        await db.add_log(scan_id, f"Готово за {int(duration)}с, находок: {len(findings)}")
        await db.audit("system", "scan_done", f"id={scan_id} findings={len(findings)}")


def _count_sev(findings: list[dict]) -> dict:
    out = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        sev = f.get("severity") or "Informational"
        out[sev] = out.get(sev, 0) + 1
    return out


def _iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


scan_manager = ScanManager()
