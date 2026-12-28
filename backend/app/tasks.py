from __future__ import annotations

import asyncio
import json
import time
from typing import Optional

from .config import settings
from .database import db
from .tools import LIVE_SINK, run_tool, steps_for_mode, tool_available


class ScanManager:
    def __init__(self) -> None:
        self._queue: asyncio.Queue[int] = asyncio.Queue()
        self._workers: list[asyncio.Task] = []
        self._cancel: set[int] = set()
        self._step_tasks: dict[int, asyncio.Task] = {}
        self._running = False
        self._lock = asyncio.Lock()
        self.active_count = 0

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
        steps = steps_for_mode(mode)
        await db.set_steps(scan_id, [(name, tool) for name, tool, _ in steps])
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
        await db.add_log(scan_id, f"Старт сканирования {url} ({mode})")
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
        total = len(steps)

        for idx, (name, tool_id, explain) in enumerate(steps):
            if scan_id in self._cancel:
                await db.update_scan(
                    scan_id, status="canceled", finished_at=_iso(),
                    current_step="Отменено", progress=int(idx / total * 100),
                )
                await db.add_log(scan_id, "Сканирование отменено пользователем", "warn")
                return
            if time.time() - started > budget:
                await db.add_log(scan_id, "Достигнут лимит времени режима — останавливаюсь", "warn")
                break

            # map tool availability
            real_tool = tool_id.replace("_deep", "").replace("_basic", "")
            if real_tool in ("paths", "headers", "cors"):
                avail = tool_available("curl")
            elif real_tool.startswith("nuclei"):
                avail = tool_available("nuclei")
            elif real_tool.startswith("nmap"):
                avail = tool_available("nmap")
            elif real_tool == "zap":
                avail = tool_available("zap")
            elif real_tool == "testssl":
                avail = tool_available("testssl")
            else:
                avail = tool_available(real_tool)

            await db.update_scan(
                scan_id,
                current_step=name,
                current_tool=tool_id,
                current_tool_ru=explain,
                progress=int(idx / total * 100),
            )
            await db.update_step(scan_id, tool_id, "running")
            await db.add_log(scan_id, f"▶ {name}: {explain}")

            if not avail:
                await db.add_log(scan_id, f"Инструмент {tool_id} недоступен — шаг пропущен", "warn")
                await db.update_step(scan_id, tool_id, "skipped")
                continue

            remaining = max(30, int(budget - (time.time() - started)))
            t_out = min(tool_timeout, remaining)
            async def _sink(f: dict, _sid=scan_id, _tool=tool_id):
                if await db.add_finding(_sid, f):
                    if f.get("severity") in ("Critical", "High"):
                        await db.add_log(_sid, f"⚠ {f.get('severity')}: {f.get('title')} — {f.get('url', '')}", "warn")

            _tok = LIVE_SINK.set(_sink)
            try:
                step_task = asyncio.create_task(run_tool(tool_id, url, t_out))
            finally:
                LIVE_SINK.reset(_tok)
            self._step_tasks[scan_id] = step_task
            step_started = time.time()
            try:
                while True:
                    done, _ = await asyncio.wait({step_task}, timeout=20)
                    if done:
                        break
                    el = int(time.time() - step_started)
                    await db.add_log(scan_id, f"… {tool_id} работает, прошло {el}с (лимит шага {t_out}с)")
                result = step_task.result()
            except asyncio.CancelledError:
                if scan_id in self._cancel:
                    await db.update_step(scan_id, tool_id, "skipped")
                    await db.update_scan(
                        scan_id, status="canceled", finished_at=_iso(),
                        current_step="Отменено", current_tool="", current_tool_ru="",
                        progress=int(idx / total * 100),
                    )
                    await db.add_log(scan_id, f"Сканирование отменено пользователем (остановлен {tool_id})", "warn")
                    return
                raise
            except Exception as e:
                await db.add_log(scan_id, f"Ошибка {tool_id}: {e}", "error")
                await db.update_step(scan_id, tool_id, "error")
                continue

            if result.error:
                await db.add_log(scan_id, f"{tool_id}: {result.error}", "warn")
            for finding in result.findings:
                if await db.add_finding(scan_id, finding) and finding.get("severity") in ("Critical", "High"):
                    await db.add_log(scan_id, f"⚠ {finding.get('severity')}: {finding.get('title')} — {finding.get('url', '')}", "warn")
            await db.add_log(
                scan_id,
                f"✓ {name}: находок {len(result.findings)}"
                + ("" if result.ok else " (с предупреждениями)"),
            )
            await db.update_step(scan_id, tool_id, "done" if result.ok else "error")

        duration = time.time() - started
        findings = await db.get_findings(scan_id)
        summary = {
            "duration_seconds": int(duration),
            "findings": len(findings),
            "by_severity": _count_sev(findings),
        }
        await db.update_scan(
            scan_id,
            status="done",
            progress=100,
            finished_at=_iso(),
            current_step="Готово",
            current_tool="",
            current_tool_ru="",
            summary_json=json.dumps(summary, ensure_ascii=False),
            eta_seconds=0,
        )
        await db.update_avg_duration(mode, duration)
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
