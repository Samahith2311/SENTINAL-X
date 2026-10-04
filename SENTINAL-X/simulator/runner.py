"""
simulator/runner.py — Attack simulation execution engine.

Executes scenarios against designated lab targets.
Enforces strict target safety: only loopback or explicitly allowed private IPs.
Never permits public internet targets.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional

# Ensure project root is in path
sys.path.insert(0, str(Path(__file__).parent.parent))

from config.settings import settings
from models.database import SessionLocal
from models.tables import RedlabRun
from services.ip_utils import is_safe_target_url
from simulator.scenarios import SCENARIOS

logger = logging.getLogger(__name__)


class SimulationRunner:
    def __init__(
        self,
        target_url: str = "http://127.0.0.1:8000",
        delay_seconds: float = 0.2,
        progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.target_url = target_url.rstrip("/")
        self.delay_seconds = delay_seconds
        self.progress_callback = progress_callback
        self.is_running = False

    def validate_target(self) -> tuple[bool, str]:
        safe, reason = is_safe_target_url(
            self.target_url,
            allow_non_private=settings.lab_allow_non_private_targets,
        )
        return safe, reason

    async def execute_scenario(
        self,
        scenario_id: str,
        custom_run_id: Optional[str] = None,
        source_ip_spoof: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Execute a scenario against the target Defense Center.
        Returns execution summary with metrics.
        """
        safe, reason = self.validate_target()
        if not safe:
            raise ValueError(f"Target safety validation failed: {reason}")

        if scenario_id not in SCENARIOS:
            raise ValueError(f"Unknown scenario ID: {scenario_id}")

        scenario = SCENARIOS[scenario_id]
        run_id = custom_run_id or f"run-{uuid.uuid4().hex[:12]}"
        steps = scenario["steps"]

        # Record in database
        db = SessionLocal()
        run_record = RedlabRun(
            id=run_id,
            scenario=scenario_id,
            target_url=self.target_url,
            source_ip="127.0.0.1",
            events_sent=0,
            events_detected=0,
            events_blocked=0,
            status="running",
            started_at=datetime.now(timezone.utc),
        )
        db.add(run_record)
        db.commit()

        events_sent = 0
        events_blocked = 0
        step_results = []
        self.is_running = True

        import urllib.request
        import urllib.error

        try:
            for idx, step in enumerate(steps, start=1):
                if not self.is_running:
                    break

                endpoint = step["endpoint"]
                method = step["method"]
                body_str = step.get("body", "")
                sim_ua = step.get("simulated_ua", "REDLAB-Sim/1.0")

                full_url = f"{self.target_url}{endpoint}"
                headers = {
                    "User-Agent": "REDLAB-Simulator/1.0",
                    "X-Lab-Run-Id": run_id,
                    "X-Lab-Scenario": scenario_id,
                    "X-Lab-Step": str(idx),
                    "X-Lab-Simulated-UA": sim_ua,
                    "Content-Type": "application/json" if method == "POST" else "text/plain",
                }
                if source_ip_spoof:
                    headers["X-Forwarded-For"] = source_ip_spoof

                req_data = body_str.encode("utf-8") if (method == "POST" and body_str) else None
                req = urllib.request.Request(full_url, data=req_data, headers=headers, method=method)

                status_code = None
                resp_text = ""
                blocked = False

                t0 = time.time()
                try:
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        status_code = resp.status
                        resp_text = resp.read().decode("utf-8", errors="replace")[:256]
                except urllib.error.HTTPError as e:
                    status_code = e.code
                    resp_text = e.read().decode("utf-8", errors="replace")[:256]
                    if status_code in (403, 429) and "blocked" in resp_text.lower():
                        blocked = True
                except Exception as e:
                    status_code = 0
                    resp_text = f"Connection error: {str(e)}"

                elapsed_ms = int((time.time() - t0) * 1000)
                events_sent += 1
                if blocked:
                    events_blocked += 1

                step_info = {
                    "step": idx,
                    "total_steps": len(steps),
                    "endpoint": endpoint,
                    "method": method,
                    "status_code": status_code,
                    "elapsed_ms": elapsed_ms,
                    "blocked": blocked,
                    "simulated_ua": sim_ua,
                }
                step_results.append(step_info)

                if self.progress_callback:
                    self.progress_callback(step_info)

                # Delay between steps
                if self.delay_seconds > 0 and idx < len(steps):
                    await asyncio.sleep(self.delay_seconds)

            # Update run record in DB
            run_record.events_sent = events_sent
            run_record.events_blocked = events_blocked
            run_record.status = "complete"
            run_record.ended_at = datetime.now(timezone.utc)
            db.commit()

        except Exception as e:
            db.rollback()
            run_record.status = "error"
            run_record.ended_at = datetime.now(timezone.utc)
            db.commit()
            logger.error("Simulation run error: %s", e)
            raise
        finally:
            self.is_running = False
            db.close()

        return {
            "run_id": run_id,
            "scenario": scenario_id,
            "events_sent": events_sent,
            "events_blocked": events_blocked,
            "steps": step_results,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    def stop(self):
        self.is_running = False


async def _main():
    parser = argparse.ArgumentParser(description="Sentinel-X Attack Simulator Runner")
    parser.add_argument("--scenario", default="auth_brute_force", choices=list(SCENARIOS.keys()), help="Scenario ID to run")
    parser.add_argument("--target", default="http://127.0.0.1:8000", help="Target URL (must be loopback / private IP)")
    parser.add_argument("--delay", type=float, default=0.2, help="Delay in seconds between requests")
    parser.add_argument("--spoof-ip", default=None, help="Optional simulated source IP for X-Forwarded-For testing")
    args = parser.parse_args()

    def print_progress(info):
        status_tag = "[BLOCKED]" if info["blocked"] else f"[{info['status_code']}]"
        print(f"  Step {info['step']}/{info['total_steps']}: {info['method']} {info['endpoint']} -> {status_tag} in {info['elapsed_ms']}ms")

    print(f"[*] Starting attack simulation '{args.scenario}' targeting {args.target}...")
    runner = SimulationRunner(target_url=args.target, delay_seconds=args.delay, progress_callback=print_progress)
    safe, reason = runner.validate_target()
    if not safe:
        print(f"[!] Safety check failed: {reason}")
        sys.exit(1)

    res = await runner.execute_scenario(args.scenario, source_ip_spoof=args.spoof_ip)
    print("\n[+] Simulation finished:")
    print(f"    Run ID: {res['run_id']}")
    print(f"    Events sent: {res['events_sent']}")
    print(f"    Events blocked: {res['events_blocked']}")


if __name__ == "__main__":
    asyncio.run(_main())
