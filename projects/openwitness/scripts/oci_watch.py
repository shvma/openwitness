"""Own a qualified workload until it exits or its live network proof fails."""

import signal
import subprocess
import time
from contextlib import contextmanager


TERMINAL_EVENTS = {"workload_exited", "workload_disconnected"}


class WatchViolation(ValueError):
    def __init__(self, reason, detail):
        super().__init__(detail)
        self.reason = reason


@contextmanager
def finish_without_interruptions():
    signals = (signal.SIGINT, signal.SIGTERM)
    previous = [signal.signal(number, signal.SIG_IGN) for number in signals]
    try:
        yield
    finally:
        for number, handler in zip(signals, previous):
            signal.signal(number, handler)


class RuntimeWatch:
    def __init__(self, container_id, started_at, interval_ms, timeout_ms, publish, subscriptions=None):
        self.container_id = container_id
        self.started_at = started_at
        self.interval_ms = interval_ms
        self.timeout_ms = timeout_ms
        self.publish = publish
        self.subscriptions = subscriptions
        self.checks = 0
        self.stop_attempted = False

    def report(self, status, reason=None, detail=None, **extra):
        self.publish({
            "schema": "openwitness.oci-watch/v1",
            "container_id": self.container_id,
            "started_at": self.started_at,
            "status": status,
            "reason": reason,
            "detail": detail,
            "checks": self.checks,
            "interval_ms": self.interval_ms,
            "timeout_ms": self.timeout_ms,
            "observed_at_ns": time.time_ns(),
            "workload_removed": status in {"stopped", "cleanup_failed"},
            **({"subscriptions": self.subscriptions} if self.subscriptions is not None else {}),
            **extra,
        })

    def run(self, check, stop, cleanup, on_ready=None, *, wait=None, resolve_exit=None, audit_fault=None):
        reason, detail, code = "audit_failed", None, 5
        evidence = {}
        ready = False
        try:
            if wait is not None:
                wait(0)
            self.report("watching")
            if on_ready is not None:
                on_ready()
            ready = True
            while True:
                (wait or time.sleep)(self.interval_ms / 1000)
                if not check(self.timeout_ms):
                    reason, code = "workload_exited", 0
                    break
                self.checks += 1
                self.report("watching")
        except KeyboardInterrupt:
            reason, code = "supervisor_shutdown", 130
        except WatchViolation as error:
            reason, detail = error.reason, str(error)
            evidence = getattr(error, "evidence", {})
            if ready and reason in TERMINAL_EVENTS:
                try:
                    clean_exit = resolve_exit is not None and resolve_exit()
                except WatchViolation as unclean_exit:
                    reason, detail = unclean_exit.reason, str(unclean_exit)
                else:
                    if clean_exit:
                        reason, code = "workload_exited", 0
                    elif reason == "workload_exited":
                        reason = "workload_exit_unconfirmed"
        except (TimeoutError, subprocess.TimeoutExpired) as error:
            reason, detail = "audit_timeout", str(error)
        except Exception as error:
            detail = f"{type(error).__name__} {error}"
        finally:
            with finish_without_interruptions():
                self.stop_attempted = True
                try:
                    stop()
                except Exception as error:
                    status, code = "stop_failed", 2
                    extra = {"stop_error": str(error)}
                else:
                    try:
                        cleanup()
                    except Exception as error:
                        status, code = "cleanup_failed", 2
                        extra = {"cleanup_error": str(error)}
                    else:
                        status, extra = "stopped", {}
                # The event readers stay live through confirmed workload removal.
                # A significant event can arrive while a clean exit is being confirmed.
                if reason in (*TERMINAL_EVENTS, "workload_exit_unconfirmed") and audit_fault is not None:
                    fault = audit_fault()
                    if fault is not None:
                        reason, detail, evidence = fault.reason, str(fault), fault.evidence
                        if code == 0:
                            code = 5
                self.report(status, reason, detail, **evidence, **extra)
        return code
