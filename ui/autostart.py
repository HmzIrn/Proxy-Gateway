"""Windows Task Scheduler autostart for Proxy Gateway.

Choice: PowerShell ``Register-ScheduledTask`` (not ``schtasks /Create``) because
only the ScheduledTasks module exposes restart-on-failure
(``-RestartCount``/``-RestartInterval``), "no execution time limit"
(``ExecutionTimeLimit 0``), ``MultipleInstances IgnoreNew`` and the explicit
``RunLevel Highest`` principal in one atomic, idempotent (``-Force``) call.

The task is named ``ProxyGateway`` and runs at logon of the current user with
highest privileges, so the TUN adapter starts without a per-login UAC prompt
(DECISIONS D10).

**Elevation:** creating (or removing) a task with ``RunLevel Highest``
requires an **elevated** PowerShell. Run ``deploy/windows/install_task.ps1``
from an Administrator prompt once after installing the app. Subsequent logons
launch the task elevated automatically with no prompt.

Everything here builds command/script strings; ``install_autostart``,
``uninstall_autostart`` and ``is_installed`` shell out to ``runner`` (default
``subprocess.run``) and are always injected in tests, so pytest never invokes
``powershell.exe`` or touches the real Task Scheduler.
"""

from __future__ import annotations

import getpass
import os
import subprocess
from pathlib import Path

__all__ = [
    "TASK_NAME",
    "POWERSHELL",
    "build_status_argv",
    "build_task_argv",
    "build_task_command",
    "build_task_script",
    "build_uninstall_argv",
    "build_uninstall_command",
    "build_uninstall_script",
    "current_user",
    "install_autostart",
    "is_installed",
    "uninstall_autostart",
]

TASK_NAME = "ProxyGateway"
POWERSHELL = "powershell.exe"
_PS_FLAGS = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command")

# Restart-on-failure policy: up to 3 restarts, one minute apart.
RESTART_COUNT = 3
RESTART_INTERVAL_MINUTES = 1


def _ps_quote(value: object) -> str:
    """Quote a value as a PowerShell single-quoted literal ('' escapes ')."""
    text = str(value)
    return "'" + text.replace("'", "''") + "'"


def current_user() -> str:
    """``DOMAIN\\user`` (or bare ``user``) for the account running this code."""
    user = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    return f"{domain}\\{user}" if domain else user


def build_task_script(exe_path: Path, args: str = "", user: str | None = None) -> str:
    """PowerShell script that registers/updates the ``ProxyGateway`` logon task.

    - Execute: ``exe_path``; Argument: ``args``; WorkingDirectory: parent dir
    - Trigger: at logon of ``user`` (default: current user)
    - Principal: Interactive, RunLevel Highest
    - Settings: restart 3x / 1 min, no execution time limit, IgnoreNew
    - ``-Force`` makes re-running idempotent.
    """
    exe = Path(exe_path)
    workdir = exe.parent
    account = user or current_user()
    # ``New-ScheduledTaskAction -Argument`` rejects an empty string
    # (ValidateNotNullOrEmpty), so only pass it when there are arguments.
    action = f"$action = New-ScheduledTaskAction -Execute {_ps_quote(exe)}"
    if args:
        action += f" -Argument {_ps_quote(args)}"
    action += f" -WorkingDirectory {_ps_quote(workdir)}"
    lines = [
        "$ErrorActionPreference = 'Stop'",
        action,
        f"$trigger = New-ScheduledTaskTrigger -AtLogOn -User {_ps_quote(account)}",
        (
            "$settings = New-ScheduledTaskSettingsSet "
            f"-RestartCount {RESTART_COUNT} "
            f"-RestartInterval (New-TimeSpan -Minutes {RESTART_INTERVAL_MINUTES}) "
            "-ExecutionTimeLimit ([TimeSpan]::Zero) "
            "-MultipleInstances IgnoreNew "
            "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable"
        ),
        (
            f"$principal = New-ScheduledTaskPrincipal -UserId {_ps_quote(account)} "
            "-LogonType Interactive -RunLevel Highest"
        ),
        (
            f"Register-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} "
            "-Action $action -Trigger $trigger -Settings $settings "
            "-Principal $principal -Force"
        ),
    ]
    return "\n".join(lines)


def build_task_command(exe_path: Path, args: str = "", user: str | None = None) -> str:
    """Human-readable full PowerShell command line (for docs / --WhatIf echo).

    Execution uses :func:`build_task_argv` (argv list, no shell quoting traps).
    """
    script = build_task_script(exe_path, args, user)
    escaped = script.replace('"', '\\"')
    return f'{POWERSHELL} {" ".join(_PS_FLAGS)} "{escaped}"'


def build_task_argv(exe_path: Path, args: str = "", user: str | None = None) -> list[str]:
    return [POWERSHELL, *_PS_FLAGS, build_task_script(exe_path, args, user)]


def build_uninstall_script() -> str:
    """Idempotent removal: no-op (exit 0) when the task does not exist."""
    return (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"$task = Get-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue\n"
        "if ($null -ne $task) {\n"
        "    $task | Unregister-ScheduledTask -Confirm:$false\n"
        "}\n"
        "exit 0"
    )


def build_uninstall_argv() -> list[str]:
    return [POWERSHELL, *_PS_FLAGS, build_uninstall_script()]


def build_uninstall_command() -> str:
    escaped = build_uninstall_script().replace('"', '\\"')
    return f'{POWERSHELL} {" ".join(_PS_FLAGS)} "{escaped}"'


def build_status_argv() -> list[str]:
    script = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"$task = Get-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue\n"
        "if ($null -ne $task) { exit 0 } else { exit 1 }"
    )
    return [POWERSHELL, *_PS_FLAGS, script]


def _run(runner, argv: list[str]):
    return runner(argv, capture_output=True, text=True, check=False)


def install_autostart(exe_path: Path, args: str = "", runner=subprocess.run, *, user: str | None = None):
    """Register the logon scheduled task. Requires an elevated shell.

    Returns the runner's ``CompletedProcess`` (``returncode == 0`` on success).
    """
    return _run(runner, build_task_argv(exe_path, args, user))


def uninstall_autostart(runner=subprocess.run):
    """Remove the scheduled task if present. Returns ``CompletedProcess``."""
    return _run(runner, build_uninstall_argv())


def is_installed(runner=subprocess.run) -> bool:
    """``True`` if the ``ProxyGateway`` task exists. Never raises."""
    try:
        result = _run(runner, build_status_argv())
    except Exception:
        return False
    return getattr(result, "returncode", 1) == 0
