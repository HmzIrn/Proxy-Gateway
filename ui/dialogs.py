"""Thin tkinter dialogs used by the tray UI.

tkinter is imported lazily inside each function and every call is guarded, so
importing this module never touches a display and never fails on a headless
host.  On any Tk error (``_tkinter.TclError`` included) the functions return
the "cancelled" value (``None`` / ``False``).
"""

from __future__ import annotations

__all__ = ["ask_domain", "ask_server_settings", "confirm", "info"]

SERVER_FIELD_LABELS = (
    ("ip", "Server address (IP or hostname)", ""),
    ("port", "Port", "443"),
    ("uuid", "UUID (blank = keep current)", ""),
    ("public_key", "Reality public key (blank = keep current)", ""),
    ("short_id", "Short ID, hex (blank = keep current)", ""),
    ("sni", "SNI / handshake host", "www.microsoft.com"),
    ("flow", "Flow", "xtls-rprx-vision"),
    ("utls_fingerprint", "uTLS fingerprint", "chrome"),
)


def _new_root():
    """Create a hidden Tk root. Caller owns ``destroy()``."""
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    return root


def ask_domain(title: str, prompt: str, initial: str = "") -> str | None:
    """Ask the user for a domain/URL. Returns the raw string or ``None``."""
    root = None
    try:
        from tkinter import simpledialog

        root = _new_root()
        value = simpledialog.askstring(title, prompt, initialvalue=initial, parent=root)
        return value if isinstance(value, str) else None
    except Exception:  # _tkinter.TclError, ImportError, no display, ...
        return None
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass


def ask_server_settings(
    initial: dict[str, str] | None = None,
    *,
    title: str = "Proxy Gateway server",
    message: str = "",
) -> dict[str, str] | None:
    """Collect VLESS/Reality server settings in a small form.

    Returns a dict of raw strings keyed by ``ip``, ``port``, ``uuid``,
    ``public_key``, ``short_id``, ``sni``, ``flow`` and ``utls_fingerprint``;
    ``None`` when cancelled or when Tk is unavailable.
    """

    root = None
    try:
        import tkinter as tk
        from tkinter import ttk

        initial = dict(initial or {})
        root = _new_root()
        window = tk.Toplevel(root)
        window.title(title)
        window.resizable(False, False)

        row = 0
        if message:
            ttk.Label(window, text=message, wraplength=480, justify="left").grid(
                row=row, column=0, columnspan=2, sticky="w", padx=10, pady=(10, 4)
            )
            row += 1

        variables: dict[str, tk.StringVar] = {}
        for index, (key, label, default) in enumerate(SERVER_FIELD_LABELS):
            ttk.Label(window, text=label).grid(
                row=row + index, column=0, sticky="w", padx=(10, 6), pady=3
            )
            variable = tk.StringVar(value=str(initial.get(key, default)))
            entry = ttk.Entry(window, textvariable=variable, width=50)
            entry.grid(row=row + index, column=1, sticky="we", padx=(0, 10), pady=3)
            if index == 0:
                entry.focus_set()
            variables[key] = variable
        row += len(SERVER_FIELD_LABELS)

        result: dict[str, str] = {}

        def on_save() -> None:
            result.update({key: variable.get().strip() for key, variable in variables.items()})
            window.destroy()

        def on_cancel() -> None:
            window.destroy()

        buttons = ttk.Frame(window)
        buttons.grid(row=row, column=0, columnspan=2, sticky="e", padx=10, pady=(8, 10))
        ttk.Button(buttons, text="Cancel", command=on_cancel).pack(side="right", padx=(6, 0))
        ttk.Button(buttons, text="Save", command=on_save).pack(side="right")
        window.bind("<Return>", lambda event: on_save())
        window.bind("<Escape>", lambda event: on_cancel())
        window.protocol("WM_DELETE_WINDOW", on_cancel)
        window.grab_set()
        window.wait_window()
        return result or None
    except Exception:  # _tkinter.TclError, ImportError, no display, ...
        return None
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass


def confirm(title: str, message: str) -> bool:
    """Yes/No confirmation. Returns ``False`` on cancel or Tk error."""
    root = None
    try:
        from tkinter import messagebox

        root = _new_root()
        return bool(messagebox.askyesno(title, message, parent=root))
    except Exception:
        return False
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass


def info(title: str, message: str) -> bool:
    """Informational message box. Returns ``True`` if shown, else ``False``."""
    root = None
    try:
        from tkinter import messagebox

        root = _new_root()
        messagebox.showinfo(title, message, parent=root)
        return True
    except Exception:
        return False
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass
