"""Thin tkinter dialogs used by the tray UI.

tkinter is imported lazily inside each function and every call is guarded, so
importing this module never touches a display and never fails on a headless
host.  On any Tk error (``_tkinter.TclError`` included) the functions return
the "cancelled" value (``None`` / ``False``).
"""

from __future__ import annotations

__all__ = ["ask_domain", "confirm", "info"]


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
