"""UI shell for Proxy Gateway: tray, dialogs and Windows autostart helpers.

Modules:
    ui.tray       pystray tray icon + testable ``TrayController``
    ui.dialogs    tkinter input/confirm/info wrappers (tkinter imported lazily)
    ui.autostart  Task Scheduler ("ProxyGateway") install/uninstall helpers

Nothing in this package imports tkinter or creates a pystray icon at module
import time, so tests and headless tools can import it freely.
"""
