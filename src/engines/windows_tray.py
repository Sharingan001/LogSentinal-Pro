"""The icon next to the Windows clock, with a menu and notifications.

It runs in a thread of its own and only puts what the user chose into a queue, because tkinter must not be called from here.
"""

import ctypes
import queue
import threading
import time
from ctypes import wintypes as w

WINDOW_CLASS = "LogSentinelTray"
MENU = (("Open dashboard", "dashboard"), ("Open window", "show"), ("Quit", "quit"))
SHIELD, WARNING = 32518, 32515  # icons that Windows has built in
INFO_SOUND, WARNING_SOUND = 1, 2
_FROM_ICON, _SHOW = 0x8001, 0x8002  # our own messages
_ADD, _MODIFY, _DELETE = 0, 1, 2
_CLOSE, _DESTROY, _LEFT_UP, _RIGHT_UP, _NOTIFICATION_CLICKED = 0x10, 0x02, 0x0202, 0x0205, 0x0405

_WindowProc = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)


class _WindowClass(ctypes.Structure):
    _fields_ = [("style", w.UINT), ("proc", _WindowProc), ("extra1", ctypes.c_int), ("extra2", ctypes.c_int),
                ("instance", w.HINSTANCE), ("icon", w.HICON), ("cursor", w.HANDLE), ("background", w.HBRUSH),
                ("menu", w.LPCWSTR), ("name", w.LPCWSTR)]


class _IconData(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("window", w.HWND), ("id", w.UINT), ("flags", w.UINT), ("message", w.UINT),
                ("icon", w.HICON), ("tip", w.WCHAR * 128), ("state", w.DWORD), ("state_mask", w.DWORD),
                ("text", w.WCHAR * 256), ("version", w.UINT), ("title", w.WCHAR * 64), ("sound", w.DWORD),
                ("guid", w.DWORD * 4), ("large_icon", w.HICON)]


def _function(library, name, result, *arguments):
    f = getattr(library, name)
    f.restype, f.argtypes = result, arguments
    return f


_user, _shell, _kernel = ctypes.WinDLL("user32"), ctypes.WinDLL("shell32"), ctypes.WinDLL("kernel32")
_notify_icon = _function(_shell, "Shell_NotifyIconW", w.BOOL, w.DWORD, ctypes.POINTER(_IconData))
_module = _function(_kernel, "GetModuleHandleW", w.HMODULE, w.LPCWSTR)
_register = _function(_user, "RegisterClassW", w.ATOM, ctypes.POINTER(_WindowClass))
_unregister = _function(_user, "UnregisterClassW", w.BOOL, w.LPCWSTR, w.HINSTANCE)
_create = _function(_user, "CreateWindowExW", w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, *[ctypes.c_int] * 4,
                    w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
_destroy = _function(_user, "DestroyWindow", w.BOOL, w.HWND)
_default = _function(_user, "DefWindowProcW", ctypes.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_find = _function(_user, "FindWindowW", w.HWND, w.LPCWSTR, w.LPCWSTR)
_post = _function(_user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_post_quit = _function(_user, "PostQuitMessage", None, ctypes.c_int)
_get = _function(_user, "GetMessageW", ctypes.c_int, ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT)
_dispatch = _function(_user, "DispatchMessageW", ctypes.c_ssize_t, ctypes.POINTER(w.MSG))
_register_message = _function(_user, "RegisterWindowMessageW", w.UINT, w.LPCWSTR)
_allow = _function(_user, "ChangeWindowMessageFilterEx", w.BOOL, w.HWND, w.UINT, w.DWORD, w.LPVOID)
_load_icon = _function(_user, "LoadIconW", w.HICON, w.HINSTANCE, w.LPVOID)
_foreground = _function(_user, "SetForegroundWindow", w.BOOL, w.HWND)
_allow_foreground = _function(_user, "AllowSetForegroundWindow", w.BOOL, w.DWORD)
_cursor = _function(_user, "GetCursorPos", w.BOOL, ctypes.POINTER(w.POINT))
_new_menu = _function(_user, "CreatePopupMenu", w.HMENU)
_append = _function(_user, "AppendMenuW", w.BOOL, w.HMENU, w.UINT, w.WPARAM, w.LPCWSTR)
_track = _function(_user, "TrackPopupMenu", w.BOOL, w.HMENU, w.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.HWND, w.LPVOID)
_destroy_menu = _function(_user, "DestroyMenu", w.BOOL, w.HMENU)


def fit(text: str, size: int) -> str:
    """Cut to what a Windows field of this size can hold. Windows counts an emoji as two."""
    return text.encode("utf-16-le", "replace")[:2 * (size - 1)].decode("utf-16-le", "ignore")


def show_running_copy() -> bool:
    """Ask a copy that is already running to open its window. False when there is none."""
    window = _find(WINDOW_CLASS, None)
    if window:
        _allow_foreground(0xFFFFFFFF)  # lets the other copy come to the front
    return bool(window and _post(window, _SHOW, 0, 0))


class Tray:
    def __init__(self, tip: str = "LogSentinel"):
        self.actions: "queue.Queue[str]" = queue.Queue()  # "dashboard", "show" or "quit"
        self.visible = False
        self._window, self._tip, self._icon = None, tip, SHIELD
        ready = threading.Event()
        self._thread = threading.Thread(target=self._run, args=(ready,), daemon=True)
        self._thread.start()
        ready.wait(10)

    def update(self, tip: str, icon: int) -> None:
        if (tip, icon) != (self._tip, self._icon):
            self._tip, self._icon = tip, icon
            self._send(_MODIFY)

    def notify(self, title: str, text: str, sound: int = WARNING_SOUND) -> bool:
        return self._send(_MODIFY, title, text, sound)

    def close(self) -> None:
        if self._window:
            _post(self._window, _CLOSE, 0, 0)
        self._thread.join(5)

    def _send(self, action: int, title: str = "", text: str = "", sound: int = 0) -> bool:
        data = _IconData(size=ctypes.sizeof(_IconData), window=self._window, id=1, flags=0x01 | 0x02 | 0x04 | (0x10 if text else 0),
                         message=_FROM_ICON, icon=_load_icon(None, self._icon), tip=fit(self._tip, 128),
                         text=fit(text, 256), title=fit(title, 64), sound=sound)
        return bool(_notify_icon(action, ctypes.byref(data)))

    def _run(self, ready: threading.Event) -> None:
        self._taskbar_created = _register_message("TaskbarCreated")
        proc, instance = _WindowProc(self._on_message), _module(None)
        _register(ctypes.byref(_WindowClass(proc=proc, instance=instance, name=WINDOW_CLASS)))
        self._window = _create(0, WINDOW_CLASS, "LogSentinel", 0, 0, 0, 0, 0, None, None, instance, None)
        if self._window:
            for message in (self._taskbar_created, _FROM_ICON, _SHOW):  # the taskbar has fewer rights than an administrator
                _allow(self._window, message, 1, None)
            for _ in range(5):  # the taskbar can be busy right after a login
                self.visible = self._send(_ADD)
                if self.visible:
                    break
                time.sleep(1)
        ready.set()
        message = w.MSG()
        while self._window and _get(ctypes.byref(message), None, 0, 0) > 0:
            _dispatch(ctypes.byref(message))
        _unregister(WINDOW_CLASS, instance)

    def _on_message(self, window, message, wparam, lparam):
        if message == _FROM_ICON:
            if lparam == _LEFT_UP:
                self.actions.put("show")
            elif lparam == _NOTIFICATION_CLICKED:
                self.actions.put("dashboard")
            elif lparam == _RIGHT_UP:
                self._show_menu(window)
        elif message == _SHOW:
            self.actions.put("show")
        elif message == self._taskbar_created:  # the taskbar was restarted and lost all icons
            self.visible = self._send(_ADD)
        elif message == _CLOSE:
            self._send(_DELETE)
            self.visible = False
            _destroy(window)
        elif message == _DESTROY:
            self._window = None
            _post_quit(0)
        else:
            return _default(window, message, wparam, lparam)
        return 0

    def _show_menu(self, window) -> None:
        menu, place = _new_menu(), w.POINT()
        for number, (label, _) in enumerate(MENU, 1):
            _append(menu, 0, number, label)
        _cursor(ctypes.byref(place))
        _foreground(window)  # without this the menu stays open when the user clicks elsewhere
        chosen = _track(menu, 0x0100 | 0x0002, place.x, place.y, 0, window, None)
        _destroy_menu(menu)
        if chosen:
            self.actions.put(MENU[chosen - 1][1])
