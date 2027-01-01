# -*- coding: utf-8 -*-
"""
iConnect 3.4 - Một chuột, một bàn phím, nhiều máy tính.
Tác giả: Nguyễn Đình Ngân - Giáo viên Tin học - Trường THCS Bắc Từ Liêm - ĐT 0375470786

Dùng chuột + bàn phím của MÁY CHÍNH để điều khiển một hay nhiều máy PC (PC 1, PC 2, ...):
  * tự tìm máy trong mạng, mã hóa dữ liệu
  * đồng bộ clipboard (chữ, ảnh, file), gửi file / thư mục, kéo-thả
  * xem màn hình máy PC, hỗ trợ nhiều màn hình
  * điện thoại (iPhone/Android) gửi-nhận file và chữ qua trình duyệt
  * khóa / tắt / khởi động lại máy PC từ xa, thanh tiến độ truyền file
  * chạy cùng Windows, bấm X thì chạy ngầm ở khay hệ thống
  * nhắn tin, chỉnh âm lượng, mở nhanh bài giảng, điều khiển trình chiếu bằng điện thoại

Chỉ chạy trên Windows, chỉ dùng thư viện chuẩn của Python (không cần cài thêm).
"""
import os
import sys
import json
import socket
import struct
import threading
import time
import hmac
import hashlib
import queue
import secrets
import re
import zlib
import subprocess
import urllib.request
import urllib.error
# Nạp sẵn các mô-đun hay bị nạp "lười" (tên máy, https) để lỡ thư mục tạm _MEI của bản exe bị xóa giữa chừng
# thì kiểm tra cập nhật / kết nối vẫn không lỗi.
for _m in ('encodings.idna', 'encodings.ascii', 'encodings.latin_1', 'encodings.cp1252', 'encodings.utf_8_sig',
           'ssl', 'http.client', 'email.parser', 'json.decoder', 'zipfile'):
    try:
        __import__(_m)
    except Exception:
        pass

APP = 'iConnect'
APP_VERSION = '3.5.12'
UPDATE_PUBKEY = bytes.fromhex('6c49d62ee67f741b7e823a9ce87ef48fa9e0a13ac3b05bc969174a1926621920')
PORT = 52525
DISC_PORT = 52526
MAGIC = b'NKVM2'
HOME = os.path.expanduser('~')
CFG_PATH = os.path.join(HOME, '.iconnect.json')
RECV_DIR = os.path.join(HOME, 'Downloads', 'iConnect')
IS_WIN = os.name == 'nt'
CHUNK = 256 * 1024
MAX_CLIP_TEXT = 1024 * 1024
MAX_CLIP_IMG = 64 * 1024 * 1024
MAX_CLIP_FILES = 500 * 1024 * 1024
EDGE_INSET = 40
VIEW_WIDTH = 960
CAST_WIDTH = 1280
WEB_PORT = 52527
AUTHOR = 'Nguyễn Đình Ngân - Giáo viên Tin học - Trường THCS Bắc Từ Liêm'
AUTHOR_PHONE = '0375470786'
DEFAULT_UPDATE_URL = 'https://github.com/Modaica99/iconnect'
AUTHOR_HTML = 'iConnect · Tác giả: %s · ĐT: %s' % (AUTHOR, AUTHOR_PHONE)

# ----------------------------------------------------------------------------
# Win32 (ctypes)
# ----------------------------------------------------------------------------
if IS_WIN:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL('user32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    shell32 = ctypes.WinDLL('shell32', use_last_error=True)
    gdi32 = ctypes.WinDLL('gdi32', use_last_error=True)

    VP = ctypes.c_void_p
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    LRESULT = ctypes.c_ssize_t
    ULONG_PTR = ctypes.c_size_t
    UINT = wintypes.UINT
    DWORD = wintypes.DWORD

    class POINT(ctypes.Structure):
        _fields_ = [('x', ctypes.c_long), ('y', ctypes.c_long)]

    class MSLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [('pt', POINT), ('mouseData', DWORD), ('flags', DWORD),
                    ('time', DWORD), ('dwExtraInfo', ULONG_PTR)]

    class KBDLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [('vkCode', DWORD), ('scanCode', DWORD), ('flags', DWORD),
                    ('time', DWORD), ('dwExtraInfo', ULONG_PTR)]

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [('dx', ctypes.c_long), ('dy', ctypes.c_long), ('mouseData', DWORD),
                    ('dwFlags', DWORD), ('time', DWORD), ('dwExtraInfo', ULONG_PTR)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [('wVk', wintypes.WORD), ('wScan', wintypes.WORD), ('dwFlags', DWORD),
                    ('time', DWORD), ('dwExtraInfo', ULONG_PTR)]

    class HARDWAREINPUT(ctypes.Structure):
        _fields_ = [('uMsg', DWORD), ('wParamL', wintypes.WORD), ('wParamH', wintypes.WORD)]

    class _INPUTUNION(ctypes.Union):
        _fields_ = [('mi', MOUSEINPUT), ('ki', KEYBDINPUT), ('hi', HARDWAREINPUT)]

    class INPUT(ctypes.Structure):
        _anonymous_ = ('u',)
        _fields_ = [('type', DWORD), ('u', _INPUTUNION)]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [('biSize', DWORD), ('biWidth', ctypes.c_long), ('biHeight', ctypes.c_long),
                    ('biPlanes', wintypes.WORD), ('biBitCount', wintypes.WORD),
                    ('biCompression', DWORD), ('biSizeImage', DWORD),
                    ('biXPelsPerMeter', ctypes.c_long), ('biYPelsPerMeter', ctypes.c_long),
                    ('biClrUsed', DWORD), ('biClrImportant', DWORD)]

    HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, WPARAM, LPARAM)
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, VP, UINT, WPARAM, LPARAM)

    user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, VP, DWORD]
    user32.SetWindowsHookExW.restype = VP
    user32.CallNextHookEx.argtypes = [VP, ctypes.c_int, WPARAM, LPARAM]
    user32.CallNextHookEx.restype = LRESULT
    user32.UnhookWindowsHookEx.argtypes = [VP]
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), VP, UINT, UINT]
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.PostThreadMessageW.argtypes = [DWORD, UINT, WPARAM, LPARAM]
    user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
    user32.SendInput.argtypes = [UINT, ctypes.POINTER(INPUT), ctypes.c_int]
    user32.OpenClipboard.argtypes = [VP]
    user32.IsClipboardFormatAvailable.argtypes = [UINT]
    user32.GetClipboardData.argtypes = [UINT]
    user32.GetClipboardData.restype = VP
    user32.SetClipboardData.argtypes = [UINT, VP]
    user32.SetClipboardData.restype = VP
    user32.GetDC.argtypes = [VP]
    user32.GetDC.restype = VP
    user32.ReleaseDC.argtypes = [VP, VP]
    user32.GetParent.argtypes = [VP]
    user32.GetParent.restype = VP
    user32.SetWindowLongPtrW.argtypes = [VP, ctypes.c_int, VP]
    user32.SetWindowLongPtrW.restype = VP
    user32.CallWindowProcW.argtypes = [VP, VP, UINT, WPARAM, LPARAM]
    user32.CallWindowProcW.restype = LRESULT
    user32.DefWindowProcW.argtypes = [VP, UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.LoadIconW.argtypes = [VP, VP]
    user32.LoadIconW.restype = VP
    user32.CreatePopupMenu.restype = VP
    user32.AppendMenuW.argtypes = [VP, UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.TrackPopupMenu.argtypes = [VP, UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, VP, VP]
    user32.DestroyMenu.argtypes = [VP]
    user32.SetForegroundWindow.argtypes = [VP]
    user32.PostMessageW.argtypes = [VP, UINT, WPARAM, LPARAM]
    user32.DestroyWindow.argtypes = [VP]
    user32.CreateWindowExW.argtypes = [DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       VP, VP, VP, VP]
    user32.CreateWindowExW.restype = VP
    kernel32.GlobalAlloc.argtypes = [UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = VP
    kernel32.GlobalLock.argtypes = [VP]
    kernel32.GlobalLock.restype = VP
    kernel32.GlobalUnlock.argtypes = [VP]
    kernel32.GlobalSize.argtypes = [VP]
    kernel32.GlobalSize.restype = ctypes.c_size_t
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = VP
    shell32.DragQueryFileW.argtypes = [VP, UINT, wintypes.LPWSTR, UINT]
    shell32.DragQueryFileW.restype = UINT
    shell32.DragAcceptFiles.argtypes = [VP, wintypes.BOOL]
    shell32.DragFinish.argtypes = [VP]
    gdi32.CreateCompatibleDC.argtypes = [VP]
    gdi32.CreateCompatibleDC.restype = VP
    gdi32.CreateCompatibleBitmap.argtypes = [VP, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = VP
    gdi32.SelectObject.argtypes = [VP, VP]
    gdi32.SelectObject.restype = VP
    gdi32.DeleteObject.argtypes = [VP]
    gdi32.DeleteDC.argtypes = [VP]
    gdi32.SetStretchBltMode.argtypes = [VP, ctypes.c_int]
    gdi32.StretchBlt.argtypes = [VP, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                 VP, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, DWORD]
    gdi32.GetDIBits.argtypes = [VP, VP, UINT, UINT, VP, ctypes.POINTER(BITMAPINFOHEADER), UINT]

    WH_KEYBOARD_LL, WH_MOUSE_LL = 13, 14
    WM_MOUSEMOVE = 0x200
    WM_LBUTTONDOWN, WM_LBUTTONUP = 0x201, 0x202
    WM_RBUTTONDOWN, WM_RBUTTONUP = 0x204, 0x205
    WM_MBUTTONDOWN, WM_MBUTTONUP = 0x207, 0x208
    WM_MOUSEWHEEL, WM_XBUTTONDOWN, WM_XBUTTONUP, WM_MOUSEHWHEEL = 0x20A, 0x20B, 0x20C, 0x20E
    WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP = 0x100, 0x101, 0x104, 0x105

    BTN_MSG = {
        WM_LBUTTONDOWN: ('l', 1), WM_LBUTTONUP: ('l', 0),
        WM_RBUTTONDOWN: ('r', 1), WM_RBUTTONUP: ('r', 0),
        WM_MBUTTONDOWN: ('m', 1), WM_MBUTTONUP: ('m', 0),
    }
    BTN_FLAGS = {  # (cờ nhấn, cờ nhả, mouseData)
        'l': (0x0002, 0x0004, 0), 'r': (0x0008, 0x0010, 0), 'm': (0x0020, 0x0040, 0),
        'x1': (0x0080, 0x0100, 1), 'x2': (0x0080, 0x0100, 2),
    }

    def primary_size():
        return user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)

    def vscreen():
        """Toàn bộ vùng màn hình ảo (gộp mọi màn hình): x, y, rộng, cao."""
        return (user32.GetSystemMetrics(76), user32.GetSystemMetrics(77),
                max(1, user32.GetSystemMetrics(78)), max(1, user32.GetSystemMetrics(79)))

    def cursor_pos():
        p = POINT()
        user32.GetCursorPos(ctypes.byref(p))
        return p.x, p.y

    def set_cursor(x, y):
        user32.SetCursorPos(int(x), int(y))

    class _MONINFO(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.DWORD), ('rcMonitor', wintypes.RECT),
                    ('rcWork', wintypes.RECT), ('dwFlags', wintypes.DWORD)]
    user32.GetForegroundWindow.restype = VP
    user32.GetWindowRect.argtypes = [VP, ctypes.POINTER(wintypes.RECT)]
    user32.MonitorFromWindow.argtypes = [VP, wintypes.DWORD]
    user32.MonitorFromWindow.restype = VP
    user32.GetMonitorInfoW.argtypes = [VP, ctypes.POINTER(_MONINFO)]
    user32.GetClassNameW.argtypes = [VP, wintypes.LPWSTR, ctypes.c_int]

    def foreground_fullscreen():
        """True nếu cửa sổ đang dùng phủ kín cả màn hình (đang chiếu PowerPoint, xem video, chơi game...)."""
        try:
            h = user32.GetForegroundWindow()
            if not h:
                return False
            cls = ctypes.create_unicode_buffer(64)
            user32.GetClassNameW(h, cls, 64)
            if cls.value in ('Progman', 'WorkerW', 'Shell_TrayWnd'):
                return False
            r = wintypes.RECT()
            if not user32.GetWindowRect(h, ctypes.byref(r)):
                return False
            mi = _MONINFO()
            mi.cbSize = ctypes.sizeof(_MONINFO)
            if not user32.GetMonitorInfoW(user32.MonitorFromWindow(h, 2), ctypes.byref(mi)):
                return False
            m = mi.rcMonitor
            return r.left <= m.left and r.top <= m.top and r.right >= m.right and r.bottom >= m.bottom
        except Exception:
            return False

    def _send_input(inp):
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))

    def inject_mouse(flags, data=0):
        inp = INPUT()
        inp.type = 0
        inp.mi = MOUSEINPUT(0, 0, data & 0xFFFFFFFF, flags, 0, 0)
        _send_input(inp)

    def inject_key(vk, sc, ext, down):
        inp = INPUT()
        inp.type = 1
        inp.ki = KEYBDINPUT(vk, sc, (1 if ext else 0) | (0 if down else 2), 0, 0)
        _send_input(inp)

    # ---- clipboard ----
    def _open_clip():
        for _ in range(12):
            if user32.OpenClipboard(None):
                return True
            time.sleep(0.05)
        return False

    def _hdrop_paths(h):
        n = shell32.DragQueryFileW(h, 0xFFFFFFFF, None, 0)
        out = []
        for i in range(n):
            ln = shell32.DragQueryFileW(h, i, None, 0)
            buf = ctypes.create_unicode_buffer(ln + 1)
            shell32.DragQueryFileW(h, i, buf, ln + 1)
            out.append(buf.value)
        return out

    def read_clipboard():
        """Trả về (loại, dữ liệu, chữ ký) hoặc None. Ưu tiên: file > ảnh > chữ."""
        if not _open_clip():
            return None
        try:
            if user32.IsClipboardFormatAvailable(15):  # CF_HDROP
                h = user32.GetClipboardData(15)
                if h:
                    paths = [p for p in _hdrop_paths(h) if os.path.exists(p)]
                    if paths:
                        return ('files', paths, ('f', tuple(paths)))
            if user32.IsClipboardFormatAvailable(8):  # CF_DIB
                h = user32.GetClipboardData(8)
                if h:
                    size = kernel32.GlobalSize(h)
                    p = kernel32.GlobalLock(h)
                    if p and 0 < size <= MAX_CLIP_IMG:
                        data = ctypes.string_at(p, size)
                        kernel32.GlobalUnlock(h)
                        return ('image', data, ('i', hashlib.md5(data).hexdigest()))
                    if p:
                        kernel32.GlobalUnlock(h)
            if user32.IsClipboardFormatAvailable(13):  # CF_UNICODETEXT
                h = user32.GetClipboardData(13)
                if h:
                    p = kernel32.GlobalLock(h)
                    if p:
                        try:
                            txt = ctypes.wstring_at(p)
                        finally:
                            kernel32.GlobalUnlock(h)
                        if txt and len(txt) <= MAX_CLIP_TEXT:
                            return ('text', txt, ('t', txt))
        except Exception:
            pass
        finally:
            user32.CloseClipboard()
        return None

    def _set_clip_data(fmt, data):
        if not _open_clip():
            return False
        try:
            user32.EmptyClipboard()
            h = kernel32.GlobalAlloc(0x0042, len(data) + 2)
            p = kernel32.GlobalLock(h)
            ctypes.memmove(p, data, len(data))
            kernel32.GlobalUnlock(h)
            return bool(user32.SetClipboardData(fmt, h))
        except Exception:
            return False
        finally:
            user32.CloseClipboard()

    def set_clip_text(text):
        return _set_clip_data(13, (text + '\0').encode('utf-16-le'))

    def set_clip_image(dib):
        return _set_clip_data(8, dib)

    def set_clip_files(paths):
        body = ''.join(p + '\0' for p in paths) + '\0'
        data = struct.pack('<IiiII', 20, 0, 0, 0, 1) + body.encode('utf-16-le')
        return _set_clip_data(15, data)

    # ---- chụp màn hình ----
    def grab_screen(outw):
        """Chụp toàn bộ màn hình ảo, thu nhỏ về chiều rộng outw (bội số của 4). Trả về (w, h, BGR)."""
        vx, vy, vw, vh = vscreen()
        outh = max(4, int(round(outw * vh / float(vw))))
        sdc = user32.GetDC(None)
        mdc = gdi32.CreateCompatibleDC(sdc)
        bmp = gdi32.CreateCompatibleBitmap(sdc, outw, outh)
        old = gdi32.SelectObject(mdc, bmp)
        try:
            gdi32.SetStretchBltMode(mdc, 4)  # HALFTONE
            gdi32.StretchBlt(mdc, 0, 0, outw, outh, sdc, vx, vy, vw, vh, 0x40CC0020)
            bi = BITMAPINFOHEADER()
            bi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            bi.biWidth = outw
            bi.biHeight = -outh
            bi.biPlanes = 1
            bi.biBitCount = 24
            buf = ctypes.create_string_buffer(outw * 3 * outh)
            gdi32.GetDIBits(mdc, bmp, 0, outh, buf, ctypes.byref(bi), 0)
            return outw, outh, bytes(buf.raw)
        finally:
            gdi32.SelectObject(mdc, old)
            gdi32.DeleteObject(bmp)
            gdi32.DeleteDC(mdc)
            user32.ReleaseDC(None, sdc)
else:
    def _nowin(*a, **k):
        raise RuntimeError('Chỉ chạy trên Windows')
    primary_size = vscreen = cursor_pos = set_cursor = inject_mouse = inject_key = _nowin
    grab_screen = _nowin

    def foreground_fullscreen():
        return False

    def read_clipboard():
        return None

    def set_clip_text(text):
        return False

    def set_clip_image(dib):
        return False

    def set_clip_files(paths):
        return False


# ----------------------------------------------------------------------------
# Nén khung hình màn hình (chỉ gửi phần thay đổi)
# ----------------------------------------------------------------------------
def _xor(a, b):
    n = len(a)
    return (int.from_bytes(a, 'little') ^ int.from_bytes(b, 'little')).to_bytes(n, 'little')


def frame_encode(cur, prev):
    if prev is None or len(prev) != len(cur):
        return 1, zlib.compress(cur, 1)
    return 0, zlib.compress(_xor(cur, prev), 1)


def frame_decode(data, key, prev, expect):
    d = zlib.decompressobj().decompress(data, expect + 1)
    if len(d) != expect:
        raise ValueError('khung hình sai kích thước')
    if key or prev is None or len(prev) != expect:
        return d
    return _xor(d, prev)


def bgr_to_ppm(bgr, w, h):
    rgb = bytearray(len(bgr))
    rgb[0::3] = bgr[2::3]
    rgb[1::3] = bgr[1::3]
    rgb[2::3] = bgr[0::3]
    return ('P6 %d %d 255\n' % (w, h)).encode('ascii') + bytes(rgb)


# ----------------------------------------------------------------------------
# Mạng: bắt tay bằng mật khẩu, mã hóa, khung dữ liệu
# ----------------------------------------------------------------------------
def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('closed')
        buf += chunk
    return bytes(buf)


_MASTER = {}


def master_key(pw):
    if pw not in _MASTER:
        _MASTER[pw] = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), b'iConnect-v2', 100000, 32)
    return _MASTER[pw]


def _kdf(m, label, sn, cn):
    return hmac.new(m, label + sn + cn, hashlib.sha256).digest()


def _keys(m, sn, cn, is_server):
    c_enc, c_mac = _kdf(m, b'enc-c2s', sn, cn), _kdf(m, b'mac-c2s', sn, cn)
    s_enc, s_mac = _kdf(m, b'enc-s2c', sn, cn), _kdf(m, b'mac-s2c', sn, cn)
    return (s_enc, s_mac, c_enc, c_mac) if is_server else (c_enc, c_mac, s_enc, s_mac)


def server_handshake(sock, pw):
    """Trả về bộ khóa phiên nếu đúng mật khẩu, ngược lại None."""
    m = master_key(pw)
    sn = secrets.token_bytes(16)
    sock.settimeout(5)
    sock.sendall(MAGIC + sn)
    resp = recv_exact(sock, 48)
    cn, proof = resp[:16], resp[16:]
    if not hmac.compare_digest(proof, hmac.new(m, b'C' + sn + cn, hashlib.sha256).digest()):
        sock.sendall(b'\x00' * 33)
        return None
    sock.sendall(b'\x01' + hmac.new(m, b'S' + sn + cn, hashlib.sha256).digest())
    return _keys(m, sn, cn, True)


def client_handshake(sock, pw):
    m = master_key(pw)
    sock.settimeout(5)
    head = recv_exact(sock, len(MAGIC) + 16)
    if head[:len(MAGIC)] != MAGIC:
        raise ValueError('Không phải iConnect (hoặc khác phiên bản)')
    sn = head[len(MAGIC):]
    cn = secrets.token_bytes(16)
    sock.sendall(cn + hmac.new(m, b'C' + sn + cn, hashlib.sha256).digest())
    r = recv_exact(sock, 33)
    if r[0] != 1:
        return None
    if not hmac.compare_digest(r[1:], hmac.new(m, b'S' + sn + cn, hashlib.sha256).digest()):
        raise ValueError('Máy chính không xác thực được (có thể bị giả mạo)')
    return _keys(m, sn, cn, False)


class Peer:
    """Một kết nối TCP đã mã hóa. Mỗi gói: [độ dài][bản mã][chữ ký]."""

    def __init__(self, sock, on_msg, on_close, keys):
        self.sock = sock
        self.k_es, self.k_ms, self.k_er, self.k_mr = keys
        self.ctr_s = 0
        self.ctr_r = 0
        self.on_msg = on_msg
        self.on_close = on_close
        self.lock = threading.Lock()
        self.q = queue.Queue()
        self.closed = False
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.settimeout(None)

    def start(self):
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._writer, daemon=True).start()

    def send(self, hdr, payload=b''):
        if self.closed:
            raise ConnectionError('closed')
        h = json.dumps(hdr, separators=(',', ':')).encode('utf-8')
        body = struct.pack('!II', len(h), len(payload)) + h + payload
        n = len(body)
        with self.lock:
            ks = hashlib.shake_256(self.k_es + struct.pack('!Q', self.ctr_s)).digest(n)
            ct = (int.from_bytes(body, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(n, 'big')
            tag = hmac.new(self.k_ms, struct.pack('!QI', self.ctr_s, n) + ct, hashlib.sha256).digest()
            self.ctr_s += 1
            self.sock.sendall(struct.pack('!I', n) + ct + tag)

    def post(self, hdr):
        """Gửi bất đồng bộ (dùng trong hook để không bao giờ bị chặn)."""
        if not self.closed:
            self.q.put(hdr)

    def _reader(self):
        try:
            while True:
                n, = struct.unpack('!I', recv_exact(self.sock, 4))
                if n < 8 or n > (10 << 20):
                    raise ValueError('khung không hợp lệ')
                ct = recv_exact(self.sock, n)
                tag = recv_exact(self.sock, 32)
                exp = hmac.new(self.k_mr, struct.pack('!QI', self.ctr_r, n) + ct, hashlib.sha256).digest()
                if not hmac.compare_digest(tag, exp):
                    raise ValueError('sai chữ ký')
                ks = hashlib.shake_256(self.k_er + struct.pack('!Q', self.ctr_r)).digest(n)
                self.ctr_r += 1
                body = (int.from_bytes(ct, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(n, 'big')
                hl, pl = struct.unpack('!II', body[:8])
                if 8 + hl + pl != n:
                    raise ValueError('khung sai kích thước')
                hdr = json.loads(body[8:8 + hl].decode('utf-8'))
                payload = body[8 + hl:]
                try:
                    self.on_msg(hdr, payload)
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            self.close()

    def _writer(self):
        try:
            while True:
                item = self.q.get()
                if item is None:
                    return
                items = [item]
                while True:
                    try:
                        items.append(self.q.get_nowait())
                    except queue.Empty:
                        break
                merged = []
                for it in items:
                    if it is None:
                        return
                    if merged and it.get('t') == 'm' and merged[-1].get('t') == 'm':
                        merged[-1]['dx'] += it['dx']
                        merged[-1]['dy'] += it['dy']
                    else:
                        merged.append(it)
                for it in merged:
                    self.send(it)
        except Exception:
            self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass
        self.q.put(None)
        try:
            self.on_close(self)
        except Exception:
            pass


# ----------------------------------------------------------------------------
# Tự tìm máy trong mạng
# ----------------------------------------------------------------------------
def local_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))
        ips.append(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in ips and not ip.startswith('127.'):
                ips.append(ip)
    except Exception:
        pass
    return ips or ['(không xác định)']


def discover(timeout=2.0):
    """Máy PC gọi: phát tin dò tìm trong LAN, trả về danh sách IP máy chính đang chạy iConnect."""
    found = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(0.3)
        targets = ['255.255.255.255']
        for ip in local_ips():
            parts = ip.split('.')
            if len(parts) == 4:
                targets.append('.'.join(parts[:3] + ['255']))
        end = time.time() + timeout
        last = 0
        while time.time() < end:
            if time.time() - last > 0.7:
                for t in targets:
                    try:
                        s.sendto(b'NKVM?', (t, DISC_PORT))
                    except Exception:
                        pass
                last = time.time()
            try:
                data, addr = s.recvfrom(256)
            except socket.timeout:
                continue
            if data.startswith(b'NKVM!') and addr[0] not in found:
                found.append(addr[0])
    except Exception:
        pass
    finally:
        s.close()
    return found


def scan_subnet(prefixes=None, port=None, timeout=0.4):
    """Dự phòng khi mạng chặn gói dò tìm: thử kết nối thẳng tới cả dải 192.168.x.1-254."""
    from concurrent.futures import ThreadPoolExecutor
    port = port or PORT
    if prefixes is None:
        prefixes = sorted({'.'.join(ip.split('.')[:3]) for ip in local_ips() if ip[:1].isdigit()})
    found = []

    def probe(addr):
        try:
            c = socket.create_connection((addr, port), timeout=timeout)
            c.close()
            found.append(addr)
        except Exception:
            pass
    addrs = ['%s.%d' % (pf, i) for pf in prefixes for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=96) as ex:
        list(ex.map(probe, addrs))
    return found


# ----------------------------------------------------------------------------
# Gửi / nhận file + thư mục, đồng bộ clipboard
# ----------------------------------------------------------------------------
def safe_name(name):
    name = os.path.basename(name or '')
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', '_', name).strip(' .')
    return name or 'file'


def unique_path(path):
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists('%s (%d)%s' % (base, i, ext)):
        i += 1
    return '%s (%d)%s' % (base, i, ext)


class FileXfer:
    def __init__(self, log, recv_dir=None, on_clip_files=None, on_clip_img=None):
        self.log = log
        self.progress = None
        self._plast = 0.0
        self.busy = 0
        self.recv_dir = recv_dir or RECV_DIR
        self.on_clip_files = on_clip_files
        self.on_clip_img = on_clip_img
        self.rx = {}       # id -> [file, path, peer, is_top]
        self.imgs = {}     # id -> (peer, bytearray)
        self.batches = {}  # bid -> {'tops': {top: path}, 'order': [path]}

    def _prog(self, pct, text):
        cb = self.progress
        if cb and (pct >= 1 or time.time() - self._plast > 0.15):
            self._plast = time.time()
            try:
                cb(pct, text)
            except Exception:
                pass

    def _resolve(self, bid, top, rel):
        b = self.batches.setdefault(bid, {'tops': {}, 'order': []})
        if top not in b['tops']:
            actual = unique_path(os.path.join(self.recv_dir, safe_name(top)))
            b['tops'][top] = actual
            b['order'].append(actual)
        base = b['tops'][top]
        parts = [safe_name(x) for x in (rel or '').split('/') if x not in ('', '.', '..')]
        return os.path.join(base, *parts) if parts else base

    def handle(self, hdr, payload, peer=None):
        t = hdr.get('t')
        if t == 'fd':
            os.makedirs(self._resolve(hdr['bid'], hdr['top'], hdr.get('rel', '')), exist_ok=True)
        elif t == 'fs':
            if hdr.get('cb') == 'img':
                if hdr.get('size', 0) <= MAX_CLIP_IMG:
                    self.imgs[hdr['id']] = (peer, bytearray())
            else:
                path = self._resolve(hdr['bid'], hdr['top'], hdr.get('rel', ''))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                is_top = not hdr.get('rel')
                self.rx[hdr['id']] = [open(path, 'wb'), path, peer, is_top, hdr['bid']]
                bt = self.batches.get(hdr['bid'])
                if bt is not None and 'total' not in bt:
                    bt['total'] = hdr.get('btotal', 0)
                    bt['got'] = 0
                if is_top:
                    self.log('Đang nhận: %s' % os.path.basename(path))
        elif t == 'fc':
            if hdr['id'] in self.imgs:
                buf = self.imgs[hdr['id']][1]
                if len(buf) + len(payload) <= MAX_CLIP_IMG:
                    buf += payload
            else:
                f = self.rx.get(hdr['id'])
                if f:
                    f[0].write(payload)
                    bt = self.batches.get(f[4])
                    if bt and bt.get('total'):
                        bt['got'] += len(payload)
                        self._prog(bt['got'] / float(bt['total']), 'Đang nhận: %s' % os.path.basename(f[1]))
        elif t == 'fe':
            if hdr['id'] in self.imgs:
                data = bytes(self.imgs.pop(hdr['id'])[1])
                if self.on_clip_img and data:
                    self.on_clip_img(data)
            else:
                f = self.rx.pop(hdr['id'], None)
                if f:
                    f[0].close()
        elif t == 'bend':
            b = self.batches.pop(hdr['bid'], None)
            self._prog(1.0, 'Đã nhận xong')
            if b:
                if hdr.get('cb') and self.on_clip_files:
                    self.on_clip_files(list(b['order']))
                else:
                    self.log('Đã nhận xong %d mục, lưu tại: %s' % (len(b['order']), self.recv_dir))
        else:
            return False
        return True

    def abort_peer(self, peer):
        for k in [k for k, v in self.rx.items() if v[2] is peer]:
            try:
                self.rx.pop(k)[0].close()
            except Exception:
                pass
        for k in [k for k, v in self.imgs.items() if v[0] is peer]:
            self.imgs.pop(k, None)

    def abort_all(self):
        for v in list(self.rx.values()):
            try:
                v[0].close()
            except Exception:
                pass
        self.rx.clear()
        self.imgs.clear()

    # ---- gửi ----
    def send_paths(self, peer, paths, cb=False, wait=False):
        th = threading.Thread(target=self._send_paths, args=(peer, list(paths), cb), daemon=True)
        th.start()
        if wait:
            th.join()

    def _send_paths(self, peer, paths, cb):
        bid = secrets.token_hex(4)
        self.busy += 1
        try:
            tasks, total = [], 0
            for p in paths:
                p = os.path.abspath(p)
                top = os.path.basename(p.rstrip('\\/')) or 'thumuc'
                if os.path.isdir(p):
                    tasks.append(('d', top, '', None, 0))
                    for root, dirs, files in os.walk(p):
                        rr = os.path.relpath(root, p)
                        rr = '' if rr == '.' else rr.replace(os.sep, '/')
                        for d in dirs:
                            tasks.append(('d', top, (rr + '/' + d) if rr else d, None, 0))
                        for f in files:
                            full = os.path.join(root, f)
                            try:
                                size = os.path.getsize(full)
                            except OSError:
                                continue
                            total += size
                            tasks.append(('f', top, (rr + '/' + f) if rr else f, full, size))
                        if len(tasks) > 20000:
                            raise ValueError('thư mục có quá nhiều tệp (>20000)')
                elif os.path.isfile(p):
                    size = os.path.getsize(p)
                    total += size
                    tasks.append(('f', top, '', p, size))
            if not tasks:
                return
            if cb and total > MAX_CLIP_FILES:
                self.log('File trong clipboard quá lớn (>500 MB), không đồng bộ tự động')
                return
            self.log('Đang gửi %d mục (%.1f MB)...' % (len(tasks), total / 1048576.0))
            sent = 0
            for kind, top, rel, full, size in tasks:
                if kind == 'd':
                    peer.send({'t': 'fd', 'bid': bid, 'top': top, 'rel': rel})
                    continue
                fid = secrets.token_hex(4)
                peer.send({'t': 'fs', 'id': fid, 'bid': bid, 'top': top, 'rel': rel, 'size': size,
                                'btotal': total})
                with open(full, 'rb') as f:
                    while True:
                        b = f.read(CHUNK)
                        if not b:
                            break
                        peer.send({'t': 'fc', 'id': fid}, b)
                        sent += len(b)
                        self._prog(sent / float(max(1, total)), 'Đang gửi: %s' % top)
                peer.send({'t': 'fe', 'id': fid})
            peer.send({'t': 'bend', 'bid': bid, 'cb': bool(cb)})
            self._prog(1.0, 'Đã gửi xong')
            self.log('Đã gửi xong')
        except Exception as e:
            self.log('Lỗi khi gửi: %s' % e)
        finally:
            self.busy -= 1

    def send_blob(self, peer, data, tag):
        fid = secrets.token_hex(4)
        peer.send({'t': 'fs', 'id': fid, 'cb': tag, 'size': len(data)})
        for i in range(0, len(data), CHUNK):
            peer.send({'t': 'fc', 'id': fid}, data[i:i + CHUNK])
        peer.send({'t': 'fe', 'id': fid})


class ClipSync:
    """Đồng bộ clipboard (chữ, ảnh, file) khi chuyển máy. Nhớ 'chữ ký' để không gửi lặp."""

    def __init__(self, files, log):
        self.files = files
        self.log = log
        self.sig = None

    def push(self, peer):
        try:
            item = read_clipboard()
            if not item:
                return
            kind, data, sig = item
            if sig == self.sig:
                return
            self.sig = sig
            if kind == 'text':
                peer.send({'t': 'clip', 'text': data})
            elif kind == 'image':
                self.files.send_blob(peer, data, 'img')
            elif kind == 'files':
                self.files.send_paths(peer, data, cb=True, wait=True)
        except Exception:
            pass

    def push_async(self, peer):
        threading.Thread(target=self.push, args=(peer,), daemon=True).start()

    def got_text(self, txt):
        if isinstance(txt, str) and len(txt) <= MAX_CLIP_TEXT and set_clip_text(txt):
            self.sig = ('t', txt)

    def got_image(self, dib):
        if set_clip_image(dib):
            self.sig = ('i', hashlib.md5(dib).hexdigest())

    def got_files(self, paths):
        if set_clip_files(paths):
            self.sig = ('f', tuple(paths))
            self.log('Đã sao chép %d mục sang máy này, bạn có thể dán (Ctrl+V)' % len(paths))


# ----------------------------------------------------------------------------
# Chữ ký số Ed25519 (RFC 8032), viết bằng Python thuần để kiểm tra bản cập nhật
# ----------------------------------------------------------------------------
_ED_P = 2 ** 255 - 19
_ED_Q = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _ED_P
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _ED_P
    C = 2 * P[3] * Q[3] * _ED_D % _ED_P
    D = 2 * P[2] * Q[2] % _ED_P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _ED_P, G * H % _ED_P, F * G % _ED_P, E * H % _ED_P)


def _ed_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        s >>= 1
    return Q


def _ed_eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _ED_P == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _ED_P == 0


def _ed_recover_x(y, sign):
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = x * _ED_I % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_GY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
_ED_GX = _ed_recover_x(_ED_GY, 0)
_ED_G = (_ED_GX, _ED_GY, 1, _ED_GX * _ED_GY % _ED_P)


def _ed_compress(P):
    zi = pow(P[2], _ED_P - 2, _ED_P)
    x, y = P[0] * zi % _ED_P, P[1] * zi % _ED_P
    return int.to_bytes(y | ((x & 1) << 255), 32, 'little')


def _ed_decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _ED_P)


def ed25519_verify(public, msg, sig):
    try:
        if len(public) != 32 or len(sig) != 64:
            return False
        A = _ed_decompress(public)
        R = _ed_decompress(sig[:32])
        if A is None or R is None:
            return False
        s = int.from_bytes(sig[32:], 'little')
        if s >= _ED_Q:
            return False
        h = int.from_bytes(hashlib.sha512(sig[:32] + public + msg).digest(), 'little') % _ED_Q
        return _ed_eq(_ed_mul(s, _ED_G), _ed_add(R, _ed_mul(h, A)))
    except Exception:
        return False



# ----------------------------------------------------------------------------
# Cập nhật qua mạng (OTA): tải bản mới từ GitHub, kiểm tra chữ ký rồi mới cài
# ----------------------------------------------------------------------------
def parse_ver(v):
    return tuple(int(x) for x in re.findall(r'\d+', str(v))[:4]) or (0,)


def normalize_update_url(url):
    """Nhận mọi dạng địa chỉ kho GitHub (trang kho, /tree/main, /blob/main/tệp, raw, 'user/repo'...)
    và trả về địa chỉ gốc kết thúc bằng dấu /."""
    url = (url or '').strip().strip('"\'')
    if not url:
        return ''
    m = re.match(r'^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/(?:tree|blob)/([^/?#]+)(?:/[^?#]*)?)?(?:[/?#].*)?$', url)
    if not m and re.match(r'^[\w.-]+/[\w.-]+$', url):
        m = re.match(r'^([\w.-]+)/([\w.-]+)()$', url)
    if m:
        return 'https://raw.githubusercontent.com/%s/%s/%s/' % (m.group(1), m.group(2), m.group(3) or 'main')
    m = re.match(r'^(?:https?://)?raw\.githubusercontent\.com/([\w.-]+)/([\w.-]+)/([^/?#]+)(?:/.*)?$', url)
    if m:
        return 'https://raw.githubusercontent.com/%s/%s/%s/' % m.groups()
    url = url.split('?')[0].split('#')[0]
    if re.search(r'/[^/]+\.(py|json)$', url):
        url = url.rsplit('/', 1)[0]
    return url if url.endswith('/') else url + '/'


def app_data_dir():
    return os.path.join(os.environ.get('LOCALAPPDATA') or HOME, 'iConnect')


def app_log(msg):
    """Ghi nhật ký ra %LOCALAPPDATA%\\iConnect\\iconnect.log để tìm lỗi khi ứng dụng không tự mở lại."""
    try:
        d = app_data_dir()
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, 'iconnect.log')
        if os.path.exists(p) and os.path.getsize(p) > 200000:
            os.replace(p, p + '.old')
        with open(p, 'a', encoding='utf-8') as f:
            f.write('%s [%s pid=%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), APP_VERSION, os.getpid(), msg))
    except Exception:
        pass


def override_path():
    return os.path.join(app_data_dir(), 'app', 'iconnect.py')


class Updater:
    def __init__(self, url, log, allow_http=False, target=None, data_dir=None):
        self.base = normalize_update_url(url)
        self.log = log
        self.allow_http = allow_http
        self.target = target or os.path.abspath(__file__)
        self.data_dir = data_dir or app_data_dir()
        self.pending = None

    def _get(self, rel, limit):
        url = self.base + rel
        if not (url.startswith('https://') or (self.allow_http and url.startswith('http://'))):
            raise ValueError('địa chỉ cập nhật phải bắt đầu bằng https://')
        req = urllib.request.Request(url, headers={'User-Agent': 'iConnect/' + APP_VERSION,
                                                   'Cache-Control': 'no-cache'})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = r.read(limit + 1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise ValueError('không tìm thấy %s (lỗi 404). Hãy kiểm tra địa chỉ kho GitHub, '
                                 'ví dụ https://github.com/Modaica99/iconnect' % url)
            raise
        if len(data) > limit:
            raise ValueError('tệp tải về quá lớn')
        return data

    def check(self):
        """Trả về (trạng thái, nội dung): none | uptodate | staged | error."""
        if not self.base:
            return 'none', 'Chưa đặt địa chỉ cập nhật'
        try:
            meta = json.loads(self._get('version.json', 100000).decode('utf-8'))
            ver = str(meta['version'])
            if parse_ver(ver) <= parse_ver(APP_VERSION):
                return 'uptodate', 'Đang dùng bản mới nhất (%s)' % APP_VERSION
            if self.pending and self.pending[1] == ver:
                return 'staged', ver
            name = str(meta.get('file', 'iconnect.py'))
            if not re.match(r'^[A-Za-z0-9_.-]+$', name):
                raise ValueError('tên tệp không hợp lệ')
            src = self._get(name, 6 * 1024 * 1024)
            sha = hashlib.sha256(src).hexdigest()
            if sha != str(meta['sha256']).lower():
                raise ValueError('mã băm không khớp')
            msg = ('iconnect|%s|%s' % (ver, sha)).encode('utf-8')
            if not ed25519_verify(UPDATE_PUBKEY, msg, bytes.fromhex(meta['sig'])):
                raise ValueError('chữ ký số không hợp lệ (không phải bản do tác giả phát hành)')
            text = src.decode('utf-8')
            compile(text, 'iconnect_new.py', 'exec')
            if ("APP_VERSION = '%s'" % ver) not in text:
                raise ValueError('số phiên bản trong tệp không khớp')
            d = os.path.join(self.data_dir, 'update')
            os.makedirs(d, exist_ok=True)
            tmp = os.path.join(d, 'iconnect-%s.py' % ver)
            with open(tmp, 'wb') as f:
                f.write(src)
            self.pending = (tmp, ver)
            self.log('Đã tải và xác thực bản mới %s' % ver)
            return 'staged', ver
        except Exception as e:
            return 'error', 'Không cập nhật được: %s' % e

    def apply(self):
        """Ghi bản mới đè lên bản đang dùng. Trả về số phiên bản."""
        tmp, ver = self.pending
        if getattr(sys, 'frozen', False):
            dst = os.path.join(self.data_dir, 'app', 'iconnect.py')
        else:
            dst = self.target
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        part = dst + '.new'
        with open(tmp, 'rb') as a, open(part, 'wb') as b:
            b.write(a.read())
        os.replace(part, dst)
        self.pending = None
        return ver


def relaunch(args):
    """Mở lại iConnect sau khi cập nhật. Dùng 2 cách cùng lúc cho chắc; bản nào mở trước thì bản kia tự thoát
    (cơ chế "chỉ một bản"). Bản mới dùng thư mục tạm _MEI riêng, không dùng chung với bản cũ."""
    env = dict(os.environ)
    for k in list(env):
        if k == '_MEIPASS2' or k.startswith('_PYI_'):
            env.pop(k, None)
    env['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    if getattr(sys, 'frozen', False):
        cmd = [sys.executable] + list(args)
    else:
        exe = sys.executable
        pyw = os.path.join(os.path.dirname(exe), 'pythonw.exe')
        if os.path.exists(pyw):
            exe = pyw
        cmd = [exe, os.path.abspath(__file__)] + list(args)
    app_log('relaunch: %s' % cmd)
    ok = False
    try:   # cách 1: mở thẳng bản mới (bản mới tự chờ bản cũ thoát nhờ single_instance)
        subprocess.Popen(cmd, creationflags=0x00000008 | 0x00000200, close_fds=True, env=env)
        ok = True
    except Exception as e:
        app_log('relaunch cach 1 loi: %s' % e)
    try:   # cách 2 (dự phòng): chờ vài giây rồi mở qua cmd/start
        line = 'ping -n 8 127.0.0.1 >nul & start "" ' + ' '.join('"%s"' % c for c in cmd)
        subprocess.Popen(line, shell=True, creationflags=0x08000000, close_fds=True, env=env)
        ok = True
    except Exception as e:
        app_log('relaunch cach 2 loi: %s' % e)
    if not ok:
        raise RuntimeError('không mở lại được iConnect')


# ----------------------------------------------------------------------------
# Mã QR (tự viết, không cần thư viện). Chế độ byte, mức sửa lỗi M, phiên bản 1-10.
# ----------------------------------------------------------------------------
_QR_ECC_M = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26]
_QR_BLOCKS_M = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5]


def _qr_raw_modules(ver):
    r = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        r -= (25 * n - 10) * n - 55
        if ver >= 7:
            r -= 36
    return r


def _qr_data_cw(ver):
    return _qr_raw_modules(ver) // 8 - _QR_ECC_M[ver] * _QR_BLOCKS_M[ver]


def _gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(deg):
    res = [0] * (deg - 1) + [1]
    root = 1
    for _ in range(deg):
        for j in range(deg):
            res[j] = _gf_mul(res[j], root)
            if j + 1 < deg:
                res[j] ^= res[j + 1]
        root = _gf_mul(root, 2)
    return res


def _rs_remainder(data, div):
    res = [0] * len(div)
    for b in data:
        f = b ^ res.pop(0)
        res.append(0)
        for i, c in enumerate(div):
            res[i] ^= _gf_mul(c, f)
    return res


def qr_encode(text):
    """Trả về ma trận các ô (True = ô đen) của mã QR chứa chuỗi text."""
    data = text.encode('utf-8')
    ver = None
    for v in range(1, 11):
        cc = 8 if v < 10 else 16
        if 4 + cc + 8 * len(data) <= _qr_data_cw(v) * 8:
            ver = v
            break
    if ver is None:
        raise ValueError('chuỗi quá dài cho mã QR')
    bits = []

    def put(val, n):
        for i in range(n - 1, -1, -1):
            bits.append((val >> i) & 1)
    put(4, 4)
    put(len(data), 8 if ver < 10 else 16)
    for b in data:
        put(b, 8)
    cap = _qr_data_cw(ver) * 8
    put(0, min(4, cap - len(bits)))
    put(0, (-len(bits)) % 8)
    cws = [int(''.join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(cws) < cap // 8:
        cws.append(pad)
        pad ^= 0xEC ^ 0x11
    # chia khối + mã sửa lỗi Reed-Solomon
    nb, ecl = _QR_BLOCKS_M[ver], _QR_ECC_M[ver]
    raw = _qr_raw_modules(ver) // 8
    nshort = nb - raw % nb
    shortlen = raw // nb
    div = _rs_divisor(ecl)
    blocks, k = [], 0
    for i in range(nb):
        dl = shortlen - ecl + (0 if i < nshort else 1)
        dat = cws[k:k + dl]
        k += dl
        ecc = _rs_remainder(dat, div)
        if i < nshort:
            dat = dat + [0]
        blocks.append(dat + ecc)
    allcw = []
    for i in range(len(blocks[0])):
        for j, blk in enumerate(blocks):
            if i != shortlen - ecl or j >= nshort:
                allcw.append(blk[i])
    size = ver * 4 + 17
    mod = [[False] * size for _ in range(size)]
    fn = [[False] * size for _ in range(size)]

    def setf(x, y, dark):
        mod[y][x] = bool(dark)
        fn[y][x] = True
    for i in range(size):
        setf(6, i, i % 2 == 0)
        setf(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    if ver > 1:
        n = ver // 7 + 2
        step = (ver * 4 + n * 2 + 1) // (n * 2 - 2) * 2
        pos = list(reversed([size - 7 - i * step for i in range(n - 1)] + [6]))
        for i in range(n):
            for j in range(n):
                if (i == 0 and j == 0) or (i == 0 and j == n - 1) or (i == n - 1 and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        setf(pos[i] + dx, pos[j] + dy, max(abs(dx), abs(dy)) != 1)

    def draw_format(mask):
        d = mask  # mức M = 00
        rem = d
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        fb = ((d << 10) | rem) ^ 0x5412
        g = lambda i: (fb >> i) & 1
        for i in range(0, 6):
            setf(8, i, g(i))
        setf(8, 7, g(6))
        setf(8, 8, g(7))
        setf(7, 8, g(8))
        for i in range(9, 15):
            setf(14 - i, 8, g(i))
        for i in range(0, 8):
            setf(size - 1 - i, 8, g(i))
        for i in range(8, 15):
            setf(8, size - 15 + i, g(i))
        setf(8, size - 8, True)
    draw_format(0)
    if ver >= 7:
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        vb = (ver << 12) | rem
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            setf(a, b, (vb >> i) & 1)
            setf(b, a, (vb >> i) & 1)
    # đặt dữ liệu theo đường zig-zag
    i = 0
    for right in range(size - 1, 0, -2):
        if right <= 6:
            right -= 1
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = (size - 1 - vert) if ((right + 1) & 2) == 0 else vert
                if not fn[y][x] and i < len(allcw) * 8:
                    mod[y][x] = bool((allcw[i >> 3] >> (7 - (i & 7))) & 1)
                    i += 1
    masks = (lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)

    def penalty(m):
        p = 0
        for rows in (m, [list(c) for c in zip(*m)]):
            for row in rows:
                run = 1
                for a in range(1, size):
                    if row[a] == row[a - 1]:
                        run += 1
                        if run == 5:
                            p += 3
                        elif run > 5:
                            p += 1
                    else:
                        run = 1
        for y in range(size - 1):
            for x in range(size - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        dark = sum(sum(r) for r in m)
        p += abs(dark * 20 - size * size * 10) // (size * size) * 10
        return p
    best, bestm = None, 0
    for mk in range(8):
        cand = [row[:] for row in mod]
        f = masks[mk]
        for y in range(size):
            for x in range(size):
                if not fn[y][x] and f(x, y):
                    cand[y][x] = not cand[y][x]
        pn = penalty(cand)
        if best is None or pn < best[0]:
            best, bestm = (pn, cand), mk
    mod = best[1]
    draw_format(bestm)  # ghi lại thông tin mặt nạ (vào mod đã áp mặt nạ)
    return mod


# ----------------------------------------------------------------------------
# Trang web cho điện thoại (iPhone / Android đều dùng được, không cần cài app)
# ----------------------------------------------------------------------------
PHONE_HTML = r'''<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>iConnect - Điện thoại</title>
<style>
:root{--b:#2563eb;--bg:#f1f4f9;--t:#1e293b;--m:#64748b}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--t)}
header{background:#1e3a8a;color:#fff;padding:16px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;font-size:13px;color:#bfdbfe}
main{padding:14px;max-width:640px;margin:auto}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:14px;margin-bottom:12px}
h2{font-size:16px;margin:0 0 10px}
button{background:var(--b);color:#fff;border:0;border-radius:10px;padding:12px 16px;font-size:16px;font-weight:600;width:100%;margin-top:8px}
button.sec{background:#e2e8f0;color:var(--t)}
input[type=password],textarea{width:100%;padding:12px;font-size:16px;border:1px solid #cbd5e1;border-radius:10px}
textarea{min-height:90px}
.file{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 0;border-top:1px solid #e2e8f0}
.file a{color:var(--b);font-weight:600;text-decoration:none;word-break:break-all}
.small{font-size:13px;color:var(--m)}
.bar{height:10px;background:#e2e8f0;border-radius:6px;overflow:hidden;margin-top:6px}.bar i{display:block;height:100%;width:0;background:#16a34a}
.row{display:flex;gap:8px}.row button{flex:1;padding:12px 4px;font-size:15px}
#pad{height:150px;border:2px dashed #94a3b8;border-radius:12px;margin:10px 0 2px;display:flex;align-items:center;justify-content:center;text-align:center;color:#64748b;font-size:13px;touch-action:none;user-select:none}
footer{text-align:center;font-size:12px;color:var(--m);padding:14px}
</style></head><body>
<header><h1>iConnect</h1><p id="who">Kết nối điện thoại với máy tính</p></header>
<main>
<div id="login" class="card" style="display:none"><h2>Nhập mật khẩu</h2><input id="pw" type="password" placeholder="Mật khẩu iConnect" autocomplete="current-password"><button id="go">Đăng nhập</button><p class="small" id="lerr"></p></div>
<div id="app" style="display:none">
 <div class="card"><h2>📤 Gửi file lên máy tính</h2>
  <input id="f" type="file" multiple style="display:none">
  <button id="pick">Chọn ảnh / file từ điện thoại</button>
  <div id="ups"></div></div>
 <div class="card"><h2>📥 File máy tính gửi cho bạn</h2><div id="list" class="small">Chưa có file nào.</div>
  <button class="sec" id="refresh">Làm mới danh sách</button></div>
 <div class="card"><h2>🎛 Điều khiển máy tính</h2>
  <div class="row"><button class="sec" data-k="left">◀ Trước</button><button data-k="right">Sau ▶</button></div>
  <div class="row"><button class="sec" data-k="f5">▶ Chiếu</button><button class="sec" data-k="b">⬛ Đen</button><button class="sec" data-k="esc">✖ Thoát</button></div>
  <div class="row"><button class="sec" data-m="vol_down">🔉</button><button class="sec" data-m="mute">🔇</button><button class="sec" data-m="vol_up">🔊</button><button class="sec" data-m="play">⏯</button></div>
  <div id="pad">Chạm và kéo để di chuyển chuột<br>Chạm nhanh = bấm chuột trái</div>
  <div class="row"><button class="sec" id="rclick">Chuột phải</button><button class="sec" id="sup">▲ Cuộn</button><button class="sec" id="sdn">▼ Cuộn</button></div></div>
 <div class="card"><h2>💬 Chữ giữa điện thoại và máy tính</h2>
  <textarea id="txt" placeholder="Gõ hoặc dán chữ ở đây"></textarea>
  <button id="sendtxt">Gửi chữ lên máy tính (rồi Ctrl+V)</button>
  <button class="sec" id="gettxt">Lấy chữ đang copy trên máy tính</button>
  <p class="small" id="note"></p></div>
</div></main>
<footer>__AUTHOR__</footer>
<script>
const $=id=>document.getElementById(id);
function api(path,opt){return fetch(path,Object.assign({credentials:'same-origin'},opt||{}))}
async function init(){const r=await api('/api/list');if(r.status==401){$('login').style.display='block';$('app').style.display='none';return}
 const j=await r.json();$('login').style.display='none';$('app').style.display='block';$('who').textContent='Đang kết nối với: '+j.pc;
 const L=$('list');if(!j.files.length){L.textContent='Chưa có file nào. Trên máy tính, kéo file vào iConnect và chọn "Điện thoại".'}else{L.innerHTML='';j.files.forEach(f=>{const d=document.createElement('div');d.className='file';const a=document.createElement('a');a.href='/dl/'+f.id;a.textContent=f.name;const s=document.createElement('span');s.className='small';s.textContent=f.size;d.appendChild(a);d.appendChild(s);L.appendChild(d)})}
 if(j.note){$('txt').value=j.note;$('note').textContent='Máy tính vừa gửi một đoạn chữ cho bạn (ở ô trên).'}}
$('go').onclick=async()=>{const r=await api('/api/login',{method:'POST',body:JSON.stringify({pw:$('pw').value})});if(r.ok){init()}else{$('lerr').textContent='Sai mật khẩu'}};
$('pick').onclick=()=>$('f').click();
$('refresh').onclick=init;
$('f').onchange=()=>{const fs=[...$('f').files];fs.forEach(f=>{const row=document.createElement('div');row.innerHTML='<div class="small"></div><div class="bar"><i></i></div>';row.firstChild.textContent=f.name;$('ups').appendChild(row);
 const x=new XMLHttpRequest();x.open('POST','/up?name='+encodeURIComponent(f.name));
 x.upload.onprogress=e=>{if(e.lengthComputable)row.querySelector('i').style.width=(e.loaded*100/e.total)+'%'};
 x.onload=()=>{row.firstChild.textContent=(x.status==200?'✅ ':'❌ ')+f.name};x.onerror=()=>{row.firstChild.textContent='❌ '+f.name};x.send(f)});$('f').value=''};
$('sendtxt').onclick=async()=>{const r=await api('/api/text',{method:'POST',body:JSON.stringify({text:$('txt').value})});$('note').textContent=r.ok?'Đã gửi. Trên máy tính bấm Ctrl+V để dán.':'Gửi thất bại'};
$('gettxt').onclick=async()=>{const r=await api('/api/clip');if(r.ok){const j=await r.json();$('txt').value=j.text;$('note').textContent=j.text?'Đã lấy chữ từ máy tính.':'Máy tính chưa copy chữ nào.'}};
function rc(o){api('/api/rc',{method:'POST',body:JSON.stringify(o)})}
document.querySelectorAll('[data-k]').forEach(b=>b.onclick=()=>rc({a:'key',k:b.dataset.k}));
document.querySelectorAll('[data-m]').forEach(b=>b.onclick=()=>rc({a:'media',k:b.dataset.m}));
$('rclick').onclick=()=>rc({a:'click',b:'r'});
$('sup').onclick=()=>rc({a:'scroll',d:240});$('sdn').onclick=()=>rc({a:'scroll',d:-240});
(function(){const p=$('pad');let lx=0,ly=0,moved=0,t0=0,busy=0,ax=0,ay=0;
 p.addEventListener('touchstart',e=>{const t=e.touches[0];lx=t.clientX;ly=t.clientY;moved=0;t0=Date.now();e.preventDefault()},{passive:false});
 p.addEventListener('touchmove',e=>{const t=e.touches[0];ax+=(t.clientX-lx)*2;ay+=(t.clientY-ly)*2;moved+=Math.abs(t.clientX-lx)+Math.abs(t.clientY-ly);lx=t.clientX;ly=t.clientY;
  if(!busy&&(Math.abs(ax)>=1||Math.abs(ay)>=1)){busy=1;const dx=Math.round(ax),dy=Math.round(ay);ax=ay=0;rc({a:'mv',dx:dx,dy:dy});setTimeout(()=>busy=0,35)}e.preventDefault()},{passive:false});
 p.addEventListener('touchend',e=>{if(moved<8&&Date.now()-t0<350)rc({a:'click',b:'l'});e.preventDefault()},{passive:false})})();
init();
</script></body></html>'''


def human_size(n):
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or u == 'GB':
            return ('%d %s' % (n, u)) if u == 'B' else ('%.1f %s' % (n, u))
        n /= 1024.0


RC_KEYS = {'right': (0x27, 1), 'left': (0x25, 1), 'up': (0x26, 1), 'down': (0x28, 1), 'f5': (0x74, 0),
           'esc': (0x1B, 0), 'b': (0x42, 0), 'space': (0x20, 0), 'enter': (0x0D, 0),
           'pgup': (0x21, 1), 'pgdn': (0x22, 1)}
MEDIA_KEYS = {'vol_up': 0xAF, 'vol_down': 0xAE, 'mute': 0xAD, 'play': 0xB3, 'next': 0xB0, 'prev': 0xB1}


class PhoneWeb:
    """Máy chủ web nhỏ trên máy chính: điện thoại mở trình duyệt để gửi/nhận file và chữ."""

    def __init__(self, pw, log, get_text, set_text, base_dir=None):
        self.pw, self.log = pw, log
        self.get_text, self.set_text = get_text, set_text
        self.dir = os.path.join(base_dir or RECV_DIR, 'DienThoai')
        self.tokens = set()
        self.shared = {}
        self.note = ''
        self.httpd = None
        self.rc = None               # hàm(dict) điều khiển máy chính từ điện thoại
        self.invite = ('', 0.0)

    def new_invite(self):
        tok = secrets.token_urlsafe(9)
        self.invite = (tok, time.time() + 600)
        return tok

    def invite_left(self):
        return self.invite[1] - time.time()

    def invite_ok(self, tok):
        return bool(self.invite[0]) and self.invite_left() > 0 and \
            hmac.compare_digest(tok.encode('utf-8'), self.invite[0].encode('utf-8'))

    def start(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import urllib.parse
        web = self
        page = PHONE_HTML.replace('__AUTHOR__', AUTHOR_HTML).encode('utf-8')

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _authed(self):
                for part in self.headers.get('Cookie', '').split(';'):
                    k, _, v = part.strip().partition('=')
                    if k == 'ic' and v and v in web.tokens:
                        return True
                return False

            def _send(self, code, body, ctype, extra=()):
                self.send_response(code)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _json(self, obj, code=200, extra=()):
                self._send(code, json.dumps(obj).encode('utf-8'), 'application/json; charset=utf-8', extra)

            def _body_json(self):
                n = min(int(self.headers.get('Content-Length', '0') or 0), 2 * 1024 * 1024)
                return json.loads(self.rfile.read(n).decode('utf-8') or '{}')

            def do_GET(self):
                path = self.path.split('?')[0]
                try:
                    if path == '/':
                        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                        t = q.get('t', [''])[0]
                        if t and web.invite_ok(t):
                            tok = secrets.token_urlsafe(24)
                            web.tokens.add(tok)
                            web.log('Một điện thoại vừa đăng nhập bằng mã QR (%s)' % self.client_address[0])
                            self.send_response(302)
                            self.send_header('Location', '/')
                            self.send_header('Set-Cookie', 'ic=%s; Path=/; HttpOnly; SameSite=Strict' % tok)
                            self.send_header('Content-Length', '0')
                            self.send_header('Cache-Control', 'no-store')
                            self.end_headers()
                            return
                        return self._send(200, page, 'text/html; charset=utf-8')
                    if not self._authed():
                        return self._json({'err': 'auth'}, 401)
                    if path == '/api/list':
                        files = []
                        for fid, p in list(web.shared.items()):
                            if os.path.isfile(p):
                                files.append({'id': fid, 'name': os.path.basename(p),
                                              'size': human_size(os.path.getsize(p))})
                        return self._json({'files': files, 'pc': socket.gethostname(), 'note': web.note})
                    if path == '/api/clip':
                        return self._json({'text': web.get_text() or ''})
                    if path.startswith('/dl/'):
                        p = web.shared.get(path[4:])
                        if not p or not os.path.isfile(p):
                            return self._json({'err': 'notfound'}, 404)
                        name = os.path.basename(p)
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/octet-stream')
                        self.send_header('Content-Length', str(os.path.getsize(p)))
                        self.send_header('Content-Disposition',
                                         "attachment; filename*=UTF-8''" + urllib.parse.quote(name))
                        self.end_headers()
                        with open(p, 'rb') as f:
                            while True:
                                b = f.read(CHUNK)
                                if not b:
                                    break
                                self.wfile.write(b)
                        web.log('Điện thoại đã tải: %s' % name)
                        return
                    self._json({'err': 'notfound'}, 404)
                except Exception:
                    pass

            def do_POST(self):
                path = self.path.split('?')[0]
                try:
                    if path == '/api/login':
                        ok = hmac.compare_digest(str(self._body_json().get('pw', '')).encode('utf-8'),
                                                 web.pw.encode('utf-8'))
                        if not ok:
                            time.sleep(1)
                            return self._json({'err': 'pw'}, 403)
                        tok = secrets.token_urlsafe(24)
                        web.tokens.add(tok)
                        web.log('Một điện thoại vừa đăng nhập (%s)' % self.client_address[0])
                        return self._json({'ok': 1}, 200,
                                          [('Set-Cookie', 'ic=%s; Path=/; HttpOnly; SameSite=Strict' % tok)])
                    if not self._authed():
                        return self._json({'err': 'auth'}, 401)
                    if path == '/api/text':
                        txt = str(self._body_json().get('text', ''))[:MAX_CLIP_TEXT]
                        web.set_text(txt)
                        web.log('Đã nhận chữ từ điện thoại (%d ký tự), có thể dán bằng Ctrl+V' % len(txt))
                        return self._json({'ok': 1})
                    if path == '/api/rc':
                        if web.rc:
                            web.rc(self._body_json())
                        return self._json({'ok': 1})
                    if path == '/up':
                        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                        name = safe_name(q.get('name', ['file'])[0])
                        total = int(self.headers.get('Content-Length', '0') or 0)
                        os.makedirs(web.dir, exist_ok=True)
                        dest = unique_path(os.path.join(web.dir, name))
                        left = total
                        with open(dest, 'wb') as f:
                            while left > 0:
                                b = self.rfile.read(min(CHUNK, left))
                                if not b:
                                    break
                                f.write(b)
                                left -= len(b)
                        if left:
                            try:
                                os.remove(dest)
                            except OSError:
                                pass
                            return self._json({'err': 'short'}, 400)
                        web.log('Đã nhận từ điện thoại: %s (%s)' % (os.path.basename(dest), human_size(total)))
                        return self._json({'ok': 1})
                    self._json({'err': 'notfound'}, 404)
                except Exception:
                    pass

        self.httpd = ThreadingHTTPServer(('', WEB_PORT), H)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        try:
            if self.httpd:
                self.httpd.shutdown()
                self.httpd.server_close()
        except Exception:
            pass
        self.tokens.clear()

    def share(self, paths):
        threading.Thread(target=self._share, args=(list(paths),), daemon=True).start()

    def _share(self, paths):
        import zipfile
        import tempfile
        n = 0
        for p in paths:
            try:
                if os.path.isdir(p):
                    base = os.path.dirname(p.rstrip('\\/'))
                    zp = os.path.join(tempfile.gettempdir(), safe_name(os.path.basename(p.rstrip('\\/'))) + '.zip')
                    with zipfile.ZipFile(zp, 'w', zipfile.ZIP_DEFLATED) as z:
                        for root, _, files in os.walk(p):
                            for f in files:
                                full = os.path.join(root, f)
                                z.write(full, os.path.relpath(full, base))
                    p = zp
                if os.path.isfile(p):
                    self.shared[secrets.token_hex(4)] = p
                    n += 1
            except Exception as e:
                self.log('Không chia sẻ được %s: %s' % (os.path.basename(p), e))
        self.log('Đã chia sẻ %d file cho điện thoại. Trên điện thoại bấm "Làm mới danh sách".' % n)


# ----------------------------------------------------------------------------
# MÁY BÀN
# ----------------------------------------------------------------------------
class PeerInfo:
    def __init__(self, peer, ip):
        self.peer = peer
        self.ip = ip
        self.name = ip
        self.cmds = []
        self.apps = []


class Controller:
    CTRL = {0x11, 0xA2, 0xA3}
    ALT = {0x12, 0xA4, 0xA5}

    def __init__(self, pw, side, edge, log, status):
        self.pw, self.side, self.edge = pw, side, edge
        self.log, self.status_cb = log, status
        self.files = FileXfer(log, on_clip_files=lambda p: self.clip.got_files(p),
                              on_clip_img=lambda d: self.clip.got_image(d))
        self.clip = ClipSync(self.files, log)
        self.peers = []
        self.cur = None
        self.last = None
        self.remote = False
        self.running = False
        self.srv = None
        self.held = set()
        self.hook_tid = None
        self.vx, self.vy, self.vw, self.vh = vscreen()
        pw_, ph_ = primary_size()
        self.cx, self.cy = pw_ // 2, ph_ // 2
        self.view_info = None
        self.view_prev = None
        self.view_frame = None
        self.casting = False
        self.cast_targets = []
        self.locked = False          # Ctrl+Alt+L: khóa chuột ở máy này
        self.present = False         # Ctrl+Alt+P: chế độ trình chiếu (tắt tự chuyển mép)
        self.opts = {'corner': 60, 'delay': 0, 'fs': True}
        self._edge = (None, 0.0)
        self._fs = (0.0, False)
        self.notify = None           # hàm(msg, kind) để hiện thông báo trên giao diện
        self.on_note = None          # hàm(tên máy, nội dung) khi nhận tin nhắn
        self.edge_peer = None
        self.pick = None             # máy PC đang chọn ở ô "Gửi tới" (mép nào cũng sang máy này)
        self.one_side = None         # khi chỉ có 1 máy PC: mép vừa dùng để sang máy đó (trái hoặc phải)
        self.rev_info = None         # máy PC đang dùng chuột/phím CỦA NÓ để điều khiển máy chính
        self.rev_t = 0.0
        self.rev_last = 0.0
        self.rev_keys = {}
        self.rev_btn = set()
        self.web = PhoneWeb(pw, log, self._clip_text, lambda t: self.clip.got_text(t))
        self.web.rc = self.phone_rc
        self._mcb = HOOKPROC(self._mouse_cb)
        self._kcb = HOOKPROC(self._kbd_cb)

    # --- trạng thái hiển thị ---
    def status(self, msg, lv='wait'):
        self.status_cb(msg, lv)

    def names(self):
        return ['PC %d: %s' % (i + 1, p.name) for i, p in enumerate(self.peers)]

    def side_of(self, info):
        try:
            i = self.peers.index(info)
        except ValueError:
            return None
        if self.one_side and info is self.edge_peer:
            return self.one_side     # mép vừa chạm: máy đang chọn đi qua mép nào cũng được
        if i == 0:
            return self.side
        if i == 1:
            return 'left' if self.side == 'right' else 'right'
        return None

    def _refresh_status(self):
        if not self.running:
            return
        if not self.peers:
            self.status('Đang chờ các máy PC kết nối...', 'wait')
        elif self.remote and self.cur:
            self.status('Đang điều khiển: %s' % self.cur.name, 'ctl')
        else:
            self.status('Đã kết nối %d máy PC - đang dùng máy chính' % len(self.peers), 'ok')

    def _clip_text(self):
        item = read_clipboard()
        return item[1] if item and item[0] == 'text' else ''

    # --- vòng đời ---
    def start(self):
        self.running = True
        try:
            self.web.start()
        except Exception as e:
            self.log('Không mở được trang web cho điện thoại (cổng %d): %s' % (WEB_PORT, e))
        threading.Thread(target=self._hook_thread, daemon=True).start()
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._disc_loop, daemon=True).start()

    def stop(self):
        self.running = False
        self.casting = False
        self.remote = False
        self.web.stop()
        for info in list(self.peers):
            info.peer.close()
        try:
            if self.srv:
                self.srv.close()
        except Exception:
            pass
        if self.hook_tid:
            user32.PostThreadMessageW(self.hook_tid, 0x12, 0, 0)
        self.files.abort_all()

    def _disc_loop(self):
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u.bind(('', DISC_PORT))
            u.settimeout(1)
        except Exception as e:
            self.log('Không mở được cổng tự tìm: %s' % e)
            return
        name = socket.gethostname().encode('utf-8', 'ignore')[:60]
        while self.running:
            try:
                data, addr = u.recvfrom(256)
                if data == b'NKVM?':
                    u.sendto(b'NKVM!' + name, addr)
            except socket.timeout:
                continue
            except Exception:
                break
        u.close()

    def _accept_loop(self):
        try:
            self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.srv.bind(('', PORT))
            self.srv.listen(8)
            self.srv.settimeout(1)
        except Exception as e:
            self.log('Không mở được cổng %d (có thể iConnect đang chạy ở nơi khác): %s' % (PORT, e))
            self.status('Lỗi: không mở được cổng kết nối', 'err')
            return
        self._refresh_status()
        while self.running:
            try:
                s, addr = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                keys = server_handshake(s, self.pw)
                if keys is None:
                    self.log('Máy %s nhập sai mật khẩu' % addr[0])
                    s.close()
                    time.sleep(1)
                    continue
            except Exception:
                s.close()
                continue
            info = PeerInfo(None, addr[0])
            info.peer = Peer(s, lambda h, p, i=info: self.on_msg(i, h, p), self._on_close, keys)
            self.peers.append(info)
            info.peer.start()
            self.log('Máy PC %s đã kết nối' % addr[0])
            self._refresh_status()

    def pick_target(self):
        for c in (self.pick, self.last):
            if c in self.peers and c.peer and not c.peer.closed:
                return c
        return self.peers[0] if self.peers else None

    def _send_edges(self):
        """Cho mỗi máy PC biết mép nào của nó quay về máy chính ('any' nếu chỉ có 1 máy: mép nào cũng được)."""
        for i in self.peers:
            e = 'any'
            if i.peer and not i.peer.closed:
                i.peer.post({'t': 'edge', 'e': e})

    # --- máy PC dùng chuột/phím cắm trực tiếp vào nó để điều khiển máy chính ---
    def _rev_begin(self, info, yratio, edge=None):
        if self.remote or self.locked or self.present or self.rev_info:
            info.peer.post({'t': 'rdeny'})
            return
        if edge in ('left', 'right'):
            self.one_side = 'right' if edge == 'left' else 'left'
            self.edge_peer = info
        if not self.side_of(info):
            info.peer.post({'t': 'rdeny'})
            return
        self.vx, self.vy, self.vw, self.vh = vscreen()
        sd = self.side_of(info) or 'right'
        x = self.vx + self.vw - EDGE_INSET if sd == 'right' else self.vx + EDGE_INSET
        set_cursor(x, self.vy + int(max(0.0, min(1.0, float(yratio))) * (self.vh - 1)))
        self.rev_info = info
        self.rev_t = self.rev_last = time.time()
        self.rev_keys = {}
        self.rev_btn = set()
        self.status('%s đang điều khiển máy chính' % info.name, 'ctl')
        if self.notify:
            try:
                self.notify('%s đang dùng chuột/bàn phím của nó để điều khiển máy chính' % info.name, 'info')
            except Exception:
                pass

    def _rev_release(self):
        for vk, (sc, ex) in list(self.rev_keys.items()):
            try:
                inject_key(vk, sc, ex, False)
            except Exception:
                pass
        for b in list(self.rev_btn):
            try:
                inject_mouse(BTN_FLAGS[b][1], BTN_FLAGS[b][2])
            except Exception:
                pass
        self.rev_keys = {}
        self.rev_btn = set()

    def _rev_stop(self, info, notify=True, yratio=None):
        self._rev_release()
        self.rev_info = None
        if notify and info and not info.peer.closed:
            info.peer.post({'t': 'rback', 'y': 0.5 if yratio is None else yratio})
        self._refresh_status()

    def _rev_input(self, info, hdr):
        t = hdr.get('t')
        self.rev_last = time.time()
        if t == 'rm':
            vx, vy, vw, vh = vscreen()
            x, y = cursor_pos()
            nx, ny = x + int(hdr['dx']), y + int(hdr['dy'])
            sd = self.side_of(info) or 'right'
            if time.time() - self.rev_t > 0.4 and \
               ((sd == 'right' and nx > vx + vw - 1 and hdr['dx'] > 0) or (sd == 'left' and nx < vx and hdr['dx'] < 0)):
                self._rev_stop(info, True, (y - vy) / float(max(1, vh)))
                return
            set_cursor(min(max(nx, vx), vx + vw - 1), min(max(ny, vy), vy + vh - 1))
        elif t == 'rb':
            b = hdr['b']
            if b in BTN_FLAGS:
                dn, up, data = BTN_FLAGS[b]
                if hdr['d']:
                    inject_mouse(dn, data)
                    self.rev_btn.add(b)
                else:
                    inject_mouse(up, data)
                    self.rev_btn.discard(b)
        elif t == 'rw':
            if 'v' in hdr:
                inject_mouse(0x0800, hdr['v'])
            if 'h' in hdr:
                inject_mouse(0x1000, hdr['h'])
        elif t == 'rk':
            vk, sc, ex = hdr['vk'], hdr['sc'], hdr['ex']
            if hdr['d']:
                self.rev_keys[vk] = (sc, ex)
            else:
                self.rev_keys.pop(vk, None)
            inject_key(vk, sc, ex, bool(hdr['d']))

    def _on_close(self, peer):
        info = next((i for i in self.peers if i.peer is peer), None)
        if not info:
            return
        if info is self.rev_info:
            self._rev_stop(info, notify=False)
        was_cur = (self.cur is info)
        self.peers.remove(info)
        self.files.abort_peer(peer)
        if info is self.view_info:
            self.view_info = None
        if was_cur:
            self.cur = None
            self.remote = False
            set_cursor(self.cx, self.cy)
        self.log('Mất kết nối với %s' % info.name)
        self._refresh_status()
        self._send_edges()

    def on_msg(self, info, hdr, payload):
        t = hdr.get('t')
        if t == 'hello':
            info.name = str(hdr.get('name', info.ip))[:40]
            info.cmds = [str(c)[:40] for c in (hdr.get('cmds') or [])][:20]
            info.apps = [str(c)[:40] for c in (hdr.get('apps') or [])][:20]
            self.log('Máy PC "%s" (%s) sẵn sàng' % (info.name, info.ip))
            self._refresh_status()
            self._send_edges()
        elif t == 'rbeg':
            self._rev_begin(info, hdr.get('y', 0.5), hdr.get('e'))
        elif t in ('rm', 'rb', 'rw', 'rk') and self.rev_info is info:
            self._rev_input(info, hdr)
        elif t == 'rend':
            if self.rev_info is info:
                self._rev_stop(info, notify=False)
        elif t == 'back':
            if self.cur is info:
                self.leave_remote(hdr.get('y', 0.5), notify=False)
        elif t == 'clip':
            self.clip.got_text(hdr.get('text'))
        elif t == 'note':
            if self.on_note:
                self.on_note(info.name, str(hdr.get('text', ''))[:500])
        elif t == 'sc':
            if info is self.view_info:
                w, h = int(hdr['w']), int(hdr['h'])
                if 0 < w * h <= 8000 * 4500:
                    cur = frame_decode(payload, hdr['k'], self.view_prev, w * h * 3)
                    self.view_prev = cur
                    self.view_frame = (w, h, bgr_to_ppm(cur, w, h))
        else:
            self.files.handle(hdr, payload, info.peer)

    # --- tin nhắn, âm lượng, lệnh có sẵn ---
    def send_note(self, text, info=None):
        targets = [info] if info else list(self.peers)
        for i in targets:
            if i and i.peer and not i.peer.closed:
                i.peer.post({'t': 'note', 'text': text[:500], 'from': socket.gethostname()})
        return len(targets)

    def send_media(self, info, action):
        if info and info.peer and not info.peer.closed:
            info.peer.post({'t': 'media', 'a': action})

    def run_cmd(self, info, idx):
        if info and info.peer and not info.peer.closed:
            info.peer.post({'t': 'run', 'i': int(idx)})

    # --- chiếu màn hình máy chính lên các máy PC ---
    def cast_start(self, infos):
        self.cast_targets = [i for i in infos if i and i.peer and not i.peer.closed]
        if not self.cast_targets:
            return 0
        for i in self.cast_targets:
            i.peer.post({'t': 'cast', 'on': 1})
        if not self.casting:
            self.casting = True
            threading.Thread(target=self._cast_loop, daemon=True).start()
        return len(self.cast_targets)

    def cast_stop(self):
        self.casting = False
        for i in list(self.peers):
            try:
                if i.peer and not i.peer.closed:
                    i.peer.post({'t': 'cast', 'on': 0})
            except Exception:
                pass
        self.cast_targets = []

    def _cast_loop(self):
        prev, n, seen = None, 0, set()
        try:
            while self.casting and self.running:
                t0 = time.time()
                targets = [i for i in self.cast_targets if i.peer and not i.peer.closed]
                if not targets:
                    break
                w, h, cur = grab_screen(CAST_WIDTH)
                kf = None
                df = frame_encode(cur, prev) if prev is not None and n % 30 else None
                for i in targets:
                    if df is not None and id(i) in seen:
                        key, data = df
                    else:
                        if kf is None:
                            kf = frame_encode(cur, None)
                        key, data = kf
                        seen.add(id(i))
                    i.peer.send({'t': 'cs', 'w': w, 'h': h, 'k': key}, data)
                prev = cur
                n += 1
                time.sleep(max(0.05, 0.25 - (time.time() - t0)))
        except Exception as e:
            self.log('Dừng chiếu màn hình: %s' % e)
        finally:
            self.casting = False

    # --- mở / đóng chương trình hàng loạt ---
    def broadcast(self, msg):
        n = 0
        for i in list(self.peers):
            if i.peer and not i.peer.closed:
                i.peer.post(msg)
                n += 1
        return n

    def open_url_all(self, url):
        if not re.match(r'^https?://[^\s]+$', url or ''):
            return 0
        return self.broadcast({'t': 'url', 'u': url[:500]})

    def run_label_all(self, label):
        return self.broadcast({'t': 'runl', 'l': label[:40]})

    def close_app_all(self, label, force=False):
        return self.broadcast({'t': 'close', 'l': label[:40], 'f': 1 if force else 0})

    def phone_rc(self, o):
        """Điện thoại điều khiển máy chính: phím trình chiếu, chuột cảm ứng, âm lượng."""
        if self.remote:
            return
        a = o.get('a')
        if a == 'key':
            k = RC_KEYS.get(str(o.get('k')))
            if k:
                inject_key(k[0], 0, k[1], True)
                inject_key(k[0], 0, k[1], False)
        elif a == 'media':
            k = MEDIA_KEYS.get(str(o.get('k')))
            if k:
                inject_key(k, 0, 1, True)
                inject_key(k, 0, 1, False)
        elif a == 'mv':
            dx = max(-300, min(300, int(o.get('dx', 0))))
            dy = max(-300, min(300, int(o.get('dy', 0))))
            x, y = cursor_pos()
            set_cursor(x + dx, y + dy)
        elif a == 'click':
            b = o.get('b') if o.get('b') in ('l', 'r') else 'l'
            dn, up, data = BTN_FLAGS[b]
            inject_mouse(dn, data)
            inject_mouse(up, data)
        elif a == 'scroll':
            inject_mouse(0x0800, max(-1200, min(1200, int(o.get('d', 0)))))

    def _edge_ok(self, hit, y):
        o = self.opts
        c = int(o.get('corner', 0))
        if c and (y < self.vy + c or y > self.vy + self.vh - c):
            return False
        now = time.time()
        if o.get('fs', True):
            if now - self._fs[0] > 1.0:
                self._fs = (now, foreground_fullscreen())
            if self._fs[1]:
                return False
        d = int(o.get('delay', 0)) / 1000.0
        if d > 0:
            if self._edge[0] != hit:
                self._edge = (hit, now)
                return False
            if now - self._edge[1] < d:
                return False
        self._edge = (None, 0.0)
        return True

    def _toast(self, msg, kind='info'):
        self.log(msg)
        if self.notify:
            self.notify(msg, kind)

    # --- xem màn hình ---
    def request_view(self, info, on, width=None):
        if self.view_info and self.view_info is not info and self.view_info.peer and not self.view_info.peer.closed:
            self.view_info.peer.post({'t': 'vs', 'on': 0})
        self.view_prev = None
        self.view_frame = None
        self.view_info = info if on else None
        if info and info.peer and not info.peer.closed:
            info.peer.post({'t': 'vs', 'on': 1 if on else 0, 'w': int(width or VIEW_WIDTH)})

    def view_input(self, t, **kw):
        """Gửi chuột/bàn phím từ cửa sổ xem màn hình tới máy PC đang được xem."""
        info = self.view_info
        if info and info.peer and not info.peer.closed:
            kw['t'] = t
            info.peer.post(kw)

    def take_frame(self):
        f, self.view_frame = self.view_frame, None
        return f

    # --- chuyển qua / về ---
    def enter_remote(self, info, yratio):
        if not info or info.peer.closed:
            return
        if self.remote and self.cur is info:
            return
        if self.remote and self.cur:
            self.cur.peer.post({'t': 'leave'})
        self.vx, self.vy, self.vw, self.vh = vscreen()
        pw_, ph_ = primary_size()
        self.cx, self.cy = pw_ // 2, ph_ // 2
        self.held.clear()
        self.clip.push_async(info.peer)
        side = self.side_of(info) or 'right'
        info.peer.post({'t': 'enter', 'y': max(0.0, min(1.0, yratio)), 'side': side})
        self.cur = self.last = info
        self.remote = True
        set_cursor(self.cx, self.cy)
        self._refresh_status()

    def leave_remote(self, yratio=None, notify=True):
        if not self.remote:
            return
        info = self.cur
        self.remote = False
        self.cur = None
        if notify and info and not info.peer.closed:
            info.peer.post({'t': 'leave'})
        self.vx, self.vy, self.vw, self.vh = vscreen()
        side = self.side_of(info) if info else None
        if yratio is None or side is None:
            set_cursor(self.cx, self.cy)
        else:
            x = self.vx + self.vw - EDGE_INSET if side == 'right' else self.vx + EDGE_INSET
            set_cursor(x, self.vy + int(max(0.0, min(1.0, yratio)) * (self.vh - 1)))
        self._refresh_status()

    def toggle(self):
        if self.remote:
            self.leave_remote(None, notify=True)
        else:
            target = self.last if self.last in self.peers else (self.peers[0] if self.peers else None)
            if target:
                _, y = cursor_pos()
                self.enter_remote(target, (y - self.vy) / float(max(1, self.vh)))
            else:
                self.log('Chưa có máy PC nào kết nối')

    def goto(self, n):
        if n == 0:
            self.leave_remote(None, notify=True)
        elif 1 <= n <= len(self.peers):
            self.enter_remote(self.peers[n - 1], 0.5)

    # --- hook ---
    def _hook_thread(self):
        self.hook_tid = kernel32.GetCurrentThreadId()
        hmod = kernel32.GetModuleHandleW(None)
        mh = user32.SetWindowsHookExW(WH_MOUSE_LL, self._mcb, hmod, 0)
        kh = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._kcb, hmod, 0)
        if not mh or not kh:
            self.log('Không cài được hook chuột/bàn phím')
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        if mh:
            user32.UnhookWindowsHookEx(mh)
        if kh:
            user32.UnhookWindowsHookEx(kh)

    def _mouse_cb(self, nCode, wParam, lParam):
        try:
            if nCode == 0:
                ms = ctypes.cast(lParam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                if self.rev_info and time.time() - self.rev_last > 3.0:
                    self._rev_stop(self.rev_info, notify=True)
                if not (ms.flags & 1):
                    if self.remote:
                        info = self.cur
                        if not info or info.peer.closed:
                            self.remote = False
                            self.cur = None
                        else:
                            self._remote_mouse(info.peer, wParam, ms)
                            return 1
                    elif wParam == WM_MOUSEMOVE and self.edge and self.peers and not self.locked and not self.present \
                            and not self.rev_info:
                        x, y = ms.pt.x, ms.pt.y
                        hit = None
                        if x >= self.vx + self.vw - 1:
                            hit = 'right'
                        elif x <= self.vx:
                            hit = 'left'
                        if not hit:
                            self._edge = (None, 0.0)
                        elif self._edge_ok(hit, y):
                            info = self.pick_target()
                            if info:
                                self.one_side = hit
                                self.edge_peer = info
                                self.enter_remote(info, (y - self.vy) / float(max(1, self.vh)))
                                return 1
        except Exception:
            pass
        return user32.CallNextHookEx(None, nCode, wParam, lParam)

    def _remote_mouse(self, peer, w, ms):
        if w == WM_MOUSEMOVE:
            dx, dy = ms.pt.x - self.cx, ms.pt.y - self.cy
            if dx or dy:
                peer.post({'t': 'm', 'dx': dx, 'dy': dy})
                set_cursor(self.cx, self.cy)
        elif w in BTN_MSG:
            b, d = BTN_MSG[w]
            peer.post({'t': 'b', 'b': b, 'd': d})
        elif w in (WM_XBUTTONDOWN, WM_XBUTTONUP):
            which = (ms.mouseData >> 16) & 0xFFFF
            peer.post({'t': 'b', 'b': 'x1' if which == 1 else 'x2', 'd': 1 if w == WM_XBUTTONDOWN else 0})
        elif w in (WM_MOUSEWHEEL, WM_MOUSEHWHEEL):
            delta = ctypes.c_short((ms.mouseData >> 16) & 0xFFFF).value
            peer.post({'t': 'w', 'h' if w == WM_MOUSEHWHEEL else 'v': delta})

    def _kbd_cb(self, nCode, wParam, lParam):
        try:
            if nCode == 0:
                kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if not (kb.flags & 0x10):
                    down = wParam in (WM_KEYDOWN, WM_SYSKEYDOWN)
                    vk = kb.vkCode
                    if down:
                        self.held.add(vk)
                    else:
                        self.held.discard(vk)
                    if (self.held & self.CTRL) and (self.held & self.ALT):
                        if vk == 0x7B:  # F12
                            if down:
                                self.toggle()
                            return 1
                        if 0x30 <= vk <= 0x39:  # 0..9
                            if down:
                                self.goto(vk - 0x30)
                            return 1
                        if vk == 0x4C:  # L: khóa chuột ở máy chính
                            if down:
                                self.locked = not self.locked
                                self._toast('Đã KHÓA chuột ở máy chính (không tự sang máy khác)' if self.locked
                                            else 'Đã mở khóa: chuột tự chuyển sang máy khác ở mép màn hình',
                                            'warn' if self.locked else 'ok')
                            return 1
                        if vk == 0x50:  # P: chế độ trình chiếu
                            if down:
                                self.present = not self.present
                                self._toast('Chế độ TRÌNH CHIẾU bật: tắt tự chuyển chuột' if self.present
                                            else 'Chế độ trình chiếu tắt', 'warn' if self.present else 'info')
                            return 1
                    if self.remote and self.cur and not self.cur.peer.closed:
                        self.cur.peer.post({'t': 'k', 'vk': vk, 'sc': kb.scanCode,
                                            'ex': 1 if kb.flags & 1 else 0, 'd': 1 if down else 0})
                        return 1
        except Exception:
            pass
        return user32.CallNextHookEx(None, nCode, wParam, lParam)


# ----------------------------------------------------------------------------
# LAPTOP
# ----------------------------------------------------------------------------
class Agent:
    def __init__(self, host, pw, log, status, last_host=''):
        self.host, self.pw = host, pw
        self.last_host = last_host
        self.on_connected = None
        self.misses = 0
        self.log, self.status_cb = log, status
        self.files = FileXfer(log, on_clip_files=lambda p: self.clip.got_files(p),
                              on_clip_img=lambda d: self.clip.got_image(d))
        self.clip = ClipSync(self.files, log)
        self.peer = None
        self.running = False
        self.active = False
        self.side = 'right'
        self.enter_t = 0.0
        self.pressed = {}
        self.btn_down = set()
        self.share_gen = 0
        self._closed_evt = threading.Event()
        self.on_note = None          # hàm(tên máy, nội dung)
        self.keep_awake = True       # giữ máy không tắt màn hình khi đang kết nối
        self.cmds = []               # [(nhãn, đường dẫn/URL)] danh sách lệnh được phép mở từ máy chính
        self.apps = []               # [(nhãn, [tên tiến trình.exe])] chương trình cho phép máy chính đóng
        self.cast_on = False
        self.cast_gen = 0
        self.cast_prev = None
        self.cast_frame = None
        self.share_on = False        # máy chính đang xem màn hình máy này (và có thể điều khiển)
        # chuột/phím cắm trực tiếp vào máy này điều khiển được máy chính (đưa chuột chạm mép về phía máy chính)
        self.rev_enabled = True
        self.main_edge = None        # 'left' / 'right' / 'any': mép màn hình máy này quay về máy chính
        self.rev_edge = 'left'
        self.rev = False
        self.rev_since = 0.0
        self.rev_wait = 0.0
        self._redge = (False, 0.0)
        self.rheld = set()
        self.hook_tid = None
        self.cx = self.cy = 0
        if IS_WIN:
            self._mcb = HOOKPROC(self._mouse_cb)
            self._kcb = HOOKPROC(self._kbd_cb)

    def status(self, msg, lv='wait'):
        self.status_cb(msg, lv)

    def names(self):
        return []

    def hello(self):
        return {'t': 'hello', 'name': socket.gethostname(), 'cmds': [c[0] for c in self.cmds],
                'apps': [a[0] for a in self.apps]}

    def take_cast(self):
        f, self.cast_frame = self.cast_frame, None
        return f

    def send_note(self, text):
        if self.peer and not self.peer.closed:
            self.peer.post({'t': 'note', 'text': text[:500], 'from': socket.gethostname()})
            return True
        return False

    def start(self):
        self.running = True
        threading.Thread(target=self._run, daemon=True).start()
        if IS_WIN:
            threading.Thread(target=self._hook_thread, daemon=True).start()

    def stop(self):
        self.running = False
        self.share_gen += 1
        self.rev = False
        if self.peer:
            self.peer.close()
        if self.hook_tid:
            user32.PostThreadMessageW(self.hook_tid, 0x12, 0, 0)

    # --- chuột/phím của máy này điều khiển máy chính ---
    def _hook_thread(self):
        self.hook_tid = kernel32.GetCurrentThreadId()
        hmod = kernel32.GetModuleHandleW(None)
        mh = user32.SetWindowsHookExW(WH_MOUSE_LL, self._mcb, hmod, 0)
        kh = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._kcb, hmod, 0)
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        if mh:
            user32.UnhookWindowsHookEx(mh)
        if kh:
            user32.UnhookWindowsHookEx(kh)

    def _rev_begin(self, yratio, edge='left'):
        peer = self.peer
        if not peer or peer.closed:
            return
        self.rev_edge = edge
        pw_, ph_ = primary_size()
        self.cx, self.cy = pw_ // 2, ph_ // 2
        self.rheld.clear()
        self.rev = True
        self.rev_since = time.time()
        peer.post({'t': 'rbeg', 'y': max(0.0, min(1.0, yratio)), 'e': edge})
        set_cursor(self.cx, self.cy)
        self.status('Đang điều khiển MÁY CHÍNH bằng chuột/bàn phím của máy này', 'ctl')

    def _rev_end(self, yratio=None, notify=False):
        if not self.rev:
            return
        self.rev = False
        peer = self.peer
        if notify and peer and not peer.closed:
            peer.post({'t': 'rend'})
        vx, vy, vw, vh = vscreen()
        if yratio is None:
            set_cursor(vx + vw // 2, vy + vh // 2)
        else:
            x = vx + EDGE_INSET if self.rev_edge == 'left' else vx + vw - EDGE_INSET
            set_cursor(x, vy + int(max(0.0, min(1.0, yratio)) * (vh - 1)))
        if self.peer:
            self.status('Đã kết nối máy chính (%s)' % self.host, 'ok')

    def _mouse_cb(self, nCode, wParam, lParam):
        try:
            if nCode == 0:
                ms = ctypes.cast(lParam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                if not (ms.flags & 1):
                    peer = self.peer
                    if self.rev:
                        if not peer or peer.closed:
                            self.rev = False
                        else:
                            w = wParam
                            if w == WM_MOUSEMOVE:
                                dx, dy = ms.pt.x - self.cx, ms.pt.y - self.cy
                                if dx or dy:
                                    peer.post({'t': 'rm', 'dx': dx, 'dy': dy})
                                    set_cursor(self.cx, self.cy)
                            elif w in BTN_MSG:
                                b, d = BTN_MSG[w]
                                peer.post({'t': 'rb', 'b': b, 'd': d})
                            elif w in (WM_XBUTTONDOWN, WM_XBUTTONUP):
                                which = (ms.mouseData >> 16) & 0xFFFF
                                peer.post({'t': 'rb', 'b': 'x1' if which == 1 else 'x2',
                                           'd': 1 if w == WM_XBUTTONDOWN else 0})
                            elif w in (WM_MOUSEWHEEL, WM_MOUSEHWHEEL):
                                delta = ctypes.c_short((ms.mouseData >> 16) & 0xFFFF).value
                                peer.post({'t': 'rw', 'h' if w == WM_MOUSEHWHEEL else 'v': delta})
                            return 1
                    elif (wParam == WM_MOUSEMOVE and self.rev_enabled and self.main_edge and peer
                          and not peer.closed and not self.active and time.time() > self.rev_wait):
                        vx, vy, vw, vh = vscreen()
                        x, y = ms.pt.x, ms.pt.y
                        hit = None
                        if self.main_edge in ('left', 'any') and x <= vx:
                            hit = 'left'
                        elif self.main_edge in ('right', 'any') and x >= vx + vw - 1:
                            hit = 'right'
                        if not hit:
                            self._redge = (None, 0.0)
                        else:
                            if self._redge[0] != hit:
                                self._redge = (hit, time.time())
                            elif time.time() - self._redge[1] >= 0.25:
                                self._redge = (None, 0.0)
                                self._rev_begin((y - vy) / float(max(1, vh)), hit)
                                return 1
        except Exception:
            pass
        return user32.CallNextHookEx(None, nCode, wParam, lParam)

    def _kbd_cb(self, nCode, wParam, lParam):
        try:
            if nCode == 0 and self.rev:
                kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if not (kb.flags & 0x10):
                    down = wParam in (WM_KEYDOWN, WM_SYSKEYDOWN)
                    vk = kb.vkCode
                    if down:
                        self.rheld.add(vk)
                    else:
                        self.rheld.discard(vk)
                    peer = self.peer
                    if vk == 0x7B and down and {0xA2, 0xA3, 0x11} & self.rheld and {0xA4, 0xA5, 0x12} & self.rheld:
                        self._rev_end(None, notify=True)    # Ctrl+Alt+F12: về máy này
                        return 1
                    if peer and not peer.closed:
                        peer.post({'t': 'rk', 'vk': vk, 'sc': kb.scanCode,
                                   'ex': 1 if kb.flags & 1 else 0, 'd': 1 if down else 0})
                        return 1
        except Exception:
            pass
        return user32.CallNextHookEx(None, nCode, wParam, lParam)

    def _run(self):
        last_err = None
        while self.running:
            self.status('Đang tìm máy chính trong mạng...', 'wait')
            cands = discover()
            if not cands and self.misses >= 1:
                self.status('Đang quét mạng để tìm máy chính...', 'wait')
                cands = scan_subnet()
            for extra in (self.host, self.last_host):
                if extra and extra not in cands:
                    cands.append(extra)
            if self.last_host in cands:
                cands.remove(self.last_host)
                cands.insert(0, self.last_host)
            if not cands:
                self.misses += 1
                if last_err != 'none':
                    self.log('Chưa thấy máy chính nào. Hãy mở iConnect (chế độ Máy chính) trên máy chính. Đang tìm lại...')
                    last_err = 'none'
                self.status('Chưa thấy máy chính, đang tìm lại...', 'wait')
                self._sleep(2)
                continue
            connected = False
            for ip in cands:
                if not self.running:
                    return
                try:
                    s = socket.create_connection((ip, PORT), timeout=5)
                    keys = client_handshake(s, self.pw)
                    if keys is None:
                        s.close()
                        if last_err != 'pw':
                            self.log('Máy chính %s: sai mật khẩu - hãy kiểm tra lại' % ip)
                            last_err = 'pw'
                        self.status('Sai mật khẩu', 'err')
                        continue
                except Exception as e:
                    if last_err != 'conn':
                        self.log('Chưa kết nối được %s (%s)' % (ip, e))
                        last_err = 'conn'
                    continue
                last_err = None
                connected = True
                self.misses = 0
                self.host = self.last_host = ip
                if self.on_connected:
                    try:
                        self.on_connected(ip)
                    except Exception:
                        pass
                self._closed_evt.clear()
                self.peer = Peer(s, self.on_msg, self.on_close, keys)
                self.peer.start()
                self.peer.post(self.hello())
                self.log('Đã kết nối máy chính %s (đã mã hóa)' % ip)
                self.status('Đã kết nối máy chính (%s)' % ip, 'ok')
                if self.keep_awake and IS_WIN:
                    kernel32.SetThreadExecutionState(0x80000003)  # không tắt màn hình/ngủ khi đang nối
                while self.running and not self._closed_evt.wait(0.5):
                    pass
                if IS_WIN:
                    kernel32.SetThreadExecutionState(0x80000000)
                break
            self._sleep(3 if connected else 4)

    def _sleep(self, sec):
        end = time.time() + sec
        while self.running and time.time() < end:
            time.sleep(0.2)

    def on_close(self, peer):
        if peer is self.peer:
            self.peer = None
            self.share_gen += 1
            self.cast_on = False
            self.rev = False
            self.main_edge = None
            self.share_on = False
            self._deactivate()
            self.files.abort_peer(peer)
            if self.running:
                self.log('Mất kết nối với máy chính, đang tự nối lại...')
            self._closed_evt.set()

    def _deactivate(self):
        self.active = False
        for vk, (sc, ex) in list(self.pressed.items()):
            try:
                inject_key(vk, sc, ex, False)
            except Exception:
                pass
        self.pressed.clear()
        for b in list(self.btn_down):
            try:
                inject_mouse(BTN_FLAGS[b][1], BTN_FLAGS[b][2])
            except Exception:
                pass
        self.btn_down.clear()

    def on_msg(self, hdr, payload):
        t = hdr.get('t')
        if t == 'enter':
            if self.rev:
                self._rev_end(None)
            self.side = hdr.get('side') or 'right'
            vx, vy, vw, vh = vscreen()
            y = vy + int(max(0.0, min(1.0, hdr.get('y', 0.5))) * (vh - 1))
            set_cursor(vx if self.side == 'right' else vx + vw - 1, y)
            self.enter_t = time.time()
            self.active = True
            self.status('Máy chính đang điều khiển máy này', 'ctl')
        elif t == 'leave':
            self._deactivate()
            self.status('Đã kết nối máy chính (%s)' % self.host, 'ok')
        elif t == 'edge':
            self.main_edge = hdr.get('e') if hdr.get('e') in ('left', 'right', 'any') else None
        elif t == 'rback':
            self._rev_end(hdr.get('y', 0.5))
        elif t == 'rdeny':
            if self.rev:
                self._rev_end(None)
                self.rev_wait = time.time() + 2.0
        elif t == 'clip':
            self.clip.got_text(hdr.get('text'))
        elif t == 'vs':
            self.share_gen += 1
            self.share_on = bool(hdr.get('on'))
            if not self.share_on:
                self._release_view_input()
            if hdr.get('on'):
                gen = self.share_gen
                outw = max(160, min(1920, int(hdr.get('w', VIEW_WIDTH)))) // 4 * 4
                threading.Thread(target=self._share_loop, args=(outw, gen), daemon=True).start()
        elif t == 'pwr':
            self._power(hdr.get('a'))
        elif t == 'note':
            if self.on_note:
                self.on_note('Máy chính', str(hdr.get('text', ''))[:500])
        elif t == 'media':
            k = MEDIA_KEYS.get(str(hdr.get('a')))
            if k:
                inject_key(k, 0, 1, True)
                inject_key(k, 0, 1, False)
        elif t == 'run':
            self._run_cmd(hdr.get('i'))
        elif t == 'cast':
            self.cast_on = bool(hdr.get('on'))
            self.cast_prev = self.cast_frame = None
            if self.cast_on:
                self.cast_gen += 1
                self.log('Máy chính bắt đầu chiếu màn hình')
        elif t == 'cs':
            if self.cast_on:
                try:
                    w, h = int(hdr['w']), int(hdr['h'])
                    if 0 < w * h <= 4000 * 2500:
                        cur = frame_decode(payload, hdr['k'], self.cast_prev, w * h * 3)
                        self.cast_prev = cur
                        self.cast_frame = (w, h, bgr_to_ppm(cur, w, h))
                except Exception:
                    self.cast_prev = None
        elif t == 'url':
            u = str(hdr.get('u', ''))
            if re.match(r'^https?://[^\s]+$', u):
                try:
                    os.startfile(u)
                    self.log('Máy chính yêu cầu mở trang web: %s' % u[:80])
                except Exception as e:
                    self.log('Không mở được trang web: %s' % e)
        elif t == 'runl':
            lb = str(hdr.get('l', ''))
            for i, (label, _) in enumerate(self.cmds):
                if label == lb:
                    self._run_cmd(i)
                    break
        elif t == 'close':
            self._close_app(str(hdr.get('l', '')), bool(hdr.get('f')))
        elif t in ('am', 'ab', 'aw', 'ak'):
            if self.share_on:
                self._view_input(t, hdr)
        elif t == 'm' and self.active:
            self._move(hdr['dx'], hdr['dy'])
        elif t == 'b' and self.active:
            b = hdr['b']
            if b in BTN_FLAGS:
                dn, up, data = BTN_FLAGS[b]
                if hdr['d']:
                    inject_mouse(dn, data)
                    self.btn_down.add(b)
                else:
                    inject_mouse(up, data)
                    self.btn_down.discard(b)
        elif t == 'w' and self.active:
            if 'v' in hdr:
                inject_mouse(0x0800, hdr['v'])
            if 'h' in hdr:
                inject_mouse(0x1000, hdr['h'])
        elif t == 'k' and self.active:
            vk, sc, ex = hdr['vk'], hdr['sc'], hdr['ex']
            if hdr['d']:
                self.pressed[vk] = (sc, ex)
            else:
                self.pressed.pop(vk, None)
            inject_key(vk, sc, ex, bool(hdr['d']))
        else:
            self.files.handle(hdr, payload, self.peer)

    def _view_input(self, t, hdr):
        """Máy chính điều khiển máy này từ cửa sổ xem màn hình (toạ độ theo tỉ lệ 0..1 của màn hình ảo)."""
        if t == 'am':
            vx, vy, vw, vh = vscreen()
            x = vx + int(max(0.0, min(1.0, float(hdr['x']))) * (vw - 1))
            y = vy + int(max(0.0, min(1.0, float(hdr['y']))) * (vh - 1))
            set_cursor(x, y)
        elif t == 'ab':
            b = hdr['b']
            if b in BTN_FLAGS:
                dn, up, data = BTN_FLAGS[b]
                if hdr['d']:
                    inject_mouse(dn, data)
                    self.btn_down.add(b)
                else:
                    inject_mouse(up, data)
                    self.btn_down.discard(b)
        elif t == 'aw':
            if 'v' in hdr:
                inject_mouse(0x0800, int(hdr['v']))
            if 'h' in hdr:
                inject_mouse(0x1000, int(hdr['h']))
        elif t == 'ak':
            vk, ex = int(hdr['vk']), int(hdr.get('ex', 0))
            if not (0 < vk < 255):
                return
            if hdr['d']:
                self.pressed[vk] = (0, ex)
            else:
                self.pressed.pop(vk, None)
            inject_key(vk, 0, ex, bool(hdr['d']))

    def _release_view_input(self):
        if not self.active:
            self._deactivate()

    def _close_app(self, label, force):
        for lb, names in self.apps:
            if lb != label:
                continue
            for n in names:
                if not re.match(r'^[\w.-]+\.exe$', n, re.I):
                    continue
                try:
                    subprocess.Popen(['taskkill', '/IM', n, '/T'] + (['/F'] if force else []),
                                     creationflags=0x08000000, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception as e:
                    self.log('Không đóng được %s: %s' % (n, e))
            self.log('Máy chính yêu cầu đóng: %s%s' % (label, ' (ép đóng)' if force else ''))
            return

    def _run_cmd(self, i):
        try:
            label, target = self.cmds[int(i)]
        except Exception:
            return
        try:
            os.startfile(os.path.expandvars(target))
            self.log('Máy chính yêu cầu mở: %s' % label)
        except Exception as e:
            self.log('Không mở được "%s": %s' % (label, e))

    def _power(self, a):
        flags = 0x08000000  # CREATE_NO_WINDOW
        try:
            if a == 'lock':
                user32.LockWorkStation()
                self.log('Máy chính đã khóa màn hình máy này')
            elif a == 'off':
                subprocess.Popen(['shutdown', '/s', '/t', '30', '/c', 'iConnect: máy chính yêu cầu tắt máy sau 30 giây'], creationflags=flags)
                self.log('Máy chính yêu cầu TẮT máy sau 30 giây')
            elif a == 'restart':
                subprocess.Popen(['shutdown', '/r', '/t', '30', '/c', 'iConnect: máy chính yêu cầu khởi động lại sau 30 giây'], creationflags=flags)
                self.log('Máy chính yêu cầu KHỞI ĐỘNG LẠI sau 30 giây')
            elif a == 'cancel':
                subprocess.Popen(['shutdown', '/a'], creationflags=flags)
                self.log('Đã hủy lệnh tắt máy / khởi động lại')
        except Exception as e:
            self.log('Không thực hiện được lệnh nguồn: %s' % e)

    def _share_loop(self, outw, gen):
        prev, n = None, 0
        while self.running and self.share_gen == gen and self.peer:
            t0 = time.time()
            try:
                w, h, cur = grab_screen(outw)
                key, data = frame_encode(cur, None if n % 40 == 0 else prev)
                prev = cur
                n += 1
                self.peer.send({'t': 'sc', 'w': w, 'h': h, 'k': key}, data)
            except Exception:
                break
            time.sleep(max(0.03, 0.2 - (time.time() - t0)))

    def _move(self, dx, dy):
        vx, vy, vw, vh = vscreen()
        x, y = cursor_pos()
        nx, ny = x + dx, y + dy
        if time.time() - self.enter_t > 0.4:
            if (self.side == 'right' and nx < vx and dx < 0) or \
               (self.side == 'left' and nx > vx + vw - 1 and dx > 0):
                self._go_back((y - vy) / float(max(1, vh)))
                return
        set_cursor(min(max(nx, vx), vx + vw - 1), min(max(ny, vy), vy + vh - 1))

    def _go_back(self, yratio):
        peer = self.peer
        self._deactivate()
        if peer:
            self.clip.push_async(peer)
            peer.post({'t': 'back', 'y': yratio})
        self.status('Đã kết nối máy chính (%s)' % self.host, 'ok')


# ----------------------------------------------------------------------------
# Tiện ích Windows: tự chạy cùng Windows, kéo-thả, khay hệ thống
# ----------------------------------------------------------------------------
RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'


def startup_command():
    if getattr(sys, 'frozen', False):
        return '"%s" --auto' % sys.executable
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), 'pythonw.exe')
    if os.path.exists(pyw):
        exe = pyw
    return '"%s" "%s" --auto' % (exe, os.path.abspath(__file__))


def get_startup():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP)
            return True
    except Exception:
        return False


def set_startup(on):
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if on:
                winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, startup_command())
            else:
                try:
                    winreg.DeleteValue(k, APP)
                except FileNotFoundError:
                    pass
        return True
    except Exception:
        return False


def enable_dnd(root, callback):
    """Cho phép kéo-thả file/thư mục từ Explorer vào cửa sổ Tk. Trả về đối tượng giữ tham chiếu."""
    root.update_idletasks()
    child = root.winfo_id()
    hwnd = user32.GetParent(child) or child
    old = {}

    def proc(h, msg, w, l):
        if msg == 0x233:  # WM_DROPFILES
            try:
                paths = _hdrop_paths(w)
            finally:
                shell32.DragFinish(w)
            root.after(0, lambda: callback(paths))
            return 0
        return user32.CallWindowProcW(old['p'], h, msg, w, l)

    cb = WNDPROC(proc)
    shell32.DragAcceptFiles(hwnd, True)
    old['p'] = user32.SetWindowLongPtrW(hwnd, -4, ctypes.cast(cb, VP).value)
    return (cb, old)


if IS_WIN:
    class WNDCLASSW(ctypes.Structure):
        _fields_ = [('style', UINT), ('lpfnWndProc', WNDPROC), ('cbClsExtra', ctypes.c_int),
                    ('cbWndExtra', ctypes.c_int), ('hInstance', VP), ('hIcon', VP),
                    ('hCursor', VP), ('hbrBackground', VP), ('lpszMenuName', wintypes.LPCWSTR),
                    ('lpszClassName', wintypes.LPCWSTR)]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [('cbSize', DWORD), ('hWnd', VP), ('uID', UINT), ('uFlags', UINT),
                    ('uCallbackMessage', UINT), ('hIcon', VP), ('szTip', ctypes.c_wchar * 128),
                    ('dwState', DWORD), ('dwStateMask', DWORD), ('szInfo', ctypes.c_wchar * 256),
                    ('uTimeout', UINT), ('szInfoTitle', ctypes.c_wchar * 64),
                    ('dwInfoFlags', DWORD), ('guidItem', ctypes.c_ubyte * 16), ('hBalloonIcon', VP)]

    shell32.Shell_NotifyIconW.argtypes = [DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.PostQuitMessage.argtypes = [ctypes.c_int]


STATUS_COLORS = {'ok': (34, 197, 94), 'ctl': (168, 85, 247), 'wait': (245, 158, 11), 'err': (239, 68, 68),
                 'idle': (148, 163, 184)}
_status_icons = {}


def make_status_icon(level, size=32):
    """Vẽ biểu tượng khay: nền xanh iConnect + chấm màu trạng thái (xanh lá = đã kết nối, tím = đang điều khiển,
    cam = đang tìm, đỏ = lỗi, xám = chưa chạy). Vẽ bằng điểm ảnh, không cần thư viện."""
    if level in _status_icons:
        return _status_icons[level]
    import math
    col = STATUS_COLORS.get(level, STATUS_COLORS['idle'])
    n = size
    px = bytearray(n * n * 4)

    def put(x, y, rgb, a=255):
        i = ((n - 1 - y) * n + x) * 4          # ảnh DIB lưu từ dưới lên
        px[i], px[i + 1], px[i + 2], px[i + 3] = rgb[2], rgb[1], rgb[0], a
    r = n * 0.19
    for y in range(n):
        for x in range(n):
            dx = max(abs(x - (n - 1) / 2.0) - ((n - 1) / 2.0 - r), 0)
            dy = max(abs(y - (n - 1) / 2.0) - ((n - 1) / 2.0 - r), 0)
            if math.hypot(dx, dy) <= r:
                put(x, y, (30, 64, 175))
    cx = cy = (n - 1) / 2.0 - n * 0.06
    for y in range(n):                          # vòng tròn trắng (biểu tượng kết nối)
        for x in range(n):
            d = math.hypot(x - cx, y - cy)
            if n * 0.20 <= d <= n * 0.29:
                put(x, y, (255, 255, 255))
            elif d <= n * 0.09:
                put(x, y, (255, 255, 255))
    bx = by = n * 0.72                          # chấm trạng thái, viền trắng
    for y in range(n):
        for x in range(n):
            d = math.hypot(x - bx, y - by)
            if d <= n * 0.30:
                put(x, y, (255, 255, 255))
            if d <= n * 0.23:
                put(x, y, col)

    class ICONINFO(ctypes.Structure):
        _fields_ = [('fIcon', wintypes.BOOL), ('xHotspot', wintypes.DWORD), ('yHotspot', wintypes.DWORD),
                    ('hbmMask', VP), ('hbmColor', VP)]
    gdi32.CreateBitmap.restype = VP
    gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, UINT, UINT, ctypes.c_void_p]
    user32.CreateIconIndirect.restype = VP
    buf = (ctypes.c_ubyte * len(px)).from_buffer(px)
    color = gdi32.CreateBitmap(n, n, 1, 32, buf)
    mask = gdi32.CreateBitmap(n, n, 1, 1, None)
    ii = ICONINFO(True, 0, 0, mask, color)
    hic = user32.CreateIconIndirect(ctypes.byref(ii))
    gdi32.DeleteObject(color)
    gdi32.DeleteObject(mask)
    if hic:
        _status_icons[level] = hic
    return hic


class Tray:
    """Biểu tượng ở khay hệ thống (góc phải thanh tác vụ). Nhấp đúp để mở, chuột phải để chọn."""
    WM_TRAY = 0x0400 + 1

    def __init__(self, tip, on_cmd, icon_path=None):
        self.tip, self.on_cmd, self.icon_path = tip, on_cmd, icon_path
        self.hwnd = None
        self.ok = False
        self._ready = threading.Event()
        self._proc = None
        threading.Thread(target=self._run, daemon=True).start()
        self._ready.wait(3)

    def _run(self):
        try:
            hinst = kernel32.GetModuleHandleW(None)

            def proc(hwnd, msg, w, l):
                if msg == self.WM_TRAY:
                    if l in (0x203, 0x202):      # nhấp đúp / nhả chuột trái
                        self.on_cmd('open')
                    elif l == 0x205:             # nhả chuột phải
                        self._menu(hwnd)
                    return 0
                if msg == 0x2:  # WM_DESTROY
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(hwnd, msg, w, l)

            self._proc = WNDPROC(proc)
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._proc
            wc.hInstance = hinst
            wc.lpszClassName = 'iConnectTrayWnd'
            user32.RegisterClassW(ctypes.byref(wc))
            self.hwnd = user32.CreateWindowExW(0, 'iConnectTrayWnd', APP, 0, 0, 0, 0, 0,
                                               None, None, hinst, None)
            nid = NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            nid.hWnd = self.hwnd
            nid.uID = 1
            nid.uFlags = 7
            nid.uCallbackMessage = self.WM_TRAY
            hic = None
            if self.icon_path:
                try:
                    user32.LoadImageW.restype = VP
                    user32.LoadImageW.argtypes = [VP, wintypes.LPCWSTR, UINT, ctypes.c_int, ctypes.c_int, UINT]
                    hic = user32.LoadImageW(None, self.icon_path, 1, user32.GetSystemMetrics(49),
                                            user32.GetSystemMetrics(50), 0x10)
                except Exception:
                    hic = None
            nid.hIcon = hic or user32.LoadIconW(None, ctypes.c_void_p(32516))
            nid.szTip = self.tip[:120]
            self.nid = nid
            self.ok = bool(shell32.Shell_NotifyIconW(0, ctypes.byref(nid)))
            self._ready.set()
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            self.ok = False
        finally:
            self._ready.set()

    def set_state(self, tip, level):
        """Đổi chú thích và màu chấm trạng thái của biểu tượng khay."""
        if not (self.ok and getattr(self, 'nid', None)):
            return
        try:
            self.nid.szTip = tip[:120]
            hic = make_status_icon(level) if level != getattr(self, '_lv', None) else None
            if hic:
                self.nid.hIcon = hic
                self._lv = level
            self.nid.uFlags = 7
            shell32.Shell_NotifyIconW(1, ctypes.byref(self.nid))
        except Exception:
            pass

    def _menu(self, hwnd):
        m = user32.CreatePopupMenu()
        user32.AppendMenuW(m, 0, 1, 'Mở iConnect')
        user32.AppendMenuW(m, 0, 2, 'Thoát hẳn')
        pt = POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(hwnd)
        cmd = user32.TrackPopupMenu(m, 0x180, pt.x, pt.y, 0, hwnd, None)
        user32.DestroyMenu(m)
        if cmd == 1:
            self.on_cmd('open')
        elif cmd == 2:
            self.on_cmd('exit')

    def remove(self):
        try:
            if self.ok:
                shell32.Shell_NotifyIconW(2, ctypes.byref(self.nid))
            if self.hwnd:
                user32.PostMessageW(self.hwnd, 0x10, 0, 0)  # WM_CLOSE
        except Exception:
            pass


# ----------------------------------------------------------------------------
# Giao diện
# ----------------------------------------------------------------------------
def load_cfg():
    try:
        with open(CFG_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(cfg):
    try:
        with open(CFG_PATH, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False)
    except Exception:
        pass


# ----------------------------------------------------------------------------
# Biểu tượng, lối tắt ngoài màn hình
# ----------------------------------------------------------------------------
ICON_B64 = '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'


def ensure_icon_file():
    """Ghi biểu tượng ra %LOCALAPPDATA%\\iConnect\\iconnect.ico và trả về đường dẫn."""
    import base64
    data = base64.b64decode(ICON_B64)
    d = app_data_dir()
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, 'iconnect.ico')
    if not os.path.exists(p) or os.path.getsize(p) != len(data):
        with open(p, 'wb') as f:
            f.write(data)
    return p


def set_window_icon(root):
    try:
        root.iconbitmap(default=ensure_icon_file())
    except Exception:
        pass
    try:
        shell32.SetCurrentProcessExplicitAppUserModelID('iConnect.App')
    except Exception:
        pass


def _special_folder(csidl):
    buf = ctypes.create_unicode_buffer(260)
    shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
    return buf.value


def make_shortcut(lnk_path, target, args='', workdir='', icon=None, desc='iConnect'):
    """Tạo file .lnk bằng WScript.Shell (VBScript chạy qua cscript)."""
    import tempfile

    def q(s):
        return '"' + str(s).replace('"', '""') + '"'
    vbs = '\r\n'.join([
        'Set s = CreateObject("WScript.Shell")',
        'Set l = s.CreateShortcut(%s)' % q(lnk_path),
        'l.TargetPath = %s' % q(target),
        'l.Arguments = %s' % q(args),
        'l.WorkingDirectory = %s' % q(workdir or os.path.dirname(target)),
        'l.Description = %s' % q(desc),
        ('l.IconLocation = %s' % q(icon + ',0')) if icon else '',
        'l.Save', ''])
    fd, vp = tempfile.mkstemp(suffix='.vbs')
    try:
        with os.fdopen(fd, 'w', encoding='utf-16') as f:
            f.write(vbs)
        r = subprocess.run(['cscript.exe', '//nologo', vp], creationflags=0x08000000,
                           capture_output=True, timeout=30)
        return r.returncode == 0 and os.path.exists(lnk_path)
    finally:
        try:
            os.remove(vp)
        except OSError:
            pass


def create_shortcuts(name='iConnect', desktop=True, start_menu=True):
    """Tạo biểu tượng iConnect ngoài màn hình Desktop và trong Start Menu."""
    icon = ensure_icon_file()
    if getattr(sys, 'frozen', False):
        target, args = sys.executable, ''
        work = os.path.dirname(sys.executable)
    else:
        pyw = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
        target = pyw if os.path.exists(pyw) else sys.executable
        script = os.path.abspath(sys.argv[0])
        args = '"%s"' % script
        work = os.path.dirname(script)
    ok = []
    if desktop:
        ok.append(make_shortcut(os.path.join(_special_folder(0x10), name + '.lnk'), target, args, work, icon))
    if start_menu:
        ok.append(make_shortcut(os.path.join(_special_folder(0x02), name + '.lnk'), target, args, work, icon))
    return bool(ok) and all(ok)


# ----------------------------------------------------------------------------
# Bộ thành phần giao diện (tkinter), nạp khi chạy để file vẫn mở được trên máy không có tkinter
# ----------------------------------------------------------------------------
UI_KIT_SRC = r'''# -*- coding: utf-8 -*-
"""ui_kit.py - Bộ thành phần giao diện tkinter cho iConnect (chỉ dùng thư viện chuẩn).

Dùng: from ui_kit import Theme, Card, BigButton, SideNav, StatusCard, DeviceList, EmptyState, Toast, KeyHint
"""
import tkinter as tk
from tkinter import ttk

LIGHT = dict(
    BG='#f1f4f9', SURFACE='#ffffff', SURFACE2='#f8fafc', LINE='#e2e8f0',
    TEXT='#1e293b', MUTED='#64748b',
    PRIMARY='#2563eb', PRIMARY_H='#1d4ed8', PRIMARY_L='#eff6ff',
    OK='#16a34a', OK_H='#15803d', OK_L='#dcfce7',
    WARN='#f59e0b', WARN_L='#fef3c7',
    ERR='#dc2626', ERR_H='#b91c1c', ERR_L='#fee2e2',
    ACCENT='#7c3aed', ACCENT_H='#6d28d9',
    NAV_BG='#1e3a8a', NAV_FG='#bfdbfe', NAV_SEL='#2563eb', NAV_HOVER='#1e40af',
    IDLE='#94a3b8', TOAST_BG='#1e293b', TOAST_FG='#ffffff', BTN_DISABLED='#cbd5e1')
DARK = dict(
    BG='#0f172a', SURFACE='#1e293b', SURFACE2='#273449', LINE='#334155',
    TEXT='#f1f5f9', MUTED='#94a3b8',
    PRIMARY='#3b82f6', PRIMARY_H='#60a5fa', PRIMARY_L='#1e3a5f',
    OK='#22c55e', OK_H='#4ade80', OK_L='#14532d',
    WARN='#fbbf24', WARN_L='#451a03',
    ERR='#ef4444', ERR_H='#f87171', ERR_L='#450a0a',
    ACCENT='#a78bfa', ACCENT_H='#c4b5fd',
    NAV_BG='#0b1220', NAV_FG='#94a3b8', NAV_SEL='#3b82f6', NAV_HOVER='#1e293b',
    IDLE='#64748b', TOAST_BG='#f1f5f9', TOAST_FG='#0f172a', BTN_DISABLED='#475569')


class Theme:
    """Chủ đề sáng/tối + font co giãn theo DPI. Đối tượng dùng chung (singleton đơn giản).
    Thuộc tính màu: t.BG, t.SURFACE, t.PRIMARY... ; font: t.f_norm, t.f_small, t.f_bold, t.f_big, t.f_title.
    Kích thước: t.px(n) đổi px theo DPI. Gọi t.toggle() / t.set('dark') rồi t.apply(root)."""

    def __init__(self, root, name='light', family='Segoe UI'):
        self.root, self.name, self.family = root, name, family
        try:
            self.S = max(1.0, root.winfo_fpixels('1i') / 96.0)
        except Exception:
            self.S = 1.0
        self._listeners = []
        self.f_norm = (family, 11)
        self.f_small = (family, 10)
        self.f_bold = (family, 11, 'bold')
        self.f_big = (family, 14, 'bold')
        self.f_title = (family, 22, 'bold')
        self.f_nav = (family, 12, 'bold')
        self.f_icon = ('Segoe UI Emoji', 16)
        self.f_mono = ('Consolas', 10)
        self.BTN_H = self.px(46)       # nút thường
        self.BTN_BIG_H = self.px(64)   # nút lớn
        self.NAV_W = self.px(190)
        self.PAD = self.px(16)
        self.set(name)

    def px(self, n):
        return int(n * self.S)

    def set(self, name):
        self.name = 'dark' if name == 'dark' else 'light'
        for k, v in (DARK if self.name == 'dark' else LIGHT).items():
            setattr(self, k, v)
        for fn in list(self._listeners):
            try:
                fn(self)
            except Exception:
                pass

    def toggle(self):
        self.set('light' if self.name == 'dark' else 'dark')

    def on_change(self, fn):
        """Đăng ký hàm fn(theme) gọi lại khi đổi chủ đề (để tô lại màu widget)."""
        self._listeners.append(fn)

    def level_color(self, lv):
        return {'idle': self.IDLE, 'wait': self.WARN, 'ok': self.OK, 'ctl': self.PRIMARY, 'err': self.ERR}.get(lv, self.IDLE)

    def apply(self, root=None):
        """Cấu hình ttk (Combobox, Progressbar, Scrollbar) và nền cửa sổ."""
        root = root or self.root
        root.configure(bg=self.BG)
        st = ttk.Style(root)
        try:
            st.theme_use('clam')
        except Exception:
            pass
        st.configure('TCombobox', padding=6, fieldbackground=self.SURFACE, background=self.SURFACE,
                     foreground=self.TEXT, arrowcolor=self.MUTED, bordercolor=self.LINE)
        st.configure('G.Horizontal.TProgressbar', troughcolor=self.LINE, background=self.OK,
                     bordercolor=self.LINE, lightcolor=self.OK, darkcolor=self.OK, thickness=self.px(12))
        st.configure('Vertical.TScrollbar', background=self.LINE, troughcolor=self.BG, bordercolor=self.BG,
                     arrowcolor=self.MUTED)
        root.option_add('*TCombobox*Listbox.background', self.SURFACE)
        root.option_add('*TCombobox*Listbox.foreground', self.TEXT)
        root.option_add('*TCombobox*Listbox.font', self.f_norm)


class Card(tk.Frame):
    """Thẻ nền SURFACE có viền mỏng. Nội dung đặt vào card.body.  Card(parent, t, title='...')."""

    def __init__(self, parent, t, title=None, subtitle=None, pad=None):
        super().__init__(parent, bg=t.SURFACE, highlightbackground=t.LINE, highlightthickness=1)
        self.t = t
        p = pad if pad is not None else t.PAD
        self.body = tk.Frame(self, bg=t.SURFACE)
        self.body.pack(fill='both', expand=True, padx=p, pady=p)
        self.title_lbl = None
        if title:
            self.title_lbl = tk.Label(self.body, text=title, bg=t.SURFACE, fg=t.TEXT, font=t.f_big, anchor='w')
            self.title_lbl.pack(fill='x')
        if subtitle:
            tk.Label(self.body, text=subtitle, bg=t.SURFACE, fg=t.MUTED, font=t.f_small, anchor='w',
                     justify='left', wraplength=t.px(520)).pack(fill='x', pady=(2, 8))


class BigButton(tk.Canvas):
    """Nút bo góc, có biểu tượng + chữ, hover, disabled. Kích thước theo DPI.
    BigButton(parent, t, text='Kết nối', icon='🔗', command=f, kind='primary'|'ok'|'err'|'accent'|'ghost', big=True)
    API: .set_text(s) .set_kind(k) .enable(bool) ; lấy lại màu khi đổi theme bằng .restyle()."""

    KINDS = {'primary': ('PRIMARY', 'PRIMARY_H', '#ffffff'), 'ok': ('OK', 'OK_H', '#ffffff'),
             'err': ('ERR', 'ERR_H', '#ffffff'), 'accent': ('ACCENT', 'ACCENT_H', '#ffffff'),
             'ghost': ('LINE', 'LINE', None)}

    def __init__(self, parent, t, text, command=None, icon='', kind='primary', big=False, width=None):
        self.t = t
        self.h = t.BTN_BIG_H if big else t.BTN_H
        self.w = width or t.px(200 if big else 150)
        super().__init__(parent, width=self.w, height=self.h, highlightthickness=0, bd=0, cursor='hand2',
                         bg=parent.cget('bg'))
        self.text, self.icon, self.kind, self.command = text, icon, kind, command
        self.big, self.enabled, self.hover = big, True, False
        self.bind('<Enter>', lambda e: self._hov(True))
        self.bind('<Leave>', lambda e: self._hov(False))
        self.bind('<Button-1>', self._click)
        self.bind('<Configure>', self._resize)
        self.bind('<Return>', self._click)
        self.bind('<space>', self._click)
        self.configure(takefocus=1)
        self.draw()

    def _hov(self, v):
        self.hover = v
        self.draw()

    def _click(self, e=None):
        if self.enabled and self.command:
            self.command()

    def _resize(self, e):
        self.w, self.h = e.width, e.height
        self.draw()

    def _round(self, x1, y1, x2, y2, r, **kw):
        pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2,
               x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
        return self.create_polygon(pts, smooth=True, **kw)

    def draw(self):
        t = self.t
        self.delete('all')
        self.configure(bg=self.master.cget('bg'))
        nb, nh, fg = self.KINDS.get(self.kind, self.KINDS['primary'])
        if self.kind == 'ghost':
            bg, fg = (t.SURFACE2 if not self.hover else t.LINE), t.TEXT
        else:
            bg = getattr(t, nh if self.hover else nb)
        if not self.enabled:
            bg, fg = t.BTN_DISABLED, t.MUTED
        self._round(1, 1, self.w - 1, self.h - 1, t.px(12), fill=bg, outline=bg)
        label = ('%s  %s' % (self.icon, self.text)).strip()
        self.create_text(self.w // 2, self.h // 2, text=label, fill=fg,
                         font=t.f_big if self.big else t.f_bold)

    def restyle(self):
        self.draw()

    def set_text(self, s, icon=None):
        self.text = s
        if icon is not None:
            self.icon = icon
        self.draw()

    def set_kind(self, k):
        self.kind = k
        self.draw()

    def enable(self, on=True):
        self.enabled = bool(on)
        self.configure(cursor='hand2' if on else 'arrow')
        self.draw()


class StatusCard(Card):
    """Thẻ trạng thái kết nối: chấm màu + tiêu đề + gợi ý + dòng thiết bị.
    set(msg, lv, hint='', peers='') - lv: idle|wait|ok|ctl|err."""

    def __init__(self, parent, t):
        super().__init__(parent, t)
        row = tk.Frame(self.body, bg=t.SURFACE)
        row.pack(fill='x')
        self.dot = tk.Canvas(row, width=t.px(34), height=t.px(34), bg=t.SURFACE, highlightthickness=0)
        self.dot.pack(side='left', padx=(0, t.px(12)))
        self.dot_item = self.dot.create_oval(t.px(5), t.px(5), t.px(29), t.px(29), fill=t.IDLE, outline='')
        box = tk.Frame(row, bg=t.SURFACE)
        box.pack(side='left', fill='x', expand=True)
        self.v_title, self.v_hint, self.v_peers = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.l_title = tk.Label(box, textvariable=self.v_title, bg=t.SURFACE, fg=t.TEXT, font=t.f_big, anchor='w')
        self.l_title.pack(fill='x')
        self.l_hint = tk.Label(box, textvariable=self.v_hint, bg=t.SURFACE, fg=t.MUTED, font=t.f_small,
                               anchor='w', justify='left', wraplength=t.px(560))
        self.l_hint.pack(fill='x')
        self.l_peers = tk.Label(self.body, textvariable=self.v_peers, bg=t.SURFACE, fg=t.PRIMARY,
                                font=t.f_small, anchor='w')
        self.l_peers.pack(fill='x', pady=(6, 0))
        self.lv = 'idle'

    def set(self, msg, lv='idle', hint='', peers=''):
        self.lv = lv
        self.v_title.set(msg)
        self.v_hint.set(hint)
        self.v_peers.set(peers)
        self.dot.itemconfigure(self.dot_item, fill=self.t.level_color(lv))
        tint = {'ok': self.t.OK_L, 'err': self.t.ERR_L, 'wait': self.t.WARN_L}.get(lv, self.t.SURFACE)
        for w in (self, self.body, self.dot, self.l_title, self.l_hint, self.l_peers, self.dot.master,
                  self.l_title.master):
            try:
                w.configure(bg=tint)
            except Exception:
                pass
        self.configure(highlightbackground=self.t.level_color(lv) if lv != 'idle' else self.t.LINE)


class EmptyState(tk.Frame):
    """Trạng thái trống thân thiện: biểu tượng lớn + câu chính + câu phụ + (tuỳ chọn) nút.
    EmptyState(parent, t, icon='💻', title='Chưa có laptop nào', text='...', action_text='Bắt đầu', action=f)"""

    def __init__(self, parent, t, icon, title, text='', action_text=None, action=None):
        super().__init__(parent, bg=parent.cget('bg'))
        bg = parent.cget('bg')
        tk.Label(self, text=icon, bg=bg, fg=t.MUTED, font=('Segoe UI Emoji', 34)).pack(pady=(t.px(14), 0))
        tk.Label(self, text=title, bg=bg, fg=t.TEXT, font=t.f_big).pack(pady=(4, 0))
        if text:
            tk.Label(self, text=text, bg=bg, fg=t.MUTED, font=t.f_small, wraplength=t.px(440),
                     justify='center').pack(pady=(2, 8))
        if action_text and action:
            BigButton(self, t, action_text, action, kind='primary', width=t.px(180)).pack(pady=(4, t.px(14)))


class DeviceList(tk.Frame):
    """Danh sách thiết bị đã kết nối; rỗng thì hiện EmptyState.
    set_devices([{'name':'LAPTOP-A','kind':'lap'|'desk'|'phone','sub':'192.168.1.5','selected':True}], on_pick=f(name))"""

    ICON = {'lap': '💻', 'desk': '🖥', 'phone': '📱'}

    def __init__(self, parent, t, empty_text='Bấm "Kết nối" ở Trang chủ, thiết bị sẽ hiện tại đây.'):
        super().__init__(parent, bg=t.SURFACE)
        self.t, self.empty_text, self._sig = t, empty_text, None

    def set_devices(self, devs, on_pick=None):
        sig = (tuple((d['name'], d.get('sub', ''), d.get('selected')) for d in devs), self.t.name)
        if sig == self._sig:
            return
        self._sig = sig
        for w in self.winfo_children():
            w.destroy()
        t = self.t
        if not devs:
            EmptyState(self, t, '🔌', 'Chưa có thiết bị nào', self.empty_text).pack(fill='x')
            return
        for d in devs:
            sel = d.get('selected')
            row = tk.Frame(self, bg=t.PRIMARY_L if sel else t.SURFACE2, highlightthickness=1,
                           highlightbackground=t.PRIMARY if sel else t.LINE, cursor='hand2')
            row.pack(fill='x', pady=3)
            bg = row.cget('bg')
            tk.Label(row, text=self.ICON.get(d.get('kind'), '💻'), bg=bg, font=t.f_icon).pack(side='left', padx=12, pady=8)
            col = tk.Frame(row, bg=bg)
            col.pack(side='left', fill='x', expand=True)
            tk.Label(col, text=d['name'], bg=bg, fg=t.TEXT, font=t.f_bold, anchor='w').pack(fill='x')
            if d.get('sub'):
                tk.Label(col, text=d['sub'], bg=bg, fg=t.MUTED, font=t.f_small, anchor='w').pack(fill='x')
            tk.Label(row, text='●', bg=bg, fg=t.OK, font=t.f_small).pack(side='right', padx=12)
            if on_pick:
                for w in [row, col] + list(row.winfo_children()) + list(col.winfo_children()):
                    w.bind('<Button-1>', lambda e, n=d['name']: on_pick(n))


class SideNav(tk.Frame):
    """Thanh bên: SideNav(parent, t, items=[('home','🏠','Trang chủ','Ctrl+1'),...], on_select=f(key))
    .select(key)  .set_footer(text)  .restyle(). Trang con do bạn tự pack/pack_forget (xem Pages)."""

    def __init__(self, parent, t, items, on_select, title='iConnect', subtitle='Một chuột, nhiều máy'):
        super().__init__(parent, bg=t.NAV_BG, width=t.NAV_W)
        self.pack_propagate(False)
        self.t, self.items, self.on_select, self.cur = t, items, on_select, None
        self.logo = tk.Label(self, text=title, bg=t.NAV_BG, fg='white', font=t.f_title, anchor='w')
        self.logo.pack(fill='x', padx=t.px(16), pady=(t.px(18), 0))
        self.sub = tk.Label(self, text=subtitle, bg=t.NAV_BG, fg=t.NAV_FG, font=t.f_small, anchor='w')
        self.sub.pack(fill='x', padx=t.px(16), pady=(0, t.px(16)))
        self.rows = {}
        for key, icon, label, hint in items:
            r = tk.Frame(self, bg=t.NAV_BG, cursor='hand2', height=t.px(46))
            r.pack(fill='x', padx=t.px(8), pady=2)
            r.pack_propagate(False)
            li = tk.Label(r, text=icon, bg=t.NAV_BG, fg='white', font=t.f_icon, width=3)
            li.pack(side='left')
            lt = tk.Label(r, text=label, bg=t.NAV_BG, fg='white', font=t.f_nav, anchor='w')
            lt.pack(side='left', fill='x', expand=True)
            lh = tk.Label(r, text=hint, bg=t.NAV_BG, fg=t.NAV_FG, font=(t.family, 8))
            lh.pack(side='right', padx=6)
            self.rows[key] = (r, li, lt, lh)
            for w in (r, li, lt, lh):
                w.bind('<Button-1>', lambda e, k=key: self.select(k))
                w.bind('<Enter>', lambda e, k=key: self._paint(k, hover=True))
                w.bind('<Leave>', lambda e, k=key: self._paint(k))
        self.footer = tk.Label(self, text='', bg=t.NAV_BG, fg=t.NAV_FG, font=(t.family, 8), justify='left',
                               wraplength=t.NAV_W - t.px(24))
        self.footer.pack(side='bottom', anchor='w', padx=t.px(12), pady=t.px(10))

    def _paint(self, key, hover=False):
        t = self.t
        sel = key == self.cur
        bg = t.NAV_SEL if sel else (t.NAV_HOVER if hover else t.NAV_BG)
        r, li, lt, lh = self.rows[key]
        for w in (r, li, lt, lh):
            w.configure(bg=bg)
        lh.configure(fg='white' if sel else t.NAV_FG)

    def select(self, key):
        self.cur = key
        for k in self.rows:
            self._paint(k)
        self.on_select(key)

    def set_footer(self, text):
        self.footer.configure(text=text)

    def restyle(self):
        t = self.t
        self.configure(bg=t.NAV_BG)
        for w in (self.logo, self.sub, self.footer):
            w.configure(bg=t.NAV_BG)
        self.logo.configure(fg='white')
        self.sub.configure(fg=t.NAV_FG)
        self.footer.configure(fg=t.NAV_FG)
        for k in self.rows:
            self._paint(k)


class Pages:
    """Quản lý các trang trong khung chứa: pages = Pages(container); f = pages.add('home'); pages.show('home')."""

    def __init__(self, container):
        self.container, self.frames, self.cur = container, {}, None

    def add(self, key):
        f = tk.Frame(self.container, bg=self.container.cget('bg'))
        self.frames[key] = f
        return f

    def show(self, key):
        if self.cur:
            self.frames[self.cur].pack_forget()
        self.cur = key
        self.frames[key].pack(fill='both', expand=True)


class Toast:
    """Thông báo nổi góc dưới-phải cửa sổ, tự tắt. Toast(root, t).show('Đã gửi file', 'ok'|'err'|'info'|'warn', ms=3500)
    Thread-safe nếu gọi qua ui_q (không gọi trực tiếp từ luồng nền)."""

    def __init__(self, root, t):
        self.root, self.t, self.items = root, t, []

    def show(self, msg, kind='info', ms=3500):
        t = self.t
        bar = {'ok': t.OK, 'err': t.ERR, 'warn': t.WARN, 'info': t.PRIMARY}.get(kind, t.PRIMARY)
        icon = {'ok': '✔', 'err': '✖', 'warn': '⚠', 'info': 'ℹ'}.get(kind, 'ℹ')
        f = tk.Frame(self.root, bg=t.TOAST_BG, highlightthickness=1, highlightbackground=bar)
        tk.Frame(f, bg=bar, width=t.px(6)).pack(side='left', fill='y')
        tk.Label(f, text=icon, bg=t.TOAST_BG, fg=bar, font=t.f_big).pack(side='left', padx=(10, 4), pady=10)
        tk.Label(f, text=msg, bg=t.TOAST_BG, fg=t.TOAST_FG, font=t.f_norm, wraplength=t.px(320),
                 justify='left').pack(side='left', padx=(0, 14), pady=10)
        self.items.append(f)
        self._layout()
        f.after(ms, lambda: self._close(f))
        f.bind('<Button-1>', lambda e: self._close(f))

    def _close(self, f):
        if f in self.items:
            self.items.remove(f)
            f.destroy()
            self._layout()

    def _layout(self):
        y = self.t.px(16)
        for f in reversed(self.items):
            f.update_idletasks()
            f.place(relx=1.0, rely=1.0, x=-self.t.px(16), y=-y, anchor='se')
            f.lift()
            y += f.winfo_reqheight() + self.t.px(8)


class KeyHint(tk.Frame):
    """Dòng phím tắt dạng 'chip': KeyHint(parent, t, [('Ctrl+Alt+F12','Chuyển qua/về'),...])"""

    def __init__(self, parent, t, pairs):
        bg = parent.cget('bg')
        super().__init__(parent, bg=bg)
        for i, (k, d) in enumerate(pairs):
            tk.Label(self, text=k, bg=t.SURFACE2, fg=t.TEXT, font=t.f_mono, padx=8, pady=2,
                     highlightthickness=1, highlightbackground=t.LINE).grid(row=i, column=0, sticky='w', pady=2)
            tk.Label(self, text=d, bg=bg, fg=t.MUTED, font=t.f_small).grid(row=i, column=1, sticky='w', padx=10)


class DropZone(tk.Label):
    """Vùng kéo-thả file (enable_dnd(root, cb) hiện có vẫn gắn vào root)."""

    def __init__(self, parent, t, text='⬇   Kéo file hoặc thư mục vào đây để gửi'):
        super().__init__(parent, text=text, bg=t.PRIMARY_L, fg=t.PRIMARY, font=t.f_bold, pady=t.px(22),
                         highlightthickness=2, highlightbackground=t.PRIMARY)


def apply_theme_recursive(widget, old, new):
    """Đổi màu hàng loạt khi chuyển sáng/tối: thay mọi màu của bảng old bằng màu cùng tên của bảng new."""
    mp = {old[k].lower(): new[k] for k in old}
    for w in [widget] + _all_children(widget):
        for opt in ('bg', 'fg', 'highlightbackground', 'activebackground', 'activeforeground', 'insertbackground'):
            try:
                cur = str(w.cget(opt)).lower()
            except Exception:
                continue
            if cur in mp:
                try:
                    w.configure(**{opt: mp[cur]})
                except Exception:
                    pass


def _all_children(w):
    out = []
    for c in w.winfo_children():
        out.append(c)
        out.extend(_all_children(c))
    return out
'''


def load_ui_kit():
    import tkinter as tk
    from tkinter import ttk
    ns = {'tk': tk, 'ttk': ttk, '__name__': 'iconnect_ui'}
    exec(compile(UI_KIT_SRC, 'ui_kit', 'exec'), ns)
    return ns


LEVEL_COLOR = {'idle': '#94a3b8', 'wait': '#f59e0b', 'ok': '#16a34a', 'ctl': '#2563eb', 'err': '#dc2626'}

HINTS = {
    ('desk', 'idle'): 'Bấm "Kết nối" để máy chính sẵn sàng nhận các máy PC.',
    ('desk', 'wait'): 'Trên mỗi máy PC: mở iConnect, chọn "PC được điều khiển", nhập cùng mật khẩu rồi bấm Kết nối.',
    ('desk', 'ok'): 'Đưa chuột sát mép màn hình về phía máy PC để sang điều khiển máy đó.',
    ('desk', 'ctl'): 'Kéo chuột ra mép phía máy chính, hoặc nhấn Ctrl+Alt+F12, để quay về.',
    ('lap', 'idle'): 'Bấm "Kết nối", máy này sẽ tự tìm máy chính trong mạng.',
    ('lap', 'wait'): 'Hãy chắc chắn máy chính đang mở iConnect (chế độ Máy chính) và cùng mạng.',
    ('lap', 'ok'): 'Đã sẵn sàng. Dùng chuột và bàn phím của máy chính để điều khiển máy này.',
    ('lap', 'ctl'): 'Máy chính đang điều khiển máy này. Kéo chuột ra mép để trả về máy chính.',
}


def parse_cmds(text):
    """Mỗi dòng: Nhãn | đường dẫn hoặc địa chỉ web. Chỉ những lệnh này mới được máy chính mở từ xa."""
    out = []
    for line in (text or '').splitlines():
        if '|' not in line:
            continue
        a, _, b = line.partition('|')
        a, b = a.strip(), b.strip()
        if a and b and len(out) < 20:
            out.append((a[:40], b))
    return out


def parse_apps(text):
    """Mỗi dòng: Nhãn | tên1.exe, tên2.exe. Chỉ những chương trình này mới được máy chính yêu cầu đóng."""
    out = []
    for line in (text or '').splitlines():
        if '|' not in line:
            continue
        a, _, b = line.partition('|')
        names = [x.strip() for x in b.split(',') if re.match(r'^[\w.-]+\.exe$', x.strip(), re.I)]
        if a.strip() and names and len(out) < 20:
            out.append((a.strip()[:40], names))
    return out


DEFAULT_APPS = 'Trình duyệt web | chrome.exe, msedge.exe, firefox.exe\nScratch | Scratch 3.exe, scratch.exe\nNotepad | notepad.exe'


_INSTANCE = {}


def single_instance():
    """True nếu đây là bản duy nhất đang chạy. Nếu iConnect đã chạy (kể cả đang ẩn dưới khay) thì báo nó hiện cửa sổ
    ra rồi trả về False để bản này thoát, không mở thêm."""
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateEventW.restype = ctypes.c_void_p
        k32.SetEvent.argtypes = [ctypes.c_void_p]
    except Exception:
        return True
    quiet = '--auto' in sys.argv or '--updated' in sys.argv
    for attempt in range(40 if quiet else 1):     # sau khi tự cập nhật/khởi động lại: chờ bản cũ thoát hẳn
        h = k32.CreateMutexW(None, False, 'Local\\iConnect_SingleInstance_v3')
        if h and ctypes.get_last_error() != 183:     # 183 = ERROR_ALREADY_EXISTS
            _INSTANCE['mutex'] = h
            return True
        if h:
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle(h)
        time.sleep(0.25)
    if '--auto' not in sys.argv:
        ev = k32.CreateEventW(None, False, False, 'Local\\iConnect_ShowEvent_v3')
        if ev:
            k32.SetEvent(ev)
    return False


def _show_event_thread(state, ui_q):
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateEventW.restype = ctypes.c_void_p
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        ev = k32.CreateEventW(None, False, False, 'Local\\iConnect_ShowEvent_v3')
        while not state['quit']:
            if k32.WaitForSingleObject(ev, 1000) == 0:
                ui_q.put(('cmd', 'open'))
    except Exception:
        pass


def main():
    app_log('khoi dong argv=%s frozen=%s' % (sys.argv[1:], getattr(sys, 'frozen', False)))
    try:
        _main_impl()
        app_log('thoat binh thuong')
    except SystemExit:
        raise
    except BaseException:
        import traceback
        app_log('LOI:\n' + traceback.format_exc())
        raise


def _main_impl():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    from collections import deque

    auto = '--auto' in sys.argv
    if IS_WIN and not single_instance():
        app_log('da co ban khac dang chay, thoat')
        return
    if IS_WIN:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass

    root = tk.Tk()
    root.title('iConnect - Một chuột, một bàn phím, nhiều máy tính')
    if not IS_WIN:
        messagebox.showerror(APP, 'Phần mềm này chỉ chạy trên Windows.')
        return

    UI = load_ui_kit()
    Theme, Card, BigButton, StatusCard = UI['Theme'], UI['Card'], UI['BigButton'], UI['StatusCard']
    DeviceList, SideNav, Pages, Toast = UI['DeviceList'], UI['SideNav'], UI['Pages'], UI['Toast']
    KeyHint, DropZone = UI['KeyHint'], UI['DropZone']

    cfg = load_cfg()
    t = Theme(root, cfg.get('theme', 'light'))
    t.apply(root)
    S = t.S
    set_window_icon(root)
    W_, H_ = int(1060 * S), int(740 * S)
    H_ = min(H_, root.winfo_screenheight() - int(80 * S))
    W_ = min(W_, root.winfo_screenwidth() - int(40 * S))
    root.geometry('%dx%d+%d+%d' % (W_, H_, max(0, (root.winfo_screenwidth() - W_) // 2), 10))
    root.minsize(int(900 * S), int(560 * S))

    ui_q = queue.Queue()
    state = {'engine': None, 'tray': None, 'lv': 'idle', 'dnd': None, 'upd': None, 'quit': False,
             'msg': 'Chưa chạy', 'page': 'home', 'seq': 0}
    updated = '--updated' in sys.argv
    if IS_WIN:
        threading.Thread(target=_show_event_thread, args=(state, ui_q), daemon=True).start()
    upd_evt = threading.Event()
    hist = deque(maxlen=30)       # lịch sử clipboard (chữ)
    W = {}                        # các widget của giao diện hiện tại (dựng lại khi đổi sáng/tối)

    def log(m):
        ui_q.put(('log', m))

    def status(m, lv='wait'):
        ui_q.put(('st', (m, lv)))

    def progress(pct, text):
        ui_q.put(('prog', (pct, text)))

    def toast(msg, kind='info', ms=3500):
        ui_q.put(('toast', (msg, kind, ms)))

    def on_note(name, text):
        ui_q.put(('note', (name, text)))

    mode = tk.StringVar(value=cfg.get('mode', 'desk'))
    pw = tk.StringVar(value=cfg.get('pw', ''))
    host = tk.StringVar(value=cfg.get('host', ''))
    side = tk.StringVar(value=cfg.get('side', 'right'))
    edge = tk.BooleanVar(value=cfg.get('edge', True))
    corner = tk.IntVar(value=int(cfg.get('corner', 60)))
    delay = tk.IntVar(value=int(cfg.get('delay', 0)))
    pause_fs = tk.BooleanVar(value=cfg.get('pause_fs', True))
    keep_awake = tk.BooleanVar(value=cfg.get('keep_awake', True))
    rev_on = tk.BooleanVar(value=cfg.get('rev_on', True))
    soft_on = tk.BooleanVar(value=cfg.get('soft_cursor', False))
    hist_on = tk.BooleanVar(value=cfg.get('hist_on', True))
    cmds_text = cfg.get('cmds_text', 'Mở trình duyệt | https://www.google.com\nThư mục Tài liệu | %USERPROFILE%\\Documents')
    if not cfg.get('startup_init'):
        # lần đầu: bật tự chạy cùng Windows để máy luôn sẵn sàng sau khi khởi động lại
        cfg['startup_init'] = True
        try:
            set_startup(True)
        except Exception:
            pass
        save_cfg(cfg)
    startup = tk.BooleanVar(value=get_startup())
    autostart = tk.BooleanVar(value=cfg.get('autostart', True))
    auto_upd = tk.BooleanVar(value=cfg.get('auto_update', True))
    if not cfg.get('update_url', '').strip():
        cfg['update_url'] = DEFAULT_UPDATE_URL
        save_cfg(cfg)
    upd_url = tk.StringVar(value=cfg.get('update_url', ''))
    upd_var = tk.StringVar(value='Phiên bản %s' % APP_VERSION)
    showpw = tk.BooleanVar(value=False)
    target_var = tk.StringVar()
    note_var = tk.StringVar()
    url_var = tk.StringVar()
    force_var = tk.BooleanVar(value=False)
    cast = {'win': None, 'lbl': None, 'img': None, 'gen': 0, 'dismissed': 0}
    prog_var = tk.StringVar(value='Chưa có file nào đang truyền')
    qr_url_var = tk.StringVar()
    PHONE = '📱 Điện thoại (trang web)'
    ips = local_ips()
    prog = {'v': 0.0}
    logs = deque(maxlen=300)

    def save_opts(*a):
        try:
            cfg.update(corner=int(corner.get()), delay=int(delay.get()), pause_fs=pause_fs.get(),
                       keep_awake=keep_awake.get(), rev_on=rev_on.get(), soft_cursor=soft_on.get(), hist_on=hist_on.get(), edge=edge.get(), side=side.get())
        except Exception:
            return
        save_cfg(cfg)
        apply_opts()

    def apply_opts():
        eng = state['engine']
        try:
            if isinstance(eng, Controller):
                eng.opts.update(corner=int(corner.get()), delay=int(delay.get()), fs=bool(pause_fs.get()))
                eng.edge = edge.get()
            elif isinstance(eng, Agent):
                eng.keep_awake = bool(keep_awake.get())
                eng.rev_enabled = bool(rev_on.get())
        except Exception:
            pass

    def sync_pick(*a):
        eng = state['engine']
        if isinstance(eng, Controller):
            try:
                sel = target_var.get()
                for i, n in enumerate(eng.names()):
                    if n == sel:
                        eng.pick = eng.peers[i]
            except Exception:
                pass
    state['sync_pick'] = sync_pick
    target_var.trace_add('write', sync_pick)

    for v in (corner, delay, pause_fs, keep_awake, rev_on, soft_on, hist_on, edge):
        v.trace_add('write', save_opts)

    # ================= các hàm logic =================
    def target():
        """Trả về ('phone', None) | ('lap', PeerInfo) | ('desk', None) | None."""
        eng = state['engine']
        if isinstance(eng, Controller):
            sel = target_var.get()
            if sel == PHONE:
                return ('phone', None)
            for i, n in enumerate(eng.names()):
                if n == sel:
                    return ('lap', eng.peers[i])
            return None
        if isinstance(eng, Agent):
            return ('desk', None) if eng.peer else None
        return None

    def current_peer():
        tg = target()
        if not tg:
            return None
        if tg[0] == 'lap':
            return tg[1].peer
        if tg[0] == 'desk':
            return state['engine'].peer
        return None

    def set_btn(key, **kw):
        b = W.get(key)
        if not b:
            return
        if 'enable' in kw:
            b.enable(kw['enable'])
        if 'text' in kw:
            b.set_text(kw['text'], kw.get('icon'))
        if 'kind' in kw:
            b.set_kind(kw['kind'])

    def refresh_ui():
        eng = state['engine']
        running = eng is not None
        desk = mode.get() == 'desk'
        devs, names = [], []
        if isinstance(eng, Controller):
            names = eng.names()
            vals = names + [PHONE]
            if W.get('target_cb'):
                W['target_cb']['values'] = vals
            if target_var.get() not in vals:
                target_var.set(vals[0])
            for i, n in enumerate(names):
                devs.append({'name': n, 'kind': 'lap', 'sub': eng.peers[i].ip, 'selected': n == target_var.get()})
            devs.append({'name': PHONE, 'kind': 'phone', 'sub': 'Quét mã QR ở trang Điện thoại',
                         'selected': PHONE == target_var.get()})
        elif isinstance(eng, Agent) and eng.peer:
            devs.append({'name': 'Máy chính', 'kind': 'desk', 'sub': eng.host or '', 'selected': True})
        peers_txt = ('Đang kết nối: ' + '   ·   '.join(names)) if names else ''
        if W.get('sc'):
            W['sc'].set(state['msg'], state['lv'], HINTS.get((mode.get(), state['lv']), ''), peers_txt)
        if W.get('devlist'):
            W['devlist'].set_devices(devs, on_pick=pick_device)
        tg = target()
        can_send = bool(tg)
        lap_ok = bool(tg and tg[0] == 'lap')
        for k in ('b_file', 'b_dir', 'b_txt'):
            set_btn(k, enable=can_send)
        for k in ('b_view', 'p_lock', 'p_restart', 'p_off', 'p_cancel', 'm_vd', 'm_mute', 'm_vu', 'm_play',
                  'm_prev', 'm_next'):
            set_btn(k, enable=lap_ok)
        set_btn('b_note', enable=bool(isinstance(eng, Controller) and tg and tg[0] == 'lap') or
                bool(isinstance(eng, Agent) and eng.peer))
        set_btn('b_note_all', enable=bool(isinstance(eng, Controller) and eng.peers))
        if W.get('b_start'):
            if running:
                set_btn('b_start', text='Dừng', icon='■', kind='err')
            else:
                set_btn('b_start', text='Kết nối', icon='▶', kind='ok')
        if W.get('role_desk'):
            W['role_desk'].set_kind('primary' if desk else 'ghost')
            W['role_lap'].set_kind('ghost' if desk else 'primary')
            W['role_desk'].enable(not running)
            W['role_lap'].enable(not running)
        if W.get('nopw'):
            if pw.get().strip():
                if W['nopw'].winfo_manager():
                    W['nopw'].pack_forget()
            elif not W['nopw'].winfo_manager():
                W['nopw'].pack(fill='x', padx=t.PAD, pady=(0, 8), before=W['nopw_anchor'])
        refresh_cmd_buttons()
        refresh_bulk()
        many = bool(isinstance(eng, Controller) and eng.peers)
        for k in ('b_cast_sel',):
            set_btn(k, enable=lap_ok)
        for k in ('b_cast_all', 'b_url_all'):
            set_btn(k, enable=many)
        set_btn('b_cast_stop', enable=bool(isinstance(eng, Controller) and eng.casting))
        if W.get('nav'):
            W['nav'].set_footer('Máy này: %s\nIP: %s\n\nTác giả:\nNguyễn Đình Ngân\nGV Tin học - THCS Bắc Từ Liêm\nĐT: %s' %
                                ('Máy chính' if desk else 'PC được điều khiển', ips[0], AUTHOR_PHONE))
        show_mode_parts()

    def pick_device(name):
        target_var.set(name)
        refresh_ui()

    def show_mode_parts():
        desk = mode.get() == 'desk'
        for k in ('desk_only_view', 'desk_only_phone'):
            f = W.get(k)
            if f:
                if desk and not f.winfo_manager():
                    f.pack(**W[k + '_pk'])
                elif not desk and f.winfo_manager():
                    f.pack_forget()
        hint = W.get('phone_hint')
        if hint:
            if desk and hint.winfo_manager():
                hint.pack_forget()
            elif not desk and not hint.winfo_manager():
                hint.pack(fill='x', padx=t.PAD, pady=8)
        d, l = W.get('desk_opts'), W.get('lap_opts')
        if d and l:
            if desk:
                if l.winfo_manager():
                    l.pack_forget()
                if not d.winfo_manager():
                    d.pack(fill='x')
            else:
                if d.winfo_manager():
                    d.pack_forget()
                if not l.winfo_manager():
                    l.pack(fill='x')

    def refresh_cmd_buttons():
        f = W.get('cmd_frame')
        if not f:
            return
        tg = target()
        labels = list(tg[1].cmds) if (tg and tg[0] == 'lap') else []
        sig = (tuple(labels), t.name)
        if W.get('cmd_sig') == sig:
            return
        W['cmd_sig'] = sig
        for c in f.winfo_children():
            c.destroy()
        if not labels:
            tk.Label(f, text='PC đang chọn chưa có lệnh nào. Trên máy PC, mở Cài đặt rồi điền danh sách "Lệnh mở nhanh".',
                     bg=t.SURFACE, fg=t.MUTED, font=t.f_small, wraplength=t.px(560), justify='left').pack(anchor='w')
            return
        row = None
        for i, lb in enumerate(labels):
            if i % 3 == 0:
                row = tk.Frame(f, bg=t.SURFACE)
                row.pack(fill='x', pady=3)
            b = BigButton(row, t, lb, command=lambda i=i: run_cmd(i), kind='accent', width=t.px(210))
            b.pack(side='left', padx=(0, 8))

    def refresh_bulk():
        eng = state['engine']
        opens, closes = [], []
        if isinstance(eng, Controller):
            for i in eng.peers:
                for c in i.cmds:
                    if c not in opens:
                        opens.append(c)
                for c in i.apps:
                    if c not in closes:
                        closes.append(c)
        sig = (tuple(opens), tuple(closes), t.name)
        if W.get('bulk_sig') == sig or not W.get('bulk_open'):
            return
        W['bulk_sig'] = sig
        for fr, labels, fn, kind, pre, empty in (
                (W['bulk_open'], opens, bulk_open, 'accent', 'Mở: ', 'Chưa có PC nào khai báo lệnh mở nhanh (Cài đặt trên máy PC).'),
                (W['bulk_close'], closes, bulk_close, 'err', 'Đóng: ', 'Chưa có PC nào khai báo chương trình cho phép đóng (Cài đặt trên máy PC).')):
            for c in fr.winfo_children():
                c.destroy()
            if not labels:
                tk.Label(fr, text=empty, bg=t.SURFACE, fg=t.MUTED, font=t.f_small, anchor='w').pack(fill='x')
                continue
            row = None
            for i, lb in enumerate(labels):
                if i % 3 == 0:
                    row = tk.Frame(fr, bg=t.SURFACE)
                    row.pack(fill='x', pady=3)
                BigButton(row, t, pre + lb, command=lambda lb=lb, fn=fn: fn(lb), kind=kind, width=t.px(230)).pack(side='left', padx=(0, 8))

    def set_level(msg, lv):
        state['lv'] = lv
        state['msg'] = msg
        tr = state['tray']
        if tr and tr.ok:
            tr.set_state('iConnect - ' + msg, lv)
        try:
            root.title('iConnect - ' + msg)
        except Exception:
            pass
        if lv == 'ok' and state.get('last_lv') != 'ok' and root.state() != 'withdrawn':
            toast(msg, 'ok')
        if lv == 'err' and state.get('last_lv') != 'err':
            toast(msg, 'err')
        state['last_lv'] = lv
        refresh_ui()

    def add_log(m):
        line = time.strftime('[%H:%M:%S] ') + m
        logs.append(line)
        lb = W.get('logbox')
        if lb:
            lb.configure(state='normal')
            lb.insert('end', line + '\n')
            lb.see('end')
            lb.configure(state='disabled')

    def refresh_qr(force=False):
        eng = state['engine']
        c = W.get('qrc')
        if not isinstance(eng, Controller) or not c:
            return
        w = eng.web
        if not force and w.invite_left() >= 60 and W.get('qr_drawn'):
            return
        ip = ips[0]
        if not ip[0].isdigit():
            qr_url_var.set('Không xác định được địa chỉ IP của máy này')
            return
        url = 'http://%s:%d/?t=%s' % (ip, WEB_PORT, w.new_invite())
        m = qr_encode(url)
        n = len(m)
        cell = max(5, int(6 * S))
        qz = 2
        px = (n + 2 * qz) * cell
        c.configure(width=px, height=px)
        c.delete('all')
        for y in range(n):
            row = m[y]
            for x in range(n):
                if row[x]:
                    c.create_rectangle((x + qz) * cell, (y + qz) * cell, (x + qz + 1) * cell,
                                       (y + qz + 1) * cell, fill='black', outline='black')
        W['qr_drawn'] = True
        qr_url_var.set('http://%s:%d' % (ip, WEB_PORT))

    def parse_my_cmds():
        box = W.get('cmds_box')
        txt = box.get('1.0', 'end') if box else cfg.get('cmds_text', '')
        return txt

    def save_cmds(*a):
        txt = parse_my_cmds()
        box = W.get('apps_box')
        atxt = box.get('1.0', 'end') if box else cfg.get('apps_text', DEFAULT_APPS)
        cfg['cmds_text'] = txt
        cfg['apps_text'] = atxt
        save_cfg(cfg)
        eng = state['engine']
        if isinstance(eng, Agent):
            eng.cmds = parse_cmds(txt)
            eng.apps = parse_apps(atxt)
            if eng.peer and not eng.peer.closed:
                eng.peer.post(eng.hello())
        toast('Đã lưu %d lệnh mở và %d chương trình cho phép đóng' % (len(parse_cmds(txt)), len(parse_apps(atxt))), 'ok')

    def start_engine():
        if not pw.get().strip():
            toast('Hãy đặt một mật khẩu (giống nhau trên mọi máy) ở trang Cài đặt.', 'warn', 5000)
            nav_select('settings')
            return False
        cfg.update(mode=mode.get(), pw=pw.get(), host=host.get().strip(), side=side.get(), edge=edge.get())
        save_cfg(cfg)
        if mode.get() == 'desk':
            eng = Controller(pw.get(), side.get(), edge.get(), log, status)
            eng.notify = lambda m, k: toast(m, k)
            eng.on_note = on_note
        else:
            eng = Agent(host.get().strip(), pw.get(), log, status, cfg.get('host_last', ''))
            eng.cmds = parse_cmds(cfg.get('cmds_text', cmds_text))
            eng.apps = parse_apps(cfg.get('apps_text', DEFAULT_APPS))
            eng.on_note = on_note
            eng.rev_enabled = bool(rev_on.get())

            def remember(ip):
                if cfg.get('host_last') != ip:
                    cfg['host_last'] = ip
                    save_cfg(cfg)
            eng.on_connected = remember
        eng.files.progress = progress
        state['engine'] = eng
        apply_opts()
        refresh_qr(True)
        set_level('Đang khởi động...', 'wait')
        eng.start()
        return True

    def stop_engine():
        eng = state['engine']
        close_view()
        if eng:
            eng.stop()
        state['engine'] = None
        W['qr_drawn'] = False
        if W.get('qrc'):
            W['qrc'].delete('all')
        set_level('Đã dừng', 'idle')

    def toggle_run():
        if state['engine']:
            stop_engine()
        else:
            start_engine()

    def pick_mode(k):
        if state['engine']:
            return
        mode.set(k)
        cfg['mode'] = k
        save_cfg(cfg)
        refresh_ui()

    def send_paths(paths):
        tg = target()
        eng = state['engine']
        if not tg:
            toast('Chưa có máy nào để gửi. Hãy bấm Kết nối và chờ trạng thái xanh lá.', 'warn')
            return
        if not paths:
            return
        if tg[0] == 'phone':
            eng.web.share(paths)
            add_log('Đang chuẩn bị file cho điện thoại...')
        else:
            eng.files.send_paths(current_peer(), paths)
            toast('Đang gửi %d mục...' % len(paths), 'info')

    def pick_files():
        p = filedialog.askopenfilenames(title='Chọn file cần gửi')
        if p:
            send_paths(p)

    def pick_dir():
        d = filedialog.askdirectory(title='Chọn thư mục cần gửi')
        if d:
            send_paths([d])

    def open_recv():
        os.makedirs(RECV_DIR, exist_ok=True)
        os.startfile(RECV_DIR)

    def send_text():
        tg = target()
        eng = state['engine']
        if not tg:
            return
        dlg = tk.Toplevel(root)
        dlg.title('Gửi chữ')
        dlg.configure(bg=t.BG)
        dlg.geometry('%dx%d' % (int(500 * S), int(320 * S)))
        dlg.transient(root)
        tk.Label(dlg, text='Gõ hoặc dán đoạn chữ cần gửi:', bg=t.BG, fg=t.TEXT, font=t.f_norm).pack(anchor='w', padx=14, pady=(12, 4))
        box = tk.Text(dlg, height=8, font=t.f_norm, relief='solid', bd=1, bg=t.SURFACE, fg=t.TEXT, insertbackground=t.TEXT)
        box.pack(fill='both', expand=True, padx=14)
        box.focus_set()

        def go():
            txt = box.get('1.0', 'end').strip()
            if not txt:
                return
            if tg[0] == 'phone':
                eng.web.note = txt
                add_log('Đã đặt đoạn chữ cho điện thoại, trên điện thoại bấm "Làm mới danh sách".')
            else:
                peer = current_peer()
                if peer:
                    peer.post({'t': 'clip', 'text': txt[:MAX_CLIP_TEXT]})
                    toast('Đã gửi chữ, bên kia bấm Ctrl+V để dán', 'ok')
            dlg.destroy()
        BigButton(dlg, t, 'Gửi', go, kind='ok', width=t.px(140)).pack(pady=12)

    def send_note(everyone=False):
        eng = state['engine']
        txt = note_var.get().strip()
        if not txt:
            toast('Hãy gõ nội dung tin nhắn', 'warn')
            return
        if isinstance(eng, Controller):
            tg = target()
            if everyone:
                n = eng.send_note(txt)
                toast('Đã gửi tin tới %d máy PC' % n, 'ok')
            elif tg and tg[0] == 'lap':
                eng.send_note(txt, tg[1])
                toast('Đã gửi tin tới %s' % tg[1].name, 'ok')
            else:
                toast('Hãy chọn một máy PC ở danh sách', 'warn')
                return
        elif isinstance(eng, Agent):
            if eng.send_note(txt):
                toast('Đã gửi tin tới máy chính', 'ok')
            else:
                toast('Chưa kết nối với máy chính', 'warn')
                return
        note_var.set('')

    def cast_screen(everyone):
        eng = state['engine']
        if not isinstance(eng, Controller):
            return
        tg = target()
        infos = list(eng.peers) if everyone else ([tg[1]] if tg and tg[0] == 'lap' else [])
        if not infos:
            toast('Hãy chọn một máy PC ở Trang chủ, hoặc bấm "Chiếu cho tất cả PC"', 'warn')
            return
        n = eng.cast_start(infos)
        toast('Đang chiếu màn hình máy chính cho %d máy PC' % n if n else 'Chưa có máy PC nào để chiếu',
              'ok' if n else 'warn')

    def cast_stop():
        eng = state['engine']
        if isinstance(eng, Controller):
            eng.cast_stop()
            toast('Đã dừng chiếu màn hình', 'info')

    def bulk_url():
        eng = state['engine']
        u = url_var.get().strip()
        if not isinstance(eng, Controller):
            return
        if not re.match(r'^https?://[^\s]+$', u):
            toast('Hãy gõ địa chỉ web bắt đầu bằng http:// hoặc https://', 'warn')
            return
        n = eng.open_url_all(u)
        toast('Đã yêu cầu %d máy PC mở trang web' % n, 'ok' if n else 'warn')

    def bulk_open(label):
        eng = state['engine']
        if isinstance(eng, Controller):
            n = eng.run_label_all(label)
            toast('Đã yêu cầu %d máy PC mở "%s"' % (n, label), 'ok' if n else 'warn')

    def bulk_close(label):
        eng = state['engine']
        if not isinstance(eng, Controller):
            return
        force = force_var.get()
        if not messagebox.askyesno(APP, 'Đóng "%s" trên TẤT CẢ máy PC?%s' % (
                label, '\n\nÉP ĐÓNG: bài chưa lưu sẽ mất.' if force else '\n\nChương trình sẽ được yêu cầu đóng bình thường (hỏi lưu nếu cần).')):
            return
        n = eng.close_app_all(label, force)
        toast('Đã yêu cầu %d máy PC đóng "%s"' % (n, label), 'ok' if n else 'warn')

    def media(action):
        tg = target()
        eng = state['engine']
        if isinstance(eng, Controller) and tg and tg[0] == 'lap':
            eng.send_media(tg[1], action)

    def run_cmd(i):
        tg = target()
        eng = state['engine']
        if isinstance(eng, Controller) and tg and tg[0] == 'lap':
            eng.run_cmd(tg[1], i)
            toast('Đã gửi lệnh mở tới %s' % tg[1].name, 'ok')

    def power(action):
        tg = target()
        eng = state['engine']
        if not (tg and tg[0] == 'lap' and isinstance(eng, Controller)):
            return
        info = tg[1]
        names = {'lock': 'khóa màn hình', 'off': 'TẮT MÁY (sau 30 giây)', 'restart': 'KHỞI ĐỘNG LẠI (sau 30 giây)',
                 'cancel': 'hủy lệnh tắt máy / khởi động lại'}
        if action in ('off', 'restart'):
            if not messagebox.askyesno(APP, 'Bạn chắc chắn muốn %s máy "%s"?\n\nBạn có thể hủy trong 30 giây '
                                       'bằng nút "Hủy lệnh".' % (names[action], info.name)):
                return
        info.peer.post({'t': 'pwr', 'a': action})
        toast('Đã gửi lệnh %s tới %s' % (names[action], info.name), 'ok')

    # ---- lịch sử clipboard ----
    def poll_clip():
        if not hist_on.get():
            return
        try:
            seq = user32.GetClipboardSequenceNumber()
        except Exception:
            return
        if seq == state['seq']:
            return
        state['seq'] = seq
        item = read_clipboard()
        if item and item[0] == 'text':
            txt = item[1]
            if txt and txt.strip() and (not hist or hist[0] != txt):
                hist.appendleft(txt[:2000])
                refresh_hist()

    def refresh_hist():
        lb = W.get('histbox')
        if not lb:
            return
        lb.delete(0, 'end')
        for h in hist:
            one = ' '.join(h.split())
            lb.insert('end', one[:90] + ('…' if len(one) > 90 else ''))

    def hist_paste():
        lb = W.get('histbox')
        if not lb:
            return
        sel = lb.curselection()
        if not sel or sel[0] >= len(hist):
            toast('Hãy chọn một mục trong danh sách', 'warn')
            return
        txt = list(hist)[sel[0]]
        if set_clip_text(txt):
            state['seq'] = user32.GetClipboardSequenceNumber()
            toast('Đã đưa lại vào clipboard, bấm Ctrl+V để dán', 'ok')

    def hist_clear():
        hist.clear()
        refresh_hist()

    # ---- xem màn hình ----
    view = {'win': None, 'lbl': None, 'img': None, 'sized': False, 'full': False, 'held': set(), 'ctl': None, 'mt': 0.0,
            'fit': 0, 'want': 0}

    def close_view():
        if view['win']:
            _release_keys()
            try:
                view['win'].destroy()
            except Exception:
                pass
        view['win'] = view['lbl'] = view['img'] = None
        view['sized'] = False
        view['full'] = False
        eng = state['engine']
        if isinstance(eng, Controller):
            try:
                eng.request_view(eng.view_info, False)
            except Exception:
                pass
        set_btn('b_view', text='Xem màn hình PC', icon='🖥')

    def _view_eng():
        eng = state['engine']
        return eng if isinstance(eng, Controller) and view['win'] else None

    def _release_keys():
        eng = _view_eng()
        for vk in list(view['held']):
            if eng:
                eng.view_input('ak', vk=vk, ex=0, d=0)
        view['held'].clear()

    def _ratio(e):
        """Đổi toạ độ chuột trong khung xem thành tỉ lệ 0..1 của màn hình máy kia."""
        lw, lh = max(1, view['lbl'].winfo_width()), max(1, view['lbl'].winfo_height())
        iw = view['img'].width() if view['img'] else lw
        ih = view['img'].height() if view['img'] else lh
        ox, oy = (lw - iw) / 2.0, (lh - ih) / 2.0
        return (max(0.0, min(1.0, (e.x - ox) / max(1, iw - 1))), max(0.0, min(1.0, (e.y - oy) / max(1, ih - 1))))

    def v_motion(e):
        eng = _view_eng()
        if not (eng and view['ctl'].get()):
            return
        now = time.time()
        if now - view['mt'] < 0.025:
            return
        view['mt'] = now
        x, y = _ratio(e)
        eng.view_input('am', x=round(x, 5), y=round(y, 5))

    def v_button(e, b, down):
        eng = _view_eng()
        if not (eng and view['ctl'].get()):
            return
        x, y = _ratio(e)
        eng.view_input('am', x=round(x, 5), y=round(y, 5))
        eng.view_input('ab', b=b, d=1 if down else 0)

    def v_wheel(e):
        eng = _view_eng()
        if not (eng and view['ctl'].get()):
            return
        eng.view_input('aw', v=int(e.delta))

    EXT_VK = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B, 0x5C, 0x5D, 0xA3, 0xA5, 0x6F, 0x90}

    def v_key(e, down):
        if e.keysym == 'F11':
            if down:
                view_fullscreen()
            return 'break'
        eng = _view_eng()
        if not (eng and view['ctl'].get()):
            return
        vk = int(e.keycode)
        if not (0 < vk < 255):
            return 'break'
        if down:
            view['held'].add(vk)
        else:
            view['held'].discard(vk)
        eng.view_input('ak', vk=vk, ex=1 if vk in EXT_VK else 0, d=1 if down else 0)
        return 'break'

    def view_resize_req(width):
        eng = _view_eng()
        if eng and eng.view_info:
            view['want'] = width
            eng.request_view(eng.view_info, True, width)

    def view_fullscreen(e=None):
        win = view['win']
        if not win:
            return
        view['full'] = not view['full']
        try:
            win.attributes('-fullscreen', view['full'])
        except Exception:
            pass
        view['sized'] = view['full']        # khi toàn màn hình không đổi kích thước theo ảnh
        view['fit'] = 0
        if view['full']:
            view['b_full'].configure(text='⛶ Thoát toàn màn hình (F11)')
            view_resize_req(max(640, min(1920, root.winfo_screenwidth()) // 4 * 4))
        else:
            view['b_full'].configure(text='⛶ Toàn màn hình (F11)')
            view_resize_req(VIEW_WIDTH)

    def view_toggle_ctl():
        view['ctl'].set(not view['ctl'].get())
        _release_keys()
        view['b_ctl'].configure(text='🖱 Điều khiển: BẬT' if view['ctl'].get() else '🖱 Điều khiển: TẮT (chỉ xem)')
        try:
            view['win'].focus_force()
        except Exception:
            pass

    def toggle_view():
        eng = state['engine']
        if view['win']:
            close_view()
            return
        tg = target()
        if not (isinstance(eng, Controller) and tg and tg[0] == 'lap'):
            return
        info = tg[1]
        win = tk.Toplevel(root)
        win.title('Màn hình của %s - bấm vào hình để điều khiển' % info.name)
        win.configure(bg='black')
        bar = tk.Frame(win, bg='#0f172a')
        bar.pack(fill='x', side='top')
        view['ctl'] = tk.BooleanVar(value=True)
        view['held'] = set()
        view['mt'] = 0.0
        view['full'] = False
        view['fit'] = 0
        view['want'] = VIEW_WIDTH
        bs = dict(bg='#1e293b', fg='white', activebackground='#334155', activeforeground='white', relief='flat',
                  bd=0, font=t.f_small, padx=10, pady=4, cursor='hand2', takefocus=0)
        view['b_full'] = tk.Button(bar, text='⛶ Toàn màn hình (F11)', command=view_fullscreen, **bs)
        view['b_full'].pack(side='left', padx=(6, 4), pady=3)
        view['b_ctl'] = tk.Button(bar, text='🖱 Điều khiển: BẬT', command=view_toggle_ctl, **bs)
        view['b_ctl'].pack(side='left', padx=4, pady=3)
        tk.Button(bar, text='✖ Đóng', command=close_view, **bs).pack(side='right', padx=6, pady=3)
        lbl = tk.Label(win, bg='black', text='Đang chờ hình ảnh...', fg='white', font=t.f_norm, takefocus=1)
        lbl.pack(fill='both', expand=True)
        win.protocol('WM_DELETE_WINDOW', close_view)
        lbl.bind('<Motion>', v_motion)
        lbl.bind('<B1-Motion>', v_motion)
        lbl.bind('<B3-Motion>', v_motion)
        for n, b in ((1, 'l'), (2, 'm'), (3, 'r')):
            lbl.bind('<ButtonPress-%d>' % n, lambda e, b=b: (win.focus_force(), v_button(e, b, True)))
            lbl.bind('<ButtonRelease-%d>' % n, lambda e, b=b: v_button(e, b, False))
        lbl.bind('<MouseWheel>', v_wheel)
        win.bind('<KeyPress>', lambda e: v_key(e, True))
        win.bind('<KeyRelease>', lambda e: v_key(e, False))
        win.bind('<FocusOut>', lambda e: _release_keys())
        view['win'], view['lbl'] = win, lbl
        set_btn('b_view', text='Đóng xem màn hình', icon='✖')
        eng.request_view(info, True)
        win.focus_force()

    def close_cast():
        if cast['win']:
            try:
                cast['win'].destroy()
            except Exception:
                pass
        cast['win'] = cast['lbl'] = cast['img'] = None

    def dismiss_cast(e=None):
        cast['dismissed'] = cast['gen']
        close_cast()

    def open_cast():
        win = tk.Toplevel(root)
        win.configure(bg='black')
        try:
            win.attributes('-fullscreen', True)
            win.attributes('-topmost', True)
        except Exception:
            pass
        lbl_ = tk.Label(win, bg='black', fg='#94a3b8', font=t.f_big, text='Đang chờ màn hình của máy chính...\n(Bấm Esc để tạm ẩn)')
        lbl_.pack(fill='both', expand=True)
        win.bind('<Escape>', dismiss_cast)
        win.protocol('WM_DELETE_WINDOW', dismiss_cast)
        win.focus_force()
        cast['win'], cast['lbl'] = win, lbl_

    def poll_cast():
        eng = state['engine']
        on = isinstance(eng, Agent) and eng.cast_on and eng.peer is not None
        if on:
            if eng.cast_gen != cast['dismissed'] and not cast['win']:
                cast['gen'] = eng.cast_gen
                open_cast()
            fr = eng.take_cast()
            if fr and cast['win']:
                try:
                    img = tk.PhotoImage(data=fr[2])
                    cast['lbl'].configure(image=img, text='')
                    cast['img'] = img
                except Exception:
                    pass
        elif cast['win']:
            close_cast()

    def poll_view():
        poll_cast()
        eng = state['engine']
        if view['win'] and isinstance(eng, Controller):
            fr = eng.take_frame()
            if fr:
                w, h, ppm = fr
                try:
                    img = tk.PhotoImage(data=ppm)
                    view['lbl'].configure(image=img, text='')
                    view['img'] = img
                    if not view['sized']:
                        view['win'].geometry('%dx%d' % (w, h + 36))
                        view['sized'] = True
                    if view['full'] and view['fit'] < 2:
                        lw, lh = view['lbl'].winfo_width(), view['lbl'].winfo_height()
                        if lh > 50 and (h > lh or w > lw):      # hình lớn hơn khung: xin hình nhỏ vừa khung
                            view['fit'] += 1
                            nw = int(w * min(lw / float(w), lh / float(h))) // 4 * 4
                            view_resize_req(max(320, nw))
                except Exception:
                    pass
        root.after(120, poll_view)

    # ---- cập nhật OTA ----
    def is_idle():
        eng = state['engine']
        if not eng:
            return True
        if eng.files.busy or eng.files.rx:
            return False
        if isinstance(eng, Controller) and eng.remote:
            return False
        if isinstance(eng, Agent) and eng.active:
            return False
        return True

    def get_updater():
        url = cfg.get('update_url', '')
        u = state['upd']
        if not u or u.base != normalize_update_url(url):
            u = state['upd'] = Updater(url, log)
        return u

    def apply_update():
        u = state['upd']
        if not (u and u.pending):
            return
        try:
            ver = u.apply()
            app_log('da cai ban %s, chuan bi mo lai' % ver)
        except Exception as e:
            log('Không cài được bản mới: %s' % e)
            u.pending = None
            return
        was = state['engine'] is not None
        eng = state['engine']
        if eng:
            eng.stop()
        tr = state['tray']
        if tr:
            tr.remove()
        try:
            relaunch(['--updated'] + (['--auto'] if was else []))
        except Exception as e:
            log('Đã cập nhật lên %s, hãy mở lại iConnect (%s)' % (ver, e))
            return
        os._exit(0)

    def update_worker():
        time.sleep(25)
        while not state['quit']:
            manual = state.get('manual', False)
            if manual or cfg.get('auto_update', True):
                if not cfg.get('update_url', '').strip():
                    cfg['update_url'] = DEFAULT_UPDATE_URL
                st, msg = get_updater().check()
                if st == 'staged':
                    ui_q.put(('upd', 'Đã tải bản %s, đang cài đặt...' % msg if manual else
                              'Đã tải bản %s, sẽ cài khi máy rảnh...' % msg))
                    if manual:
                        state['ok_now'] = True
                else:
                    ui_q.put(('upd', msg))
                if manual:
                    ui_q.put(('updtoast', (st, msg)))
                state['manual'] = False
            upd_evt.wait(6 * 3600)
            upd_evt.clear()

    def check_now():
        if not cfg.get('update_url', '').strip():
            cfg['update_url'] = DEFAULT_UPDATE_URL
            save_cfg(cfg)
        state['manual'] = True
        upd_var.set('Đang kiểm tra bản mới...')
        upd_evt.set()

    # ---- lối tắt ----
    def make_shortcuts_async(announce=True):
        def run():
            try:
                ok = create_shortcuts()
            except Exception as e:
                ok = False
                log('Không tạo được biểu tượng: %s' % e)
            cfg['shortcut_done'] = bool(ok)
            save_cfg(cfg)
            if announce or not ok:
                toast('Đã tạo biểu tượng iConnect ngoài màn hình và trong Start Menu' if ok
                      else 'Chưa tạo được biểu tượng ngoài màn hình', 'ok' if ok else 'warn')
        threading.Thread(target=run, daemon=True).start()

    # ---- thoát / khay hệ thống ----
    def do_quit():
        state['quit'] = True
        eng = state['engine']
        if eng:
            eng.stop()
        tr = state['tray']
        if tr:
            tr.remove()
        try:
            root.destroy()
        except Exception:
            pass

    def ask_quit():
        if messagebox.askyesno(APP, 'Thoát hẳn iConnect?\n\nMáy sẽ ngừng chia sẻ chuột, bàn phím và file.'):
            do_quit()

    def show_window():
        root.deiconify()
        root.lift()
        try:
            root.focus_force()
        except Exception:
            pass

    def on_tray(cmd):
        ui_q.put(('cmd', cmd))

    def on_close_btn():
        """Bấm X: ẩn xuống khay hệ thống, ứng dụng vẫn chạy ngầm."""
        tr = state['tray']
        if tr and tr.ok:
            root.withdraw()
            if not cfg.get('tray_tip'):
                cfg['tray_tip'] = True
                save_cfg(cfg)
                messagebox.showinfo(APP, 'iConnect vẫn đang chạy ngầm ở khay hệ thống (góc phải thanh tác vụ, '
                                    'có thể nằm trong mũi tên ^).\n\nNhấp đúp biểu tượng để mở lại. '
                                    'Chuột phải biểu tượng, chọn "Thoát hẳn" để tắt hoàn toàn.')
        else:
            root.iconify()

    def popup_note(name, text):
        try:
            win = tk.Toplevel(root)
            win.title('Tin nhắn từ %s' % name)
            win.configure(bg=t.SURFACE)
            win.attributes('-topmost', True)
            ww, wh = int(400 * S), int(190 * S)
            win.geometry('%dx%d+%d+%d' % (ww, wh, root.winfo_screenwidth() - ww - int(20 * S),
                                          root.winfo_screenheight() - wh - int(80 * S)))
            tk.Label(win, text='💬  %s' % name, bg=t.SURFACE, fg=t.PRIMARY, font=t.f_big, anchor='w').pack(fill='x', padx=16, pady=(14, 4))
            tk.Label(win, text=text, bg=t.SURFACE, fg=t.TEXT, font=t.f_norm, wraplength=ww - int(40 * S),
                     justify='left', anchor='nw').pack(fill='both', expand=True, padx=16)
            BigButton(win, t, 'Đã đọc', win.destroy, kind='primary', width=t.px(120)).pack(pady=10)
            win.after(20000, lambda: win.winfo_exists() and win.destroy())
            try:
                import winsound
                winsound.MessageBeep()
            except Exception:
                pass
        except Exception:
            pass

    # ================= dựng giao diện =================
    def scroll_frame(parent):
        """Khung cuộn dọc. Trả về khung bên trong để đặt nội dung."""
        cv = tk.Canvas(parent, bg=t.BG, highlightthickness=0)
        vs = ttk.Scrollbar(parent, orient='vertical', command=cv.yview)
        inner = tk.Frame(cv, bg=t.BG)
        wid = cv.create_window((0, 0), window=inner, anchor='nw')
        inner.bind('<Configure>', lambda e: cv.configure(scrollregion=cv.bbox('all')))
        cv.bind('<Configure>', lambda e: cv.itemconfigure(wid, width=e.width))
        cv.configure(yscrollcommand=vs.set)
        vs.pack(side='right', fill='y')
        cv.pack(side='left', fill='both', expand=True)

        def wheel(e):
            cv.yview_scroll(int(-e.delta / 120), 'units')
        cv.bind('<Enter>', lambda e: cv.bind_all('<MouseWheel>', wheel))
        cv.bind('<Leave>', lambda e: cv.unbind_all('<MouseWheel>'))
        return inner

    def title(parent, text, sub=None):
        tk.Label(parent, text=text, bg=t.BG, fg=t.TEXT, font=t.f_title, anchor='w').pack(fill='x', padx=t.PAD, pady=(t.PAD, 0))
        if sub:
            tk.Label(parent, text=sub, bg=t.BG, fg=t.MUTED, font=t.f_small, anchor='w', justify='left',
                     wraplength=t.px(700)).pack(fill='x', padx=t.PAD, pady=(0, 8))

    def card(parent, ttl=None, sub=None):
        c = Card(parent, t, ttl, sub)
        c.pack(fill='x', padx=t.PAD, pady=(0, t.px(12)))
        return c

    def lbl(parent, text, muted=False, bold=False, **kw):
        return tk.Label(parent, text=text, bg=parent.cget('bg'), fg=t.MUTED if muted else t.TEXT,
                        font=t.f_bold if bold else (t.f_small if muted else t.f_norm), anchor='w', **kw)

    def check(parent, text, var, cmd=None):
        return tk.Checkbutton(parent, text=text, variable=var, command=cmd, bg=parent.cget('bg'), fg=t.TEXT,
                              activebackground=parent.cget('bg'), activeforeground=t.TEXT, selectcolor=t.SURFACE2,
                              font=t.f_norm, anchor='w')

    def entry(parent, var, width=30, show=None):
        return tk.Entry(parent, textvariable=var, font=t.f_norm, relief='solid', bd=1, width=width, show=show,
                        bg=t.SURFACE2, fg=t.TEXT, insertbackground=t.TEXT, highlightthickness=0)

    def spin(parent, var, lo, hi, step, width=6):
        return tk.Spinbox(parent, from_=lo, to=hi, increment=step, textvariable=var, width=width, font=t.f_norm,
                          bg=t.SURFACE2, fg=t.TEXT, buttonbackground=t.LINE, relief='solid', bd=1,
                          insertbackground=t.TEXT)

    def build_home(f):
        title(f, 'Trang chủ', 'Kết nối các máy trong lớp để dùng chung một chuột, một bàn phím.')
        W['sc'] = StatusCard(f, t)
        W['sc'].pack(fill='x', padx=t.PAD, pady=(0, t.px(12)))
        W['nopw'] = tk.Label(f, text='⚠  Chưa đặt mật khẩu. Vào Cài đặt để đặt một mật khẩu giống nhau trên mọi máy.',
                             bg=t.WARN_L, fg=t.TEXT, font=t.f_small, anchor='w', padx=12, pady=8)
        W['nopw_anchor'] = anchor = tk.Frame(f, bg=t.BG, height=1)
        anchor.pack(fill='x')
        c = card(f, 'Máy này là máy nào?')
        row = tk.Frame(c.body, bg=t.SURFACE)
        row.pack(fill='x', pady=(8, 0))
        W['role_desk'] = BigButton(row, t, 'Máy chính (có chuột, bàn phím)', lambda: pick_mode('desk'), icon='🖥',
                                   kind='primary', width=t.px(330))
        W['role_desk'].pack(side='left', padx=(0, 10))
        W['role_lap'] = BigButton(row, t, 'PC được điều khiển', lambda: pick_mode('lap'), icon='💻',
                                  kind='ghost', width=t.px(260))
        W['role_lap'].pack(side='left')
        row2 = tk.Frame(f, bg=t.BG)
        row2.pack(fill='x', padx=t.PAD, pady=(0, t.px(12)))
        W['b_start'] = BigButton(row2, t, 'Kết nối', toggle_run, icon='▶', kind='ok', big=True, width=t.px(240))
        W['b_start'].pack(side='left', padx=(0, 10))
        vw = tk.Frame(row2, bg=t.BG)
        W['desk_only_view'] = vw
        W['desk_only_view_pk'] = dict(side='left')
        W['b_view'] = BigButton(vw, t, 'Xem màn hình PC', toggle_view, icon='🖥', kind='accent', big=True, width=t.px(260))
        W['b_view'].pack()
        c2 = card(f, 'Các máy đang kết nối', 'Bấm vào một máy để chọn làm nơi gửi file, nhắn tin, điều khiển.')
        W['devlist'] = DeviceList(c2.body, t)
        W['devlist'].pack(fill='x')

    def build_share(f):
        title(f, 'Gửi file', 'Kéo file hoặc thư mục vào ô bên dưới. Có thể gửi cho máy PC hoặc cho điện thoại.')
        c = card(f)
        W['drop'] = DropZone(c.body, t)
        W['drop'].pack(fill='x')
        trow = tk.Frame(c.body, bg=t.SURFACE)
        trow.pack(fill='x', pady=(12, 0))
        lbl(trow, 'Gửi tới:').pack(side='left')
        W['target_cb'] = ttk.Combobox(trow, textvariable=target_var, state='readonly', width=36, font=t.f_norm)
        W['target_cb'].pack(side='left', padx=(8, 0))
        W['target_cb'].bind('<<ComboboxSelected>>', lambda e: refresh_ui())
        tk.Label(c.body, textvariable=prog_var, bg=t.SURFACE, fg=t.MUTED, font=t.f_small, anchor='w').pack(fill='x', pady=(10, 2))
        W['prog_bar'] = ttk.Progressbar(c.body, style='G.Horizontal.TProgressbar', maximum=100, mode='determinate')
        W['prog_bar'].pack(fill='x')
        W['prog_bar']['value'] = prog['v']
        brow = tk.Frame(c.body, bg=t.SURFACE)
        brow.pack(fill='x', pady=(14, 0))
        W['b_file'] = BigButton(brow, t, 'Gửi file', pick_files, icon='📄', width=t.px(150))
        W['b_dir'] = BigButton(brow, t, 'Gửi thư mục', pick_dir, icon='📁', width=t.px(170))
        W['b_txt'] = BigButton(brow, t, 'Gửi chữ', send_text, icon='💬', width=t.px(140))
        W['b_open'] = BigButton(brow, t, 'Mở thư mục đã nhận', open_recv, icon='📂', kind='ghost', width=t.px(230))
        for b in (W['b_file'], W['b_dir'], W['b_txt'], W['b_open']):
            b.pack(side='left', padx=(0, 8))
        c2 = card(f, 'Lịch sử clipboard', 'Các đoạn chữ bạn đã sao chép gần đây. Chọn một mục rồi bấm "Dùng lại".')
        lw = tk.Frame(c2.body, bg=t.SURFACE)
        lw.pack(fill='x')
        W['histbox'] = tk.Listbox(lw, height=6, font=t.f_norm, bg=t.SURFACE2, fg=t.TEXT, relief='solid', bd=1,
                                  selectbackground=t.PRIMARY, selectforeground='white', activestyle='none',
                                  highlightthickness=0)
        W['histbox'].pack(fill='x')
        hb = tk.Frame(c2.body, bg=t.SURFACE)
        hb.pack(fill='x', pady=(8, 0))
        BigButton(hb, t, 'Dùng lại', hist_paste, icon='📋', width=t.px(150)).pack(side='left', padx=(0, 8))
        BigButton(hb, t, 'Xóa lịch sử', hist_clear, kind='ghost', width=t.px(150)).pack(side='left')
        refresh_hist()

    def build_tools(f):
        title(f, 'Công cụ lớp học', 'Nhắn tin, chỉnh âm thanh, mở nhanh bài giảng và điều khiển nguồn các máy PC.')
        c = card(f, 'Nhắn tin', 'Tin hiện ngay trên màn hình máy nhận, kèm tiếng báo.')
        e = entry(c.body, note_var, width=60)
        e.pack(fill='x', pady=(6, 8), ipady=4)
        e.bind('<Return>', lambda ev: send_note(False))
        r = tk.Frame(c.body, bg=t.SURFACE)
        r.pack(fill='x')
        W['b_note'] = BigButton(r, t, 'Gửi máy đang chọn', lambda: send_note(False), icon='💬', width=t.px(240))
        W['b_note'].pack(side='left', padx=(0, 8))
        W['b_note_all'] = BigButton(r, t, 'Gửi tất cả PC', lambda: send_note(True), icon='📢', kind='accent', width=t.px(220))
        W['b_note_all'].pack(side='left')
        cc = card(f, 'Chiếu màn hình máy chính lên máy PC', 'Học sinh thấy màn hình của bạn toàn màn hình trên máy PC. Máy PC bấm Esc để tạm ẩn.')
        rc_ = tk.Frame(cc.body, bg=t.SURFACE)
        rc_.pack(fill='x', pady=(6, 0))
        W['b_cast_sel'] = BigButton(rc_, t, 'Chiếu cho PC đang chọn', lambda: cast_screen(False), icon='📺', kind='accent', width=t.px(290))
        W['b_cast_all'] = BigButton(rc_, t, 'Chiếu cho tất cả PC', lambda: cast_screen(True), icon='📡', kind='primary', width=t.px(270))
        W['b_cast_stop'] = BigButton(rc_, t, 'Dừng chiếu', cast_stop, icon='■', kind='err', width=t.px(170))
        for b in (W['b_cast_sel'], W['b_cast_all'], W['b_cast_stop']):
            b.pack(side='left', padx=(0, 8))
        cb = card(f, 'Mở và đóng chương trình hàng loạt (tất cả PC)',
                  'Máy PC chỉ mở và đóng được những mục do chính máy PC đó khai báo trong Cài đặt, nên an toàn.')
        ur_ = tk.Frame(cb.body, bg=t.SURFACE)
        ur_.pack(fill='x', pady=(6, 6))
        lbl(ur_, 'Trang web:').pack(side='left')
        eu = entry(ur_, url_var, width=44)
        eu.pack(side='left', padx=8, ipady=4)
        W['b_url_all'] = BigButton(ur_, t, 'Mở trên tất cả PC', bulk_url, icon='🌐', width=t.px(230))
        W['b_url_all'].pack(side='left')
        lbl(cb.body, 'Mở chương trình (nút có cùng tên trên các máy PC):', bold=True).pack(fill='x', pady=(6, 2))
        W['bulk_open'] = tk.Frame(cb.body, bg=t.SURFACE)
        W['bulk_open'].pack(fill='x')
        lbl(cb.body, 'Đóng chương trình:', bold=True).pack(fill='x', pady=(10, 2))
        W['bulk_close'] = tk.Frame(cb.body, bg=t.SURFACE)
        W['bulk_close'].pack(fill='x')
        check(cb.body, 'Ép đóng ngay (bài chưa lưu sẽ mất)', force_var).pack(fill='x', pady=(8, 0))
        W['bulk_sig'] = None
        c2 = card(f, 'Âm lượng và nhạc trên PC đang chọn')
        r2 = tk.Frame(c2.body, bg=t.SURFACE)
        r2.pack(fill='x', pady=(6, 0))
        for key, txt, ic, act in (('m_vd', 'Nhỏ', '🔉', 'vol_down'), ('m_mute', 'Tắt tiếng', '🔇', 'mute'),
                                  ('m_vu', 'Lớn', '🔊', 'vol_up'), ('m_prev', '', '⏮', 'prev'),
                                  ('m_play', '', '⏯', 'play'), ('m_next', '', '⏭', 'next')):
            W[key] = BigButton(r2, t, txt, lambda a=act: media(a), icon=ic, kind='ghost', width=t.px(120 if txt else 70))
            W[key].pack(side='left', padx=(0, 6))
        c3 = card(f, 'Mở nhanh trên PC đang chọn', 'Danh sách do chính máy PC đó cài đặt, máy chính chỉ chọn được những mục này.')
        W['cmd_frame'] = tk.Frame(c3.body, bg=t.SURFACE)
        W['cmd_frame'].pack(fill='x', pady=(6, 0))
        W['cmd_sig'] = None
        c4 = card(f, 'Nguồn máy PC đang chọn')
        r4 = tk.Frame(c4.body, bg=t.SURFACE)
        r4.pack(fill='x', pady=(6, 0))
        W['p_lock'] = BigButton(r4, t, 'Khóa màn hình', lambda: power('lock'), icon='🔒', width=t.px(190))
        W['p_restart'] = BigButton(r4, t, 'Khởi động lại', lambda: power('restart'), icon='🔄', kind='accent', width=t.px(190))
        W['p_off'] = BigButton(r4, t, 'Tắt máy', lambda: power('off'), icon='⏻', kind='err', width=t.px(150))
        W['p_cancel'] = BigButton(r4, t, 'Hủy lệnh', lambda: power('cancel'), icon='✖', kind='ghost', width=t.px(150))
        for b in (W['p_lock'], W['p_restart'], W['p_off'], W['p_cancel']):
            b.pack(side='left', padx=(0, 8))
        lbl(c4.body, 'Tắt máy và khởi động lại có 30 giây để hủy.', muted=True).pack(fill='x', pady=(8, 0))

    def build_phone(f):
        title(f, 'Điện thoại', 'Quét mã QR để gửi và nhận file, điều khiển trình chiếu bằng điện thoại (iPhone hoặc Android).')
        pf = tk.Frame(f, bg=t.BG)
        W['desk_only_phone'] = pf
        W['desk_only_phone_pk'] = dict(fill='x')
        c = Card(pf, t)
        c.pack(fill='x', padx=t.PAD, pady=(0, t.px(12)))
        row = tk.Frame(c.body, bg=t.SURFACE)
        row.pack(fill='x')
        W['qrc'] = tk.Canvas(row, bg='white', highlightthickness=1, highlightbackground=t.LINE)
        W['qrc'].pack(side='left', padx=(0, 18))
        col = tk.Frame(row, bg=t.SURFACE)
        col.pack(side='left', fill='both', expand=True)
        tk.Label(col, text='Quét mã bằng camera điện thoại', bg=t.SURFACE, fg=t.ACCENT, font=t.f_big, anchor='w').pack(fill='x')
        for i, s_ in enumerate(('Điện thoại và máy tính dùng cùng Wi-Fi.', 'Mở camera, hướng vào mã QR, bấm vào liên kết hiện ra.',
                                'Gửi ảnh, file lên máy tính hoặc tải file về. Có cả nút điều khiển trình chiếu.')):
            tk.Label(col, text='%d.  %s' % (i + 1, s_), bg=t.SURFACE, fg=t.TEXT, font=t.f_norm, anchor='w',
                     justify='left', wraplength=t.px(420)).pack(fill='x', pady=2)
        tk.Label(col, textvariable=qr_url_var, bg=t.SURFACE, fg=t.MUTED, font=t.f_small, anchor='w').pack(fill='x', pady=(8, 0))
        BigButton(col, t, 'Tạo mã QR mới', lambda: refresh_qr(True), icon='🔄', kind='accent', width=t.px(200)).pack(anchor='w', pady=(8, 0))
        tk.Label(col, text='Mã tự đổi sau 10 phút để an toàn.', bg=t.SURFACE, fg=t.MUTED, font=t.f_small).pack(anchor='w', pady=(6, 0))
        W['phone_hint'] = tk.Label(f, text='Trang này dành cho Máy chính. Máy PC được điều khiển không dùng mã QR.',
                                   bg=t.BG, fg=t.MUTED, font=t.f_norm)

    def build_settings(f):
        title(f, 'Cài đặt')
        c = card(f, 'Kết nối')
        lbl(c.body, 'Mật khẩu chung (đặt giống nhau trên mọi máy)').pack(fill='x', pady=(6, 0))
        pr = tk.Frame(c.body, bg=t.SURFACE)
        pr.pack(fill='x', pady=(4, 0))
        W['pw_entry'] = entry(pr, pw, width=28, show='•')
        W['pw_entry'].pack(side='left', ipady=4)
        check(pr, 'Hiện mật khẩu', showpw, lambda: W['pw_entry'].configure(show='' if showpw.get() else '•')).pack(side='left', padx=10)
        pw.trace_add('write', lambda *a: (cfg.update(pw=pw.get()), save_cfg(cfg)))
        dopts = tk.Frame(c.body, bg=t.SURFACE)
        W['desk_opts'] = dopts
        lbl(dopts, 'Địa chỉ IP của máy chính (máy PC tự tìm được, chỉ cần khi nối qua Internet):', muted=True).pack(fill='x', pady=(10, 0))
        tk.Label(dopts, text='    '.join(ips), bg=t.SURFACE2, fg=t.OK, font=t.f_bold, anchor='w', padx=8, pady=6).pack(fill='x', pady=(2, 8))
        sr = tk.Frame(dopts, bg=t.SURFACE)
        sr.pack(fill='x')
        lbl(sr, 'PC 1 đặt ở bên nào của máy chính?').pack(side='left')
        W['side_btns'] = {}

        def pick_side(v):
            side.set(v)
            save_opts()
            for k, b in W['side_btns'].items():
                b.set_kind('primary' if k == v else 'ghost')
        for k, text in (('left', '◀  Bên trái'), ('right', 'Bên phải  ▶')):
            b = BigButton(sr, t, text, lambda v=k: pick_side(v), kind='primary' if side.get() == k else 'ghost', width=t.px(150))
            b.pack(side='left', padx=(10, 0))
            W['side_btns'][k] = b
        check(dopts, 'Chuyển sang máy PC khi đưa chuột sát mép màn hình', edge).pack(fill='x', pady=(8, 0))
        orow = tk.Frame(dopts, bg=t.SURFACE)
        orow.pack(fill='x', pady=(4, 0))
        lbl(orow, 'Chặn ở góc màn hình:').pack(side='left')
        spin(orow, corner, 0, 300, 10).pack(side='left', padx=6)
        lbl(orow, 'px     Chờ ở mép trước khi chuyển:').pack(side='left', padx=(10, 0))
        spin(orow, delay, 0, 2000, 50).pack(side='left', padx=6)
        lbl(orow, 'ms').pack(side='left')
        check(dopts, 'Tự tắt chuyển chuột khi máy đang chạy toàn màn hình (PowerPoint, video)', pause_fs).pack(fill='x', pady=(4, 0))
        lopts = tk.Frame(c.body, bg=t.SURFACE)
        W['lap_opts'] = lopts
        lbl(lopts, 'Địa chỉ IP máy chính (để TRỐNG = tự động tìm trong mạng)').pack(fill='x', pady=(10, 0))
        entry(lopts, host, width=28).pack(anchor='w', pady=(4, 0), ipady=4)
        check(lopts, 'Giữ máy không tắt màn hình, không ngủ khi đang kết nối', keep_awake).pack(fill='x', pady=(8, 0))
        check(lopts, 'Luôn vẽ thêm con trỏ chuột khi máy này được điều khiển (bật nếu không thấy con trỏ)', soft_on).pack(fill='x', pady=(4, 0))
        check(lopts, 'Cho phép chuột/bàn phím cắm vào máy này điều khiển cả máy chính (đưa chuột chạm mép quay về máy chính; Ctrl+Alt+F12 để về)', rev_on).pack(fill='x', pady=(4, 0))
        c2 = card(f, 'Lệnh mở nhanh (dành cho máy PC được điều khiển)',
                  'Mỗi dòng: Tên nút | đường dẫn hoặc địa chỉ web. Máy chính chỉ chọn được các dòng này, không gõ lệnh tùy ý.')
        W['cmds_box'] = tk.Text(c2.body, height=5, font=t.f_norm, relief='solid', bd=1, bg=t.SURFACE2, fg=t.TEXT,
                                insertbackground=t.TEXT, wrap='none')
        W['cmds_box'].insert('1.0', cfg.get('cmds_text', cmds_text))
        W['cmds_box'].pack(fill='x', pady=(6, 6))
        lbl(c2.body, 'Chương trình cho phép máy chính ĐÓNG từ xa. Mỗi dòng: Tên nút | tên1.exe, tên2.exe', muted=True).pack(fill='x', pady=(4, 0))
        W['apps_box'] = tk.Text(c2.body, height=4, font=t.f_norm, relief='solid', bd=1, bg=t.SURFACE2, fg=t.TEXT,
                                insertbackground=t.TEXT, wrap='none')
        W['apps_box'].insert('1.0', cfg.get('apps_text', DEFAULT_APPS))
        W['apps_box'].pack(fill='x', pady=(4, 6))
        BigButton(c2.body, t, 'Lưu danh sách', save_cmds, icon='💾', width=t.px(190)).pack(anchor='w')
        c3 = card(f, 'Khởi động và cập nhật')
        check(c3.body, 'Tự chạy cùng Windows (thu nhỏ xuống khay và tự kết nối)', startup, lambda: set_startup(startup.get())).pack(fill='x')
        check(c3.body, 'Tự động tìm và kết nối ngay khi mở iConnect', autostart,
              lambda: (cfg.update(autostart=autostart.get()), save_cfg(cfg))).pack(fill='x')
        check(c3.body, 'Tự cập nhật ngầm khi có bản mới (qua GitHub, có kiểm tra chữ ký số)', auto_upd,
              lambda: (cfg.update(auto_update=auto_upd.get()), save_cfg(cfg))).pack(fill='x')
        check(c3.body, 'Lưu lịch sử clipboard (chỉ lưu trong bộ nhớ, tắt ứng dụng là mất)', hist_on).pack(fill='x')
        ur = tk.Frame(c3.body, bg=t.SURFACE)
        ur.pack(fill='x', pady=(8, 0))
        BigButton(ur, t, 'Kiểm tra bản mới', check_now, icon='🔄', width=t.px(230)).pack(side='left')
        lbl(ur, '  Bấm là tự tải và cài nếu có bản mới.').pack(side='left')
        tk.Label(c3.body, textvariable=upd_var, bg=t.SURFACE, fg=t.MUTED, font=t.f_small, anchor='w').pack(fill='x', pady=(4, 0))
        c4 = card(f, 'Giao diện và biểu tượng')
        r4 = tk.Frame(c4.body, bg=t.SURFACE)
        r4.pack(fill='x', pady=(6, 0))
        BigButton(r4, t, 'Đổi sáng / tối', toggle_theme, icon='🌓', kind='ghost', width=t.px(190)).pack(side='left', padx=(0, 8))
        BigButton(r4, t, 'Tạo biểu tượng ngoài màn hình', lambda: make_shortcuts_async(True), icon='🖼', kind='ghost', width=t.px(310)).pack(side='left', padx=(0, 8))
        BigButton(r4, t, 'Thoát hẳn', ask_quit, icon='⏻', kind='err', width=t.px(150)).pack(side='left')
        c5 = card(f, 'Phím tắt trên máy chính')
        KeyHint(c5.body, t, [('Ctrl+Alt+F12', 'Chuyển qua / về máy PC'), ('Ctrl+Alt+1 … 9', 'Chọn máy PC số 1 … 9'),
                             ('Ctrl+Alt+0', 'Về máy chính'), ('Ctrl+Alt+L', 'Khóa chuột ở máy chính'),
                             ('Ctrl+Alt+P', 'Chế độ trình chiếu (tắt tự chuyển)')]).pack(anchor='w', pady=(6, 0))
        c6 = card(f, 'Nhật ký hoạt động')
        W['logbox'] = tk.Text(c6.body, height=9, state='disabled', wrap='word', font=t.f_small, relief='solid', bd=1,
                              bg=t.SURFACE2, fg=t.TEXT)
        W['logbox'].pack(fill='x', pady=(6, 0))
        W['logbox'].configure(state='normal')
        for line in logs:
            W['logbox'].insert('end', line + '\n')
        W['logbox'].see('end')
        W['logbox'].configure(state='disabled')

    def build_about(f):
        title(f, 'Giới thiệu')
        c = card(f)
        tk.Label(c.body, text='iConnect', bg=t.SURFACE, fg=t.PRIMARY, font=(t.family, int(30), 'bold')).pack(anchor='w')
        tk.Label(c.body, text='Một chuột, một bàn phím, nhiều máy tính', bg=t.SURFACE, fg=t.MUTED, font=t.f_norm).pack(anchor='w', pady=(0, 10))
        tk.Label(c.body, text='Phiên bản %s' % APP_VERSION, bg=t.SURFACE, fg=t.TEXT, font=t.f_bold).pack(anchor='w')
        BigButton(c.body, t, 'Kiểm tra bản mới', check_now, icon='🔄', width=t.px(230)).pack(anchor='w', pady=(6, 4))
        tk.Label(c.body, textvariable=upd_var, bg=t.SURFACE, fg=t.MUTED, font=t.f_small, anchor='w').pack(anchor='w')
        tk.Label(c.body, text='Tác giả: %s' % AUTHOR, bg=t.SURFACE, fg=t.TEXT, font=t.f_norm, wraplength=t.px(620),
                 justify='left').pack(anchor='w', pady=(6, 0))
        tk.Label(c.body, text='Điện thoại: %s' % AUTHOR_PHONE, bg=t.SURFACE, fg=t.TEXT, font=t.f_norm).pack(anchor='w')
        tk.Label(c.body, text='Dùng chung chuột, bàn phím, clipboard và file giữa các máy PC trong lớp. '
                 'Dữ liệu được mã hóa. Có thể gửi file bằng điện thoại qua mã QR.', bg=t.SURFACE, fg=t.MUTED,
                 font=t.f_small, wraplength=t.px(620), justify='left').pack(anchor='w', pady=(10, 0))

    ITEMS = [('home', '🏠', 'Trang chủ', 'Ctrl+1'), ('share', '📤', 'Gửi file', 'Ctrl+2'),
             ('tools', '🧰', 'Công cụ', 'Ctrl+3'), ('phone', '📱', 'Điện thoại', 'Ctrl+4'),
             ('settings', '⚙', 'Cài đặt', 'Ctrl+5'), ('about', 'ℹ', 'Giới thiệu', 'F1')]
    BUILDERS = {'home': build_home, 'share': build_share, 'tools': build_tools, 'phone': build_phone,
                'settings': build_settings, 'about': build_about}

    def nav_select(key):
        if W.get('nav'):
            W['nav'].select(key)

    def on_page(key):
        state['page'] = key
        W['pages'].show(key)
        if key == 'phone':
            refresh_qr(False)
        refresh_ui()

    def build_ui():
        for c in list(root.winfo_children()):
            if not isinstance(c, tk.Toplevel):
                c.destroy()
        for k in list(W):
            W.pop(k)
        t.apply(root)
        shell = tk.Frame(root, bg=t.BG)
        shell.pack(fill='both', expand=True)
        W['shell'] = shell
        host_f = tk.Frame(shell, bg=t.BG)
        foot = tk.Label(host_f, text='iConnect %s  ·  Tác giả: %s  ·  ĐT: %s' % (APP_VERSION, AUTHOR, AUTHOR_PHONE),
                        bg=t.SURFACE2, fg=t.MUTED, font=t.f_small, anchor='w', padx=t.PAD, pady=t.px(5))
        foot.pack(side='bottom', fill='x')
        W['pages'] = Pages(host_f)
        W['nav'] = SideNav(shell, t, ITEMS, on_page)
        W['nav'].pack(side='left', fill='y')
        host_f.pack(side='left', fill='both', expand=True)
        for key, _, _, _ in ITEMS:
            pf = W['pages'].add(key)
            BUILDERS[key](scroll_frame(pf))
        W['toast'] = Toast(root, t)
        if not state['dnd']:
            try:
                state['dnd'] = enable_dnd(root, send_paths)
            except Exception as e:
                log('Không bật được kéo-thả: %s' % e)
        W['nav'].select(state['page'])
        refresh_ui()
        refresh_qr(True)

    def toggle_theme():
        t.toggle()
        cfg['theme'] = t.name
        save_cfg(cfg)
        root.after(50, build_ui)

    # ---- vòng lặp giao diện ----
    def pump():
        try:
            while True:
                k, v = ui_q.get_nowait()
                if k == 'log':
                    add_log(v)
                elif k == 'st':
                    set_level(*v)
                elif k == 'updtoast':
                    st, msg = v
                    if st == 'uptodate':
                        toast('Bạn đang dùng bản mới nhất (%s).' % APP_VERSION, 'ok', 4000)
                    elif st == 'error':
                        toast('Không kiểm tra được: %s' % msg, 'warn', 6000)
                    elif st == 'staged':
                        toast('Có bản mới %s, đang cài và tự mở lại...' % msg, 'ok', 5000)
                elif k == 'upd':
                    upd_var.set('Phiên bản %s · %s' % (APP_VERSION, v))
                elif k == 'prog':
                    prog['v'] = max(0, min(100, v[0] * 100))
                    if W.get('prog_bar'):
                        W['prog_bar']['value'] = prog['v']
                    prog_var.set(v[1])
                    if v[0] >= 1 and v[1]:
                        toast(v[1], 'ok')
                elif k == 'toast':
                    if W.get('toast') and root.state() != 'withdrawn':
                        msg, kind = v[0], v[1]
                        ms = v[2] if len(v) > 2 else 3500
                        W['toast'].show(msg, kind, ms)
                elif k == 'note':
                    add_log('Tin nhắn từ %s: %s' % v)
                    popup_note(*v)
                elif k == 'cmd':
                    if v == 'open':
                        show_window()
                    elif v == 'exit':
                        do_quit()
                        return
        except queue.Empty:
            pass
        root.after(100, pump)

    # --- con trỏ giả: máy không cắm chuột thì Windows ẩn con trỏ, nên vẽ thêm một con trỏ nổi theo vị trí thật ---
    soft = {'win': None, 'cv': None, 'vis': False, 'ok': True, 'last': None}

    def soft_cursor_needed(eng):
        if not IS_WIN:
            return False
        # Máy PC: đang được máy chính điều khiển / xem. Máy chính: đang bị máy PC điều khiển ngược.
        if isinstance(eng, Agent):
            if not (eng.active or eng.share_on):
                return False
        elif isinstance(eng, Controller):
            if not eng.rev_info:
                return False
        else:
            return False
        if cfg.get('soft_cursor', False):
            return True
        try:
            if user32.GetSystemMetrics(19) == 0:           # SM_MOUSEPRESENT: không có chuột
                return True

            class CURSORINFO(ctypes.Structure):
                _fields_ = [('cbSize', wintypes.DWORD), ('flags', wintypes.DWORD), ('hCursor', VP), ('pt', POINT)]
            ci = CURSORINFO()
            ci.cbSize = ctypes.sizeof(CURSORINFO)
            if user32.GetCursorInfo(ctypes.byref(ci)) and not (ci.flags & 1):    # con trỏ đang bị ẩn
                return True
        except Exception:
            pass
        return False

    def soft_cursor_make():
        w = tk.Toplevel(root)
        w.overrideredirect(True)
        w.configure(bg='#010101')
        try:
            w.attributes('-topmost', True)
            w.attributes('-transparentcolor', '#010101')
        except Exception:
            pass
        cv = tk.Canvas(w, width=22, height=30, bg='#010101', highlightthickness=0, bd=0)
        cv.pack()
        cv.create_polygon(1, 1, 1, 22, 6, 17, 10, 27, 14, 25, 10, 16, 17, 16, fill='white', outline='black', width=2)
        w.geometry('22x30+0+0')
        w.update_idletasks()
        try:      # cho chuột "xuyên qua" cửa sổ này, không giành tiêu điểm
            user32.GetParent.restype = VP
            user32.GetParent.argtypes = [VP]
            user32.GetWindowLongW.restype = ctypes.c_long
            user32.GetWindowLongW.argtypes = [VP, ctypes.c_int]
            user32.SetWindowLongW.restype = ctypes.c_long
            user32.SetWindowLongW.argtypes = [VP, ctypes.c_int, ctypes.c_long]
            hw = user32.GetParent(w.winfo_id()) or w.winfo_id()
            ex = user32.GetWindowLongW(hw, -20)
            user32.SetWindowLongW(hw, -20, ex | 0x80000 | 0x20 | 0x08000000 | 0x80)
        except Exception:
            pass
        soft['win'], soft['cv'] = w, cv

    def soft_cursor_tick():
        try:
            eng = state['engine']
            need = soft['ok'] and soft_cursor_needed(eng)
            if need:
                if not soft['win']:
                    soft_cursor_make()
                x, y = cursor_pos()
                if soft['last'] != (x, y) or not soft['vis']:
                    soft['win'].geometry('+%d+%d' % (x, y))
                    soft['last'] = (x, y)
                if not soft['vis']:
                    soft['win'].deiconify()
                    soft['win'].attributes('-topmost', True)
                    soft['vis'] = True
                soft['win'].lift()
            elif soft['vis']:
                soft['win'].withdraw()
                soft['vis'] = False
        except Exception:
            soft['ok'] = False
        if not state['quit']:
            root.after(16 if soft['vis'] else 120, soft_cursor_tick)

    def tick():
        refresh_ui()
        sync_pick()
        refresh_qr()
        poll_clip()
        u = state['upd']
        if u and u.pending:
            if not auto_upd.get() and state.get('asked') != u.pending[1]:
                state['asked'] = u.pending[1]
                if messagebox.askyesno(APP, 'Đã có iConnect bản %s (bạn đang dùng %s).\nCập nhật ngay bây giờ?' % (u.pending[1], APP_VERSION)):
                    state['ok_now'] = True
            if state.get('ok_now') or (auto_upd.get() and is_idle()):
                apply_update()
        root.after(1000, tick)

    # ---- phím tắt ----
    for i, (key, _, _, _) in enumerate(ITEMS[:5]):
        root.bind('<Control-Key-%d>' % (i + 1), lambda e, k=key: nav_select(k))
    root.bind('<F1>', lambda e: nav_select('about'))
    root.bind('<Control-q>', lambda e: ask_quit())

    root.protocol('WM_DELETE_WINDOW', on_close_btn)
    build_ui()
    pump()
    tick()
    poll_view()
    if IS_WIN:
        root.after(500, soft_cursor_tick)
    log('File nhận được lưu tại: %s' % RECV_DIR)
    state['tray'] = Tray('iConnect', on_tray, ensure_icon_file())
    threading.Thread(target=update_worker, daemon=True).start()
    if updated:
        log('Đã cập nhật lên phiên bản %s' % APP_VERSION)
        root.after(800, lambda: (show_window(), toast('Đã cập nhật lên iConnect %s' % APP_VERSION, 'ok', 6000)))
    if not cfg.get('shortcut_done'):
        root.after(3000, lambda: make_shortcuts_async(False))
    if (auto or autostart.get()) and pw.get().strip():
        if auto and not updated:       # vừa cập nhật xong thì luôn hiện cửa sổ để người dùng thấy
            if state['tray'] and state['tray'].ok:
                root.withdraw()
            else:
                root.iconify()
        root.after(2500 if updated else 300, start_engine)
        add_log('Đang tự động tìm và kết nối...')
    root.mainloop()


if __name__ == '__main__':
    main()
