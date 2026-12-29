# -*- coding: utf-8 -*-
"""
iConnect 3.3 - Một chuột, một bàn phím, nhiều máy tính.
Tác giả: Nguyễn Đình Ngân - Giáo viên Tin học - Trường THCS Bắc Từ Liêm - ĐT 0375470786

Dùng chuột + bàn phím của MÁY BÀN để điều khiển một hay nhiều LAPTOP:
  * tự tìm máy trong mạng, mã hóa dữ liệu
  * đồng bộ clipboard (chữ, ảnh, file), gửi file / thư mục, kéo-thả
  * xem màn hình laptop, hỗ trợ nhiều màn hình
  * điện thoại (iPhone/Android) gửi-nhận file và chữ qua trình duyệt
  * khóa / tắt / khởi động lại laptop từ xa, thanh tiến độ truyền file
  * chạy cùng Windows, thu nhỏ xuống khay hệ thống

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

APP = 'iConnect'
APP_VERSION = '3.3.0'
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
WEB_PORT = 52527
AUTHOR = 'Nguyễn Đình Ngân - Giáo viên Tin học - Trường THCS Bắc Từ Liêm'
AUTHOR_PHONE = '0375470786'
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
        raise ValueError('Máy bàn không xác thực được (có thể bị giả mạo)')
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
    """Laptop gọi: phát tin dò tìm trong LAN, trả về danh sách IP máy bàn đang chạy iConnect."""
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
    """Nhận 'https://github.com/user/repo', 'user/repo' hoặc địa chỉ https đầy đủ; trả về địa chỉ gốc có dấu /."""
    url = (url or '').strip()
    if not url:
        return ''
    m = re.match(r'^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([\w./-]+))?/?$', url)
    if not m and re.match(r'^[\w.-]+/[\w.-]+$', url):
        m = re.match(r'^([\w.-]+)/([\w.-]+)()$', url)
    if m:
        return 'https://raw.githubusercontent.com/%s/%s/%s/' % (m.group(1), m.group(2), m.group(3) or 'main')
    return url if url.endswith('/') else url + '/'


def app_data_dir():
    return os.path.join(os.environ.get('LOCALAPPDATA') or HOME, 'iConnect')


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
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read(limit + 1)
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
    if getattr(sys, 'frozen', False):
        cmd = [sys.executable] + list(args)
    else:
        exe = sys.executable
        pyw = os.path.join(os.path.dirname(exe), 'pythonw.exe')
        if os.path.exists(pyw):
            exe = pyw
        cmd = [exe, os.path.abspath(__file__)] + list(args)
    subprocess.Popen(cmd, creationflags=0x00000008 | 0x00000200, close_fds=True)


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
init();
</script></body></html>'''


def human_size(n):
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or u == 'GB':
            return ('%d %s' % (n, u)) if u == 'B' else ('%.1f %s' % (n, u))
        n /= 1024.0


class PhoneWeb:
    """Máy chủ web nhỏ trên máy bàn: điện thoại mở trình duyệt để gửi/nhận file và chữ."""

    def __init__(self, pw, log, get_text, set_text, base_dir=None):
        self.pw, self.log = pw, log
        self.get_text, self.set_text = get_text, set_text
        self.dir = os.path.join(base_dir or RECV_DIR, 'DienThoai')
        self.tokens = set()
        self.shared = {}
        self.note = ''
        self.httpd = None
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
        self.web = PhoneWeb(pw, log, self._clip_text, lambda t: self.clip.got_text(t))
        self._mcb = HOOKPROC(self._mouse_cb)
        self._kcb = HOOKPROC(self._kbd_cb)

    # --- trạng thái hiển thị ---
    def status(self, msg, lv='wait'):
        self.status_cb(msg, lv)

    def names(self):
        return ['%d. %s' % (i + 1, p.name) for i, p in enumerate(self.peers)]

    def side_of(self, info):
        try:
            i = self.peers.index(info)
        except ValueError:
            return None
        if i == 0:
            return self.side
        if i == 1:
            return 'left' if self.side == 'right' else 'right'
        return None

    def _refresh_status(self):
        if not self.running:
            return
        if not self.peers:
            self.status('Đang chờ laptop kết nối...', 'wait')
        elif self.remote and self.cur:
            self.status('Đang điều khiển: %s' % self.cur.name, 'ctl')
        else:
            self.status('Đã kết nối %d laptop - đang dùng máy bàn' % len(self.peers), 'ok')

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
            self.log('Laptop %s đã kết nối' % addr[0])
            self._refresh_status()

    def _on_close(self, peer):
        info = next((i for i in self.peers if i.peer is peer), None)
        if not info:
            return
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

    def on_msg(self, info, hdr, payload):
        t = hdr.get('t')
        if t == 'hello':
            info.name = str(hdr.get('name', info.ip))[:40]
            self.log('Laptop "%s" (%s) sẵn sàng' % (info.name, info.ip))
            self._refresh_status()
        elif t == 'back':
            if self.cur is info:
                self.leave_remote(hdr.get('y', 0.5), notify=False)
        elif t == 'clip':
            self.clip.got_text(hdr.get('text'))
        elif t == 'sc':
            if info is self.view_info:
                w, h = int(hdr['w']), int(hdr['h'])
                if 0 < w * h <= 8000 * 4500:
                    cur = frame_decode(payload, hdr['k'], self.view_prev, w * h * 3)
                    self.view_prev = cur
                    self.view_frame = (w, h, bgr_to_ppm(cur, w, h))
        else:
            self.files.handle(hdr, payload, info.peer)

    # --- xem màn hình ---
    def request_view(self, info, on):
        if self.view_info and self.view_info is not info and self.view_info.peer and not self.view_info.peer.closed:
            self.view_info.peer.post({'t': 'vs', 'on': 0})
        self.view_prev = None
        self.view_frame = None
        self.view_info = info if on else None
        if info and info.peer and not info.peer.closed:
            info.peer.post({'t': 'vs', 'on': 1 if on else 0, 'w': VIEW_WIDTH})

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
                self.log('Chưa có laptop nào kết nối')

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
                if not (ms.flags & 1):
                    if self.remote:
                        info = self.cur
                        if not info or info.peer.closed:
                            self.remote = False
                            self.cur = None
                        else:
                            self._remote_mouse(info.peer, wParam, ms)
                            return 1
                    elif wParam == WM_MOUSEMOVE and self.edge and self.peers:
                        x, y = ms.pt.x, ms.pt.y
                        hit = None
                        if x >= self.vx + self.vw - 1:
                            hit = 'right'
                        elif x <= self.vx:
                            hit = 'left'
                        if hit:
                            for info in self.peers:
                                if self.side_of(info) == hit:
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

    def status(self, msg, lv='wait'):
        self.status_cb(msg, lv)

    def names(self):
        return []

    def start(self):
        self.running = True
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self.running = False
        self.share_gen += 1
        if self.peer:
            self.peer.close()

    def _run(self):
        last_err = None
        while self.running:
            self.status('Đang tìm máy bàn trong mạng...', 'wait')
            cands = discover()
            if not cands and self.misses >= 1:
                self.status('Đang quét mạng để tìm máy bàn...', 'wait')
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
                    self.log('Chưa thấy máy bàn nào. Hãy mở iConnect (chế độ Máy bàn) trên máy bàn. Đang tìm lại...')
                    last_err = 'none'
                self.status('Chưa thấy máy bàn, đang tìm lại...', 'wait')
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
                            self.log('Máy bàn %s: sai mật khẩu - hãy kiểm tra lại' % ip)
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
                self.peer.post({'t': 'hello', 'name': socket.gethostname()})
                self.log('Đã kết nối máy bàn %s (đã mã hóa)' % ip)
                self.status('Đã kết nối máy bàn (%s)' % ip, 'ok')
                while self.running and not self._closed_evt.wait(0.5):
                    pass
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
            self._deactivate()
            self.files.abort_peer(peer)
            if self.running:
                self.log('Mất kết nối với máy bàn, đang tự nối lại...')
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
            self.side = hdr.get('side') or 'right'
            vx, vy, vw, vh = vscreen()
            y = vy + int(max(0.0, min(1.0, hdr.get('y', 0.5))) * (vh - 1))
            set_cursor(vx if self.side == 'right' else vx + vw - 1, y)
            self.enter_t = time.time()
            self.active = True
            self.status('Máy bàn đang điều khiển laptop này', 'ctl')
        elif t == 'leave':
            self._deactivate()
            self.status('Đã kết nối máy bàn (%s)' % self.host, 'ok')
        elif t == 'clip':
            self.clip.got_text(hdr.get('text'))
        elif t == 'vs':
            self.share_gen += 1
            if hdr.get('on'):
                gen = self.share_gen
                outw = max(160, min(1920, int(hdr.get('w', VIEW_WIDTH)))) // 4 * 4
                threading.Thread(target=self._share_loop, args=(outw, gen), daemon=True).start()
        elif t == 'pwr':
            self._power(hdr.get('a'))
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

    def _power(self, a):
        flags = 0x08000000  # CREATE_NO_WINDOW
        try:
            if a == 'lock':
                user32.LockWorkStation()
                self.log('Máy bàn đã khóa màn hình laptop')
            elif a == 'off':
                subprocess.Popen(['shutdown', '/s', '/t', '30', '/c', 'iConnect: máy bàn yêu cầu tắt máy sau 30 giây'], creationflags=flags)
                self.log('Máy bàn yêu cầu TẮT máy sau 30 giây')
            elif a == 'restart':
                subprocess.Popen(['shutdown', '/r', '/t', '30', '/c', 'iConnect: máy bàn yêu cầu khởi động lại sau 30 giây'], creationflags=flags)
                self.log('Máy bàn yêu cầu KHỞI ĐỘNG LẠI sau 30 giây')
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
        self.status('Đã kết nối máy bàn (%s)' % self.host, 'ok')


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


class Tray:
    """Biểu tượng ở khay hệ thống (góc phải thanh tác vụ). Nhấp đúp để mở, chuột phải để chọn."""
    WM_TRAY = 0x0400 + 1

    def __init__(self, tip, on_cmd):
        self.tip, self.on_cmd = tip, on_cmd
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
            nid.hIcon = user32.LoadIconW(None, ctypes.c_void_p(32516))  # biểu tượng thông tin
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


# bảng màu
C_BG = '#f1f4f9'
C_CARD = '#ffffff'
C_LINE = '#e2e8f0'
C_TEXT = '#1e293b'
C_MUTED = '#64748b'
C_BLUE = '#2563eb'
C_BLUE_D = '#1d4ed8'
C_BLUE_L = '#eff6ff'
C_GREEN = '#16a34a'
C_GREEN_D = '#15803d'
C_RED = '#dc2626'
C_RED_D = '#b91c1c'
C_AMBER = '#f59e0b'
C_GRAY = '#94a3b8'
C_HEAD = '#1e3a8a'
LEVEL_COLOR = {'idle': C_GRAY, 'wait': C_AMBER, 'ok': C_GREEN, 'ctl': C_BLUE, 'err': C_RED}

HINTS = {
    ('desk', 'idle'): 'Bấm "Bắt đầu" để máy bàn sẵn sàng nhận laptop.',
    ('desk', 'wait'): 'Trên laptop: mở iConnect, chọn "Laptop", nhập cùng mật khẩu rồi bấm Bắt đầu.',
    ('desk', 'ok'): 'Đưa chuột sát mép màn hình về phía laptop để sang điều khiển laptop.',
    ('desk', 'ctl'): 'Kéo chuột ra mép phía máy bàn, hoặc nhấn Ctrl+Alt+F12, để quay về.',
    ('lap', 'idle'): 'Bấm "Bắt đầu", laptop sẽ tự tìm máy bàn trong mạng.',
    ('lap', 'wait'): 'Hãy chắc chắn máy bàn đang mở iConnect (chế độ Máy bàn) và cùng mạng.',
    ('lap', 'ok'): 'Đã sẵn sàng. Dùng chuột/bàn phím máy bàn để điều khiển laptop này.',
    ('lap', 'ctl'): 'Máy bàn đang điều khiển laptop. Kéo chuột ra mép trái để trả lại cho máy bàn.',
}


def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    auto = '--auto' in sys.argv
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
    root.configure(bg=C_BG)
    try:
        S = max(1.0, root.winfo_fpixels('1i') / 96.0)
    except Exception:
        S = 1.0
    W_, H_ = int(800 * S), int(780 * S)
    H_ = min(H_, root.winfo_screenheight() - int(80 * S))
    root.geometry('%dx%d+%d+%d' % (W_, H_, max(0, (root.winfo_screenwidth() - W_) // 2), 10))
    root.minsize(int(720 * S), int(520 * S))

    if not IS_WIN:
        messagebox.showerror(APP, 'Phần mềm này chỉ chạy trên Windows.')
        return

    fam = 'Segoe UI'
    f_norm = (fam, 10)
    f_small = (fam, 9)
    f_bold = (fam, 10, 'bold')
    f_big = (fam, 13, 'bold')
    f_title = (fam, 20, 'bold')

    style = ttk.Style()
    try:
        style.theme_use('clam')
    except Exception:
        pass
    style.configure('TCombobox', padding=4)
    style.configure('G.Horizontal.TProgressbar', troughcolor='#e2e8f0', background=C_GREEN,
                    bordercolor='#e2e8f0', lightcolor=C_GREEN, darkcolor=C_GREEN, thickness=12)

    cfg = load_cfg()
    ui_q = queue.Queue()
    state = {'engine': None, 'tray': None, 'lv': 'idle', 'dnd': None, 'upd': None, 'quit': False}
    updated = '--updated' in sys.argv
    upd_evt = threading.Event()

    def log(m):
        ui_q.put(('log', m))

    def status(m, lv='wait'):
        ui_q.put(('st', (m, lv)))

    def progress(pct, text):
        ui_q.put(('prog', (pct, text)))

    mode = tk.StringVar(value=cfg.get('mode', 'desk'))
    pw = tk.StringVar(value=cfg.get('pw', ''))
    host = tk.StringVar(value=cfg.get('host', ''))
    side = tk.StringVar(value=cfg.get('side', 'right'))
    edge = tk.BooleanVar(value=cfg.get('edge', True))
    startup = tk.BooleanVar(value=get_startup())
    autostart = tk.BooleanVar(value=cfg.get('autostart', True))
    auto_upd = tk.BooleanVar(value=cfg.get('auto_update', True))
    upd_url = tk.StringVar(value=cfg.get('update_url', ''))
    upd_var = tk.StringVar(value='Phiên bản %s' % APP_VERSION)
    showpw = tk.BooleanVar(value=False)
    target_var = tk.StringVar()
    PHONE = '📱 Điện thoại (trang web)'

    # ---------- đầu trang ----------
    head = tk.Frame(root, bg=C_HEAD)
    head.pack(fill='x')
    tk.Label(head, text='iConnect', bg=C_HEAD, fg='white', font=f_title).pack(anchor='w', padx=22, pady=(12, 0))
    tk.Label(head, text='Một chuột, một bàn phím, nhiều máy tính. Chia sẻ clipboard và file, có mã hóa.',
             bg=C_HEAD, fg='#bfdbfe', font=f_small).pack(anchor='w', padx=22)
    tk.Label(head, text='Tác giả: %s  ·  ĐT: %s' % (AUTHOR, AUTHOR_PHONE), bg=C_HEAD, fg='#fde68a',
             font=(fam, 9, 'bold')).pack(anchor='w', padx=22, pady=(2, 12))

    # ---------- vùng cuộn ----------
    canvas = tk.Canvas(root, bg=C_BG, highlightthickness=0)
    vsb = ttk.Scrollbar(root, orient='vertical', command=canvas.yview)
    body = tk.Frame(canvas, bg=C_BG)
    win_id = canvas.create_window((0, 0), window=body, anchor='nw')
    body.bind('<Configure>', lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
    canvas.bind('<Configure>', lambda e: canvas.itemconfigure(win_id, width=e.width))
    canvas.configure(yscrollcommand=vsb.set)
    vsb.pack(side='right', fill='y')
    canvas.pack(side='left', fill='both', expand=True)
    root.bind_all('<MouseWheel>', lambda e: canvas.yview_scroll(int(-e.delta / 120), 'units'))
    tk.Frame(body, bg=C_BG, height=12).pack()

    def card(parent, title=None):
        outer = tk.Frame(parent, bg=C_CARD, highlightbackground=C_LINE, highlightthickness=1)
        outer.pack(fill='x', padx=18, pady=(0, 10))
        inner = tk.Frame(outer, bg=C_CARD)
        inner.pack(fill='x', padx=16, pady=12)
        inner._outer = outer
        if title:
            tk.Label(inner, text=title, bg=C_CARD, fg=C_TEXT, font=f_big).pack(anchor='w', pady=(0, 6))
        return inner

    def button(parent, text, cmd, bg=C_BLUE, hover=C_BLUE_D, fg='white', font=f_bold, padx=14, pady=8):
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=hover,
                      activeforeground=fg, relief='flat', bd=0, cursor='hand2', font=font,
                      padx=padx, pady=pady, disabledforeground='#cbd5e1')
        b._bg, b._hover = bg, hover
        b.bind('<Enter>', lambda e: b['state'] == 'normal' and b.configure(bg=b._hover))
        b.bind('<Leave>', lambda e: b.configure(bg=b._bg))
        return b

    def set_btn_colors(b, bg, hover):
        b._bg, b._hover = bg, hover
        b.configure(bg=bg, activebackground=hover)

    # ---------- thẻ trạng thái ----------
    sc = card(body)
    srow = tk.Frame(sc, bg=C_CARD)
    srow.pack(fill='x')
    dot = tk.Canvas(srow, width=26, height=26, bg=C_CARD, highlightthickness=0)
    dot.pack(side='left', padx=(0, 10))
    dot_item = dot.create_oval(4, 4, 22, 22, fill=C_GRAY, outline='')
    stbox = tk.Frame(srow, bg=C_CARD)
    stbox.pack(side='left', fill='x', expand=True)
    st_var = tk.StringVar(value='Chưa chạy')
    hint_var = tk.StringVar(value='')
    tk.Label(stbox, textvariable=st_var, bg=C_CARD, fg=C_TEXT, font=f_big, anchor='w').pack(fill='x')
    tk.Label(stbox, textvariable=hint_var, bg=C_CARD, fg=C_MUTED, font=f_small, anchor='w',
             wraplength=int(680 * S), justify='left').pack(fill='x')
    peers_var = tk.StringVar(value='')
    tk.Label(sc, textvariable=peers_var, bg=C_CARD, fg=C_BLUE, font=f_small, anchor='w').pack(fill='x', pady=(6, 0))

    # ---------- bước 1: vai trò ----------
    mc = card(body, '1.  Máy này là máy nào?')
    tiles = tk.Frame(mc, bg=C_CARD)
    tiles.pack(fill='x')
    tile_widgets = {}

    def make_tile(key, icon, title, sub):
        t = tk.Frame(tiles, bg=C_CARD, highlightthickness=2, highlightbackground=C_LINE, cursor='hand2')
        t.pack(side='left', fill='x', expand=True, padx=(0, 10) if key == 'desk' else 0)
        l1 = tk.Label(t, text='%s  %s' % (icon, title), bg=C_CARD, fg=C_TEXT, font=f_big, cursor='hand2')
        l1.pack(anchor='w', padx=12, pady=(10, 0))
        l2 = tk.Label(t, text=sub, bg=C_CARD, fg=C_MUTED, font=f_small, cursor='hand2',
                      wraplength=int(300 * S), justify='left')
        l2.pack(anchor='w', padx=12, pady=(0, 10))
        for w in (t, l1, l2):
            w.bind('<Button-1>', lambda e, k=key: pick_mode(k))
        tile_widgets[key] = (t, l1, l2)

    make_tile('desk', '🖥', 'Máy bàn', 'Có chuột và bàn phím chính, dùng để điều khiển các máy khác.')
    make_tile('lap', '💻', 'Laptop', 'Là máy được điều khiển từ máy bàn.')

    # ---------- bước 2: thiết lập ----------
    setup = card(body, '2.  Thiết lập')
    pwrow = tk.Frame(setup, bg=C_CARD)
    pwrow.pack(fill='x')
    tk.Label(pwrow, text='Mật khẩu chung (đặt giống nhau trên mọi máy)', bg=C_CARD, fg=C_TEXT,
             font=f_norm).pack(anchor='w')
    pw_line = tk.Frame(pwrow, bg=C_CARD)
    pw_line.pack(fill='x', pady=(4, 0))
    pw_entry = tk.Entry(pw_line, textvariable=pw, show='•', font=f_norm, relief='solid', bd=1, width=28)
    pw_entry.pack(side='left', ipady=4)

    def toggle_pw():
        pw_entry.configure(show='' if showpw.get() else '•')
    tk.Checkbutton(pw_line, text='Hiện mật khẩu', variable=showpw, command=toggle_pw, bg=C_CARD,
                   activebackground=C_CARD, font=f_small, fg=C_MUTED).pack(side='left', padx=10)

    dyn = tk.Frame(setup, bg=C_CARD)
    dyn.pack(fill='x', pady=(10, 0))

    deskf = tk.Frame(dyn, bg=C_CARD)
    ips = local_ips()

    def readonly_line(parent, caption, text, color):
        tk.Label(parent, text=caption, bg=C_CARD, fg=C_MUTED, font=f_small).pack(anchor='w')
        e = tk.Entry(parent, font=f_bold, relief='flat', bg='#f8fafc', fg=color, readonlybackground='#f8fafc')
        e.insert(0, text)
        e.configure(state='readonly')
        e.pack(fill='x', pady=(2, 8), ipady=4)

    readonly_line(deskf, 'Địa chỉ IP của máy này (laptop tự tìm được, chỉ cần khi nối qua Internet):',
                  '    '.join(ips), C_GREEN_D)
    readonly_line(deskf, '📱 Điện thoại: mở trình duyệt (Safari/Chrome), cùng Wi-Fi, gõ địa chỉ:',
                  '    '.join('http://%s:%d' % (ip, WEB_PORT) for ip in ips), '#7c3aed')
    srow2 = tk.Frame(deskf, bg=C_CARD)
    srow2.pack(fill='x')
    tk.Label(srow2, text='Laptop đặt ở bên nào của máy bàn?', bg=C_CARD, fg=C_TEXT, font=f_norm).pack(side='left')
    seg = {}

    def pick_side(v):
        side.set(v)
        for k, b in seg.items():
            set_btn_colors(b, C_BLUE if k == v else '#e2e8f0', C_BLUE_D if k == v else '#cbd5e1')
            b.configure(fg='white' if k == v else C_TEXT)
    for k, label in (('left', '◀  Bên trái'), ('right', 'Bên phải  ▶')):
        seg[k] = button(srow2, label, lambda v=k: pick_side(v), bg='#e2e8f0', hover='#cbd5e1',
                        fg=C_TEXT, font=f_norm, padx=12, pady=4)
        seg[k].pack(side='left', padx=(8, 0))
    tk.Checkbutton(deskf, text='Chuyển sang laptop khi đưa chuột sát mép màn hình', variable=edge,
                   bg=C_CARD, activebackground=C_CARD, font=f_norm).pack(anchor='w', pady=(8, 0))
    tk.Label(deskf, text='Phím tắt:  Ctrl+Alt+F12 chuyển qua/về   ·   Ctrl+Alt+1…9 chọn laptop số 1…9   ·   Ctrl+Alt+0 về máy bàn',
             bg=C_CARD, fg=C_MUTED, font=f_small, wraplength=int(720 * S), justify='left').pack(anchor='w', pady=(6, 0))

    lapf = tk.Frame(dyn, bg=C_CARD)
    tk.Label(lapf, text='Địa chỉ IP máy bàn (để TRỐNG = tự động tìm trong mạng)', bg=C_CARD,
             fg=C_TEXT, font=f_norm).pack(anchor='w')
    tk.Entry(lapf, textvariable=host, font=f_norm, relief='solid', bd=1, width=28).pack(anchor='w', pady=(4, 0), ipady=4)
    tk.Label(lapf, text='Muốn trả chuột về máy bàn: kéo chuột ra mép màn hình phía máy bàn.',
             bg=C_CARD, fg=C_MUTED, font=f_small).pack(anchor='w', pady=(6, 0))

    # ---------- nút bắt đầu ----------
    startrow = tk.Frame(body, bg=C_BG)
    startrow.pack(fill='x', padx=18, pady=(0, 10))
    start_btn = button(startrow, '▶   Bắt đầu', None, bg=C_GREEN, hover=C_GREEN_D, font=f_big, pady=11)
    start_btn.pack(fill='x')

    # ---------- công cụ ----------
    tools = card(body, '3.  Gửi file và công cụ')
    qrf = tk.Frame(tools, bg=C_CARD)
    qrc = tk.Canvas(qrf, bg='white', highlightthickness=1, highlightbackground=C_LINE)
    qrc.pack(side='left', padx=(0, 14))
    qrt = tk.Frame(qrf, bg=C_CARD)
    qrt.pack(side='left', fill='both', expand=True)
    tk.Label(qrt, text='📱  Gửi file bằng điện thoại: quét mã QR', bg=C_CARD, fg='#7c3aed', font=f_big,
             anchor='w').pack(fill='x')
    tk.Label(qrt, text='Mở camera điện thoại (iPhone hoặc Android), hướng vào mã QR rồi bấm vào liên kết hiện ra. '
             'Điện thoại phải dùng cùng Wi-Fi với máy bàn. Mã tự đổi sau 10 phút.', bg=C_CARD, fg=C_MUTED,
             font=f_small, wraplength=int(430 * S), justify='left', anchor='w').pack(fill='x', pady=(4, 6))
    qr_url_var = tk.StringVar()
    tk.Label(qrt, textvariable=qr_url_var, bg=C_CARD, fg=C_MUTED, font=f_small, anchor='w').pack(fill='x')
    qr_btn = button(qrt, '🔄  Tạo mã QR mới', None, bg='#7c3aed', hover='#6d28d9', pady=5)
    qr_btn.pack(anchor='w', pady=(6, 0))
    drop = tk.Label(tools, text='⬇   Kéo file hoặc thư mục từ Windows vào đây để gửi sang máy kia',
                    bg=C_BLUE_L, fg=C_BLUE, font=f_bold, pady=14, highlightthickness=1,
                    highlightbackground='#bfdbfe')
    drop.pack(fill='x')
    prog_var = tk.StringVar(value='Chưa có file nào đang truyền')
    tk.Label(tools, textvariable=prog_var, bg=C_CARD, fg=C_MUTED, font=f_small, anchor='w').pack(fill='x', pady=(8, 2))
    prog_bar = ttk.Progressbar(tools, style='G.Horizontal.TProgressbar', maximum=100, mode='determinate')
    prog_bar.pack(fill='x')
    trow = tk.Frame(tools, bg=C_CARD)
    trow.pack(fill='x', pady=(10, 0))
    tk.Label(trow, text='Gửi tới:', bg=C_CARD, fg=C_TEXT, font=f_norm).pack(side='left')
    target_cb = ttk.Combobox(trow, textvariable=target_var, state='readonly', width=34, font=f_norm)
    target_cb.pack(side='left', padx=(6, 0))
    brow = tk.Frame(tools, bg=C_CARD)
    brow.pack(fill='x', pady=(10, 0))
    b_file = button(brow, '📄  Gửi file...', None)
    b_dir = button(brow, '📁  Gửi thư mục...', None)
    b_txt = button(brow, '💬  Gửi chữ...', None)
    b_open = button(brow, '📂  Mở thư mục đã nhận', None, bg='#e2e8f0', hover='#cbd5e1', fg=C_TEXT)
    for b in (b_file, b_dir, b_txt, b_open):
        b.pack(side='left', padx=(0, 8))
    brow2 = tk.Frame(tools, bg=C_CARD)
    brow2.pack(fill='x', pady=(8, 0))
    b_view = button(brow2, '🖥  Xem màn hình laptop', None, bg='#7c3aed', hover='#6d28d9')
    b_view.pack(side='left', padx=(0, 8))
    b_power = tk.Menubutton(brow2, text='⏻  Nguồn laptop  ▾', bg='#475569', fg='white', activebackground='#334155',
                            activeforeground='white', relief='flat', bd=0, cursor='hand2', font=f_bold,
                            padx=14, pady=8)
    pmenu = tk.Menu(b_power, tearoff=0, font=f_norm)
    b_power.configure(menu=pmenu)
    b_power.pack(side='left')

    # ---------- tuỳ chọn ----------
    orow = tk.Frame(body, bg=C_BG)
    orow.pack(fill='x', padx=18)
    tk.Checkbutton(orow, text='Tự chạy cùng Windows (thu nhỏ xuống khay hệ thống và tự kết nối)',
                   variable=startup, bg=C_BG, activebackground=C_BG, font=f_norm,
                   command=lambda: set_startup(startup.get())).pack(anchor='w')
    tk.Checkbutton(orow, text='Tự động tìm và kết nối ngay khi mở iConnect (dùng mật khẩu đã lưu)',
                   variable=autostart, bg=C_BG, activebackground=C_BG, font=f_norm,
                   command=lambda: (cfg.update(autostart=autostart.get()), save_cfg(cfg))).pack(anchor='w')
    tk.Checkbutton(orow, text='Tự cập nhật ngầm khi có bản mới (qua GitHub, có kiểm tra chữ ký số)',
                   variable=auto_upd, bg=C_BG, activebackground=C_BG, font=f_norm,
                   command=lambda: (cfg.update(auto_update=auto_upd.get()), save_cfg(cfg))).pack(anchor='w')
    urow = tk.Frame(orow, bg=C_BG)
    urow.pack(fill='x', pady=(4, 0))
    tk.Label(urow, text='Kho cập nhật GitHub:', bg=C_BG, fg=C_TEXT, font=f_norm).pack(side='left')
    tk.Entry(urow, textvariable=upd_url, font=f_norm, relief='solid', bd=1, width=38).pack(side='left', padx=6, ipady=3)
    b_upd = button(urow, 'Kiểm tra bản mới', None, bg='#e2e8f0', hover='#cbd5e1', fg=C_TEXT, font=f_norm, padx=10, pady=4)
    b_upd.pack(side='left')
    tk.Label(orow, textvariable=upd_var, bg=C_BG, fg=C_MUTED, font=f_small, anchor='w').pack(fill='x', pady=(2, 0))

    # ---------- nhật ký ----------
    logwrap = tk.Frame(body, bg=C_BG)
    logwrap.pack(fill='x', padx=18, pady=(8, 4))
    log_open = tk.BooleanVar(value=False)
    logbox = tk.Text(logwrap, height=8, state='disabled', wrap='word', font=(fam, 9), relief='solid', bd=1,
                     bg='#f8fafc', fg=C_TEXT)

    def toggle_log():
        if log_open.get():
            logbox.pack_forget()
            log_btn.configure(text='▸ Hiện nhật ký hoạt động')
            log_open.set(False)
        else:
            logbox.pack(fill='x')
            log_btn.configure(text='▾ Ẩn nhật ký hoạt động')
            log_open.set(True)
    log_btn = tk.Button(logwrap, text='▸ Hiện nhật ký hoạt động', command=toggle_log, bg=C_BG, fg=C_MUTED,
                        relief='flat', bd=0, cursor='hand2', font=f_small, anchor='w', activebackground=C_BG)
    log_btn.pack(fill='x')
    tk.Label(body, text='iConnect %s · Tác giả: %s · ĐT: %s' % (APP_VERSION, AUTHOR, AUTHOR_PHONE), bg=C_BG, fg=C_MUTED,
             font=f_small).pack(pady=(4, 14))

    def add_log(m):
        logbox.configure(state='normal')
        logbox.insert('end', time.strftime('[%H:%M:%S] ') + m + '\n')
        logbox.see('end')
        logbox.configure(state='disabled')

    # ---------- logic ----------
    def pick_mode(k):
        if state['engine']:
            return
        mode.set(k)
        show_mode()

    def show_mode():
        m = mode.get()
        for k, (t, l1, l2) in tile_widgets.items():
            sel = (k == m)
            col = C_BLUE_L if sel else C_CARD
            t.configure(highlightbackground=C_BLUE if sel else C_LINE, bg=col)
            l1.configure(bg=col)
            l2.configure(bg=col)
        deskf.pack_forget()
        lapf.pack_forget()
        (deskf if m == 'desk' else lapf).pack(fill='x')
        pick_side(side.get())
        if m == 'desk':
            qrf.pack(fill='x', pady=(0, 10), before=drop)
            trow.pack(fill='x', pady=(10, 0), before=brow)
            brow2.pack(fill='x', pady=(8, 0))
        else:
            qrf.pack_forget()
            trow.pack_forget()
            brow2.pack_forget()
        refresh_ui()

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
        t = target()
        if not t:
            return None
        if t[0] == 'lap':
            return t[1].peer
        if t[0] == 'desk':
            return state['engine'].peer
        return None

    def refresh_ui():
        eng = state['engine']
        if isinstance(eng, Controller):
            names = eng.names()
            vals = names + [PHONE]
            target_cb['values'] = vals
            if target_var.get() not in vals:
                target_var.set(vals[0])
            peers_var.set(('Laptop đã kết nối:  ' + '     '.join(names)) if names else '')
        else:
            peers_var.set('')
        t = target()
        can_send = bool(t)
        for b in (b_file, b_dir, b_txt):
            b.configure(state='normal' if can_send else 'disabled')
        lap_ok = bool(t and t[0] == 'lap')
        b_view.configure(state='normal' if lap_ok else 'disabled')
        b_power.configure(state='normal' if lap_ok else 'disabled')
        hint_var.set(HINTS.get((mode.get(), state['lv']), ''))

    def set_level(msg, lv):
        state['lv'] = lv
        st_var.set(msg)
        dot.itemconfigure(dot_item, fill=LEVEL_COLOR.get(lv, C_GRAY))
        t = state['tray']
        if t and t.ok:
            try:
                t.nid.szTip = ('iConnect - ' + msg)[:120]
                shell32.Shell_NotifyIconW(1, ctypes.byref(t.nid))
            except Exception:
                pass
        refresh_ui()

    def set_running(on):
        pw_entry.configure(state='disabled' if on else 'normal')
        if on:
            mc._outer.pack_forget()
            tools._outer.pack(fill='x', padx=18, pady=(0, 10), before=orow)
            start_btn.configure(text='■   Dừng')
            set_btn_colors(start_btn, C_RED, C_RED_D)
        else:
            tools._outer.pack_forget()
            mc._outer.pack(fill='x', padx=18, pady=(0, 10), before=setup._outer)
            start_btn.configure(text='▶   Bắt đầu')
            set_btn_colors(start_btn, C_GREEN, C_GREEN_D)

    def refresh_qr(force=False):
        eng = state['engine']
        if not isinstance(eng, Controller):
            return
        w = eng.web
        if not force and w.invite_left() >= 60:
            return
        ip = ips[0]
        if not ip[0].isdigit():
            qr_url_var.set('Không xác định được địa chỉ IP của máy này')
            return
        url = 'http://%s:%d/?t=%s' % (ip, WEB_PORT, w.new_invite())
        m = qr_encode(url)
        n = len(m)
        cell = max(4, int(5 * S))
        qz = 2
        px = (n + 2 * qz) * cell
        qrc.configure(width=px, height=px)
        qrc.delete('all')
        for y in range(n):
            row = m[y]
            for x in range(n):
                if row[x]:
                    qrc.create_rectangle((x + qz) * cell, (y + qz) * cell, (x + qz + 1) * cell,
                                         (y + qz + 1) * cell, fill='black', outline='black')
        qr_url_var.set('http://%s:%d' % (ip, WEB_PORT))
    qr_btn.configure(command=lambda: refresh_qr(True))

    def start_engine():
        if not pw.get().strip():
            messagebox.showwarning(APP, 'Hãy đặt một mật khẩu (giống nhau trên cả hai máy).')
            return False
        cfg.update(mode=mode.get(), pw=pw.get(), host=host.get().strip(), side=side.get(), edge=edge.get())
        save_cfg(cfg)
        if mode.get() == 'desk':
            eng = Controller(pw.get(), side.get(), edge.get(), log, status)
        else:
            eng = Agent(host.get().strip(), pw.get(), log, status, cfg.get('host_last', ''))

            def remember(ip):
                if cfg.get('host_last') != ip:
                    cfg['host_last'] = ip
                    save_cfg(cfg)
            eng.on_connected = remember
        eng.files.progress = progress
        state['engine'] = eng
        set_running(True)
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
        set_running(False)
        set_level('Đã dừng', 'idle')

    def toggle_run():
        if state['engine']:
            stop_engine()
        else:
            start_engine()
    start_btn.configure(command=toggle_run)

    def send_paths(paths):
        t = target()
        eng = state['engine']
        if not t:
            messagebox.showinfo(APP, 'Chưa có máy nào để gửi. Hãy bấm Bắt đầu và chờ trạng thái xanh lá.')
            return
        if not paths:
            return
        if t[0] == 'phone':
            eng.web.share(paths)
            add_log('Đang chuẩn bị file cho điện thoại...')
        else:
            eng.files.send_paths(current_peer(), paths)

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
        t = target()
        eng = state['engine']
        if not t:
            return
        dlg = tk.Toplevel(root)
        dlg.title('Gửi chữ')
        dlg.configure(bg=C_BG)
        dlg.geometry('%dx%d' % (int(460 * S), int(300 * S)))
        dlg.transient(root)
        tk.Label(dlg, text='Gõ hoặc dán đoạn chữ cần gửi:', bg=C_BG, fg=C_TEXT, font=f_norm).pack(anchor='w', padx=14, pady=(12, 4))
        box = tk.Text(dlg, height=8, font=f_norm, relief='solid', bd=1)
        box.pack(fill='both', expand=True, padx=14)
        box.focus_set()

        def go():
            txt = box.get('1.0', 'end').strip()
            if not txt:
                return
            if t[0] == 'phone':
                eng.web.note = txt
                add_log('Đã đặt đoạn chữ cho điện thoại, trên điện thoại bấm "Làm mới danh sách".')
            else:
                peer = current_peer()
                if peer:
                    peer.post({'t': 'clip', 'text': txt[:MAX_CLIP_TEXT]})
                    add_log('Đã gửi đoạn chữ, bên kia bấm Ctrl+V để dán.')
            dlg.destroy()
        button(dlg, 'Gửi', go, pady=7).pack(pady=12)

    def power(action):
        t = target()
        eng = state['engine']
        if not (t and t[0] == 'lap' and isinstance(eng, Controller)):
            return
        info = t[1]
        names = {'lock': 'khóa màn hình', 'off': 'TẮT MÁY (sau 30 giây)', 'restart': 'KHỞI ĐỘNG LẠI (sau 30 giây)',
                 'cancel': 'hủy lệnh tắt máy / khởi động lại'}
        if action in ('off', 'restart'):
            if not messagebox.askyesno(APP, 'Bạn chắc chắn muốn %s laptop "%s"?\n\nBạn có thể hủy trong 30 giây '
                                       'bằng mục "Hủy lệnh tắt máy".' % (names[action], info.name)):
                return
        info.peer.post({'t': 'pwr', 'a': action})
        add_log('Đã gửi lệnh %s tới %s' % (names[action], info.name))

    pmenu.add_command(label='🔒  Khóa màn hình laptop', command=lambda: power('lock'))
    pmenu.add_command(label='🔄  Khởi động lại laptop (sau 30 giây)', command=lambda: power('restart'))
    pmenu.add_command(label='⏻  Tắt máy laptop (sau 30 giây)', command=lambda: power('off'))
    pmenu.add_separator()
    pmenu.add_command(label='✖  Hủy lệnh tắt máy / khởi động lại', command=lambda: power('cancel'))

    b_file.configure(command=pick_files)
    b_dir.configure(command=pick_dir)
    b_txt.configure(command=send_text)
    b_open.configure(command=open_recv)

    # ---------- xem màn hình ----------
    view = {'win': None, 'lbl': None, 'img': None, 'sized': False}

    def close_view():
        if view['win']:
            try:
                view['win'].destroy()
            except Exception:
                pass
        view['win'] = view['lbl'] = view['img'] = None
        view['sized'] = False
        eng = state['engine']
        if isinstance(eng, Controller):
            try:
                eng.request_view(eng.view_info, False)
            except Exception:
                pass
        b_view.configure(text='🖥  Xem màn hình laptop')

    def toggle_view():
        eng = state['engine']
        if view['win']:
            close_view()
            return
        t = target()
        if not (isinstance(eng, Controller) and t and t[0] == 'lap'):
            return
        info = t[1]
        win = tk.Toplevel(root)
        win.title('Màn hình của %s' % info.name)
        win.configure(bg='black')
        lbl = tk.Label(win, bg='black', text='Đang chờ hình ảnh...', fg='white', font=f_norm)
        lbl.pack(fill='both', expand=True)
        win.protocol('WM_DELETE_WINDOW', close_view)
        view['win'], view['lbl'] = win, lbl
        b_view.configure(text='✖  Đóng xem màn hình')
        eng.request_view(info, True)
    b_view.configure(command=toggle_view)

    def poll_view():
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
                        view['win'].geometry('%dx%d' % (w, h))
                        view['sized'] = True
                except Exception:
                    pass
        root.after(120, poll_view)

    # ---------- cập nhật OTA ----------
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
        except Exception as e:
            log('Không cài được bản mới: %s' % e)
            u.pending = None
            return
        was = state['engine'] is not None
        eng = state['engine']
        if eng:
            eng.stop()
        t = state['tray']
        if t:
            t.remove()
        try:
            relaunch(['--updated'] + (['--auto'] if was else []))
        except Exception as e:
            log('Đã cập nhật lên %s, hãy mở lại iConnect (%s)' % (ver, e))
            return
        os._exit(0)

    def update_worker():
        time.sleep(25)
        while not state['quit']:
            if cfg.get('update_url', '').strip():
                st, msg = get_updater().check()
                if st == 'staged':
                    ui_q.put(('upd', 'Đã tải bản %s, sẽ cài khi máy rảnh...' % msg))
                elif st == 'error':
                    ui_q.put(('upd', msg))
                else:
                    ui_q.put(('upd', msg))
            upd_evt.wait(6 * 3600)
            upd_evt.clear()

    def check_now():
        cfg.update(update_url=upd_url.get().strip())
        save_cfg(cfg)
        if not upd_url.get().strip():
            messagebox.showinfo(APP, 'Hãy dán địa chỉ kho GitHub (ví dụ https://github.com/tenban/iconnect) vào ô "Kho cập nhật".')
            return
        upd_var.set('Đang kiểm tra bản mới...')
        upd_evt.set()
    b_upd.configure(command=check_now)
    upd_url.trace_add('write', lambda *a: (cfg.update(update_url=upd_url.get().strip()), save_cfg(cfg)))

    # ---------- tray / thoát ----------
    def do_quit():
        state['quit'] = True
        eng = state['engine']
        if eng:
            eng.stop()
        t = state['tray']
        if t:
            t.remove()
        try:
            root.destroy()
        except Exception:
            pass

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
        if state['engine'] and state['tray'] and state['tray'].ok:
            root.withdraw()
        else:
            do_quit()

    def pump():
        try:
            while True:
                k, v = ui_q.get_nowait()
                if k == 'log':
                    add_log(v)
                elif k == 'st':
                    set_level(*v)
                elif k == 'upd':
                    upd_var.set('Phiên bản %s · %s' % (APP_VERSION, v))
                elif k == 'prog':
                    prog_bar['value'] = max(0, min(100, v[0] * 100))
                    prog_var.set(v[1])
                elif k == 'cmd':
                    if v == 'open':
                        show_window()
                    elif v == 'exit':
                        do_quit()
                        return
        except queue.Empty:
            pass
        root.after(100, pump)

    def tick():
        refresh_ui()
        refresh_qr()
        u = state['upd']
        if u and u.pending:
            if not auto_upd.get() and state.get('asked') != u.pending[1]:
                state['asked'] = u.pending[1]
                if messagebox.askyesno(APP, 'Đã có iConnect bản %s (bạn đang dùng %s).\nCập nhật ngay bây giờ?' % (u.pending[1], APP_VERSION)):
                    state['ok_now'] = True
            if (auto_upd.get() or state.get('ok_now')) and is_idle():
                apply_update()
        root.after(1000, tick)

    root.protocol('WM_DELETE_WINDOW', on_close_btn)
    show_mode()
    tools._outer.pack_forget()
    set_level('Chưa chạy', 'idle')
    pump()
    tick()
    poll_view()
    log('File nhận được lưu tại: %s' % RECV_DIR)
    try:
        state['dnd'] = enable_dnd(root, send_paths)
    except Exception as e:
        log('Không bật được kéo-thả: %s' % e)
    state['tray'] = Tray('iConnect', on_tray)

    threading.Thread(target=update_worker, daemon=True).start()
    if updated:
        log('Đã cập nhật lên phiên bản %s' % APP_VERSION)
    if (auto or autostart.get()) and pw.get().strip():
        if auto:
            if state['tray'] and state['tray'].ok:
                root.withdraw()
            else:
                root.iconify()
        root.after(2500 if updated else 300, start_engine)
        add_log('Đang tự động tìm và kết nối...')
    root.mainloop()


if __name__ == '__main__':
    main()
