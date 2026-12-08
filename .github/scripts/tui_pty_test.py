#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify `cn cui` and `cn tui` over real Linux PTY and Windows ConPTY."""

from __future__ import annotations

import json
import os
import queue
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LOOPBACK = "127.0.0.1"
TIMEOUT = 15.0


def serve_tagged_socks5(listener: socket.socket, tag: bytes, stop_event: threading.Event) -> None:
    listener.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        def handle(sock: socket.socket) -> None:
            with sock:
                sock.settimeout(TIMEOUT)
                try:
                    greet = sock.recv(2)
                    if len(greet) < 2:
                        return
                    _ = sock.recv(greet[1])
                    sock.sendall(b"\x05\x00")
                    hdr = sock.recv(4)
                    if len(hdr) < 4 or hdr[1] != 1:
                        return
                    atyp = hdr[3]
                    if atyp == 1:
                        _ = sock.recv(6)
                    elif atyp == 3:
                        ln = sock.recv(1)[0]
                        _ = sock.recv(ln + 2)
                    elif atyp == 4:
                        _ = sock.recv(18)
                    else:
                        return
                    sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                    while True:
                        b = sock.recv(1)
                        if not b:
                            break
                        sock.sendall(tag + b)
                except OSError:
                    return

        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def open_socks5_stream(proxy_port: int, host: str, dst_port: int) -> socket.socket:
    sock = socket.create_connection((LOOPBACK, proxy_port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    sock.sendall(b"\x05\x01\x00")
    assert sock.recv(2) == b"\x05\x00"
    host_b = host.encode("ascii")
    req = bytes([5, 1, 0, 3, len(host_b)]) + host_b + dst_port.to_bytes(2, "big")
    sock.sendall(req)
    rep = sock.recv(10)
    assert len(rep) == 10 and rep[1] == 0
    return sock


def control_call(ctrl_port: int, payload: dict) -> dict:
    with socket.create_connection((LOOPBACK, ctrl_port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        with sock.makefile("r", encoding="utf-8") as reader:
            return json.loads(reader.readline())


class PosixPtySession:
    def __init__(self, argv: list[str], cols: int = 120, rows: int = 36) -> None:
        import fcntl
        import pty
        import termios

        master_fd, slave_fd = pty.openpty()
        winsz = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsz)
        env = dict(os.environ, TERM="xterm-256color")
        self.proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
        )
        os.close(slave_fd)
        self.master_fd = master_fd
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._closed = False
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        while True:
            try:
                chunk = os.read(self.master_fd, 4096)
                if not chunk:
                    break
                with self._lock:
                    self._buf.extend(chunk)
            except OSError:
                break

    def output_text(self) -> str:
        with self._lock:
            return self._buf.decode("utf-8", errors="replace")

    def wait_for(self, needle: str, timeout: float = TIMEOUT) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            txt = self.output_text()
            if needle in txt:
                return txt
            if self.proc.poll() is not None:
                time.sleep(0.05)
                txt = self.output_text()
                if needle in txt:
                    return txt
                break
            time.sleep(0.04)
        raise AssertionError(f"Timed out waiting for {needle!r}; got:\n{self.output_text()[-1200:]}")

    def send(self, data: bytes) -> None:
        os.write(self.master_fd, data)

    def resize(self, cols: int, rows: int) -> None:
        import fcntl
        import termios

        winsz = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsz)

    def wait_exit(self, timeout: float = TIMEOUT) -> int:
        rc = self.proc.wait(timeout=timeout)
        self.close()
        return rc

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if self.proc.poll() is None:
                self.proc.kill()
            try:
                os.close(self.master_fd)
            except OSError:
                pass


class WindowsConPtySession:
    def __init__(self, argv: list[str], cols: int = 120, rows: int = 36) -> None:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32 = kernel32

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD),
                ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD),
                ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                ("hStdInput", wintypes.HANDLE),
                ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE),
            ]

        class STARTUPINFOEXW(ctypes.Structure):
            _fields_ = [
                ("StartupInfo", STARTUPINFOW),
                ("lpAttributeList", ctypes.c_void_p),
            ]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("hProcess", wintypes.HANDLE),
                ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD),
            ]

        self._COORD = COORD
        in_read = wintypes.HANDLE()
        in_write = wintypes.HANDLE()
        out_read = wintypes.HANDLE()
        out_write = wintypes.HANDLE()
        assert kernel32.CreatePipe(ctypes.byref(in_read), ctypes.byref(in_write), None, 0)
        assert kernel32.CreatePipe(ctypes.byref(out_read), ctypes.byref(out_write), None, 0)

        hpc = ctypes.c_void_p()
        CreatePseudoConsole = kernel32.CreatePseudoConsole
        CreatePseudoConsole.argtypes = [COORD, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        CreatePseudoConsole.restype = ctypes.c_long
        hr = CreatePseudoConsole(COORD(cols, rows), in_read, out_write, 0, ctypes.byref(hpc))
        assert hr == 0, f"CreatePseudoConsole failed: 0x{hr & 0xffffffff:08x}"
        kernel32.CloseHandle(in_read)
        kernel32.CloseHandle(out_write)

        size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        attr_buf = ctypes.create_string_buffer(size.value)
        assert kernel32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(size))

        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
        UpdateProcThreadAttribute = kernel32.UpdateProcThreadAttribute
        UpdateProcThreadAttribute.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p
        ]
        UpdateProcThreadAttribute.restype = wintypes.BOOL
        assert UpdateProcThreadAttribute(
            attr_buf, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpc, ctypes.sizeof(ctypes.c_void_p), None, None
        )

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
        pi = PROCESS_INFORMATION()

        EXTENDED_STARTUPINFO_PRESENT = 0x00080000
        # A CI parent has redirected standard handles. Attach a tiny launcher to
        # ConPTY, then give cn handles opened from that console explicitly.
        cmdline = subprocess.list2cmdline([sys.executable, "-I", __file__, "--conpty-child", *argv])
        cmd_buf = ctypes.create_unicode_buffer(cmdline)
        CreateProcessW = kernel32.CreateProcessW
        CreateProcessW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
            wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION),
        ]
        CreateProcessW.restype = wintypes.BOOL
        ok = CreateProcessW(
            None, cmd_buf, None, None, False,
            EXTENDED_STARTUPINFO_PRESENT, None, None,
            ctypes.byref(si), ctypes.byref(pi)
        )
        assert ok, f"CreateProcessW failed: {ctypes.get_last_error()}"
        kernel32.DeleteProcThreadAttributeList(attr_buf)
        kernel32.CloseHandle(pi.hThread)

        self._hpc = hpc
        self._in_write = in_write
        self._out_read = out_read
        self._hproc = pi.hProcess
        self._closed = False
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self) -> None:
        import ctypes
        from ctypes import wintypes

        chunk = ctypes.create_string_buffer(4096)
        read_n = wintypes.DWORD(0)
        while True:
            ok = self._k32.ReadFile(self._out_read, chunk, 4096, ctypes.byref(read_n), None)
            if not ok or read_n.value == 0:
                break
            raw = chunk.raw[: read_n.value]
            if b"\x1b[6n" in raw:
                self.send(b"\x1b[1;1R")
            with self._lock:
                self._buf.extend(raw)

    def output_text(self) -> str:
        with self._lock:
            return self._buf.decode("utf-8", errors="replace")

    def wait_for(self, needle: str, timeout: float = TIMEOUT) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            txt = self.output_text()
            if needle in txt:
                return txt
            if self._k32.WaitForSingleObject(self._hproc, 0) == 0:
                time.sleep(0.05)
                txt = self.output_text()
                if needle in txt:
                    return txt
                break
            time.sleep(0.04)
        raise AssertionError(f"Timed out waiting for {needle!r}; got:\n{self.output_text()[-1200:]}")

    def send(self, data: bytes) -> None:
        import ctypes
        from ctypes import wintypes

        written = wintypes.DWORD(0)
        assert self._k32.WriteFile(self._in_write, data, len(data), ctypes.byref(written), None)

    def resize(self, cols: int, rows: int) -> None:
        import ctypes

        ResizePseudoConsole = self._k32.ResizePseudoConsole
        ResizePseudoConsole.argtypes = [ctypes.c_void_p, self._COORD]
        ResizePseudoConsole.restype = ctypes.c_long
        hr = ResizePseudoConsole(self._hpc, self._COORD(cols, rows))
        assert hr == 0, f"ResizePseudoConsole failed: 0x{hr & 0xffffffff:08x}"

    def wait_exit(self, timeout: float = TIMEOUT) -> int:
        import ctypes
        from ctypes import wintypes

        res = self._k32.WaitForSingleObject(self._hproc, int(timeout * 1000))
        assert res == 0, f"ConPTY child did not exit within {timeout}s; output:\n{self.output_text()[-800:]}"
        code = wintypes.DWORD(0)
        assert self._k32.GetExitCodeProcess(self._hproc, ctypes.byref(code))
        self.close()
        return int(code.value)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._k32.ClosePseudoConsole(self._hpc)
            self._k32.CloseHandle(self._in_write)
            self._k32.CloseHandle(self._out_read)
            self._k32.CloseHandle(self._hproc)


def spawn_pty(argv: list[str], cols: int = 120, rows: int = 36):
    if sys.platform == "win32":
        return WindowsConPtySession(argv, cols=cols, rows=rows)
    return PosixPtySession(argv, cols=cols, rows=rows)


def wait_screen(session, marker: str, cols: int = 120, rows: int = 36) -> None:
    """Match visible cells after Ratatui's incremental cursor updates."""
    import pyte

    deadline = time.monotonic() + TIMEOUT
    while True:
        screen = pyte.Screen(cols, rows)
        pyte.Stream(screen).feed(session.output_text())
        visible = "\n".join(screen.display)
        if marker in visible:
            if marker == "[OBSERVED live_runtime]":
                print(f"{sys.platform} route inspector ({cols}x{rows})", flush=True)
                sys.stdout.buffer.write((visible + "\n").encode("utf-8"))
                sys.stdout.buffer.flush()
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"Missing {marker!r} in terminal frame:\n{visible}")
        time.sleep(0.05)


def main() -> None:
    cn = os.environ["CLASHNEXT_TEST_CN"]
    stop_event = threading.Event()

    with (
        tempfile.TemporaryDirectory(prefix="cn-pty-test-") as tmp,
        socket.socket() as s1_sock,
        socket.socket() as s2_sock,
    ):
        for s in (s1_sock, s2_sock):
            s.bind((LOOPBACK, 0))
            s.listen(8)
        s1_port = s1_sock.getsockname()[1]
        s2_port = s2_sock.getsockname()[1]
        threading.Thread(target=serve_tagged_socks5, args=(s1_sock, b"S1:", stop_event), daemon=True).start()
        threading.Thread(target=serve_tagged_socks5, args=(s2_sock, b"S2:", stop_event), daemon=True).start()

        profile = Path(tmp) / "pty.yaml"
        profile.write_text(
            f"""\
mixed-port: 0
mode: rule
proxies:
  - {{name: s1-alpha, type: socks5, server: 127.0.0.1, port: {s1_port}}}
  - {{name: s2-bravo, type: socks5, server: 127.0.0.1, port: {s2_port}}}
proxy-groups:
  - {{name: Main, type: select, proxies: [s1-alpha, s2-bravo]}}
rules:
  - DOMAIN-SUFFIX,corp.test,Main
  - MATCH,REJECT
""",
            encoding="utf-8",
        )

        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        daemon = subprocess.Popen(
            [
                cn,
                "proxy",
                "serve",
                "--sandbox-loopback",
                "--control",
                f"{LOOPBACK}:0",
                "--http-controller",
                f"{LOOPBACK}:0",
                "--profile",
                str(profile),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=flags,
        )
        try:
            ready_q: queue.Queue[str] = queue.Queue(maxsize=1)
            threading.Thread(target=lambda: ready_q.put(daemon.stdout.readline()), daemon=True).start()
            ready = json.loads(ready_q.get(timeout=TIMEOUT))
            proxy_port = int(ready["listening"].rsplit(":", 1)[1])
            ctrl_addr = ready["control"]
            ctrl_port = int(ctrl_addr.rsplit(":", 1)[1])

            # 1. Non-TTY guard check for both `cn cui` and `cn tui`
            for subcmd, expected_hint in (("cui", "cn groups"), ("tui", "cn status")):
                non_tty = subprocess.run(
                    [cn, subcmd, "--control", ctrl_addr],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=TIMEOUT,
                )
                assert non_tty.returncode != 0
                assert expected_hint in non_tty.stderr, non_tty.stderr

            # 2. Open long-lived stream on s1-alpha before switching via `cn cui`
            held = open_socks5_stream(proxy_port, "peak.corp.test", 443)
            try:
                held.sendall(b"1")
                assert held.recv(4) == b"S1:1"

                # 3. `cn cui`: `Esc` cancel preserves s1-alpha
                cui_cancel = spawn_pty([cn, "cui", "--control", ctrl_addr])
                try:
                    cui_cancel.wait_for("s1-alpha")
                    cui_cancel.send(b"\x1b")
                    assert cui_cancel.wait_exit() == 0
                finally:
                    cui_cancel.close()
                assert control_call(ctrl_port, {"op": "snapshot"})["groups"]["Main"]["now"] == "s1-alpha"

                # 4. `cn cui`: fuzzy filter `bravo` + Enter switches Main -> s2-bravo;
                # new connection hits s2-bravo while `held` stays on s1-alpha!
                cui_ok = spawn_pty([cn, "cui", "--control", ctrl_addr, "--json"])
                try:
                    cui_ok.wait_for("s1-alpha")
                    cui_ok.send(b"bravo\r")
                    cui_ok.wait_for('"selected"')
                    assert cui_ok.wait_exit() == 0
                    output = cui_ok.output_text()
                    assert '"selected":"s2-bravo"' in output.replace(" ", ""), output[-1200:]
                finally:
                    cui_ok.close()

                assert control_call(ctrl_port, {"op": "snapshot"})["groups"]["Main"]["now"] == "s2-bravo"
                with open_socks5_stream(proxy_port, "fresh.corp.test", 443) as fresh:
                    fresh.sendall(b"2")
                    assert fresh.recv(4) == b"S2:2"
                held.sendall(b"3")
                assert held.recv(4) == b"S1:3"

                # Visit each page, then inspect the connection established before the switch.
                tui_sess = spawn_pty([cn, "tui", "--control", ctrl_addr, "--refresh-ms", "200"])
                try:
                    wait_screen(tui_sess, "Runtime overview")
                    for key, marker in ((b"\t", "s2-bravo"), (b"4", "Active configuration"),
                                        (b"5", "Runtime diagnostics"), (b"6", "Controller settings")):
                        tui_sess.send(key)
                        wait_screen(tui_sess, marker)
                    tui_sess.send(b"3")
                    tui_sess.send(b"/peak\r")
                    wait_screen(tui_sess, "filter='peak'")
                    wait_screen(tui_sess, "Actual outbound: s1-alpha")
                    tui_sess.send(b"t")
                    wait_screen(tui_sess, "[OBSERVED live_runtime]")
                    tui_sess.resize(64, 20)
                    tui_sess.send(b"4")
                    wait_screen(tui_sess, "Loaded rules:", 64, 20)
                    tui_sess.resize(120, 36)
                    tui_sess.send(b"m")
                    deadline = time.monotonic() + TIMEOUT
                    while time.monotonic() < deadline:
                        if control_call(ctrl_port, {"op": "snapshot"})["mode"] == "global":
                            break
                        time.sleep(0.08)
                    else:
                        raise AssertionError("TUI 'm' key did not switch live mode to global")
                    tui_sess.send(b"q")
                    assert tui_sess.wait_exit() == 0
                finally:
                    tui_sess.close()
            finally:
                held.close()
        finally:
            stop_event.set()
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)

    print("PTY/ConPTY verification of cn cui and cn tui passed", flush=True)


if __name__ == "__main__":
    if sys.platform == "win32" and sys.argv[1:2] == ["--conpty-child"]:
        flags = os.O_RDWR | os.O_BINARY
        console_in = os.open("CONIN$", flags)
        try:
            console_out = os.open("CONOUT$", flags)
            try:
                code = subprocess.call(sys.argv[2:], stdin=console_in, stdout=console_out, stderr=console_out)
            finally:
                os.close(console_out)
        finally:
            os.close(console_in)
        raise SystemExit(code)
    main()
