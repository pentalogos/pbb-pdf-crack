"""
与手机交互的最小封装：adb、root shell 选择（先 su，后 rish）、读 /proc/<pid>/mem。

设计约束：
* 只用标准库，Windows / macOS / Linux 行为一致（subprocess 传参数列表，不经过本机 shell）。
* 所有 shell 命令都在**手机**上执行；宿主机不需要 bash。
* 设备端 mksh 的算术是 32 位，所以地址/页号一律在 Python 里算好，再以十进制传过去。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

DEFAULT_PACKAGE = "cn.com.pyc.pbb"
DEFAULT_LIB = "libmupdf.so"

# 运行时关键地址（libmupdf.so 的 vaddr），App 3.6.8 实测
PTR_PAGE_VADDR = 0x22CD000
POINTER_OFFSETS = {
    "pDERK1": 0x160,
    "pENRK2": 0x168,
    "pDERK2": 0x170,
    "pENRK": 0x178,
    "pDERK": 0x180,
    "pDERK3": 0x188,
}
GLOBAL_OFFSETS = {
    "code_len_r": 0x190,
    "offset_r": 0x198,
    "file_len_r": 0x1A0,
    "first_encrypt_len": 0x1A8,
    "textkey_r": 0x1B0,
    "textFileOffset_r": 0x1B8,
}

SU_TEMPLATES = [
    "su -c {q}",
    "su 0 sh -c {q}",
    "su root -c {q}",
]

RISH_TEMPLATES = [
    "rish -c {q}",
    "RISH_APPLICATION_ID=moe.shizuku.privileged.api rish -c {q}",
    "RISH_APPLICATION_ID=moe.shizuku.privileged.api sh /data/local/tmp/rish/rish -c {q}",
    "sh /data/local/tmp/rish/rish -c {q}",
    "RISH_APPLICATION_ID=moe.shizuku.privileged.api sh /data/local/tmp/rish/rish.sh -c {q}",
]


class DeviceError(RuntimeError):
    pass


@dataclass
class RootMethod:
    kind: str          # "su" | "rish"
    template: str      # 含 {q} 占位符
    probe: str         # 探测时实际用的命令


class Device:
    def __init__(self, serial: Optional[str] = None, package: str = DEFAULT_PACKAGE,
                 adb: Optional[str] = None, timeout: int = 30):
        self.adb = adb or shutil.which("adb")
        if not self.adb:
            raise DeviceError("找不到 adb。请安装 Android platform-tools 并把 adb 加入 PATH，或用 --adb 指定路径。")
        self.timeout = timeout
        self.package = package
        self.serial = serial or self._pick_serial()
        self._root: Optional[RootMethod] = None

    # ---------- 基础 ----------

    def _base_cmd(self) -> List[str]:
        cmd = [self.adb]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def _pick_serial(self) -> Optional[str]:
        p = subprocess.run([self.adb, "devices"], capture_output=True, text=True, timeout=self.timeout)
        devices = []
        for line in p.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append(parts[0])
        if not devices:
            raise DeviceError("没有在线的 Android 设备。请确认已开启 USB 调试并 `adb devices` 能看到设备。")
        if len(devices) > 1:
            raise DeviceError("检测到多台设备，请用 --serial 指定其中一台：\n  " + "\n  ".join(devices))
        return devices[0]

    def adb_shell(self, cmd: str, timeout: Optional[int] = None) -> subprocess.CompletedProcess:
        return subprocess.run(self._base_cmd() + ["shell", cmd], capture_output=True, text=True,
                              timeout=timeout or self.timeout)

    def adb_pull(self, remote: str, local: str) -> None:
        p = subprocess.run(self._base_cmd() + ["pull", remote, local], capture_output=True, text=True,
                           timeout=max(self.timeout, 120))
        if p.returncode != 0:
            raise DeviceError(f"adb pull 失败: {p.stderr.strip() or p.stdout.strip()}")

    # ---------- root ----------

    def detect_root(self, verbose: bool = False) -> RootMethod:
        """先尝试 su，再尝试 rish。成功返回并缓存。"""
        if self._root:
            return self._root
        errors = []
        for kind, templates in (("su", SU_TEMPLATES), ("rish", RISH_TEMPLATES)):
            for tpl in templates:
                probe = tpl.format(q="'id'")
                try:
                    p = self.adb_shell(probe, timeout=20)
                except subprocess.TimeoutExpired:
                    errors.append(f"{kind}: 超时 ({probe})")
                    continue
                out = (p.stdout or "") + (p.stderr or "")
                if verbose:
                    print(f"  [probe] {probe} -> {out.strip()[:80]!r}")
                if re.search(r"uid=0(?:\(root\))?", out):
                    self._root = RootMethod(kind=kind, template=tpl, probe=probe)
                    return self._root
                if out.strip():
                    errors.append(f"{kind}: {out.strip().splitlines()[0][:100]}")
        detail = "\n".join("  - " + e for e in errors[-8:]) if errors else "  (无输出)"
        raise DeviceError(
            "无法获得 root shell：su 和 rish 都不可用。\n"
            "可选方案：\n"
            "  1) 给手机 root（Magisk/KernelSU），确认 `adb shell su -c id` 返回 uid=0；\n"
            "  2) 安装并启动 Shizuku（以 root 或无线调试方式），把 rish 推到 /data/local/tmp/rish/，\n"
            "     确认 `adb shell 'RISH_APPLICATION_ID=moe.shizuku.privileged.api sh /data/local/tmp/rish/rish -c id'` 返回 uid=0。\n"
            f"探测记录：\n{detail}"
        )

    def run_root(self, cmd: str, timeout: Optional[int] = None) -> str:
        if "'" in cmd:
            raise DeviceError("内部错误：root 命令中不能包含单引号")
        root = self.detect_root()
        full = root.template.format(q="'" + cmd + "'")
        p = self.adb_shell(full, timeout=timeout)
        if p.returncode != 0 and not p.stdout.strip():
            raise DeviceError(f"root 命令失败: {cmd}\n{p.stderr.strip()}")
        return p.stdout

    # ---------- 进程 / 内存 ----------

    def pid_of(self) -> str:
        p = self.adb_shell(f"pidof {self.package}")
        pids = p.stdout.split()
        if not pids:
            raise DeviceError(f"App 未运行（pidof {self.package} 为空）。请先在手机上打开目标 .pbb。")
        return pids[0]

    def lib_mappings(self, pid: str, lib: str = DEFAULT_LIB) -> List[Tuple[int, int, str, str]]:
        """返回 [(start, file_offset, perms, path)]，按 start 升序。

        注意：不要 `cat` 整个 maps（设备端的 root 通道对超大输出可能截断），
        只 grep 目标库，输出很小。
        """
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", lib):
            raise DeviceError(f"非法的库名: {lib!r}")
        raw = self._read_via_file(f"cat /proc/{pid}/maps", None, "读取 /proc/<pid>/maps 失败。")
        out = raw.decode("utf-8", "replace")
        rows = []
        for line in out.splitlines():
            if lib not in line:
                continue
            parts = line.split()
            if len(parts) < 6:
                continue
            rng, perms, offset = parts[0], parts[1], parts[2]
            path = parts[-1]
            try:
                start = int(rng.split("-")[0], 16)
                off = int(offset, 16)
            except ValueError:
                continue
            rows.append((start, off, perms, path))
        rows.sort()
        return rows

    def lib_base(self, pid: str, lib: str = DEFAULT_LIB) -> Tuple[int, str]:
        rows = self.lib_mappings(pid, lib)
        if not rows:
            raise DeviceError(
                f"进程 {pid} 中没有加载 {lib}。\n"
                "PDF 阅读界面才会加载它；请确认当前打开的是 PDF 类 .pbb。"
            )
        # base = start - file_offset（对任意一段都成立）
        start, off, perms, path = rows[0]
        return start - off, path

    def _pull_temp(self, remote: str) -> bytes:
        import tempfile
        fd, local = tempfile.mkstemp(prefix="pbbpdfcrack-")
        os.close(fd)
        try:
            self.adb_pull(remote, local)
            with open(local, "rb") as f:
                return f.read()
        finally:
            try:
                os.unlink(local)
            except OSError:
                pass

    def _read_via_file(self, producer: str, expect: Optional[int], hint: str) -> bytes:
        """把设备端输出写进 /data/local/tmp 再 pull，避免 root 通道截断 stdout。"""
        remote = f"/data/local/tmp/.pbb_pdf_crack_{os.getpid()}.bin"
        self.run_root(f"{producer} > {remote} 2>/dev/null; chmod 644 {remote}")
        try:
            raw = self._pull_temp(remote)
        finally:
            try:
                self.run_root(f"rm -f {remote}")
            except Exception:
                pass
        if expect is not None and len(raw) != expect:
            raise DeviceError(
                f"读取失败（期望 {expect} 字节，实际 {len(raw)}）。{hint}"
            )
        return raw

    def dump_bytes(self, pid: str, addr: int, length: int) -> bytes:
        return self._read_via_file(
            f"dd if=/proc/{pid}/mem bs=1 skip={addr} count={length}",
            length,
            "常见原因：App 被关闭/切到别的文档；地址跨了未映射页；或 root 权限不足。",
        )

    def dump_page(self, pid: str, page_index: int) -> bytes:
        return self._read_via_file(
            f"dd if=/proc/{pid}/mem bs=4096 skip={page_index} count=1",
            4096,
            "App 可能已重启，或该页未映射。",
        )

    def read_span(self, pid: str, addr: int, length: int) -> bytes:
        """读 [addr, addr+length)，自动处理跨页。"""
        first = addr >> 12
        last = (addr + length - 1) >> 12
        chunks = [self.dump_page(pid, p) for p in range(first, last + 1)]
        blob = b"".join(chunks)
        off = addr & 0xFFF
        return blob[off:off + length]


def format_hex(value: Optional[int]) -> str:
    return "-" if value is None else hex(value)


def print_device_summary(dev: Device, verbose: bool = False, pid: Optional[str] = None) -> None:
    """doctor 子命令用：打印设备、root 方式、进程、库 base。"""
    print(f"adb          : {dev.adb}")
    print(f"serial       : {dev.serial}")
    print(f"package      : {dev.package}")
    root = dev.detect_root(verbose=verbose)
    print(f"root method  : {root.kind}  ({root.probe})")
    pid = pid or dev.pid_of()
    print(f"pid          : {pid}")
    base, path = dev.lib_base(pid)
    print(f"libmupdf base: {hex(base)}")
    print(f"lib path     : {path}")
    try:
        api = dev.adb_shell("getprop ro.build.version.sdk").stdout.strip()
        model = dev.adb_shell("getprop ro.product.model").stdout.strip()
        print(f"device       : {model} (SDK {api})")
    except Exception:
        pass
