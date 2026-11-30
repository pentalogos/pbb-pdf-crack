"""命令行入口：doctor / dump / decrypt / run / probe。"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import __version__
from .device import (
    DEFAULT_LIB,
    DEFAULT_PACKAGE,
    GLOBAL_OFFSETS,
    POINTER_OFFSETS,
    PTR_PAGE_VADDR,
    Device,
    DeviceError,
    format_hex,
    print_device_summary,
)
from .keys import (
    SHARE_BYTES,
    parse_shares,
    pderk3_to_roundkeys,
    rk_hex_to_list,
    rk_list_to_hex,
    summarize,
    validate_schedule,
)
from . import sm4

MAGICS = [
    (b"%PDF-", 0, "PDF"),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG"),
    (b"\xff\xd8\xff", 0, "JPEG"),
    (b"GIF87a", 0, "GIF"),
    (b"GIF89a", 0, "GIF"),
    (b"RIFF", 0, "RIFF (WAV/AVI/WEBP)"),
    (b"ftyp", 4, "MP4/MOV"),
    (b"PK\x03\x04", 0, "ZIP (含 EPUB/OOXML)"),
    (b"Rar!\x1a\x07", 0, "RAR"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"ID3", 0, "MP3"),
    (b"OggS", 0, "OGG"),
    (b"fLaC", 0, "FLAC"),
    (b"\x1aE\xdf\xa3", 0, "MKV/WebM"),
    (b"BM", 0, "BMP"),
    (b"II*\x00", 0, "TIFF"),
    (b"MM\x00*", 0, "TIFF"),
    (b"%!PS", 0, "PostScript"),
]


# ---------------------------------------------------------------- helpers

def _parse_int(value, default=None):
    if value is None:
        return default
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def _default_out(pbb_path: Path) -> Path:
    name = pbb_path.name
    if name.lower().endswith(".pbb"):
        name = name[:-4]
    return pbb_path.with_name(name + "-recovered.pdf")


def _load_meta(keys_path: str) -> Tuple[Path, Dict]:
    p = Path(keys_path).expanduser()
    if p.is_dir():
        p = p / "meta.json"
    if not p.is_file():
        raise SystemExit(f"找不到 meta.json: {p}")
    return p.parent, json.loads(p.read_text(encoding="utf-8"))


def _hex_or_none(v) -> Optional[int]:
    if v is None:
        return None
    return int(v, 16) if isinstance(v, str) else int(v)


def _describe_keys(meta: Dict) -> str:
    v = meta.get("validation", {})
    ok1 = v.get("rk1_schedule_ok")
    ok3 = v.get("rk3_schedule_ok")
    return f"rk1 schedule={'OK' if ok1 else 'BAD'} rk3 schedule={'OK' if ok3 else '-'}"


# ---------------------------------------------------------------- doctor

def cmd_doctor(args) -> int:
    dev = Device(serial=args.serial, package=args.package, adb=args.adb)
    print_device_summary(dev, verbose=args.verbose, pid=args.pid)
    return 0


# ---------------------------------------------------------------- dump

def cmd_dump(args) -> int:
    dev = Device(serial=args.serial, package=args.package, adb=args.adb)
    root = dev.detect_root(verbose=args.verbose)
    print(f"[*] root 方式: {root.kind}")
    pid = args.pid or dev.pid_of()
    base, lib_path = dev.lib_base(pid, args.lib)
    print(f"[*] pid={pid} base={hex(base)}")
    print(f"[*] {args.lib}: {lib_path}")

    ptr_addr = base + PTR_PAGE_VADDR
    page = dev.dump_page(pid, ptr_addr >> 12)
    poff = ptr_addr & 0xFFF

    def q(off: int) -> int:
        return struct.unpack_from("<Q", page, poff + off)[0]

    globals_ = {name: q(off) for name, off in GLOBAL_OFFSETS.items()}
    ptrs = {name: q(off) for name, off in POINTER_OFFSETS.items()}

    print("[*] 运行时参数:")
    for k, v in globals_.items():
        print(f"    {k:20s} = {hex(v)}")

    tag = args.tag or time.strftime("%Y%m%d-%H%M%S")
    outdir = Path(args.outdir).expanduser() / tag
    (outdir / "arrays").mkdir(parents=True, exist_ok=True)
    (outdir / "pages").mkdir(parents=True, exist_ok=True)

    meta: Dict = {
        "format": "pbb-pdf-crack/1",
        "tool_version": __version__,
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "device": {"serial": dev.serial, "package": args.package, "pid": pid},
        "library": {"name": args.lib, "path": lib_path, "base": hex(base)},
        "globals": globals_,
        "pointers": {},
        "arrays": {},
        "keys": {},
        "validation": {},
    }

    arrays: Dict[str, bytes] = {}
    for name, ptr in ptrs.items():
        if not ptr:
            meta["pointers"][name] = None
            continue
        real = ptr & 0x00FFFFFFFFFFFFFF  # 去掉 Android pointer tag（0xb4）
        page_off = real & 0xFFF
        if page_off + SHARE_BYTES > 0x1000:
            blob = dev.read_span(pid, real, SHARE_BYTES)
        else:
            blob = dev.dump_page(pid, real >> 12)
            blob = blob[page_off:page_off + SHARE_BYTES]
        arrays[name] = blob
        meta["pointers"][name] = {
            "ptr": hex(ptr),
            "real": hex(real),
            "page_off": page_off,
            "array_hex": blob.hex(),
        }
        meta["arrays"][name] = blob.hex()
        (outdir / "arrays" / f"{name}.bin").write_bytes(blob)
        print(f"[*] {name:8s} ptr={hex(ptr)} page_off={hex(page_off)} {blob.hex()}")

    if "pDERK" in arrays and "pDERK1" in arrays:
        rk1, shift, mask = parse_shares(arrays["pDERK"], arrays["pDERK1"])
        meta["keys"]["rk1_enc"] = rk_list_to_hex(rk1)
        meta["validation"].update({
            "rk1_shift": shift,
            "rk1_mask": mask,
            "rk1_schedule_ok": not validate_schedule(rk1),
            "rk1_bad_rounds": validate_schedule(rk1),
        })
        (outdir / "rk1_enc.hex").write_text(rk_list_to_hex(rk1) + "\n", encoding="utf-8")
        print(f"[*] 第一把 key: shift={shift} mask={hex(mask)} "
              f"schedule={'OK' if meta['validation']['rk1_schedule_ok'] else 'BAD'}")
        if not meta["validation"]["rk1_schedule_ok"]:
            print("[!] 警告：round-key 不满足 SM4 密钥扩展的递推关系。")
            print("[!] 这通常意味着 pDERK/pDERK1 属于另一个文档（最后打开的不是目标文件），或抓取时状态被改写。")
            print("[!] 建议：回到 App 重新打开目标 .pbb，再执行一次 dump。")
    else:
        print("[!] 没拿到 pDERK/pDERK1，无法重建第一把 key。")

    if "pDERK3" in arrays:
        rk3 = pderk3_to_roundkeys(arrays["pDERK3"], 0)
        meta["keys"]["rk3_enc"] = rk_list_to_hex(rk3)
        bad3 = validate_schedule(rk3)
        meta["validation"].update({
            "rk3_schedule_ok": not bad3,
            "rk3_bad_rounds": bad3,
        })
        (outdir / "rk3_enc.hex").write_text(rk_list_to_hex(rk3) + "\n", encoding="utf-8")
        print(f"[*] 第二把 key: schedule={'OK' if not bad3 else 'BAD'}")

    (outdir / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] 已保存到 {outdir}")
    print(f"    下一步: python pbb.py decrypt --pbb <文件> --keys {outdir}")
    return 0


# ---------------------------------------------------------------- decrypt

def _decrypt_segments(data: bytes, *, offset: int, code_len: int, first_len: int,
                      textkey: int, text_off: int, plain_len: int,
                      rk1: List[int], rk3: Optional[List[int]]) -> Tuple[bytes, List[str]]:
    notes: List[str] = []
    if offset < 0 or offset >= len(data):
        raise SystemExit(f"offset_r=0x{offset:x} 超出文件大小 0x{len(data):x}")
    code_len = min(code_len, len(data) - offset)
    seg = bytearray(data[offset:offset + code_len])

    # textFileOffset_r 之前的字节只做单字节 XOR
    text_off = max(0, min(text_off, len(seg)))
    if textkey:
        for i in range(text_off):
            seg[i] ^= textkey & 0xFF
    out = bytearray(seg[:text_off])

    first_len = first_len or code_len
    first_len = max(text_off, min(first_len, code_len))

    r1 = bytes(seg[text_off:first_len])
    if len(r1) % 16:
        notes.append(f"第一段长度 {len(r1)} 不是 16 的倍数，尾部 {len(r1) % 16} 字节将原样保留")
    out += sm4.decrypt(r1, rk1)

    if code_len > first_len:
        if rk3 is None:
            raise SystemExit("文件包含第二段（first_encrypt_len < code_len_r），但 keys 里没有 pDERK3 / --rk3-hex。")
        r2 = bytes(seg[first_len:code_len])
        if len(r2) % 16:
            notes.append(f"第二段长度 {len(r2)} 不是 16 的倍数，尾部 {len(r2) % 16} 字节将原样保留")
        out += sm4.decrypt(r2, rk3)

    if plain_len and plain_len <= len(out):
        out = out[:plain_len]
    return bytes(out), notes


def _verify_pdf(blob: bytes) -> bool:
    return blob.startswith(b"%PDF-")


def cmd_decrypt(args) -> int:
    pbb = Path(args.pbb).expanduser()
    if not pbb.is_file():
        raise SystemExit(f"文件不存在: {pbb}")
    data = pbb.read_bytes()

    meta: Dict = {}
    if args.keys:
        _, meta = _load_meta(args.keys)
        print(f"[*] 使用 keys: {args.keys}  ({_describe_keys(meta)})")

    g = meta.get("globals", {})
    keys = meta.get("keys", {})

    offset = _parse_int(args.offset, g.get("offset_r"))
    code_len = _parse_int(args.length, g.get("code_len_r"))
    plain_len = _parse_int(args.plain_length, g.get("file_len_r"))
    first_len = _parse_int(args.first_length, g.get("first_encrypt_len"))
    textkey = _parse_int(args.xor_byte, g.get("textkey_r", 0))
    text_off = _parse_int(args.xor_len, g.get("textFileOffset_r", 0))

    if offset is None or code_len is None:
        raise SystemExit("缺少 offset/length：请提供 --keys，或显式给 --offset/--length。")

    if args.rk1_hex:
        rk1 = rk_hex_to_list(args.rk1_hex)
    elif keys.get("rk1_enc"):
        rk1 = rk_hex_to_list(keys["rk1_enc"])
    else:
        raise SystemExit("缺少第一把 key：请提供 --keys 或 --rk1-hex。")

    if args.rk3_hex:
        rk3 = rk_hex_to_list(args.rk3_hex)
    elif keys.get("rk3_enc"):
        rk3 = rk_hex_to_list(keys["rk3_enc"])
    else:
        rk3 = None

    bad = validate_schedule(rk1)
    if bad and not args.ignore_validation:
        print(f"[!] 警告：rk1 不满足 SM4 schedule 递推（轮 {bad[:6]}...），key 可能已过期/属于别的文档。")

    print(f"[*] offset=0x{offset:x} code_len=0x{code_len:x} "
          f"first_len=0x{(first_len or code_len):x} plain_len=0x{(plain_len or code_len):x}")
    out, notes = _decrypt_segments(
        data, offset=offset, code_len=code_len, first_len=first_len or 0,
        textkey=textkey or 0, text_off=text_off or 0, plain_len=plain_len or 0,
        rk1=rk1, rk3=rk3,
    )
    for n in notes:
        print(f"[!] {n}")

    ok = _verify_pdf(out)
    print(f"[*] 头部: {out[:16]!r}")
    if not ok:
        print("[!] 结果不是 %PDF 开头。可能原因：key 属于别的文档、offset/长度不对、或该文件不是 PDF 类 .pbb。")
        if not args.force:
            raise SystemExit(2)
    else:
        tail = out[-32:]
        print(f"[*] 尾部: {tail!r}")

    out_path = Path(args.out).expanduser() if args.out else _default_out(pbb)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out)
    print(f"[+] 已写出 {out_path} ({len(out)} bytes)")
    return 0


# ---------------------------------------------------------------- run

def cmd_run(args) -> int:
    if not args.tag:
        stem = Path(args.pbb).stem
        args.tag = re.sub(r"[^\w.\-]+", "_", stem)[:48] or "doc"
    rc = cmd_dump(args)
    if rc:
        return rc
    if not args.out:
        args.out = str(_default_out(Path(args.pbb)))
    args.keys = str(Path(args.outdir).expanduser() / args.tag)
    return cmd_decrypt(args)


# ---------------------------------------------------------------- probe

def _magic_at(block: bytes, magics=None) -> Optional[str]:
    for magic, shift, name in (magics or MAGICS):
        if block[shift:shift + len(magic)] == magic:
            return name
    return None


def _parse_magics(extra) -> List[Tuple[bytes, int, str]]:
    """--magic 允许任意 hex 签名：--magic 89504e47 --magic 000001ba。"""
    out = []
    for item in extra or []:
        hx = item.strip().lower().replace("0x", "").replace(" ", "").replace(":", "")
        try:
            blob = bytes.fromhex(hx)
        except ValueError:
            raise SystemExit(f"--magic 需要 hex 字符串（可带 0x/空格/冒号）: {item!r}")
        if not blob:
            raise SystemExit("--magic 不能为空")
        out.append((blob, 0, f"user:{hx}"))
    return out


def cmd_probe(args) -> int:
    pbb = Path(args.pbb).expanduser()
    data = pbb.read_bytes()

    if args.which == "rk3":
        if args.rk3_hex:
            rk = rk_hex_to_list(args.rk3_hex)
        elif args.keys:
            _, meta = _load_meta(args.keys)
            if not meta.get("keys", {}).get("rk3_enc"):
                raise SystemExit("keys 里没有 rk3（该文件可能只有一段）")
            rk = rk_hex_to_list(meta["keys"]["rk3_enc"])
        else:
            raise SystemExit("probe --which rk3 需要 --keys 或 --rk3-hex")
    elif args.rk1_hex:
        rk = rk_hex_to_list(args.rk1_hex)
    elif args.keys:
        _, meta = _load_meta(args.keys)
        rk = rk_hex_to_list(meta["keys"]["rk1_enc"])
    else:
        raise SystemExit("probe 需要 --keys / --rk1-hex / --rk3-hex")

    magics = _parse_magics(args.magic) + MAGICS
    scan = min(int(args.scan_size, 0), len(data))

    base = int(args.base, 0) if args.base else None
    if base is None and args.keys:
        _, meta = _load_meta(args.keys)
        base = int(meta.get("globals", {}).get("offset_r", 0))
    if base is None:
        base = 0
    if base < 0 or base >= len(data):
        raise SystemExit(f"base=0x{base:x} 超出文件范围")

    end = min(base + scan, len(data) - 16)
    print(f"[*] 在 [0x{base:x}, 0x{end:x}) 内按 {args.step} 字节步长尝试解 16 字节块"
          f"（{len(magics)} 个签名，which={args.which}）...")

    # 先看文件里有没有未加密的签名（有助于判断“是否整段加密”）
    # 太短的签名（如 BMP 的 2 字节）在随机数据里误报率极高，明文扫描时忽略
    if args.include_plain:
        for magic, shift, name in magics:
            if len(magic) < 4:
                continue
            idx = data.find(magic, 0, end)
            if idx >= 0:
                print(f"[i] 明文命中: 0x{idx:x} -> {name}")

    hits = 0
    for off in range(base, end + 1, args.step):
        pt = sm4.decrypt_block(data[off:off + 16], rk)
        name = _magic_at(pt, magics)
        if name:
            hits += 1
            print(f"[+] 0x{off:x} -> {name:22s} {pt[:16].hex()}  {pt[:16]!r}")
            if hits >= args.max_hits:
                break
    if not hits:
        print("[*] 没有命中。可能：算法/字序/密钥不同，或该格式使用按块派生密钥（非 ECB）。")
        print("    可以换 --step 1 从 0 开始排除对齐问题，或用 --magic 指定该格式的任意文件头。")
        print("    参见 docs/EXTENDING.md 的排查顺序。")
    return 0


# ---------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pbb.py",
        description="pbb-pdf-crack：从已激活的 pbb App 读取运行时密钥，离线还原 .pbb 内的 PDF。",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    def add_device(sp):
        sp.add_argument("--serial", help="多设备时指定 adb serial")
        sp.add_argument("--package", default=DEFAULT_PACKAGE, help=f"App 包名（默认 {DEFAULT_PACKAGE}）")
        sp.add_argument("--adb", help="adb 可执行文件路径（默认从 PATH 查找）")

    sp = p.add_subparsers(dest="cmd", required=True)

    d = sp.add_parser("doctor", help="检查 adb / root / 进程 / 库地址")
    add_device(d)
    d.add_argument("--pid", help="指定进程 pid（默认自动找）")
    d.add_argument("--lib", default=DEFAULT_LIB)
    d.add_argument("-v", "--verbose", action="store_true")
    d.set_defaults(func=cmd_doctor)

    du = sp.add_parser("dump", help="从运行中的 App 抓取 key 与参数，保存到 keys/<tag>/")
    add_device(du)
    du.add_argument("--tag", help="输出子目录名（默认时间戳）")
    du.add_argument("--outdir", default="keys", help="输出根目录（默认 ./keys）")
    du.add_argument("--pid", help="指定进程 pid")
    du.add_argument("--lib", default=DEFAULT_LIB)
    du.add_argument("-v", "--verbose", action="store_true")
    du.set_defaults(func=cmd_dump)

    de = sp.add_parser("decrypt", help="用已保存的 key 离线解密 .pbb")
    de.add_argument("--pbb", required=True, help="输入 .pbb 文件")
    de.add_argument("--keys", help="dump 生成的 keys/<tag> 目录（内含 meta.json）")
    de.add_argument("--out", help="输出 PDF（默认 <输入名>-recovered.pdf）")
    de.add_argument("--rk1-hex", help="直接给 32 个 round-key（加密顺序，256 hex）")
    de.add_argument("--rk3-hex", help="第二把 key（仅两段式文件需要）")
    de.add_argument("--offset", help="覆盖 offset_r（十进制或 0x 十六进制）")
    de.add_argument("--length", help="覆盖 code_len_r")
    de.add_argument("--plain-length", help="覆盖 file_len_r")
    de.add_argument("--first-length", help="覆盖 first_encrypt_len")
    de.add_argument("--xor-byte", help="覆盖 textkey_r")
    de.add_argument("--xor-len", help="覆盖 textFileOffset_r")
    de.add_argument("--force", action="store_true", help="即使头部不是 %%PDF 也写出")
    de.add_argument("--ignore-validation", action="store_true", help="忽略 schedule 自检警告")
    de.set_defaults(func=cmd_decrypt)

    r = sp.add_parser("run", help="dump + decrypt 一步完成")
    add_device(r)
    r.add_argument("--pbb", required=True)
    r.add_argument("--tag", help="keys 子目录名（默认由文件名生成）")
    r.add_argument("--outdir", default="keys")
    r.add_argument("--out", help="输出 PDF")
    r.add_argument("--pid")
    r.add_argument("--lib", default=DEFAULT_LIB)
    r.add_argument("-v", "--verbose", action="store_true")
    r.add_argument("--force", action="store_true")
    r.add_argument("--ignore-validation", action="store_true")
    # run 复用 decrypt 的参数名
    r.add_argument("--offset"); r.add_argument("--length"); r.add_argument("--plain-length")
    r.add_argument("--first-length"); r.add_argument("--xor-byte"); r.add_argument("--xor-len")
    r.add_argument("--rk1-hex"); r.add_argument("--rk3-hex")
    r.set_defaults(func=cmd_run)

    pr = sp.add_parser("probe", help="实验性：用当前 key 扫描文件中可识别的文件头（为扩展其他格式做准备）")
    pr.add_argument("--pbb", required=True)
    pr.add_argument("--keys")
    pr.add_argument("--rk1-hex")
    pr.add_argument("--rk3-hex")
    pr.add_argument("--which", choices=["rk1", "rk3"], default="rk1", help="用哪把 key 试解（默认 rk1）")
    pr.add_argument("--base", help="密文段起点（默认：有 --keys 时用 meta 的 offset_r，否则 0）")
    pr.add_argument("--magic", action="append",
                    help="自定义文件头签名（hex，可重复），例如 --magic 89504e47 --magic 000001ba")
    pr.add_argument("--include-plain", action="store_true",
                    help="同时检查文件里是否存在未加密的同名签名")
    pr.add_argument("--scan-size", default="0x400000", help="扫描范围（默认前 4MB）")
    pr.add_argument("--step", type=int, default=16, help="步长（默认 16；对齐不确定时用 1）")
    pr.add_argument("--max-hits", type=int, default=20)
    pr.set_defaults(func=cmd_probe)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except DeviceError as e:
        print(f"[x] {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("[x] 已中断", file=sys.stderr)
        return 130
