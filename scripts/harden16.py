#!/usr/bin/env python3
"""Frida 16.7.19 最小硬化补丁集。

只做三件"二进制改不了"的事：
  1. 不劫持 signal()/sigaction()  —— 现状检测里最硬的一条（gumexceptor）
  2. 默认监听端口               —— 16.x 里是源码常量，不是字符串
  3. 线程名 / rpc 标记           —— 源码级改，比二进制等长替换更彻底

字符串长尾（frida/gum/gadget 等）仍由 scrub_gadget.py 在产物上做，
因此这里不加任何"必须成功"的符号级补丁，避免构建脆弱。
"""
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()
core = root / "subprojects" / "frida-core"
gum = root / "subprojects" / "frida-gum"
port = os.environ.get("CUSTOM_PORT", "").strip() or "52000"

if not core.is_dir() or not gum.is_dir():
    sys.exit(f"[fatal] 不是 frida 源码树: {root}")

hard_failures = []


# ---------- 1. gumexceptor：屏蔽 signal/sigaction 劫持 ----------
def patch_exceptor() -> None:
    p = gum / "gum" / "backend-posix" / "gumexceptor-posix.c"
    if not p.is_file():
        hard_failures.append(f"缺少文件 {p}")
        return
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    start = end = -1
    for i, line in enumerate(lines):
        if "gum_interceptor_begin_transaction (interceptor);" in line and start < 0:
            start = i
        elif "gum_interceptor_end_transaction (interceptor);" in line and start >= 0:
            end = i
            break
    if start < 0 or end < 0:
        hard_failures.append("gumexceptor: 找不到 begin/end transaction 块")
        return
    replaced = "".join(lines[start:end + 1]).count("gum_interceptor_replace")
    if replaced == 0:
        hard_failures.append("gumexceptor: 块内没有 gum_interceptor_replace")
        return
    new_block = [
        "  /* [hardened] 不劫持 signal()/sigaction()：\n",
        "   * 让崩溃处理器保持原样，避免\"异常处理器被第三方替换\"这类检测。\n",
        "   * 代价是 Gum 不再感知 App 自己安装的信号处理器。 */\n",
        "  (void) interceptor;\n",
    ]
    lines[start:end + 1] = new_block
    p.write_text("".join(lines), encoding="utf-8")
    print(f"[ok] gumexceptor: 移除 {replaced} 处 gum_interceptor_replace")


# ---------- 1b. exit-monitor：不再 hook exit/_exit/abort ----------
def patch_exit_monitor() -> None:
    p = core / "lib" / "payload" / "exit-monitor.vala"
    if not p.is_file():
        hard_failures.append(f"缺少文件 {p}")
        return
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    start = -1
    for i, line in enumerate(lines):
        if line.strip() == "construct {":
            start = i
            break
    if start < 0:
        hard_failures.append("exit-monitor: 找不到 construct 块")
        return

    depth = 0
    end = -1
    for i in range(start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0 and i > start:
            end = i
            break
    if end < 0:
        hard_failures.append("exit-monitor: construct 块括号不闭合")
        return

    hooked = sum(lines[i].count("interceptor.attach") for i in range(start, end + 1))
    if hooked == 0:
        hard_failures.append("exit-monitor: construct 里没有 interceptor.attach")
        return

    indent = " " * (len(lines[start]) - len(lines[start].lstrip()))
    lines[start + 1:end] = [
        f"{indent}    /* [hardened] 不 hook exit/_exit/abort：\n",
        f"{indent}     * 避免\"进程退出函数被第三方接管\"这类检测。\n",
        f"{indent}     * 代价是 agent 收不到进程退出通知（gadget 场景无影响）。 */\n",
    ]
    p.write_text("".join(lines), encoding="utf-8")
    print(f"[ok] exit-monitor: 移除 {hooked} 处 interceptor.attach")


# ---------- 2/3. 源码级文本替换 ----------
TEXT_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".vala", ".ts", ".js", ".m", ".mm")

REPLACEMENTS = [
    (b"27042", port.encode()),          # 端口（源码常量，二进制里改不了）
    (b"gum-js-loop", b"aux-js-worker"),
    # 只改"纯字面量"的线程名；frida-gadget 同时是 meson 目标名和生成头文件名，
    # 源码级替换会打断 #include，那部分交给二进制等长替换。
    (b"frida-gadget-tcp-%u", b"svc-worker-tcp-%u"),
    (b"frida-gadget-unix", b"svc-worker-unix"),
    (b"frida-main-loop", b"svc-main-loop"),
    (b"frida-eternal-agent", b"svc-eternal"),
    (b"pool-spawner", b"work-runner"),
    (b"frida:rpc", b"svc:rpc"),
]


def patch_text() -> None:
    counts = {old: 0 for old, _ in REPLACEMENTS}
    for base in (core, gum):
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix not in TEXT_SUFFIXES:
                continue
            try:
                data = p.read_bytes()
            except OSError:
                continue
            orig = data
            for old, new in REPLACEMENTS:
                n = data.count(old)
                if n:
                    data = data.replace(old, new)
                    counts[old] += n
            if data is not orig:
                p.write_bytes(data)

    for old, _ in REPLACEMENTS:
        label = old.decode()
        print(f"    {label:20} x{counts[old]}")
    if counts[b"27042"] == 0:
        hard_failures.append("端口 27042 在源码里没有找到")


def main() -> int:
    print(f"[i] frida 源码: {root}\n[i] 目标端口: {port}")
    patch_exceptor()
    patch_exit_monitor()
    patch_text()
    if hard_failures:
        for f in hard_failures:
            print(f"[ERROR] {f}")
        return 1
    print("[ok] 硬化补丁完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())