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
custom_name = os.environ.get("CUSTOM_NAME", "").strip() or "ly"
custom_identifier = (
    os.environ.get("CUSTOM_IDENTIFIER", "").strip() or "com.android.system.service"
)
for _label, _value in (("CUSTOM_NAME", custom_name), ("CUSTOM_IDENTIFIER", custom_identifier)):
    if any(ch in _value for ch in ('"', "\\", "\n", "\r", "\0")):
        sys.exit(f"[fatal] {_label} 含有非法字符: {_value!r}")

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
    # 注意：不能改 "frida:rpc" —— 它是 gadget 与 stock frida 客户端之间的 RPC 协议消息类型，
    # 改了客户端 attach 会报 "unable to communicate with remote frida-server"。
    # 同样不能改 "re.frida.*"（D-Bus 接口名），scrub_gadget.py 里有保护。
    # 中性化：日志 tag、进程名、gadget worker 线程名（对齐 custom-frida 的 SystemCore 方案）
    (b'-DG_LOG_DOMAIN="Frida"', b'-DG_LOG_DOMAIN="libperfmon"'),
    (b'g_set_prgname ("frida")', b'g_set_prgname ("SystemCore")'),
    (b'g_thread_new ("frida-gadget", run_worker_loop',
     b'g_thread_new ("boot_init", run_worker_loop'),
    # 对齐用户旧项目 gadget_custom.vala 的默认值/伪装：
    #   - 默认 on_load 由官方 WAIT 改为 RESUME（否则无 interaction 配置时直接卡死）
    #   - frida-ps 枚举出来的进程名/identifier 伪装成系统服务
    (b"default = LoadBehavior.WAIT;", b"default = LoadBehavior.RESUME;"),
    (b'string identifier = "re.frida.Gadget";',
     f'string identifier = "{custom_identifier}";'.encode()),
    (b'string name = "Gadget";', f'string name = "{custom_name}";'.encode()),
]


def patch_text() -> None:
    counts = {old: 0 for old, _ in REPLACEMENTS}
    for base in (core, gum):
        for p in base.rglob("*"):
            if not p.is_file() or (p.suffix not in TEXT_SUFFIXES and p.name != "meson.build"):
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
        print(f"    {label:28} x{counts[old]}")
    if counts[b"27042"] == 0:
        hard_failures.append("端口 27042 在源码里没有找到")
    if counts[b'-DG_LOG_DOMAIN="Frida"'] == 0:
        hard_failures.append('G_LOG_DOMAIN="Frida" 没找到（日志 tag 无法中性化）')
    if counts[b'g_set_prgname ("frida")'] == 0:
        hard_failures.append('g_set_prgname("frida") 没找到')
    if counts[b'g_thread_new ("frida-gadget", run_worker_loop'] == 0:
        hard_failures.append("gadget-glue 的 frida-gadget 工作线程没找到")
    if counts[b"default = LoadBehavior.WAIT;"] == 0:
        hard_failures.append("ListenInteraction 默认 WAIT 没找到（无法改成旧项目默认 RESUME）")
    if counts[b'string identifier = "re.frida.Gadget";'] == 0:
        hard_failures.append("ControlChannel identifier 没找到")
    if counts[b'string name = "Gadget";'] == 0:
        hard_failures.append(f'ControlChannel name "Gadget" 没找到（无法改成 {custom_name}）')


# ---------- 4. gadget.vala：JS 日志/异常改走 logcat（tag=G_LOG_DOMAIN=libperfmon） ----------
def patch_gadget_logging() -> None:
    p = core / "lib" / "gadget" / "gadget.vala"
    if not p.is_file():
        hard_failures.append(f"缺少文件 {p}")
        return
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)

    # (a) try_handle_log_message：原本 print/printerr 写 stdout（Android 上是 /dev/null），
    #     改成 log_info/log_warning → g_log → gum_on_log_message → logcat
    start = -1
    for i, ln in enumerate(lines):
        if "private bool try_handle_log_message (Json.Object message) {" in ln:
            start = i
            break
    if start < 0:
        hard_failures.append("gadget.vala: 找不到 try_handle_log_message")
        return
    depth = 0
    end = -1
    for i in range(start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0 and i > start:
            end = i
            break
    if end < 0:
        hard_failures.append("gadget.vala: try_handle_log_message 括号不闭合")
        return

    I = "\t\t"
    new_fn = (
        f"{I}private bool try_handle_log_message (Json.Object message) {{\n"
        f"{I}\tvar level = message.get_string_member (\"level\");\n"
        f"{I}\tvar payload = message.get_string_member (\"payload\");\n"
        f"{I}\tswitch (level) {{\n"
        f"{I}\t\tcase \"info\":\n"
        f"{I}\t\t\tlog_info (\"[js] \" + payload);\n"
        f"{I}\t\t\tbreak;\n"
        "\n"
        f"{I}\t\tcase \"warning\":\n"
        f"{I}\t\t\tlog_warning (\"[js] \" + payload);\n"
        f"{I}\t\t\tbreak;\n"
        "\n"
        f"{I}\t\tcase \"error\":\n"
        f"{I}\t\t\tlog_warning (\"[js err] \" + payload);\n"
        f"{I}\t\t\tbreak;\n"
        f"{I}\t}}\n"
        f"{I}\treturn true;\n"
        f"{I}}}\n"
    )
    lines[start:end + 1] = [new_fn]

    # (b) 非 log 消息（JS 未捕获异常 / send() 等）原本 stdout.puts(json)
    # (c) Script.load 成功后补一条日志，确认脚本确实执行完毕
    out = []
    puts_replaced = False
    loaded_logged = False
    for ln in lines:
        st = ln.strip()
        if st == "stdout.puts (json);":
            ind = ln[:len(ln) - len(ln.lstrip())]
            out.append(f"{ind}log_info (\"[js] \" + json);\n")
            puts_replaced = True
            continue
        if puts_replaced and st == "stdout.putc ('\\n');":
            puts_replaced = False
            continue
        out.append(ln)
        if st == "yield call_init ();":
            ind = ln[:len(ln) - len(ln.lstrip())]
            out.append(
                f"{ind}log_info (\"[js] script loaded OK: %s (%d bytes)\".printf (path, (int) contents.length));\n"
            )
            loaded_logged = True

    if not loaded_logged:
        hard_failures.append("gadget.vala: 找不到 yield call_init ();，无法补加载成功日志")
        return
    if "stdout.puts (json);" in "".join(out):
        hard_failures.append("gadget.vala: stdout.puts (json) 未替换成功")

    p.write_text("".join(out), encoding="utf-8")
    print("[ok] gadget.vala: JS log/异常 → logcat(libperfmon)，并补 script loaded OK 日志")


# ---------- 5. gadget.vala：wait 模式智能延迟解冻（移植自 custom-frida） ----------
def patch_deferred_resume() -> None:
    p = core / "lib" / "gadget" / "gadget.vala"
    if not p.is_file():
        hard_failures.append(f"缺少文件 {p}")
        return
    data = p.read_text(encoding="utf-8")
    if "has_active_remote_scripts" in data:
        print("[i] gadget.vala: 延迟解冻补丁已存在，跳过")
        return

    # 5a. ControlServer: 判断是否有活跃远程会话
    anchor = "\t\tprivate void on_script_eternalized (Gum.Script script) {"
    if anchor not in data:
        hard_failures.append("gadget.vala: 找不到 on_script_eternalized 锚点")
        return
    helper = (
        "\t\t// [hardened] 是否有活跃的远程脚本会话（wait 模式延迟解冻用）\n"
        "\t\tpublic bool has_active_remote_scripts () {\n"
        "\t\t\tforeach (LiveAgentSession session in sessions.values) {\n"
        "\t\t\t\tif (session.controller != null)\n"
        "\t\t\t\t\treturn true;\n"
        "\t\t\t}\n"
        "\t\t\treturn false;\n"
        "\t\t}\n"
        "\n"
    )
    data = data.replace(anchor, helper + anchor, 1)

    # 5b. ControlChannel 字段
    fld_anchor = "\t\t\tprivate bool resume_on_attach = true;\n"
    if fld_anchor not in data:
        hard_failures.append("gadget.vala: 找不到 resume_on_attach 字段")
        return
    fields = (
        "\t\t\tprivate bool resume_on_attach = true;\n"
        "\n"
        "\t\t\t// [hardened] 智能延迟解冻：wait 态 attach 后先等客户端脚本就位再 resume\n"
        "\t\t\tprivate bool deferred_resume_active = false;\n"
        "\t\t\tprivate TimeoutSource? deferred_resume_timer = null;\n"
        "\t\t\tprivate int deferred_resume_elapsed_ms = 0;\n"
        "\t\t\tprivate bool script_activity_detected = false;\n"
        "\t\t\tprivate int settle_remaining_ms = -1;\n"
        "\n"
        "\t\t\tprivate const int DEFERRED_RESUME_POLL_MS = 50;\n"
        "\t\t\tprivate const int DEFERRED_RESUME_DETECT_MAX_MS = 1000;\n"
        "\t\t\tprivate const int DEFERRED_RESUME_SETTLE_MS = 400;\n"
        "\t\t\tprivate const int DEFERRED_RESUME_ABSOLUTE_MAX_MS = 5000;\n"
    )
    data = data.replace(fld_anchor, fields, 1)

    # 5c. close() 里取消定时器
    close_anchor = (
        "\t\t\tpublic async void close (Cancellable? cancellable) throws IOError {\n"
        "\t\t\t\tdiscard_ping_timer ();\n"
    )
    if close_anchor not in data:
        hard_failures.append("gadget.vala: 找不到 ControlChannel.close 锚点")
        return
    data = data.replace(
        close_anchor,
        close_anchor
        + "\t\t\t\t// 客户端若在延迟解冻窗口内断开（如 frida -q -l 立即退出），\n"
        + "\t\t\t\t// 不能让进程永远卡在 wait 状态：直接解冻\n"
        + "\t\t\t\tif (deferred_resume_active)\n"
        + "\t\t\t\t\tfinish_deferred_resume ();\n"
        + "\t\t\t\telse\n"
        + "\t\t\t\t\tcancel_deferred_resume ();\n",
        1,
    )

    # 5d. attach() 改为延迟解冻 + 新增辅助方法
    attach_old = (
        "\t\t\tpublic async AgentSessionId attach (uint pid, HashTable<string, Variant> options,\n"
        "\t\t\t\t\tCancellable? cancellable) throws Error, IOError {\n"
        "\t\t\t\tvalidate_pid (pid);\n"
        "\n"
        "\t\t\t\tif (resume_on_attach)\n"
        "\t\t\t\t\tFrida.Gadget.resume ();\n"
        "\n"
        "\t\t\t\treturn yield parent.attach (options, this, cancellable);\n"
        "\t\t\t}\n"
    )
    if attach_old not in data:
        hard_failures.append("gadget.vala: 找不到 ControlChannel.attach 原始实现")
        return
    attach_new = (
        "\t\t\tpublic async AgentSessionId attach (uint pid, HashTable<string, Variant> options,\n"
        "\t\t\t\t\tCancellable? cancellable) throws Error, IOError {\n"
        "\t\t\t\tvalidate_pid (pid);\n"
        "\n"
        "\t\t\t\tbool should_defer_resume = resume_on_attach && peek_state () == State.CREATED;\n"
        "\n"
        "\t\t\t\tif (resume_on_attach && !should_defer_resume)\n"
        "\t\t\t\t\tFrida.Gadget.resume ();\n"
        "\n"
        "\t\t\t\tvar session_id = yield parent.attach (options, this, cancellable);\n"
        "\n"
        "\t\t\t\tif (should_defer_resume)\n"
        "\t\t\t\t\tbegin_deferred_script_resume ();\n"
        "\n"
        "\t\t\t\treturn session_id;\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tprivate void begin_deferred_script_resume () {\n"
        "\t\t\t\tdeferred_resume_active = true;\n"
        "\t\t\t\tdeferred_resume_elapsed_ms = 0;\n"
        "\t\t\t\tscript_activity_detected = false;\n"
        "\t\t\t\tsettle_remaining_ms = -1;\n"
        "\n"
        "\t\t\t\tdeferred_resume_timer = new TimeoutSource (DEFERRED_RESUME_POLL_MS);\n"
        "\t\t\t\tdeferred_resume_timer.set_callback (() => {\n"
        "\t\t\t\t\tif (peek_state () == State.STARTED) {\n"
        "\t\t\t\t\t\tcancel_deferred_resume ();\n"
        "\t\t\t\t\t\treturn false;\n"
        "\t\t\t\t\t}\n"
        "\n"
        "\t\t\t\t\tdeferred_resume_elapsed_ms += DEFERRED_RESUME_POLL_MS;\n"
        "\n"
        "\t\t\t\t\tif (!script_activity_detected) {\n"
        "\t\t\t\t\t\tscript_activity_detected = parent.has_active_remote_scripts ();\n"
        "\n"
        "\t\t\t\t\t\tif (script_activity_detected) {\n"
        "\t\t\t\t\t\t\tsettle_remaining_ms = DEFERRED_RESUME_SETTLE_MS;\n"
        "\t\t\t\t\t\t} else if (deferred_resume_elapsed_ms >= DEFERRED_RESUME_DETECT_MAX_MS) {\n"
        "\t\t\t\t\t\t\tfinish_deferred_resume ();\n"
        "\t\t\t\t\t\t\treturn false;\n"
        "\t\t\t\t\t\t}\n"
        "\t\t\t\t\t}\n"
        "\n"
        "\t\t\t\t\tif (settle_remaining_ms >= 0) {\n"
        "\t\t\t\t\t\tsettle_remaining_ms -= DEFERRED_RESUME_POLL_MS;\n"
        "\t\t\t\t\t\tif (settle_remaining_ms < 0) {\n"
        "\t\t\t\t\t\t\tfinish_deferred_resume ();\n"
        "\t\t\t\t\t\t\treturn false;\n"
        "\t\t\t\t\t\t}\n"
        "\t\t\t\t\t}\n"
        "\n"
        "\t\t\t\t\tif (deferred_resume_elapsed_ms >= DEFERRED_RESUME_ABSOLUTE_MAX_MS) {\n"
        "\t\t\t\t\t\tfinish_deferred_resume ();\n"
        "\t\t\t\t\t\treturn false;\n"
        "\t\t\t\t\t}\n"
        "\n"
        "\t\t\t\t\treturn true;\n"
        "\t\t\t\t});\n"
        "\t\t\t\tdeferred_resume_timer.attach (MainContext.get_thread_default ());\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tprivate void finish_deferred_resume () {\n"
        "\t\t\t\tcancel_deferred_resume ();\n"
        "\t\t\t\tFrida.Gadget.resume ();\n"
        "\t\t\t}\n"
        "\n"
        "\t\t\tprivate void cancel_deferred_resume () {\n"
        "\t\t\t\tdeferred_resume_active = false;\n"
        "\t\t\t\tif (deferred_resume_timer != null) {\n"
        "\t\t\t\t\tdeferred_resume_timer.destroy ();\n"
        "\t\t\t\t\tdeferred_resume_timer = null;\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
    )
    data = data.replace(attach_old, attach_new, 1)
    p.write_text(data, encoding="utf-8")
    print("[ok] gadget.vala: wait 模式智能延迟解冻已移植")


def main() -> int:
    print(
        f"[i] frida 源码: {root}\n[i] 目标端口: {port}\n"
        f"[i] 伪装进程名: {custom_name}\n[i] 伪装 identifier: {custom_identifier}"
    )
    patch_exceptor()
    patch_exit_monitor()
    patch_text()
    patch_gadget_logging()
    patch_deferred_resume()
    if hard_failures:
        for f in hard_failures:
            print(f"[ERROR] {f}")
        return 1
    print("[ok] 硬化补丁完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())