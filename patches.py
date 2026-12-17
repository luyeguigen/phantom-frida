"""
Patch definitions for Custom Frida Builder.

Compatibility target: Frida 17.16.4 source code.
Extended beyond ajeossida with additional anti-detection techniques.

Patch categories:
  [A] Ajeossida-compatible  — proven patches from hackcatml's approach
  [E] Extended               — new techniques not in ajeossida
  [V] Version-specific       — differs between Frida 16.x and 17.x

Source verification notes (17.16.4):
  - g_set_prgname("frida") does NOT exist — removed
  - Gadget worker names are frida-gadget, frida-gadget-tcp-%u, and frida-gadget-unix
  - memfd_create is in lib/base/linux.vala, NOT frida-helper-backend.vala
  - SELinux labels are in linjector.vala, NOT frida-helper-backend.vala
  - cloak.vala uses GOT slot patching, NOT Gum.Interceptor
  - gumprocess-linux.c uses entry->name, NOT details.name
"""

import hashlib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RequiredFilePatch:
    """A source contract whose absence must stop the build."""

    relative_path: str
    old: str
    new: str
    minimum: int = 1


def _get_required_file_patches_16(name: str) -> list[RequiredFilePatch]:
    """Required source contracts for Frida 16.7.19 (adapted anchors)."""
    cap_name = name[0].upper() + name[1:]
    rpc_tag_expression = "String.fromCharCode(102, 114, 105, 100, 97, 58, 114, 112, 99)"
    return [
        RequiredFilePatch(
            "subprojects/frida-core/src/linux/frida-helper-types.vala",
            '"/re/frida/Helper"',
            f'"/re/{name}/Helper"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/session.vala",
            "frida-server",
            f"{name}-server",
            minimum=1,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/socket/socket-host-session.vala",
            "frida-server",
            f"{name}-server",
            minimum=4,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/payload/exit-monitor.vala",
            (
                """\t\tconstruct {
\t\t\tvar interceptor = Gum.Interceptor.obtain ();

\t\t\tunowned Gum.InvocationListener listener = this;

#if WINDOWS
\t\t\tinterceptor.attach ((void *) """
                """Gum.Process.find_module_by_name (\"kernel32.dll\")."""
                """find_export_by_name (\"ExitProcess\"),
\t\t\t\tlistener);
#else
\t\t\tvar libc = Gum.Process.get_libc_module ();
\t\t\tconst string[] apis = {
\t\t\t\t\"exit\",
\t\t\t\t\"_exit\",
\t\t\t\t\"abort\",
\t\t\t};
\t\t\tforeach (var symbol in apis) {
\t\t\t\tinterceptor.attach ((void *) libc.find_export_by_name (symbol), listener);
\t\t\t}
#endif
\t\t}"""
            ),
            """\t\tconstruct {
\t\t\t// Exit interception intentionally disabled.
\t\t}""",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/gum/backend-posix/gumexceptor-posix.c",
            """  gum_interceptor_begin_transaction (interceptor);

  gum_interceptor_replace (interceptor, gum_original_signal,
      gum_exceptor_backend_replacement_signal, self, NULL);
  gum_interceptor_replace (interceptor, gum_original_sigaction,
      gum_exceptor_backend_replacement_sigaction, self, NULL);

  gum_interceptor_end_transaction (interceptor);""",
            "  (void) interceptor; /* Signal interception intentionally disabled. */",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            '.add_string_value ("frida:rpc")',
            ".add_string_value (make_rpc_tag ())",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            'json.index_of ("\\"frida:rpc\\"")',
            'json.index_of ("\\"%s\\"".printf (make_rpc_tag ()))',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            'type != "frida:rpc"',
            "type != make_rpc_tag ()",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            "\t\tprivate class PendingResponse {",
            """\t\tprivate static string make_rpc_tag () {
\t\t\treturn "%c%c%c%c%c%c%c%c%c".printf (102, 114, 105, 100, 97, 58, 114, 112, 99);
\t\t}

\t\tprivate class PendingResponse {""",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/barebone/script-runtime/message-dispatcher.ts",
            "export class MessageDispatcher {",
            f"const rpcTag = {rpc_tag_expression};\n\nexport class MessageDispatcher {{",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/barebone/script-runtime/message-dispatcher.ts",
            '"frida:rpc"',
            "rpcTag",
            minimum=3,
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/message-dispatcher.js",
            "function MessageDispatcher() {",
            f"const rpcTag = {rpc_tag_expression};\n\nfunction MessageDispatcher() {{",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/message-dispatcher.js",
            "'frida:rpc'",
            "rpcTag",
            minimum=4,
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/worker.js",
            "class Worker {",
            f"const rpcTag = {rpc_tag_expression};\n\nclass Worker {{",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/worker.js",
            "'frida:rpc'",
            "rpcTag",
            minimum=2,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/gadget/gadget-glue.c",
            'g_thread_new ("frida-gadget",',
            f'g_thread_new ("{name}-gadget",',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/gadget/gadget.vala",
            '"frida-gadget-tcp-%u"',
            f'"{name}-gadget-tcp-%u"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/gadget/gadget.vala",
            '"frida-gadget-unix"',
            f'"{name}-gadget-unix"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/agent/agent.vala",
            '"frida-eternal-agent"',
            f'"{name}-eternal-agent"',
            minimum=3,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/agent/agent.vala",
            "\tpublic void main (string agent_parameters,",
            f'\t[CCode (cname = "{name}_agent_main")]\n'
            "\tpublic void main (string agent_parameters,",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/p2p.vala",
            '"frida-generate-certificate"',
            f'"{name}-generate-certificate"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/frida-glue.c",
            '"frida-main-loop"',
            f'"{name}-main-loop"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/host-session-service.vala",
            "Process with pid %u either refused to load frida-agent, ",
            f"Process with pid %u either refused to load {name}-agent, ",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/guminspectorserver.c",
            '"Frida/v" FRIDA_VERSION',
            f'"{cap_name}/v" FRIDA_VERSION',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/socket.vala",
            '"Frida/',
            f'"{cap_name}/',
            minimum=3,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/payload/portal-client.vala",
            "frida-gadget",
            f"{name}-gadget",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/droidy/injector.vala",
            "frida-gadget-",
            f"{name}-gadget-",
            minimum=2,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/droidy/droidy-host-session.vala",
            "frida-gadget.so",
            f"{name}-gadget.so",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/droidy/droidy-host-session.vala",
            "frida-server",
            f"{name}-server",
            minimum=4,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/droidy/droidy-host-session.vala",
            '"frida", "gadget-android-arm64.so"',
            f'"{name}", "{name}-gadget-android-arm64.so"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/server/server.vala",
            "frida-server-main-loop",
            f"{name}-server-main-loop",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/meson.build",
            """'-DG_LOG_DOMAIN="Frida"'""",
            """'-DG_LOG_DOMAIN="libperfmon"'""",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/meson.build",
            """'-DG_LOG_DOMAIN="Frida"'""",
            """'-DG_LOG_DOMAIN="libperfmon"'""",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/gum/gum.c",
            'g_set_prgname ("frida");',
            'g_set_prgname ("SystemCore");',
        ),
    ]


def get_required_file_patches(name: str, frida_major: int = 17) -> list[RequiredFilePatch]:
    """Return exact Frida source patches required for Android runtime correctness."""
    if frida_major < 17:
        return _get_required_file_patches_16(name)
    linux_host_session = "subprojects/frida-core/src/linux/linux-host-session.vala"
    cap_name = name[0].upper() + name[1:]
    rpc_tag_expression = "String.fromCharCode(102, 114, 105, 100, 97, 58, 114, 112, 99)"
    return [
        RequiredFilePatch(
            linux_host_session,
            "re/frida/HelperBackend",
            f"re/{name}/HelperBackend",
        ),
        RequiredFilePatch(
            linux_host_session,
            '"/frida-zymbiote-',
            f'"/{name}-zymbiote-',
            minimum=2,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/linux/helpers/zymbiote.c",
            '"/frida-zymbiote-',
            f'"/{name}-zymbiote-',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/session.vala",
            "frida-server",
            f"{name}-server",
            minimum=2,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/socket/socket-host-session.vala",
            "frida-server",
            f"{name}-server",
            minimum=4,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/payload/exit-monitor.vala",
            (
                """\t\tconstruct {
\t\t\tvar interceptor = Gum.Interceptor.obtain ();

\t\t\tunowned Gum.InvocationListener listener = this;

#if WINDOWS
\t\t\tinterceptor.attach ((void *) """
                """Gum.Process.find_module_by_name (\"kernel32.dll\")."""
                """find_export_by_name (\"ExitProcess\"),
\t\t\t\tlistener);
#else
\t\t\tvar libc = Gum.Process.get_libc_module ();
\t\t\tconst string[] apis = {
\t\t\t\t\"exit\",
\t\t\t\t\"_exit\",
\t\t\t\t\"abort\",
\t\t\t};
\t\t\tforeach (var symbol in apis) {
\t\t\t\tinterceptor.attach ((void *) libc.find_export_by_name (symbol), listener);
\t\t\t}
#endif
\t\t}"""
            ),
            """\t\tconstruct {
\t\t\t// Exit interception intentionally disabled.
\t\t}""",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/gum/backend-posix/gumexceptor-posix.c",
            """    gum_interceptor_replace (interceptor, gum_original_signal,
        gum_exceptor_backend_replacement_signal, NULL, &options);
    gum_interceptor_replace (interceptor, gum_original_sigaction,
        gum_exceptor_backend_replacement_sigaction, NULL, &options);""",
            "    (void) options; /* Signal interception intentionally disabled. */",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            '.add_string_value ("frida:rpc")',
            ".add_string_value (make_rpc_tag ())",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            'json.index_of ("\\"frida:rpc\\"")',
            'json.index_of ("\\"%s\\"".printf (make_rpc_tag ()))',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            'type != "frida:rpc"',
            "type != make_rpc_tag ()",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/rpc.vala",
            "\t\tprivate class PendingResponse {",
            """\t\tprivate static string make_rpc_tag () {
\t\t\treturn "%c%c%c%c%c%c%c%c%c".printf (102, 114, 105, 100, 97, 58, 114, 112, 99);
\t\t}

\t\tprivate class PendingResponse {""",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/barebone/script-runtime/message-dispatcher.ts",
            "export class MessageDispatcher {",
            f"const rpcTag = {rpc_tag_expression};\n\nexport class MessageDispatcher {{",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/barebone/script-runtime/message-dispatcher.ts",
            '"frida:rpc"',
            "rpcTag",
            minimum=3,
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/message-dispatcher.js",
            "export function MessageDispatcher() {",
            f"const rpcTag = {rpc_tag_expression};\n\nexport function MessageDispatcher() {{",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/message-dispatcher.js",
            "'frida:rpc'",
            "rpcTag",
            minimum=4,
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/worker.js",
            "export class Worker {",
            f"const rpcTag = {rpc_tag_expression};\n\nexport class Worker {{",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/runtime/worker.js",
            "'frida:rpc'",
            "rpcTag",
            minimum=2,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/gadget/gadget-glue.c",
            'g_thread_new ("frida-gadget",',
            f'g_thread_new ("{name}-gadget",',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/gadget/gadget.vala",
            '"frida-gadget-tcp-%u"',
            f'"{name}-gadget-tcp-%u"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/gadget/gadget.vala",
            '"frida-gadget-unix"',
            f'"{name}-gadget-unix"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/agent/agent.vala",
            '"frida-eternal-agent"',
            f'"{name}-eternal-agent"',
            minimum=3,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/p2p.vala",
            '"frida-generate-certificate"',
            f'"{name}-generate-certificate"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/frida-glue.c",
            '"frida-main-loop"',
            f'"{name}-main-loop"',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/host-session-service.vala",
            "Process with pid %u either refused to load frida-agent, ",
            f"Process with pid %u either refused to load {name}-agent, ",
        ),
        RequiredFilePatch(
            "subprojects/frida-gum/bindings/gumjs/guminspectorserver.c",
            '"Frida/v" FRIDA_VERSION',
            f'"{cap_name}/v" FRIDA_VERSION',
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/base/socket.vala",
            '"Frida/',
            f'"{cap_name}/',
            minimum=3,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/lib/payload/portal-client.vala",
            "frida-gadget",
            f"{name}-gadget",
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/droidy/injector.vala",
            "frida-gadget-",
            f"{name}-gadget-",
            minimum=2,
        ),
        RequiredFilePatch(
            "subprojects/frida-core/src/droidy/droidy-host-session.vala",
            "frida-gadget.so",
            f"{name}-gadget.so",
        ),
    ]


# ============================================================================
# [A] GLOBAL SOURCE PATCHES — recursive string replace across entire tree
# ============================================================================


def get_source_patches(name: str, cap_name: str, frida_major: int = 17) -> list[tuple[str, str]]:
    """
    Global string replacements applied recursively across the Frida source tree.
    Order matters — more specific patterns before general ones to avoid double-patching.
    """
    patches = [
        # --- Agent library name (visible in /proc/pid/maps) ---
        ("libfrida-agent-raw.so", f"lib{name}-agent-raw.so"),
        ("libfrida-agent-modulated", f"lib{name}-agent-modulated"),
        # --- Android helper Java class (DEX embedded in server binary) ---
        # Must rename to prevent binary sweep from corrupting DEX, and to hide
        # the "re.frida.helper" process name which is a detection vector.
        # Order: most specific first
        ("re.frida.Helper", f"re.{name}.Helper"),
        ("re.frida.helper", f"re.{name}.helper"),
        ("re.frida.Gadget", f"re.{name}.Gadget"),
        ("package re.frida;", f"package re.{name};"),
        # --- D-Bus / service identifier ---
        ("re.frida.server", f"re.{name}.server"),
        # --- Helper binaries (spawned during injection) ---
        # More specific first, then bare form for compat system
        ("frida-helper-32", f"{name}-helper-32"),
        ("frida-helper-64", f"{name}-helper-64"),
        ("get_frida_helper_", f"get_{name}_helper_"),
        ("frida-helper", f"{name}-helper"),
        ('"/frida-"', f'"/{name}-"'),
        # --- Agent references (various quoting styles in Vala/C/Meson) ---
        # More specific first to avoid partial matches
        ('"agent" / "frida-agent.', f'"agent" / "{name}-agent.'),
        ("'frida-agent'", f"'{name}-agent'"),
        ('"frida-agent"', f'"{name}-agent"'),
        ("frida-agent-", f"{name}-agent-"),
        ("get_frida_agent_", f"get_{name}_agent_"),
        ("'FridaAgent'", f"'{cap_name}Agent'"),
        ('"FridaAgent"', f'"{cap_name}Agent"'),
        # --- JS engine thread name (visible in /proc/pid/task/tid/status) ---
        ('"gum-js-loop"', f'"{name}-js-loop"'),
        # --- [E] Extended: asset directory name ---
        ("/ 'frida'", f"/ '{name}'"),  # root_asset_dir = libdir / 'frida'
    ]
    if frida_major < 17:
        patches.extend(
            [
                # Frida 16: config.h macro names must be renamed together with meson cdata keys
                ("FRIDA_HELPER_PATH", f"{name.upper()}_HELPER_PATH"),
                ("FRIDA_AGENT_PATH", f"{name.upper()}_AGENT_PATH"),
                # Frida 16: Apple bundle/service identifier
                ("re.frida.Server", f"re.{name}.Server"),
                # Frida 16: gadget modulated output filename
                ("libfrida-gadget-modulated", f"lib{name}-gadget-modulated"),
                # Frida 16: helper D-Bus socket name used between helper and host session
                ('"/re/frida/Helper"', f'"/re/{name}/Helper"'),
                # Frida 16: remaining agent asset names outside Android branch
                ("frida-agent.dll", f"{name}-agent.dll"),
                ("frida-agent.dylib", f"{name}-agent.dylib"),
                ("frida-agent.so", f"{name}-agent.so"),
                # Rename Vala-generated agent entrypoint everywhere up front so
                # every architecture's first build links consistently.
                ("frida_agent_main", f"{name}_agent_main"),
            ]
        )
    return patches


def get_rollback_patches(name: str) -> list[tuple[str, str]]:
    """
    Undo accidental renames of build system filenames.
    The global replace catches these, but they're filenames, not runtime artifacts.
    """
    return [
        # Build system files that should keep "frida-agent-" prefix
        (f"{name}-agent-x86.symbols", "frida-agent-x86.symbols"),
        (f"{name}-agent-android.version", "frida-agent-android.version"),
        (f"{name}-agent.version", "frida-agent.version"),
        (f"{name}-agent.symbols", "frida-agent.symbols"),
        # Gadget build files
        (f"{name}-gadget.symbols", "frida-gadget.symbols"),
        (f"{name}-gadget.version", "frida-gadget.version"),
        (f"{name}-gadget.def", "frida-gadget.def"),
        (f"{name}-gadget.plist", "frida-gadget.plist"),
        # Helper build files
        (f"{name}-helper.symbols", "frida-helper.symbols"),
        (f"{name}-helper.version", "frida-helper.version"),
        (f"{name}-helper-linux.version", "frida-helper-linux.version"),
        (f"{name}-helper.plist", "frida-helper.plist"),
        (f"{name}-helper.xcent", "frida-helper.xcent"),
        # Server build files
        (f"{name}-server.symbols", "frida-server.symbols"),
        (f"{name}-server.version", "frida-server.version"),
        (f"{name}-server.plist", "frida-server.plist"),
        (f"{name}-server.xcent", "frida-server.xcent"),
    ]


# ============================================================================
# [A] TARGETED FILE PATCHES — specific build system files
# ============================================================================


def get_targeted_patches(
    name: str, cap_name: str, target: str, frida_major: int = 17
) -> list[tuple[str, str]]:
    """
    Patches for specific build system files.
    Verified against Frida 17.16.4 and Frida 16.7.19 meson.build files.
    """
    if target == "server_meson":
        # subprojects/frida-core/server/meson.build
        patches = [
            ("'frida-server-raw'", f"'{name}-server-raw'"),
            ("'frida-server'", f"'{name}-server'"),
            ('"frida-server"', f'"{name}-server"'),
            ("'frida-server-universal'", f"'{name}-server-universal'"),
            # 17.16.4: server_name variable
            ("server_name = 'frida-server'", f"server_name = '{name}-server'"),
        ]
        if frida_major < 17:
            # Frida 16.7.19: plist/xcent bundle id and universal target naming
            patches.extend(
                [
                    ("re.frida.Server", f"re.{name}.Server"),
                    (
                        "'frida-server-universal'",
                        f"'{name}-server-universal'",
                    ),
                ]
            )
        return patches

    elif target == "compat_build":
        # subprojects/frida-core/compat/build.py
        # 17.16.4 uses constants: SERVER_TARGET, GADGET_TARGET, and Path references
        patches = [
            ('SERVER_TARGET = "frida-server"', f'SERVER_TARGET = "{name}-server"'),
            ('Path("server") / "frida-server"', f'Path("server") / "{name}-server"'),
            ('GADGET_TARGET = "frida-gadget"', f'GADGET_TARGET = "{name}-gadget"'),
            ('"frida-gadget.dll"', f'"{name}-gadget.dll"'),
            ('"frida-gadget.dylib"', f'"{name}-gadget.dylib"'),
            ('"frida-gadget.so"', f'"{name}-gadget.so"'),
            # Cross-arch naming
            ('"frida-server-"', f'"{name}-server-"'),
            ('"frida-gadget-"', f'"{name}-gadget-"'),
        ]
        if frida_major < 17:
            # Frida 16.7.19 compat/build.py also carries helper/agent target metadata
            # and f-string cross-arch output names.
            patches.extend(
                [
                    ("HELPER_TARGET = \"frida-helper\"", f'HELPER_TARGET = "{name}-helper"'),
                    ("AGENT_TARGET = \"frida-agent\"", f'AGENT_TARGET = "{name}-agent"'),
                    (
                        'Path("src") / "frida-helper.exe"',
                        f'Path("src") / "{name}-helper.exe"',
                    ),
                    (
                        'Path("src") / "frida-helper"',
                        f'Path("src") / "{name}-helper"',
                    ),
                    (
                        'Path("lib") / "agent" / "frida-agent.dll"',
                        f'Path("lib") / "agent" / "{name}-agent.dll"',
                    ),
                    (
                        'Path("lib") / "agent" / "frida-agent.dylib"',
                        f'Path("lib") / "agent" / "{name}-agent.dylib"',
                    ),
                    (
                        'Path("lib") / "agent" / "frida-agent.so"',
                        f'Path("lib") / "agent" / "{name}-agent.so"',
                    ),
                    (
                        'f"frida-helper-{other_arch}"',
                        f'f"{name}-helper-{{other_arch}}"',
                    ),
                    (
                        'f"frida-agent-{other_arch}.dylib"',
                        f'f"{name}-agent-{{other_arch}}.dylib"',
                    ),
                    (
                        'f"frida-gadget-{other_arch}.dylib"',
                        f'f"{name}-gadget-{{other_arch}}.dylib"',
                    ),
                    (
                        'f"frida-server-{other_arch}"',
                        f'f"{name}-server-{{other_arch}}"',
                    ),
                    ('"frida-agent-arm.so"', f'"{name}-agent-arm.so"'),
                    ('"frida-agent-arm64.so"', f'"{name}-agent-arm64.so"'),
                ]
            )
        return patches

    elif target == "core_meson":
        # subprojects/frida-core/meson.build
        # 17.16.4: defines helper_name, agent_name, gadget_name
        patches = [
            ("helper_name = 'frida-helper'", f"helper_name = '{name}-helper'"),
            ("agent_name = 'frida-agent'", f"agent_name = '{name}-agent'"),
            ("gadget_name = 'frida-gadget'", f"gadget_name = '{name}-gadget'"),
            ("'FRIDA_HELPER_PATH'", f"'{name.upper()}_HELPER_PATH'"),
            ("'FRIDA_AGENT_PATH'", f"'{name.upper()}_AGENT_PATH'"),
            # Asset directory
            ("get_option('libdir') / 'frida'", f"get_option('libdir') / '{name}'"),
            # Gadget modulated (17.16.4 has this only in gadget meson)
            ('"frida-gadget"', f'"{name}-gadget"'),
            ("frida-gadget-modulated", f"{name}-gadget-modulated"),
            ("libfrida-gadget-modulated", f"lib{name}-gadget-modulated"),
        ]
        if frida_major < 17:
            # Frida 16.7.19 keeps gadget_name = 'frida-gadget' + shlib_suffix and
            # builds assets from frida-core/lib/{agent,gadget}.
            patches.extend(
                [
                    ("default_asset_path_template = get_option('prefix') / get_option('libdir') / 'frida'",
                     f"default_asset_path_template = get_option('prefix') / get_option('libdir') / '{name}'"),
                    ("'frida-gadget.so'", f"'{name}-gadget.so'"),
                    ("'frida-agent.so'", f"'{name}-agent.so'"),
                    ("'frida-helper'", f"'{name}-helper'"),
                    ("'frida-agent'", f"'{name}-agent'"),
                ]
            )
        return patches

    elif target == "gadget_meson":
        # subprojects/frida-core/lib/gadget/meson.build
        # Verified exact lines from 17.16.4 / 16.7.19
        # NOTE: do NOT rename vala_header — it's a build-time artifact,
        # and C glue files #include it by the original name
        patches = [
            ("'frida-gadget-raw'", f"'{name}-gadget-raw'"),
            ("'frida-gadget'", f"'{name}-gadget'"),
            ("'frida-gadget-modulated'", f"'{name}-gadget-modulated'"),
            ("'frida-gadget-universal'", f"'{name}-gadget-universal'"),
            ("'FridaGadget.dylib'", f"'{cap_name}Gadget.dylib'"),
        ]
        if frida_major < 17:
            patches.extend(
                [
                    ("FridaGadget.dylib", f"{cap_name}Gadget.dylib"),
                    (
                        "libfrida-gadget-modulated",
                        f"lib{name}-gadget-modulated",
                    ),
                    ("identity = gadget_name", f"identity = gadget_name"),
                ]
            )
        return patches

    elif target == "agent_meson":
        # subprojects/frida-core/lib/agent/meson.build
        # NOTE: do NOT rename vala_header — C glue files #include it by name
        # NOTE: do NOT rename _frida_agent_main here — it's generated by Vala
        # from the namespace. The post-build phase renames both definition and
        # export together after the first compilation.
        patches = [
            ("'frida-agent-raw'", f"'{name}-agent-raw'"),
            ("'frida-agent'", f"'{name}-agent'"),
            ("'frida-agent-modulated'", f"'{name}-agent-modulated'"),
            ("'frida-agent-universal'", f"'{name}-agent-universal'"),
        ]
        if frida_major < 17:
            patches.extend(
                [
                    ("'frida-agent.so'", f"'{name}-agent.so'"),
                    ("libfrida-agent-modulated", f"lib{name}-agent-modulated"),
                ]
            )
        return patches

    return []


# ============================================================================
# [V] VERSION-SPECIFIC PATCHES — differ between Frida 16.x and 17.x
# ============================================================================

MEMFD_PATCHES = {
    # Frida 16.x: memfd_create in frida-helper-backend.vala
    16: {
        "file": "src/linux/frida-helper-backend.vala",
        "old": "return Linux.syscall (SysCall.memfd_create, name, flags);",
        "new": 'return Linux.syscall (SysCall.memfd_create, "jit-code-cache", flags);',
    },
    # Frida 17.x: memfd_create moved to lib/base/linux.vala
    # Verified: exact function signature and enum name
    17: {
        "file": "lib/base/linux.vala",
        "old": "return Linux.syscall (LinuxSyscall.MEMFD_CREATE, name, flags);",
        "new": 'return Linux.syscall (LinuxSyscall.MEMFD_CREATE, "jit-code-cache", flags);',
    },
}


# ============================================================================
# [A] SELINUX LABEL PATCHES
# ============================================================================


def SELINUX_PATCHES(name: str) -> list[tuple[str, str]]:
    """
    SELinux security context labels.
    Verified in 17.16.4: located in src/linux/linjector.vala
    Three occurrences: adjust_directory_permissions, adjust_file_permissions, adjust_fd_permissions
    """
    return [
        # Context strings in code
        ('"frida_file"', f'"{name}_file"'),
        ('"frida_memfd"', f'"{name}_memfd"'),
        # Context in SELinux policy references (colon-prefixed)
        (":frida_file", f":{name}_file"),
        (":frida_memfd", f":{name}_memfd"),
    ]


# ============================================================================
# [A] BINARY-LEVEL HEX PATCHES — post-compilation thread name changes
# ============================================================================


def get_binary_patches() -> list[tuple[str, str, str]]:
    """
    Hex-level byte replacements for compiled binaries.
    Changes GLib/GDBus internal thread names visible in /proc/pid/task/tid/status.
    All patches MUST be same-length to avoid corrupting the binary.
    """
    return [
        # gmain -> amain (GLib main loop thread)
        ("676d61696e00", "616d61696e00", "gmain\\0 -> amain\\0"),
        # gdbus -> gdbug (GDBus thread)
        ("676462757300", "676462756700", "gdbus\\0 -> gdbug\\0"),
        # pool-spawner -> pool-spoiler (GLib thread pool spawner)
        (
            "706f6f6c2d737061776e657200",
            "706f6f6c2d73706f696c657200",
            "pool-spawner\\0 -> pool-spoiler\\0",
        ),
    ]


def get_memory_signature_patches(name: str) -> list[tuple[str, str, str]]:
    """Return deterministic same-length aliases for mapped runtime signatures."""
    markers = ("FridaScriptEngine", "GLib-GIO", "GDBusProxy", "GumScript")
    patches = []
    for marker in markers:
        digest = hashlib.sha256(f"{name}:{marker}".encode()).hexdigest()
        replacement = ("x" + digest)[: len(marker)]
        patches.append(
            (
                marker.encode().hex(),
                replacement.encode().hex(),
                f'{marker} -> per-profile runtime alias "{replacement}"',
            )
        )
    return patches


# ============================================================================
# [E] EXTENDED: DEFAULT PORT PATCH — change Frida's default port 27042
# ============================================================================


def get_port_patches(new_port: int = 27142) -> list[dict]:
    """
    Change Frida's default listening port from 27042.

    Detection: many apps scan localhost:27042 to detect Frida.
    Port 27042 = 0x69A2, appears as little-endian 0xA269 in binaries.

    Args:
        new_port: New port number (default 27142, must be same byte-length)
    """
    return [
        # Source-level: constant definition
        {
            "type": "source",
            "pattern": "27042",
            "replacement": str(new_port),
            "files": [
                "subprojects/frida-core/lib/interfaces/session.vala",
                "subprojects/frida-core/src/droidy/droidy-client.vala",
                "subprojects/frida-core/server/server.vala",
            ],
            "description": f"Default port 27042 -> {new_port}",
        },
    ]


# ============================================================================
# [E] EXTENDED: BINARY STRING SWEEP — remove residual "frida" strings
# ============================================================================


def get_binary_string_patches(name: str) -> list[tuple[str, str, str]]:
    """
    Residual "frida" string sweep in compiled binaries.

    After source-level patching and compilation, some "frida" strings may remain
    (from static initializers, third-party code, or compiler-generated data).

    This does a careful sweep: replace null-terminated "frida\0" with same-length
    innocuous strings. Only applied when --extended is set.
    """
    # "frida\0" (5 chars + null = 6 bytes) -> "libgc\0" (looks like GC lib reference)
    # Same length, won't corrupt binary
    return [
        ("667269646100", "6c6962676300", 'residual "frida\\0" -> "libgc\\0"'),
        # NOTE: "Frida\0" (capital F) is NOT patched here.
        # The JS runtime defines `Frida` as a global API object (Frida.version, etc.)
        # embedded in the compiled binary. Replacing "Frida\0" corrupts the JS engine
        # and causes: ReferenceError: Frida is not defined (core.js:134)
        # See: https://github.com/TheQmaks/phantom-frida/issues/1
        #
        # "FRIDA\0" -> "XBNDL\0"
        ("465249444100", "58424e444c00", 'residual "FRIDA\\0" -> "XBNDL\\0"'),
    ]


# ============================================================================
# [E] EXTENDED: TEMP FILE PATH PATCHES — runtime file paths
# ============================================================================


def get_temp_path_patches(name: str) -> list[tuple[str, str]]:
    """
    Patch temp file/directory paths used by Frida at runtime.
    These paths appear in /proc/pid/fd and /tmp listings.
    """
    return [
        # Temp directory prefix
        ('".frida"', f'".{name}"'),
        ('"frida-"', f'"{name}-"'),
        # Socket/pipe paths
        ('"frida_server"', f'"{name}_server"'),
    ]


# ============================================================================
# [E] EXTENDED: INTERNAL IDENTIFIER PATCHES
# ============================================================================


def get_internal_patches(name: str, cap_name: str) -> list[tuple[str, str]]:
    """
    Patch internal identifiers that could be found via memory scanning.
    Apps sometimes scan process memory for these strings.

    NOTE: Do NOT rename frida_init, frida_deinit, frida_version, frida_version_string here.
    These C symbols are generated by the Vala compiler from the 'Frida' namespace
    (e.g. Frida.version_string() -> frida_version_string() in C). Renaming the definition
    without renaming the Vala namespace causes linker errors (undefined symbol).
    The binary string sweep (--extended) handles any residual 'frida' in the final binary.
    """
    return [
        # GType names visible through GObject introspection; these literals are safe to rename.
        ("FridaServer", f"{cap_name}Server"),
        ("FridaGadget", f"{cap_name}Gadget"),
        ("FridaPortal", f"{cap_name}Portal"),
        ("FridaInject", f"{cap_name}Inject"),
    ]


# ============================================================================
# [E] EXTENDED: STABILITY / CRASH FIXES
# ============================================================================


def get_stability_patches_17(frida_dir: Path) -> list[dict]:
    """
    Optional stability fixes for Frida 17.x.
    Apply only if needed (device-specific issues).
    """
    return [
        {
            "description": (
                "Skip perfetto_hprof_ thread during enumeration (prevents SEGV on some devices)"
            ),
            "file": "subprojects/frida-gum/gum/backend-linux/gumprocess-linux.c",
            # Verified 17.16.4: variable is entry->name, NOT details.name
            "old": "    carry_on = func (entry, user_data);",
            "new": (
                '    if (entry->name != NULL && strcmp (entry->name, "perfetto_hprof_") == 0)\n'
                "        goto skip;\n"
                "    carry_on = func (entry, user_data);"
            ),
        },
    ]


# ============================================================================
# SUMMARY - transformations and verification boundaries
# ============================================================================

DETECTION_VECTORS = """
Build transformations:

[required source and artifact contracts]
 - Server, helper, Gadget, agent, JNI package, and zymbiote socket identifiers
 - RPC wire tag construction without a contiguous marker in mapped code
 - Current Server, Gadget, agent, GLib, and GDBus thread names
 - Android-compatible jit-code-cache memfd name, SELinux labels, and D-Bus service identifier
 - Same-length per-profile aliases for mapped FridaScriptEngine/GLib/GDBus/Gum markers
 - frida_agent_main generated symbol, patched in both caller and definition

[optional with --extended]
 - Configured listening port, selected GType names, and temporary path prefixes
 - Same-length residual byte replacements in runtime ELF sections outside protected DEX regions

[hard output gate]
 - Rejects the explicit FORBIDDEN_BINARY_MARKERS set in Server and Gadget
 - Strips staged Gadget symbols and non-runtime sections before verification/compression

Compatibility identifiers intentionally preserved:
 - D-Bus protocol interfaces under re.frida.* and /re/frida/GadgetSession
 - Public capital Frida API names and generated C ABI symbols required by stock clients
 - Allowlisted protocol strings; verification does not claim every substring is removed

Runtime compatibility and observation claims require scripts/android_smoke.py evidence.
The smoke test uses authenticated abstract-UNIX endpoints and an external root memory scanner.
"""
