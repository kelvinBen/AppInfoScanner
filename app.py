#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner

import os
import sys

import click

import libs.core as cores
from libs.core import Bootstrapper
from libs.task.base_task import BaseTask
from libs.core import updater


@click.group(help="Python script for automatically retrieving key information in app.")
def cli():
    pass


# 创建Android任务


@cli.command(help="Get the key information of Android system.")
@click.option("-i", "--inputs", required=True, type=str,
              help="Please enter the APK file or DEX file to be scanned or the corresponding APK download address.")
@click.option("-r", "--rules", required=False, type=str, default="",
              help="Please enter a rule for temporary scanning of file contents.")
@click.option("-n", '--no-resource', is_flag=True, default=False,
              help="Ignore all resource files, including network sniffing. It is not enabled by default.")
@click.option("-a", '--all', is_flag=True, default=False,
              help="Output the string content that conforms to the scan rules.It is on by default.")
@click.option("-t", '--threads', required=False, type=int, default=10,
              help="Set the number of concurrency. The larger the concurrency, the faster the speed. The default value is 10.")
@click.option("-o", '--output', required=False, type=str, default=None, help="Specify the result set output directory.")
@click.option("-p", '--package', required=False, type=str, default="",
              help="Specifies the package name information that needs to be scanned.")
# ---- V1.0.11 行为安全: 脱壳必须显式开启, 嗅探默认关闭 ----
@click.option("--unpack", is_flag=True, default=False,
              help="Explicitly unpack a hardened APK (pushes frida-server to the device). Default: report only.")
@click.option("--prefer-dump", required=False, type=str, default=None,
              help="Scan a directory of already-dumped DEX files instead of unpacking.")
@click.option("--sniffer/--no-sniffer", default=False,
              help="Enable network sniffing (default: disabled for safety).")
@click.option("--scope", required=False, type=str, default=None,
              help="Path to an authorized-domain list file; only listed domains are sniffed.")
@click.option("--allow-sniffer", is_flag=True, default=False,
              help="Agent mode only: permit sniffing of the --scope allowlist (default: off).")
@click.option("--agent", is_flag=True, default=False,
              help="AI Agent mode: sniffing off unless --allow-sniffer + --scope, --unpack banned, English output, isolated results.")
@click.option("--redact", required=False,
              type=click.Choice(["none", "hash", "full"]), default=None,
              help="Output redaction level (default: hash in agent mode, none otherwise).")
@click.option("--format", "output_format", required=False,
              type=click.Choice(["all", "json-only"]), default="all",
              help="Output format: json-only prints the report JSON to stdout (for Agent piping).")
@click.option("--timeout", required=False, type=int, default=None,
              help="Total task timeout in seconds (agent mode defaults to 300).")
def android(inputs: str, rules: str, sniffer: bool, no_resource: bool, all: bool, threads: int, output,
            package: str, unpack: bool, prefer_dump: str, scope: str, agent: bool, allow_sniffer: bool = False, redact: str = None, output_format: str = "all", timeout: int = None) -> None:
    if agent:
        os.environ["APPINFO_LANG"] = "en"
        output = output or "agent-out"
    cores.redact_mode = redact or ("hash" if agent else "none")
    # json-only 的 stdout 切流必须在 Bootstrapper 之前: 启动期日志([*] Output root...
    # 等 6 行)已破坏过"stdout 纯 JSON"契约, MCP 靠取最后一行 { 兜底才没炸
    cores.json_only = (output_format == "json-only")
    deadline = timeout if timeout else (300 if agent else None)

    def _run():
        BaseTask("Android", inputs, rules, sniffer, threads, package,
                 unpack=unpack, prefer_dump=prefer_dump, scope=scope, agent=agent,
                 allow_sniffer=allow_sniffer, output_format=output_format).start()

    try:
        bootstrapper = Bootstrapper(__file__, output, all, no_resource, inputs)
        bootstrapper.init()
        _run_with_timeout(_run, deadline)
    except TimeoutError as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        sys.exit(cores.TaskTimeout.exit_code)
    except cores.TaskError as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        sys.exit(getattr(e, "exit_code", 1))
    except Exception as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        raise e


@cli.command(help="Get the key information of iOS system.")
@click.option("-i", "--inputs", required=True, type=str,
              help="Please enter IPA file or ELF file to scan or corresponding IPA download address. App store is not supported at present.")
@click.option("-r", "--rules", required=False, type=str, default="",
              help="Please enter a rule for temporary scanning of file contents.")
@click.option("--sniffer/--no-sniffer", default=False,
              help="Enable network sniffing (default: disabled for safety).")
@click.option("--scope", required=False, type=str, default=None,
              help="Path to an authorized-domain list file; only listed domains are sniffed.")
@click.option("--allow-sniffer", is_flag=True, default=False,
              help="Agent mode only: permit sniffing of the --scope allowlist (default: off).")
@click.option("-n", '--no-resource', is_flag=True, default=False,
              help="Ignore all resource files, including network sniffing. It is not enabled by default.")
@click.option("-a", '--all', is_flag=True, default=False,
              help="Output the string content that conforms to the scan rules.It is on by default.")
@click.option("-t", '--threads', required=False, type=int, default=10,
              help="Set the number of concurrency. The larger the concurrency, the faster the speed. The default value is 10.")
@click.option("-o", '--output', required=False, type=str, default=None, help="Specify the result set output directory.")
@click.option("--agent", is_flag=True, default=False,
              help="AI Agent mode: sniffing off unless --allow-sniffer + --scope, --unpack banned, English output, isolated results.")
@click.option("--redact", required=False,
              type=click.Choice(["none", "hash", "full"]), default=None,
              help="Output redaction level (default: hash in agent mode, none otherwise).")
@click.option("--format", "output_format", required=False,
              type=click.Choice(["all", "json-only"]), default="all",
              help="Output format: json-only prints the report JSON to stdout (for Agent piping).")
@click.option("--timeout", required=False, type=int, default=None,
              help="Total task timeout in seconds (agent mode defaults to 300).")
def ios(inputs: str, rules: str, sniffer: bool, no_resource: bool, all: bool, threads: int, output: str, scope: str = None, agent: bool = False, allow_sniffer: bool = False, redact: str = None, output_format: str = "all", timeout: int = None) -> None:
    if agent:
        os.environ["APPINFO_LANG"] = "en"
        output = output or "agent-out"
    cores.redact_mode = redact or ("hash" if agent else "none")
    # json-only 的 stdout 切流必须在 Bootstrapper 之前: 启动期日志([*] Output root...
    # 等 6 行)已破坏过"stdout 纯 JSON"契约, MCP 靠取最后一行 { 兜底才没炸
    cores.json_only = (output_format == "json-only")
    deadline = timeout if timeout else (300 if agent else None)

    def _run():
        BaseTask("iOS", inputs, rules, sniffer, threads, scope=scope,
                 agent=agent, allow_sniffer=allow_sniffer, output_format=output_format).start()

    try:
        bootstrapper = Bootstrapper(__file__, output, all, no_resource, inputs)
        bootstrapper.init()
        _run_with_timeout(_run, deadline)
    except TimeoutError as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        sys.exit(cores.TaskTimeout.exit_code)
    except cores.TaskError as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        sys.exit(getattr(e, "exit_code", 1))
    except Exception as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        raise e


@cli.command(help="Get the key information of Web system.")
@click.option("-i", "--inputs", required=True, type=str,
              help="Please enter the site directory or site file to scan or the corresponding site download address.")
@click.option("-r", "--rules", required=False, type=str, default="",
              help="Please enter a rule for temporary scanning of file contents.")
@click.option("--sniffer/--no-sniffer", default=False,
              help="Enable network sniffing (default: disabled for safety).")
@click.option("--scope", required=False, type=str, default=None,
              help="Path to an authorized-domain list file; only listed domains are sniffed.")
@click.option("--allow-sniffer", is_flag=True, default=False,
              help="Agent mode only: permit sniffing of the --scope allowlist (default: off).")
@click.option("-n", '--no-resource', is_flag=True, default=False,
              help="Ignore all resource files, including network sniffing. It is not enabled by default.")
@click.option("-a", '--all', is_flag=True, default=False,
              help="Output the string content that conforms to the scan rules.It is on by default.")
@click.option("-t", '--threads', required=False, type=int, default=10,
              help="Set the number of concurrency. The larger the concurrency, the faster the speed. The default value is 10.")
@click.option("-o", '--output', required=False, type=str, default=None, help="Specify the result set output directory.")
@click.option("--agent", is_flag=True, default=False,
              help="AI Agent mode: sniffing off unless --allow-sniffer + --scope, --unpack banned, English output, isolated results.")
@click.option("--redact", required=False,
              type=click.Choice(["none", "hash", "full"]), default=None,
              help="Output redaction level (default: hash in agent mode, none otherwise).")
@click.option("--format", "output_format", required=False,
              type=click.Choice(["all", "json-only"]), default="all",
              help="Output format: json-only prints the report JSON to stdout (for Agent piping).")
@click.option("--timeout", required=False, type=int, default=None,
              help="Total task timeout in seconds (agent mode defaults to 300).")
def web(inputs: str, rules: str, sniffer: bool, no_resource: bool, all: bool, threads: int, output: str, scope: str = None, agent: bool = False, allow_sniffer: bool = False, redact: str = None, output_format: str = "all", timeout: int = None) -> None:
    if agent:
        os.environ["APPINFO_LANG"] = "en"
        output = output or "agent-out"
    cores.redact_mode = redact or ("hash" if agent else "none")
    # json-only 的 stdout 切流必须在 Bootstrapper 之前: 启动期日志([*] Output root...
    # 等 6 行)已破坏过"stdout 纯 JSON"契约, MCP 靠取最后一行 { 兜底才没炸
    cores.json_only = (output_format == "json-only")
    deadline = timeout if timeout else (300 if agent else None)

    def _run():
        BaseTask("Web", inputs, rules, sniffer, threads, scope=scope,
                 agent=agent, allow_sniffer=allow_sniffer, output_format=output_format).start()

    try:
        bootstrapper = Bootstrapper(__file__, output, all, no_resource, inputs)
        bootstrapper.init()
        _run_with_timeout(_run, deadline)
    except TimeoutError as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        sys.exit(cores.TaskTimeout.exit_code)
    except cores.TaskError as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        sys.exit(getattr(e, "exit_code", 1))
    except Exception as e:
        cores.logexc("[!] Task aborted")
        cores.logp(cores.i18n.t("[-] Task failed: {}", e))
        raise e


# 检查更新/执行更新/工具版本
@cli.command(help="Check and install updates.")
@click.option("--check", is_flag=True, default=False, help="Only check for updates, do not install.")
@click.option("--tools", is_flag=True, default=False, help="Check tool versions (apktool/baksmali).")
def update(check, tools):
    if tools:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        updates = updater.check_tools(script_dir)
        if not updates:
            cores.logp(cores.i18n.t("[*] All tools are up to date."))
        return
    if check:
        release = updater.fetch_latest_release()
        if not release:
            cores.logp(cores.i18n.t("[-] Cannot reach GitHub. Download manually: {} (Gitee: {})",
                                    "https://github.com/kelvinBen/AppInfoScanner/releases/latest",
                                    "https://gitee.com/kelvin_ben/AppInfoScanner/releases"))
            return
        latest = release["tag"].lstrip("Vv").split("_")[0]
        cores.logp(cores.i18n.t("[*] Current: v{}  Latest: v{}", updater.APP_VERSION, latest))
        if updater.version_lt(updater.APP_VERSION, latest):
            cores.logp(cores.i18n.t("[!] New version available: v{} (current v{}). Run 'python app.py update' or download: {}",
                                    latest, updater.APP_VERSION,
                                    "https://github.com/kelvinBen/AppInfoScanner/releases/latest"))
        else:
            cores.logp(cores.i18n.t("[*] Already up to date (v{})", updater.APP_VERSION))
        return
    # 执行更新
    updater.perform_update()


# 总超时执行: daemon 线程 + join(seconds); 超时抛 TimeoutError(退出码 3)
def _run_with_timeout(fn, seconds):
    import threading
    if not seconds:
        fn()
        return
    # 线程内异常(ShellDetected/TaskError/EnvMissing)必须回传主线程,
    # 否则语义化退出码被吞、进程 exit 0(2026-10-15 agent 验证实测)
    outcome = {}

    def _wrapped():
        try:
            fn()
        except BaseException as e:
            outcome["error"] = e

    worker = threading.Thread(target=_wrapped, daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        # 先收外部命令的子孙进程(apktool/baksmali 的 java), 否则主进程退出后它们
        # 会继续吃 CPU 并把半截解码树留在 out/ 里
        cores.kill_children()
        raise TimeoutError("task exceeded {}s total timeout".format(seconds))
    if "error" in outcome:
        raise outcome["error"]


# MCP Server(stdio): 将扫描能力暴露为 Agent 工具
@cli.command(help="Run as an MCP stdio server (tools: scan_app / scan_web).")
def mcp():
    from libs.core import mcp_server
    mcp_server.serve()


# 引导式配置(非规则层): 分步向导, 每步可 q 取消, 写回前备份
@cli.command(help="Guided configuration for non-rule settings (interactive wizard).")
@click.option("--section", required=False,
              type=click.Choice(["all", "ai", "download", "space"]),
              default="all", help="Section to configure (default: all).")
def init(section):
    from libs.core import wizard
    try:
        wizard.run(section)
    except wizard.Cancel:
        cores.logp(cores.i18n.t("[*] Cancelled, nothing changed"))
    except OSError as e:
        # 异常文本自带(向导已按当前语言生成), 只加前缀不再套模板
        cores.logp("[-] {}".format(e))


def main():
    cli()


if __name__ == "__main__":
    main()
