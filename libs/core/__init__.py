#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
import os
import time
import copy
import shutil
import tempfile
import types
import tomllib
import platform
import re
import subprocess
from libs.core import default_config
from libs.core import i18n

# smali 所在路径
smali_path = ""

# backsmli 所在路径
backsmali_path = ""

# apktool 所在路径
apktool_path = ""

# adb 所在路径
adb_path = ""

# frida server 所在路径
frida32_path = ""
frida64_path = ""

# aapt 所在路径
aapt_apth = ""

# 系统类型
os_type = ""

# 输出路径
output_path = ""

# 运行时配置：由 Bootstrapper 以「内置默认值 + 工作区 config.toml」合并填充，
# 消费方统一通过 cores.config.<键> 访问
config = None

# 下载完成标记
download_flag = False

# excel 起始行号
excel_row = 1

# 结果目录、结构化输出路径与集中日志
result_dir = ""
json_result_path = ""
logs_path = ""
log_file_path = ""


# out/ 运行子目录裁剪: 双重标准——最近 keep 个 或 days 天内(任一满足即保留);
# 解码持续写文件刷新目录 mtime, 运行中的实例天然最新不会被误裁
def __prune_out_runs__(out_root, keep=None, days=None):
    keep = out_keep_runs if keep is None else keep
    days = out_keep_days if days is None else days
    now = time.time()
    try:
        run_dirs = [os.path.join(out_root, name) for name in os.listdir(out_root)
                    if os.path.isdir(os.path.join(out_root, name))]
    except OSError:
        return
    stamped = []
    for run_dir in run_dirs:
        # mtime 一次性摘取: 并行实例随时会裁掉某个 run 目录, 排序键或循环里再 stat
        # 会把 FileNotFoundError 抛出 init(), 启动直接失败
        try:
            stamped.append((os.path.getmtime(run_dir), run_dir))
        except OSError:
            continue
    stamped.sort(reverse=True)
    cutoff = now - days * 86400
    removed = 0
    for idx, (run_mtime, run_dir) in enumerate(stamped):
        if idx < keep or run_mtime >= cutoff:
            continue
        try:
            shutil.rmtree(run_dir)
            removed += 1
        except OSError:
            continue   # Windows 长路径/占用失败不阻塞启动
    if removed:
        logp(i18n.t("[*] Pruned {} old out/ run dirs (kept {} recent / {}d)",
                    removed, keep, days))


def __prune_logs__(logs_dir, keep=20):
    """按修改时间只保留最新 keep 个任务日志，防止 logs/ 无限膨胀。"""
    try:
        log_files = [os.path.join(logs_dir, name) for name in os.listdir(logs_dir)
                     if name.endswith(".log")]
        log_files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        removed = 0
        for stale in log_files[keep:]:
            os.remove(stale)
            removed += 1
        if removed:
            logp(i18n.t("[*] Pruned {} old log files, kept {}", removed, keep))
    except OSError:
        pass


def __sanitize_sample_name__(inputs):
    """从输入样本路径/URL 提取安全的结果目录名。"""
    import re as _re
    raw = os.path.basename(str(inputs).strip()) if inputs else ""
    # 目录名可能含点(如 com.nbbank_dex), 仅文件输入才剥扩展名
    if "." in raw and not os.path.isdir(str(inputs).strip()):
        raw = raw.rsplit(".", 1)[0]
    raw = _re.sub(r"[^\w\u4e00-\u9fa5.-]", "_", raw).strip("._") or "task"
    return raw[:60]

# 扫描进度计数(线程安全)与单行进度输出：过程信息复用同一行刷新，避免刷屏
import sys as _sys
import logging as _logging
import threading as _threading
_progress_lock = _threading.Lock()
_progress_last = ""
scan_files = 0
scan_hits = 0
sniff_done = 0
# 任一工作线程异常置位：主流程在 join 后提示结果可能不完整
thread_failed = False


# 运行日志：控制台之外，全过程镜像写入结果目录 run.log（排障用）
logger = None
_LEVEL_BY_PREFIX = (("[!]", "WARNING"), ("[-]", "WARNING"), ("[+]", "DEBUG"))


# 工作区文本落盘: mkstemp 原子替换(部署/迁移途中失败不会留半写的 config/rules)
def write_text_atomic(path, text):
    target = os.path.abspath(path)
    # 已存在文件沿用原权限位: 用户把工作区 config.toml 收紧到 0600(可能把 api_key
    # 内联而不是写 ${ENV_VAR})时, 原子重写不得把它放宽回 0644;
    # 新建文件用 0644(mkstemp 默认 0600, 与旧 open() 时代的默认可见性对齐)
    try:
        mode = os.stat(target).st_mode & 0o7777
    except OSError:
        mode = 0o644
    fd, staged = tempfile.mkstemp(dir=os.path.dirname(target))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(staged, mode)
    os.replace(staged, path)


# 外部命令子进程登记: 总超时只能杀主进程, 已派生的 java(apktool/baksmali) 会变成孤儿
# 继续吃 CPU 并留下半截解码树(实测 --timeout 2 打断后 java pid 仍存活)
_children = []


def kill_children():
    import signal
    for proc in list(_children):
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass


def run_child(cmd, capture=False):
    """在独立进程组里跑外部命令并等它结束, 返回 CompletedProcess 形态对象。

    start_new_session 是为了能被整组回收: 子进程自成进程组, kill_children()
    连它自己起的子孙一起杀, 不依赖被杀方配合。
    """
    kwargs = {"start_new_session": True}
    if capture:
        kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    proc = subprocess.Popen(cmd, **kwargs)
    _children.append(proc)
    try:
        if capture:
            stdout, stderr = proc.communicate()
        else:
            stdout = stderr = None
            proc.wait()
    finally:
        if proc in _children:
            _children.remove(proc)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def init_logger(log_path):
    """在结果目录建立 run.log(DEBUG 全量)，控制台输出不受影响。"""
    global logger
    logger = _logging.getLogger("AppInfoScanner")
    logger.setLevel(_logging.DEBUG)
    logger.propagate = False
    # 同进程多任务复用同名 logger: 先摘除旧 FileHandler, 否则句柄泄漏且
    # 新任务的日志会重复写进前一个任务的 run.log
    for old_handler in list(logger.handlers):
        logger.removeHandler(old_handler)
        old_handler.close()
    handler = _logging.FileHandler(log_path, mode="w", encoding="utf-8")
    handler.setLevel(_logging.DEBUG)
    handler.setFormatter(_logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S"))
    logger.addHandler(handler)
    return logger


# 只写日志文件
def logf(msg):
    msg = i18n.ts(msg)
    if logger:
        level = _logging.INFO
        for prefix, lv in _LEVEL_BY_PREFIX:
            if msg.startswith(prefix):
                level = getattr(_logging, lv)
                break
        logger.log(level, msg)


# json-only 模式: 过程输出改走 stderr, stdout 只留最终 JSON(Agent 管道解析)
json_only = False


def _con_stream():
    return _sys.stderr if json_only else _sys.stdout


# 控台+日志双写, flush保证管道场景实时可见
def logp(msg):
    print(i18n.ts(msg), file=_con_stream(), flush=True)
    logf(msg)


# 输出脱敏模式: none(原样)/hash(前8位+sha256指纹8位)/full(完全遮蔽);
# hash 与 full 下完整值仅保留在 report.json(full 连 json 也遮蔽)
# out/ 运行子目录保留策略: 双重标准(最近 N 个 或 7 天内, 任一满足即保留)
out_keep_runs = 10
out_keep_days = 7

redact_mode = "none"

# hash 档产物的形态(前8位...#指纹8位, 原值不足8位时前缀更短)
_REDACTED_FORM = re.compile(r".{0,8}\.\.\.#[0-9a-f]{8}")


def redact(value):
    # 值脱敏: hash=前8位+指纹, full=遮蔽; none 原样
    if redact_mode == "none" or not value:
        return value
    if redact_mode == "full":
        return "<redacted>"
    # 幂等: 已是 hash 档产物的值原样返回——续扫回放的命中写缓存时已脱过一次,
    # 再脱一次会让同一机密拿到第二个指纹(续扫报告与首扫报告对不上)
    if isinstance(value, str) and _REDACTED_FORM.fullmatch(value):
        return value
    import hashlib
    text = str(value)
    fp = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:8]
    return "{}...#{}".format(text[:8], fp)


# 任务级异常与语义化退出码(0 成功/1 文件错误/2 检测到壳/3 超时/4 环境缺失)
class TaskError(Exception):
    exit_code = 1


class ShellDetected(TaskError):
    exit_code = 2


class TaskTimeout(TaskError):
    exit_code = 3


class EnvMissing(TaskError):
    exit_code = 4


# 异常堆栈写入日志
def logexc(tag):
    if logger:
        logger.exception(tag)


# 过程信息单行刷新; 非 tty(后台/重定向)时 \r 无覆盖效果, 降级为按块打印
_progress_is_tty = None
_progress_tick = 0
_PROGRESS_BLOCK = 50  # 非 tty 模式每 50 次输出一行


def progress(msg):
    global _progress_last, _progress_is_tty, _progress_tick
    msg = i18n.ts(msg)
    logf(msg)
    if _progress_is_tty is None:
        _progress_is_tty = bool(getattr(_sys.stdout, "isatty", lambda: False)())
    with _progress_lock:
        if _progress_is_tty:
            pad = " " * max(0, len(_progress_last) - len(msg))
            _sys.stdout.write("\r" + msg + pad)
            _sys.stdout.flush()
            _progress_last = msg
        else:
            # 按块降级: 首条立即输出, 之后每 _PROGRESS_BLOCK 条换行一次
            _progress_tick += 1
            if _progress_tick == 1 or _progress_tick % _PROGRESS_BLOCK == 0:
                _con_stream().write(msg + "\n")
                _con_stream().flush()


# 进度行上方插入完整输出(脱敏模式下命中值打码)
def notice(msg):
    global _progress_last
    if redact_mode != "none" and "]-->:" in msg:
        head, _, value = msg.partition("]-->:")
        msg = head + "]-->: " + redact(value.strip())
    logf(msg)
    with _progress_lock:
        pad = " " * max(0, len(_progress_last) - len(msg))
        _con_stream().write("\r" + msg + pad + "\n")
        _con_stream().flush()
        _progress_last = ""


# 结束进度行
def progress_end():
    global _progress_last
    with _progress_lock:
        if _progress_last:
            _con_stream().write("\n")
            _con_stream().flush()
        _progress_last = ""


class Bootstrapper(object):

    def __init__(self, path, out_path, all=False, no_resource=False, inputs=""):
        global smali_path
        global backsmali_path
        global apktool_path
        global adb_path
        global frida32_path
        global frida64_path
        global aapt_apth
        global os_type
        global output_path
        global script_root_dir
        global txt_result_path
        global xls_result_path
        global strings_path
        global history_path
        global app_history_path
        global domain_history_path
        global default_out_root
        global excel_row
        global download_path
        global download_flag
        global out_dir
        global all_flag
        global resource_flag
        global result_dir
        global json_result_path
        global logs_path
        global log_file_path

        all_flag = not all
        resource_flag = no_resource

        create_time = time.strftime("%Y%m%d%H%M%S", time.localtime())
        script_root_dir = os.path.dirname(os.path.abspath(path))
        # 所有输出物默认落在用户文档目录下的 AppInfoScanner 目录；
        # ~/Documents 不存在的环境（部分精简 Linux）回退到用户主目录下的
        # AppInfoScanner（Linux 下即 /home/<用户名>/AppInfoScanner）
        home_dir = os.path.expanduser("~")
        docs_dir = os.path.join(home_dir, "Documents")
        default_out_root = os.path.join(
            docs_dir if os.path.isdir(docs_dir) else home_dir, "AppInfoScanner")
        if out_path:
            out_dir = out_path
        else:
            out_dir = default_out_root
        # 配置与三方工具随用户工作区落盘：首次运行从内置默认值/脚本目录部署到默认根目录，
        # 之后优先使用工作区副本 —— 用户可直接编辑工作区 config.toml、按平台替换工具
        tools_dir = os.path.join(default_out_root, "tools")
        # out/ 下按运行实例建独立子目录(与 result/ 同构): 多程序并行互不破坏,
        # 启动不再 rmtree 整个 out/
        sample_name = __sanitize_sample_name__(inputs)
        run_id = "{}_{}".format(sample_name, create_time)
        output_path = os.path.join(out_dir, "out", run_id)
        # history 为跨运行的累积状态，始终跟随默认输出根目录，不随 -o 变动
        history_path = os.path.join(default_out_root, "history")

        if platform.system() == "Windows":
            if platform.machine() == 'i386' or platform.machine() == 'x86':
                strings_path = os.path.join(tools_dir, "strings.exe")
            else:
                strings_path = os.path.join(tools_dir, "strings64.exe")
        else:
            strings_path = "strings"

        backsmali_path = os.path.join(tools_dir, "baksmali.jar")
        apktool_path = os.path.join(tools_dir, "apktool.jar")
        unpacker_dir = os.path.join(tools_dir, "unpacker")
        adb_path = os.path.join(unpacker_dir, "adb.exe")
        frida32_path = os.path.join(unpacker_dir, "hexl-server-arm32")
        frida64_path = os.path.join(unpacker_dir, "hexl-server-arm64")
        aapt_apth = os.path.join(unpacker_dir, "aapt.exe")
        download_path = os.path.join(out_dir, "download")
        # 结果产物集中到 result/<样本名>_<时间戳>/ 子目录，多任务互不覆盖
        result_dir = os.path.join(out_dir, "result",
                                  "%s_%s" % (sample_name, create_time))
        # 日志跟随 -o 输出目录: 排障时用户只需要看一处, 不用翻工作区和 -o 两处
        # 无 -o 时回退到工作区 ~/Documents/AppInfoScanner/logs/, 仅保留最新 20 个
        logs_path = os.path.join(out_dir, "logs")
        log_file_path = os.path.join(logs_path,
                                     "%s_%s.log" % (sample_name, create_time))
        txt_result_path = os.path.join(result_dir, "report.txt")
        xls_result_path = os.path.join(result_dir, "report.xlsx")
        json_result_path = os.path.join(result_dir, "report.json")
        app_history_path = os.path.join(history_path, "app_history.txt")
        domain_history_path = os.path.join(history_path, "domain_history.txt")

    def init(self):
        logp(i18n.t("[*] Output root: {}", out_dir))
        if not os.path.exists(out_dir):
            os.makedirs(out_dir)
            logp(i18n.t("[*] Create directory {}", out_dir))

        # out 根目录与本次运行子目录; 不再整树清空(并行安全)
        out_root = os.path.dirname(output_path)
        os.makedirs(out_root, exist_ok=True)
        os.makedirs(output_path, exist_ok=True)
        logp(i18n.t("[*] Create directory {}", output_path))
        __prune_out_runs__(out_root)

        if not os.path.exists(download_path):
            os.makedirs(download_path)
            logp(i18n.t("[*] Create directory {}", download_path))

        if not os.path.exists(history_path):
            os.makedirs(history_path)
            logp(i18n.t("[*] Create directory {}", history_path))

        os.makedirs(result_dir, exist_ok=True)
        os.makedirs(logs_path, exist_ok=True)
        init_logger(log_file_path)
        __prune_logs__(logs_path, keep=20)
        logp(i18n.t("[*] Result directory: {}", result_dir))
        logp(i18n.t("[*] Log file: {}", log_file_path))
        from libs.core import updater
        logf(i18n.t("[*] AppInfoScanner v{} start: {} {}",
                    updater.APP_VERSION, platform.system(), _sys.version.split()[0]))

        self.__deploy_workspace__(script_root_dir, default_out_root)

        # 启动时非阻塞检测新版本(1小时冷却, 不影响正常使用)
        try:
            updater.check_for_update(default_out_root, silent=True)
        except Exception:
            pass  # 更新检测失败不影响正常使用


    # 部署工作区 config.toml/rules.toml 与 tools, 加载合并运行时配置
    def __deploy_workspace__(self, script_root_dir, workspace_root):
        global config
        workspace_toml = os.path.join(workspace_root, "config.toml")
        workspace_rules = os.path.join(workspace_root, "rules.toml")
        legacy_py = os.path.join(workspace_root, "config.py")
        if not os.path.exists(workspace_toml):
            if os.path.exists(legacy_py):
                try:
                    legacy = default_config.load_legacy_config(legacy_py)
                    write_text_atomic(
                        workspace_toml,
                        "# 由旧版工作区 config.py 迁移生成，原文件保留为 config.py.bak\n"
                        + default_config.dump_config(legacy))
                    os.rename(legacy_py, legacy_py + ".bak")
                    logp(i18n.t("[*] Migrated workspace config: config.py -> {} (backup kept as config.py.bak)",
                               workspace_toml))
                except Exception as e:
                    logp(i18n.t("[-] Migrate legacy config failed ({}), deploy default config.toml", e))
                    self.__write_default_toml__(workspace_toml)
            else:
                self.__write_default_toml__(workspace_toml)
        # 规则库独立文件: 缺失时从默认值部署; 旧单文件 config.toml 里的规则键拆分迁出
        if not os.path.exists(workspace_rules):
            self.__split_legacy_rules__(workspace_toml, workspace_rules)

        workspace_tools = os.path.join(workspace_root, "tools")
        if not os.path.exists(workspace_tools):
            script_tools = os.path.join(script_root_dir, "tools")
            if os.path.isdir(script_tools):
                ignore = shutil.ignore_patterns(
                    "unpacker", ".DS_Store", "*.bak") if platform.system() != "Windows" else None
                shutil.copytree(script_tools, workspace_tools, ignore=ignore)
                logp(i18n.t("[*] Deploy tools to workspace: {}", workspace_tools))

        try:
            with open(workspace_toml, "rb") as f:
                parsed = tomllib.load(f)
            # config.toml 自有键快照: 迁移回写只回写这些, 避免把 rules.toml 的
            # 托管规则(含 __removed__)抄进个人配置——个人配置同键优先级更高,
            # 抄过去等于让这部分规则从此不随版本更新
            own_keys = set(parsed)
            # dict 键还要快照内容: rules 并入({**rules, **own})会把 rules 侧独有
            # 子键混进 parsed[key], 回写时须滤掉(否则同键覆写通道下 rules 子键被冻结)
            own_snapshot = {k: copy.deepcopy(v) if isinstance(v, dict) else v
                            for k, v in parsed.items()}
            # rules.toml 规则库并入: 个人配置(config.toml)同键优先
            rules_parsed = {}
            if os.path.exists(workspace_rules):
                with open(workspace_rules, "rb") as f:
                    rules_parsed = tomllib.load(f)
                default_config.merge_rules_into(parsed, rules_parsed)
            # 版本检查与自动迁移
            cfg_ver = parsed.get("config_version", "1.0.10")  # 无版本字段视为早期版本
            if default_config.version_lt(cfg_ver, default_config.CONFIG_VERSION):
                logp(i18n.t("[*] Config v{} -> v{} migrating...", cfg_ver, default_config.CONFIG_VERSION))
                parsed, changed = default_config.migrate_config(parsed, cfg_ver)
                if changed:
                    # 有迁移变更时回写 config.toml(保留用户自定义 + 更新版本号)。dict 子键
                    # 判据是「不是 rules 侧带进来的」而非「在快照里」——迁移改名/新增的自有
                    # 子键仍要落盘; 全被滤掉时不收键, 避免写出裸空表小节。
                    own = {"config_version": default_config.CONFIG_VERSION}
                    for k in own_keys:
                        if k == "config_version":
                            continue
                        current = parsed.get(k)
                        snap = own_snapshot.get(k)
                        if isinstance(current, dict) and isinstance(snap, dict):
                            kept = {sk: sv for sk, sv in current.items()
                                    if sk in snap or sk not in (rules_parsed.get(k) or {})}
                            if kept:
                                own[k] = kept
                        elif k in parsed:
                            own[k] = current
                    write_text_atomic(workspace_toml, default_config.dump_config(own))
                    logp(i18n.t("[+] Config migrated to v{}", default_config.CONFIG_VERSION))
                else:
                    # 无迁移函数也更新版本号(仅深合并, 不回写文件)
                    logp(i18n.t("[*] Config is compatible, no migration needed"))
            merged = default_config.merge_over_defaults(parsed)
            # __removed__ 影子表把键名或元素原文写错时会静默失效, 显式提示
            for key, item, reason in default_config.unresolved_removals(parsed, merged):
                if reason == "unknown_key":
                    logp(i18n.t("[-] __removed__ target not rule-managed: {}", key))
                else:
                    logp(i18n.t(
                        "[-] __removed__ item not found (copy the exact text): {} = {}", key, item))
        except Exception as e:
            logp(i18n.t("[-] Load workspace config failed ({}), fallback to built-in config", e))
            merged = default_config.merge_over_defaults({})
        config = types.SimpleNamespace(**merged)

    def __write_default_toml__(self, workspace_toml):
        # 双文件默认部署: config.toml(个人配置) + rules.toml(规则库)
        write_text_atomic(workspace_toml, default_config.generate_config_toml())
        rules_path = os.path.join(os.path.dirname(workspace_toml), "rules.toml")
        if not os.path.exists(rules_path):
            write_text_atomic(rules_path, default_config.generate_rules_toml())
            logp(i18n.t("[*] Deploy rules to workspace: {}", rules_path))
        logp(i18n.t("[*] Deploy config to workspace: {}", workspace_toml))

    # 旧单文件 config.toml 中的规则键拆分迁出到 rules.toml;
    # 无规则键(新部署的纯个人配置)则直接部署默认规则库
    def __split_legacy_rules__(self, workspace_toml, workspace_rules):
        try:
            with open(workspace_toml, "rb") as f:
                parsed = tomllib.load(f)
            rules, personal = default_config.split_config(parsed)
            if rules:
                backup = workspace_toml + ".bak." + time.strftime("%Y%m%d%H%M%S")
                shutil.copy2(workspace_toml, backup)
                write_text_atomic(
                    workspace_rules,
                    "# 检测规则库(工具托管, 16-3 自动更新目标); 允许手改, 同键优先级低于 config.toml\n"
                    + default_config.dump_config(rules))
                write_text_atomic(workspace_toml, default_config.dump_config(personal))
                logp(i18n.t(
                    "[*] Split rules {} keys -> rules.toml (config backup: {})",
                    len(rules), os.path.basename(backup)))
            else:
                write_text_atomic(
                    workspace_rules,
                    "# 检测规则库(工具托管, 16-3 自动更新目标); 允许手改, 同键优先级低于 config.toml\n"
                    + default_config.generate_rules_toml())
                logp(i18n.t("[*] Deploy rules to workspace: {}", workspace_rules))
        except Exception as e:
            logp(i18n.t("[-] Split rules failed ({}), deploy default rules.toml", e))
            write_text_atomic(workspace_rules, default_config.generate_rules_toml())
