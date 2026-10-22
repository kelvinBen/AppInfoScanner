#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
# AppInfoScanner 工具链自动供给(macOS/Linux): Java/adb 经 brew/apt/dnf/yum/pacman/zypper,
# frida 经当前解释器 pip; Windows 走自带 unpacker。安装命令以参数列表执行并写 run.log,
# Linux 下 sudo 需终端交互输密。apktool/baksmali 随工作区部署, strings 系统自带。
import os
import sys
import shutil
import subprocess

# 各包管理器对应的安装命令(参数列表，不经 shell)
_JAVA_INSTALL = {
    "brew": [("brew", "install", "--cask", "temurin")],
    "apt": [("sudo", "apt-get", "update"), ("sudo", "apt-get", "install", "-y", "default-jre-headless")],
    "dnf": [("sudo", "dnf", "install", "-y", "java-11-openjdk-headless")],
    "yum": [("sudo", "yum", "install", "-y", "java-11-openjdk-headless")],
    "pacman": [("sudo", "pacman", "-S", "--noconfirm", "jre-openjdk-headless")],
    "zypper": [("sudo", "zypper", "--non-interactive", "install", "java-11-openjdk-headless")],
}
_ADB_INSTALL = {
    "brew": ("brew", "install", "android-platform-tools"),
    "apt": ("sudo", "apt-get", "install", "-y", "adb"),
    "dnf": ("sudo", "dnf", "install", "-y", "android-tools"),
    "yum": ("sudo", "yum", "install", "-y", "android-tools"),
    "pacman": ("sudo", "pacman", "-S", "--noconfirm", "android-tools"),
    "zypper": ("sudo", "zypper", "--non-interactive", "install", "android-tools"),
}


# 探测系统包管理器
def detect_pkg_manager():
    for manager in ("brew", "apt-get", "dnf", "yum", "pacman", "zypper"):
        if shutil.which(manager):
            return "apt" if manager == "apt-get" else manager
    return None


# 执行安装命令(继承终端供sudo交互), 全部记入日志
def _run_install(cmds):
    import libs.core as cores
    for cmd in cmds:
        cores.logf("[CMD] " + " ".join(cmd))
        # 不捕获输出: sudo 密码提示与安装进度需要到达用户终端
        if subprocess.call(cmd) != 0:
            return False
    return True


# Java存在返回True, 缺失则经包管理器自动安装
def ensure_java():
    import libs.core as cores
    if shutil.which("java"):
        return True
    if os.name == "nt":
        cores.logp(cores.i18n.t("[-] Java not found. Install JDK 11+ manually (e.g. https://adoptium.net)."))
        return False
    manager = detect_pkg_manager()
    if manager is None:
        cores.logp(cores.i18n.t("[-] Java missing and no supported package manager (brew/apt/dnf/yum/pacman/zypper). "
                   "Install JDK 11+ manually, e.g. https://adoptium.net"))
        return False
    cores.logp(cores.i18n.t("[*] Java not found, auto-installing via {}...", manager))
    if _run_install(_JAVA_INSTALL[manager]) and shutil.which("java"):
        cores.logp(cores.i18n.t("[+] Java installed successfully"))
        return True
    cores.logp(cores.i18n.t("[-] Java auto-install failed, please install JDK 11+ manually"))
    return False


# 返回adb路径, 缺失则自动安装, 失败返回None
def ensure_adb():
    import libs.core as cores
    existing = shutil.which("adb")
    if existing:
        return existing
    if os.name == "nt":
        # Windows 走仓库自带 unpacker/adb.exe
        bundled = getattr(cores, "adb_path", "") or ""
        return bundled if bundled and os.path.exists(bundled) else None
    manager = detect_pkg_manager()
    if manager is None:
        cores.logp(cores.i18n.t("[-] adb not found and no supported package manager. "
                   "Install android-platform-tools/adb manually."))
        return None
    cores.logp(cores.i18n.t("[*] adb not found, auto-installing via {}...", manager))
    if _run_install([_ADB_INSTALL[manager]]) and shutil.which("adb"):
        cores.logp(cores.i18n.t("[+] adb installed successfully"))
        return shutil.which("adb")
    cores.logp(cores.i18n.t("[-] adb auto-install failed, please install android platform-tools manually"))
    return None


_FRIDA_PKGS = ("frida", "frida-tools", "frida-dexdump")


# 从requirements.txt解析frida三件套锁定版本, 失败时回退裸包名
def pinned_frida_requirements():
    import libs.core as cores
    import re as _re2
    try:
        # Bootstrapper 正常会设置 script_root_dir；单测等场景回退 cwd
        script_dir = getattr(cores, "script_root_dir", "") or os.getcwd()
        # frida 三件套 pin 自 V1.0.12 起拆至 requirements-unpack.txt(依赖分层)
        with open(os.path.join(script_dir, "requirements-unpack.txt"), "r", encoding="utf-8") as f:
            content = f.read()
    except OSError:
        return list(_FRIDA_PKGS)
    pinned = []
    for name in _FRIDA_PKGS:
        match = _re2.search(r"^{}==([\d.]+)\s*$".format(_re2.escape(name)),
                            content, _re2.M)
        pinned.append("{}=={}".format(name, match.group(1)) if match else name)
    return pinned


# 已装发行版本读取(只用于把版本漂移说出来, 不参与放行判定)
def installed_version(dist):
    try:
        from importlib.metadata import version
    except ImportError:
        return ""
    try:
        return version(dist)
    except Exception:
        # PackageNotFoundError / 元数据损坏 / 只装了 CLI 没装发行包: 无版本可报
        return ""


# pin 串形如 "frida==17.18.0", 解析失败(回退裸包名)时按"无 pin"处理
def _pin_map(pinned):
    out = {}
    for spec in pinned:
        name, _, ver = spec.partition("==")
        if ver:
            out[name] = ver
    return out


# frida CLI 与 frida-dexdump 均存在返回 True; 缺失则按 pin 补装。两条不变量:
#   1) 存在即放行、绝不覆盖——版本不符只报漂移。pip --user 落的用户站点目录在 sys.path 上
#      先于解释器自带 site-packages, 一次自动安装就把用户验证过的 frida 静默遮蔽掉;
#      设备端 frida-server 本以 python 侧 core 为基准, 漂移不等于不可用;
#   2) 只补缺的那件——整批升级是维护者改 pin 的动作, 不是运行时的职责。
# APPINFO_SKIP_FRIDA_INSTALL: 置位即不装, 只打印待执行命令(受管环境的显式闸)。
def ensure_frida():
    import importlib.util
    import libs.core as cores
    # 先查Python模块(find_spec), 再查PATH CLI; venv部署时CLI可能不在PATH
    frida_ok = importlib.util.find_spec("frida") is not None or bool(shutil.which("frida"))
    dexdump_ok = importlib.util.find_spec("frida_dexdump") is not None or bool(shutil.which("frida-dexdump"))
    pins = pinned_frida_requirements()
    if frida_ok and dexdump_ok:
        pin_map = _pin_map(pins)
        drift = []
        for dist in _FRIDA_PKGS:
            got = installed_version(dist)
            if pin_map.get(dist) and got and got != pin_map[dist]:
                drift.append("{}={} (pinned {})".format(dist, got, pin_map[dist]))
        if drift:
            cores.logp(cores.i18n.t("[!] frida version drift vs pinned set: {} (left untouched)", "; ".join(drift)))
        return True
    need = []
    if not frida_ok:
        # frida CLI 由 frida-tools 提供, 两者一起补
        need.extend(["frida", "frida-tools"])
    if not dexdump_ok:
        need.append("frida-dexdump")
    targets = [spec for spec in pins if spec.partition("==")[0] in need]
    if os.environ.get("APPINFO_SKIP_FRIDA_INSTALL"):
        # 打完整命令而不是包名列表: 关掉自动安装的人必须能直接复制粘贴执行
        cores.logp(cores.i18n.t("[*] {} missing but auto-install is disabled by APPINFO_SKIP_FRIDA_INSTALL; install manually: {}", ", ".join(need), " ".join([sys.executable, "-m", "pip", "install"] + targets)))
        return False
    bases = [
        [sys.executable, "-m", "pip", "install", "--user"] + targets,
        [sys.executable, "-m", "pip", "install", "--break-system-packages"] + targets,
    ]
    # 文案如实指名缺的是哪件(旧文案一律说"未找到 frida", 只缺 dexdump 时也骗人),
    # 并把落点解释器打出来——--user 会遮蔽该解释器自带的同名包, 用户要能看见
    cores.logp(cores.i18n.t("[*] {} not found, auto-installing via pip...", ", ".join(need)))
    cores.logp(cores.i18n.t("[*] pip install target interpreter: {}", sys.executable))
    for cmd in bases:
        cores.logf("[CMD] " + " ".join(cmd))
        if subprocess.call(cmd) == 0:
            # pip 的用户级脚本目录可能不在 PATH 中，补充后重查(追加而非前置，系统路径优先)
            if os.name == "nt":
                user_bin = os.path.join(os.environ.get("APPDATA", ""), "Python", "Scripts")
            else:
                user_bin = os.path.expanduser("~/.local/bin")
            if os.path.isdir(user_bin) and user_bin not in os.environ.get("PATH", ""):
                os.environ["PATH"] += os.pathsep + user_bin
            frida_ok = importlib.util.find_spec("frida") is not None or bool(shutil.which("frida"))
            dexdump_ok = importlib.util.find_spec("frida_dexdump") is not None or bool(shutil.which("frida-dexdump"))
            if frida_ok and dexdump_ok:
                cores.logp(cores.i18n.t("[+] frida installed successfully"))
                return True
    # 指引给出本次真正要装的锁定项(旧文案硬编码 frida-tools, 只缺 dexdump 时指错路)
    cores.logp(cores.i18n.t("[-] frida auto-install failed, run: {}", " ".join([sys.executable, "-m", "pip", "install"] + targets)))
    return False


# frida版本一致性: Python侧core与设备端frida-server必须同版本,
# 以core为基准, 自带hexl-server匹配则用, 否则从官方release按ABI下载
import lzma
import re as _re
import urllib.request  # 供用例断言"匹配自带版本时绝不联网"(patch provision.urllib.request.urlopen)

_FRIDA_RELEASE_URL = ("https://github.com/frida/frida/releases/download/"
                      "{version}/frida-server-{version}-android-{arch}.xz")
_ABI_TO_ARCH = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm",
                "x86": "x86", "x86_64": "x86_64"}


# 返回当前解释器的frida core版本
def frida_core_version():
    try:
        output = subprocess.run(
            [sys.executable, "-c", "import frida; print(frida.__version__)"],
            capture_output=True, text=True, timeout=30)
        version = (output.stdout or "").strip()
        return version if _re.match(r"^\d+\.\d+\.\d+$", version) else None
    except Exception:
        return None


# 二进制内嵌版本串包含core版本即匹配
def server_matches(server_path, core_version):
    try:
        with open(server_path, "rb") as f:
            return core_version.encode() in f.read()
    except OSError:
        return False


# 从二进制猜测frida-server版本(诊断用)
def server_version_guess(server_path):
    try:
        with open(server_path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    counts = {}
    for match in _re.finditer(rb"(1[0-9]\.(\d{1,2})\.(\d{1,2}))(?![0-9.])", data):
        version = match.group(1).decode()
        counts[version] = counts.get(version, 0) + 1
    if not counts:
        return None
    # 与 core 同版的最优先，其余按出现频次
    core = frida_core_version()
    if core in counts:
        return core
    return max(counts, key=counts.get)


# 返回与本地frida core版本一致的server路径: 已有->自带->下载->None
def ensure_frida_server(device_abi, adb_path="adb"):
    import libs.core as cores
    core = frida_core_version()
    if not core:
        cores.logp(cores.i18n.t("[-] frida core not importable; run provision.ensure_frida() first"))
        return None
    arch = _ABI_TO_ARCH.get((device_abi or "").strip())
    if not arch:
        cores.logp(cores.i18n.t("[-] Unsupported device ABI for frida-server: {}", device_abi))
        return None

    hexl_name = "hexl-server-arm64" if arch == "arm64" else "hexl-server-arm32"
    # 工作区部署在非 Windows 会 ignore unpacker 目录, 仓库自带的 hexl-server
    # 是 macOS/Linux 唯一的零联网来源, 必须进候选(否则每次都走联网下载);
    # script_root_dir 兜底口径与 pinned_frida_requirements 一致
    candidates = [
        os.path.join(cores.default_out_root, "tools", "frida",
                     "frida-server-{}-android-{}".format(core, arch)),
        os.path.join(cores.default_out_root, "tools", "unpacker", hexl_name),
        os.path.join(str(getattr(cores, "script_root_dir", "") or os.getcwd()),
                     "tools", "unpacker", hexl_name),
    ]
    for path in candidates:
        if os.path.isfile(path):
            if server_matches(path, core):
                cores.logp(cores.i18n.t(
                    "[*] frida core {} <-> frida-server {} aligned ({})", core, core, path))
                return path
            cores.logp(cores.i18n.t(
                "[-] frida-server version mismatch: bundled {} vs core {}, downloading matching release...",
                server_version_guess(path) or "?", core))

    # 从官方 release 下载匹配版本
    url = _FRIDA_RELEASE_URL.format(version=core, arch=arch)
    target_dir = os.path.join(cores.default_out_root, "tools", "frida")
    target = os.path.join(target_dir, "frida-server-{}-android-{}".format(core, arch))
    try:
        os.makedirs(target_dir, exist_ok=True)
        cores.logf("[CMD] download " + url)
        from libs.core import updater
        with updater.safe_urlopen(url, timeout=120) as resp:
            compressed = resp.read()
        import tempfile
        fd, staged = tempfile.mkstemp(dir=target_dir)
        with os.fdopen(fd, "wb") as f:
            f.write(lzma.decompress(compressed))
        os.replace(staged, target)
        os.chmod(target, 0o755)
        cores.logp(cores.i18n.t("[+] frida-server {} downloaded for {}", core, arch))
        return target
    except Exception as e:
        cores.logp(cores.i18n.t(
            "[-] frida-server download failed ({}); ensure a matching frida-server {} manually",
            e, core))
        return None
