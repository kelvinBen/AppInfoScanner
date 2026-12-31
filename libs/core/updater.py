#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
# 自动更新: 从 GitHub Release 检测/下载/MD5验证, 工具链版本管理
import os
import sys
import json
import time
import hashlib
import zipfile
import shutil
import tempfile
import urllib.request
import urllib.error

# 当前程序版本(与 update.md / README 徽章保持同步)
APP_VERSION = "1.0.13"

# Release 信息源
GITHUB_API = "https://api.github.com/repos/kelvinBen/AppInfoScanner/releases/latest"
GITHUB_RELEASE_PAGE = "https://github.com/kelvinBen/AppInfoScanner/releases/latest"
GITEE_PAGE = "https://gitee.com/kelvin_ben/AppInfoScanner/releases"

# 工具链版本清单(与 tools/ 目录对应)
TOOL_MANIFEST = {
    "apktool.jar": {"version": "3.0.3", "type": "jar"},
    "baksmali.jar": {"version": "2.5.2-dev", "type": "jar"},
}

# 检测缓存(避免每次启动都请求 API)
_CHECK_INTERVAL = 3600  # 秒
_CACHE_FILE = ".update_check"


# 从 GitHub API 获取最新 Release 信息
def fetch_latest_release():
    try:
        with safe_urlopen(GITHUB_API, timeout=15, suffixes=("api.github.com",)) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {
            "tag": data.get("tag_name", ""),
            "url": data.get("html_url", GITHUB_RELEASE_PAGE),
            "body": data.get("body", ""),
            "assets": [
                # md5 留空位: release API 的 asset 对象不带 body/digest,
                # 哈希统一由 perform_update 从 release body 补挂
                {"name": a["name"], "url": a["browser_download_url"],
                 "size": a["size"], "md5": None}
                for a in data.get("assets", [])
            ],
        }
    except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, OSError):
        return None


# 从 Release body 中提取 MD5(格式: "MD5: xxx" 或 asset 描述)
def _extract_md5(text):
    import re
    # 大小写都收: 发布说明里的哈希常是从工具输出直接粘的十六进制大写,
    # 只认小写会让校验静默不挂载(下游按"未公布哈希"跳过)
    m = re.search(r'(?i)md5[:\s]+([0-9a-f]{32})', text or "")
    return m.group(1).lower() if m else None


# 更新源出口校验: 仅 https + 发行源域名白名单(环回/私网/链路本地/IP 字面量与
# file:// 等非 http(s) 协议天然被拒), 并做解析后 IP 边界(域名解析进内网也拒)
# github.com 是浏览器下载地址; 字节经 302 落到对象存储, 现役资产域是
# release-assets.githubusercontent.com(2026-12 实测), objects.githubusercontent.com
# 是旧域一并保留。只登记具体主机, 不放宽到 githubusercontent.com 整个后缀
_DOWNLOAD_HOST_SUFFIXES = ("github.com", "objects.githubusercontent.com",
                           "release-assets.githubusercontent.com")

# 任何情况下都不接受的解析结果: 组播/未指定地址/保留段没有合法发行源
_NEVER_ALLOWED_IP_FLAGS = ("is_multicast", "is_unspecified", "is_reserved")


# local_ok=True 只放行企业内自托管发行源可能解析到的回环/私网/链路本地地址(默认关闭,
# 更新链路调用点均未开); https、域白名单与"永不接受"三项照旧。
# 已接受的残余风险, 别顺手"修掉": getaddrinfo 预判与 urllib 建连是两次解析, 中间存在 DNS
# rebinding 窗口; 锁 IP 要接管 socket 并牺牲 SNI/证书校验, 收益不抵代价——前提已是应答被
# 中间人改写, 同链路还有 TLS 与 MD5 两道闸。
def assert_https_host(url, suffixes=_DOWNLOAD_HOST_SUFFIXES, local_ok=False):
    import ipaddress
    import socket
    import urllib.parse
    parsed = urllib.parse.urlparse(str(url))
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host:
        raise OSError("blocked non-https update url: {}".format(url))
    if not any(host == s or host.endswith("." + s) for s in suffixes):
        raise OSError("blocked update url outside allowed hosts: {}".format(url))
    infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(getattr(ip, flag) for flag in _NEVER_ALLOWED_IP_FLAGS):
            raise OSError("update host resolves to unusable ip: {} -> {}".format(host, ip))
        if local_ok:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise OSError("update host resolves to non-public ip: {} -> {}".format(host, ip))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # 禁自动跟随重定向: 302 目标不校验会被直接带进内网
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# 需要手动逐跳复验的状态码
_REDIRECT_STATUS = (301, 302, 303, 307, 308)


# 出口受控请求(更新链路唯一入口): 每跳过 assert_https_host(https+域名白名单
# +解析后 IP 边界), 禁自动重定向改手动逐跳, 每跳重新校验
def safe_urlopen(url, timeout=15, suffixes=_DOWNLOAD_HOST_SUFFIXES, max_hops=4, local_ok=False):
    import urllib.parse
    current = url
    for _ in range(max_hops):
        assert_https_host(current, suffixes, local_ok=local_ok)
        req = urllib.request.Request(current, headers={"User-Agent": "AppInfoScanner"})
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as err:
            # 禁自动重定向后 urllib 不返回 3xx 响应, 而是抛 HTTPError(code=3xx):
            # 重定向信号只能从异常上取。此前只认返回值里的 status, 逐跳复验永远
            # 走不到, 任何带重定向的下载(GitHub 资产全部如此)都以裸 302 失败
            if err.code not in _REDIRECT_STATUS:
                raise
            resp = err
        if resp.status in _REDIRECT_STATUS:
            location = resp.headers.get("Location", "")
            resp.close()
            if not location:
                raise OSError("update redirect without Location: " + current)
            current = urllib.parse.urljoin(current, location)
            continue
        return resp
    raise OSError("too many update redirects: " + url)


# 版本比较: a < b 返回 True
def version_lt(a, b):
    pa = [int(x) for x in a.lstrip("Vv").split("_")[0].split(".") if x.isdecimal()]
    pb = [int(x) for x in b.lstrip("Vv").split("_")[0].split(".") if x.isdecimal()]
    for i in range(max(len(pa), len(pb))):
        va = pa[i] if i < len(pa) else 0
        vb = pb[i] if i < len(pb) else 0
        if va < vb:
            return True
        if va > vb:
            return False
    return False


# 是否需要检测更新(冷却时间)
def _should_check(workspace_root):
    cache = os.path.join(workspace_root, _CACHE_FILE)
    if not os.path.exists(cache):
        return True
    try:
        return time.time() - os.path.getmtime(cache) > _CHECK_INTERVAL
    except OSError:
        return True


# 写入检测缓存
def _touch_cache(workspace_root):
    cache = os.path.join(workspace_root, _CACHE_FILE)
    try:
        import pathlib
        pathlib.Path(cache).write_text(str(time.time()))  # 受控写: 不用裸 open(cache, "w")
    except OSError:
        pass


# 启动时非阻塞检测: 有新版本时输出提示
def check_for_update(workspace_root, silent=True):
    import libs.core as cores
    if not _should_check(workspace_root):
        return None
    _touch_cache(workspace_root)
    release = fetch_latest_release()
    if not release:
        if not silent:
            cores.logp(cores.i18n.t(
                "[-] Cannot reach GitHub for update check. Download manually: {}", GITHUB_RELEASE_PAGE))
        return None
    latest_ver = release["tag"].lstrip("Vv").split("_")[0]
    if version_lt(APP_VERSION, latest_ver):
        cores.logp(cores.i18n.t(
            "[!] New version available: v{} (current v{}). Run 'python app.py update' or download: {}",
            latest_ver, APP_VERSION, release["url"]))
        return release
    return None


# MD5 校验(发布格式为 MD5; 本地读失败按不匹配处理)
def verify_md5(file_path, expected_md5):
    if not expected_md5:
        return True  # 无期望值时跳过校验
    import pathlib
    try:
        digest = hashlib.md5(pathlib.Path(file_path).read_bytes()).hexdigest()
    except OSError:
        return False
    return digest == expected_md5


# 下载文件(带进度提示)
def download_file(url, dest_path, timeout=300):
    import libs.core as cores
    try:
        assert_https_host(url)  # 出口边界: 拒 file:// 等非 https 与白名单外主机
        cores.logf("[CMD] download " + url)
        import tempfile
        fd, staged = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dest_path)))
        with safe_urlopen(url, timeout=timeout) as resp:
            total = int(resp.headers.get("Content-Length", 0))
            with os.fdopen(fd, "wb") as f:
                downloaded = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total > 0:
                        cores.progress(cores.i18n.t("[*] Download: {:.0f}%", downloaded / total * 100))
        os.replace(staged, dest_path)  # 半途中断不留残文件
        cores.progress_end()
        return True
    except (urllib.error.URLError, OSError) as e:
        try:
            os.unlink(staged)  # 中断时清暂存
        except (OSError, UnboundLocalError):
            pass
        cores.progress_end()
        cores.logp(cores.i18n.t("[-] Download failed: {}", e))
        return False


# 执行更新: 下载 zip -> MD5 校验 -> 解压替换
def perform_update():
    import libs.core as cores
    release = fetch_latest_release()
    if not release:
        cores.logp(cores.i18n.t(
            "[-] Cannot reach GitHub. Download manually: {} (Gitee: {})", GITHUB_RELEASE_PAGE, GITEE_PAGE))
        return False

    latest_ver = release["tag"].lstrip("Vv").split("_")[0]
    if not version_lt(APP_VERSION, latest_ver):
        cores.logp(cores.i18n.t("[*] Already up to date (v{})", APP_VERSION))
        return True

    cores.logp(cores.i18n.t("[*] Updating to v{}...", latest_ver))

    # 找到 zip 附件
    asset = next((a for a in release["assets"] if a["name"].endswith(".zip")), None)
    if not asset:
        cores.logp(cores.i18n.t(
            "[-] No release package found. Download manually: {}", release["url"]))
        return False
    # asset 对象没有 body 字段(实测 GitHub latest release API 的 assets 不含该键),
    # 哈希只能取自 release body; body 只有一个 MD5 且发布包也只有一个 zip 时才能明确对应
    release_md5 = _extract_md5(release.get("body", ""))
    if release_md5 and len([a for a in release["assets"]
                            if a["name"].endswith(".zip")]) == 1:
        asset["md5"] = release_md5

    # 下载到临时目录(asset.name 是远端可控字段, basename 防 ../../ 落出 tmp_dir)
    tmp_dir = tempfile.mkdtemp(prefix="ais_update_")
    zip_path = os.path.join(tmp_dir, os.path.basename(asset["name"]))
    if not download_file(asset["url"], zip_path):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        cores.logp(cores.i18n.t(
            "[-] Download failed. Download manually: {} (Gitee: {})", GITHUB_RELEASE_PAGE, GITEE_PAGE))
        return False

    # MD5 校验(未公布哈希时如实提示跳过, 不再打印虚假的"校验通过")
    expected_md5 = asset.get("md5")
    if not expected_md5:
        cores.logp(cores.i18n.t(
            "[*] No MD5 published for this release, integrity check skipped"))
    elif not verify_md5(zip_path, expected_md5):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        cores.logp(cores.i18n.t("[-] MD5 verification failed. File may be corrupted. Please retry."))
        return False
    else:
        cores.logp(cores.i18n.t("[+] MD5 verified"))

    # 解压到脚本目录(替换当前安装)
    script_dir = os.path.dirname(os.path.abspath(sys.argv[0])) or os.getcwd()
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            # 检查 zip 根目录结构(可能带一级目录)
            names = zf.namelist()
            root_prefix = ""
            first_parts = set(n.split("/")[0] for n in names if n and not n.endswith("/"))
            if len(first_parts) == 1:
                root_prefix = list(first_parts)[0] + "/"

            for name in names:
                if name.endswith("/"):
                    continue
                rel = name[len(root_prefix):] if root_prefix and name.startswith(root_prefix) else name
                # zip slip 净化: 拒绝绝对路径成员, 目标必须落在安装目录内
                rel = rel.replace("\\", "/")
                if not rel or rel.startswith("/"):
                    cores.logf("[UPDATE] skip absolute/empty zip member: " + name)
                    continue
                target = os.path.normpath(os.path.join(script_dir, rel))
                try:
                    inside = os.path.commonpath([script_dir, target]) == script_dir
                except ValueError:
                    inside = False
                if not inside:
                    cores.logf("[UPDATE] skip zip member outside install dir: " + name)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                # extract 返回值才是 zip 自身净化后的实际落盘路径(成员名含 ../
                # 时与原 name 拼出的路径不一致, 用原 name 会 FileNotFoundError)
                src = zf.extract(name, tmp_dir)
                shutil.copy2(src, target)
        cores.logp(cores.i18n.t("[+] Updated to v{} successfully", latest_ver))
        cores.logp(cores.i18n.t("[*] Please restart the tool to apply changes"))
        return True
    except (zipfile.BadZipFile, OSError) as e:
        cores.logp(cores.i18n.t("[-] Extract failed: {}", e))
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# 工具链版本检测与更新(运行时实际使用工作区 tools/, 仓库自带副本作对账基准)
def check_tools(script_dir, workspace_dir=None):
    import libs.core as cores
    if not workspace_dir:
        home = os.path.expanduser("~")
        docs = os.path.join(home, "Documents")
        workspace_dir = os.path.join(
            docs if os.path.isdir(docs) else home, "AppInfoScanner")
    updates = []
    for name, info in TOOL_MANIFEST.items():
        ws_path = os.path.join(workspace_dir, "tools", name)
        if not os.path.exists(ws_path):
            updates.append((name, "missing in workspace", info["version"]))
            continue
        actual = _jar_version(ws_path)
        if actual:
            if actual != info["version"]:
                updates.append((name, actual, info["version"]))
            continue
        # 自带 apktool/baksmali 的 MANIFEST 只有 Manifest-Version/Main-Class,
        # 无版本键可读——以仓库副本 md5 对账, 偏离即提示重新部署
        repo_path = os.path.join(script_dir, "tools", name)
        if not os.path.exists(repo_path):
            continue
        ws_md5 = _file_md5(ws_path)
        repo_md5 = _file_md5(repo_path)
        if ws_md5 and repo_md5 and ws_md5 != repo_md5:
            updates.append((name, "differs from bundled", info["version"]))
    if updates:
        cores.logp(cores.i18n.t("[*] Tool updates available: {}", len(updates)))
        for name, current, expected in updates:
            cores.logp(cores.i18n.t("  {} : {} -> {}", name, current, expected))
    return updates


def _file_md5(path):
    # 本地两副本一致性对账用(非完整性安全边界); 读失败返回 None 由调用方跳过比较
    digest = None
    try:
        import pathlib
        hashlib_md5 = hashlib.md5(pathlib.Path(path).read_bytes())
        digest = hashlib_md5.hexdigest()
    except OSError:
        digest = None
    return digest


# 从 jar 文件的 META-INF/MANIFEST.MF 读版本
def _jar_version(jar_path):
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            manifest = zf.read("META-INF/MANIFEST.MF").decode("utf-8", "ignore")
            import re
            m = re.search(r'Implementation-Version:\s*(.+)', manifest)
            if m:
                return m.group(1).strip()
            m = re.search(r'Bundle-Version:\s*(.+)', manifest)
            if m:
                return m.group(1).strip()
    except (zipfile.BadZipFile, KeyError, OSError):
        pass
    return None
