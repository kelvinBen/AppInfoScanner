#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
import re
import socket
import time
import threading
from queue import Empty
from urllib.parse import urljoin

import requests
import libs.core as cores
from libs.core.report import sniff_allowed, extract_host, scope_match


class NetThreads(threading.Thread):
    # 跨线程共享的行锁: rows 由所有嗅探线程 append(每线程各一把锁不构成互斥)
    _rows_lock = threading.Lock()

    def __init__(self, threadID, name, domain_queue, rows, scope_domains=None):
        threading.Thread.__init__(self)
        self.name = name
        self.threadID = threadID
        self.domain_queue = domain_queue
        # 授权清单: 逐跳都要复校, 只在入队时判会让 302 跳出清单
        self.scope_domains = scope_domains
        # xlsx 的生成收敛到 report 模块，这里只收集行数据
        self.rows = rows

    def __get_Http_info__(self):
        # 直接依赖 get 超时退出：empty()+get 的组合在多线程抢最后一件时会抛
        # Empty 打死线程(parses.py 已同口径修复)
        while True:
            try:
                domains = self.domain_queue.get(timeout=5)
            except Empty:
                break
            domain = domains["domain"]
            url_ip = domains["url_ip"]
            time.sleep(2)
            result = self.__get_request_result__(url_ip)
            with cores._progress_lock:
                cores.sniff_done += 1
                # 序号必须在锁内取: 锁外读会让两个线程拿到同一个 Number
                seq = cores.sniff_done
            cores.progress(cores.i18n.t(
                "[*] Sniffing: {} done, current {}", seq, url_ip))
            if result != "error":
                # 10 列: 第九列 Finger 是上游遗留占位, 新增第十列本地源地址
                row = [seq, url_ip, domain, "", "", "", "", "", "", ""]
                if result != "timeout":
                    row[3] = result["status"]
                    row[4] = result["des_ip"]
                    row[5] = result["server"]
                    row[6] = result["title"]
                    row[7] = result["cdn"]
                    row[9] = result["sou_ip"]
                # rows 由所有嗅探线程共用, 每线程各一把锁互不到; append 单独是原子的,
                # 用类级锁是为了和"编号+落行"这一对操作保持同序
                with NetThreads._rows_lock:
                    self.rows.append(row)

    # 出口边界(每一跳都过): 仅 http/https、host 过内网字面量护栏、在授权清单内,
    # 且解析后的真实 IP 不落私网/环回/链路本地/保留段——字面量护栏只认四段点分,
    # 十进制/十六进制编码与公网域名 302 到内网都靠这一层兜住
    def __guard_target__(self, url):
        import ipaddress
        from urllib.parse import urlparse
        parsed = urlparse(str(url))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise OSError("blocked non-http(s) sniff target: {}".format(url))
        host = extract_host(url)
        if not sniff_allowed(host):
            raise OSError("blocked non-sniffable target: {}".format(url))
        if not scope_match(host, self.scope_domains):
            raise OSError("blocked out-of-scope target: {}".format(url))
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host):
            try:
                ips = [ipaddress.ip_address(host)]
            except ValueError:
                raise OSError("blocked malformed ip literal: {}".format(host))
        else:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            ips = [ipaddress.ip_address(info[4][0]) for info in infos]
        for ip in ips:
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise OSError("target resolves to non-public ip: {} -> {}".format(host, ip))

    # 重定向逐跳跟随且逐跳过出口护栏: 只看原始 URL 会被公网域名 302 到
    # 内网/169.254 元数据端点或清单外域名绕过授权边界
    def __follow_guarded__(self, url, timeout=5, max_hops=5):
        current = url
        for hop in range(max_hops):
            self.__guard_target__(current)
            rsp = requests.get(current, timeout=timeout, stream=True,
                               allow_redirects=False)
            if not (rsp.is_redirect or rsp.is_permanent_redirect):
                return rsp
            location = rsp.headers.get("Location", "")
            rsp.close()
            if not location:
                return None
            current = urljoin(current, location)
        cores.logf("[SNIFF-BLOCK] too many redirects: " + url)
        return None

    # 对端/本地地址实测优先, DNS 解析兜底且必须标注来源: urllib3 读完 body 就把连接
    # 归还池子, 退回解析值时双栈/CDN 轮转下往往不是本次连上的 IP。解析只查地址不建连。
    @staticmethod
    def __link_addresses__(sock, host):
        des_ip = sou_ip = ""
        measured = False
        if sock is not None:
            try:
                des_ip = sock.getpeername()[0]
                measured = bool(des_ip)
            except OSError:
                des_ip = ""
            try:
                sou_ip = sock.getsockname()[0]
            except OSError:
                sou_ip = ""
        resolved = ""
        if not des_ip or not sou_ip:
            try:
                infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
                resolved = infos[0][4][0] if infos else ""
            except OSError:
                cores.logf("[SNIFF] dns failed: " + str(host))
                resolved = ""
            if resolved:
                des_ip = des_ip or resolved
                if not sou_ip:
                    # 本地出口地址: 未连接的 UDP socket 只查路由表, 不发一个包
                    try:
                        probe = socket.socket(
                            socket.AF_INET6 if ":" in resolved else socket.AF_INET,
                            socket.SOCK_DGRAM)
                        try:
                            probe.connect((resolved, 443))
                            sou_ip = probe.getsockname()[0]
                        finally:
                            probe.close()
                    except OSError:
                        sou_ip = ""
        if des_ip and not measured:
            des_ip = des_ip + " " + cores.i18n.t("(DNS resolved, not measured)")
        return des_ip, sou_ip

    def __get_request_result__(self, url):
        # 无 cookie 键: 旧代码读响应头 Cookie(服务器只发 Set-Cookie, 恒不命中)且值从未进
        # 任何出口。要真采集得改 Set-Cookie、加第 11 列并重估脱敏口径, 不是顺手改。
        result = {"status": "", "server": "",
                  "cdn": "", "des_ip": "", "sou_ip": "", "title": ""}
        cdn = ""
        rsp = None
        try:
            rsp = self.__follow_guarded__(url)
            if rsp is None:
                return "error"
            with rsp:
                status_code = rsp.status_code
                result["status"] = status_code
                headers = rsp.headers
                if "Server" in headers:
                    result["server"] = headers['Server']
                if "X-Via" in headers:
                    cdn = cdn + headers['X-Via']
                if "Via" in headers:
                    cdn = cdn + headers['Via']
                result["cdn"] = cdn
                # 必须先摘 sock 引用再读 body(读完 urllib3 就把连接归还池子,
                # _connection 变 None), 且关 sock 要放在取完地址之后
                sock = getattr(getattr(rsp.raw, "_connection", None), "sock", None)
                html = rsp.text
                result["des_ip"], result["sou_ip"] = self.__link_addresses__(
                    sock, extract_host(getattr(rsp, "url", "") or url))
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass
                # 非贪婪取第一个 title(贪婪 (.+) 在单行页面会跨到最后一个 </title>,
                # 实测 5KB 页面整段 5031 字符入表), 再按候选口径截断
                title = re.findall('<title[^>]*>(.*?)</title>', html, re.S)
                if title:
                    result["title"] = title[0].strip()[:512]
                return result
        except requests.exceptions.InvalidURL:
            return "error"
        except requests.exceptions.RequestException:
            # ConnectionError/ReadTimeout/ChunkedEncodingError 等统一按超时
            # 处理, 单条坏目标不打死线程(SSLError 是 ConnectionError 子类)
            return "timeout"
        except socket.gaierror:
            # 解析失败不是越权拒绝: 保留一行超时记录, 与此前 requests 层口径一致
            return "timeout"
        except OSError:
            # __guard_target__ 拦下的目标(内网跳转/畸形协议)按 error 处理
            return "error"

    def run(self):
        try:
            self.__get_Http_info__()
        except Exception:
            cores.thread_failed = True
            cores.logexc("[!] NetThread %s aborted" % self.name)
