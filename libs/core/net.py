#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
import re
import time
import threading
from queue import Empty
from urllib.parse import urljoin

import requests
import libs.core as cores
from libs.core.report import sniff_allowed, extract_host


class NetThreads(threading.Thread):

    def __init__(self, threadID, name, domain_queue, rows):
        threading.Thread.__init__(self)
        self.name = name
        self.threadID = threadID
        self.lock = threading.Lock()
        self.domain_queue = domain_queue
        # xlsx 的生成收敛到 report 模块，这里只收集行数据
        self.rows = rows

    def __get_Http_info__(self, threadLock):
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
            cores.progress(cores.i18n.t(
                "[*] Sniffing: {} done, current {}", cores.sniff_done, url_ip))
            if result != "error":
                # 10 列: 第九列 Finger 是上游遗留占位, 新增第十列本地源地址
                row = [cores.sniff_done, url_ip, domain, "", "", "", "", "", "", ""]
                if result != "timeout":
                    row[3] = result["status"]
                    row[4] = result["des_ip"]
                    row[5] = result["server"]
                    row[6] = result["title"]
                    row[7] = result["cdn"]
                    row[9] = result["sou_ip"]
                if self.lock.acquire(True):
                    self.rows.append(row)
                    self.lock.release()

    # 出口边界: 仅 http/https 且目标 host 过嗅探护栏; 重定向目标额外查解析后 IP
    # (私网/环回/链路本地/保留段一律拒绝), 防 302 借内网域名绕过字面量护栏。
    @staticmethod
    def __guard_target__(url, resolve=False):
        import ipaddress
        import socket
        from urllib.parse import urlparse
        parsed = urlparse(str(url))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise OSError("blocked non-http(s) sniff target: {}".format(url))
        host = extract_host(url)
        if not sniff_allowed(host):
            raise OSError("blocked non-sniffable target: {}".format(url))
        if resolve and not re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host):
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    raise OSError("redirect target resolves to non-public ip: {} -> {}".format(
                        host, ip))

    # 重定向逐跳跟随且逐跳过出口护栏: 只看原始 URL 会被公网域名 302 到
    # 内网/169.254 元数据端点的手法绕过自家边界
    def __follow_guarded__(self, url, timeout=5, max_hops=5):
        current = url
        for hop in range(max_hops):
            self.__guard_target__(current, resolve=(hop > 0))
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
        import socket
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
                title = re.findall('<title>(.+)</title>', html)
                if title:
                    result["title"] = title[0]
                return result
        except requests.exceptions.InvalidURL:
            return "error"
        except requests.exceptions.RequestException:
            # ConnectionError/ReadTimeout/ChunkedEncodingError 等统一按超时
            # 处理, 单条坏目标不打死线程(SSLError 是 ConnectionError 子类)
            return "timeout"
        except OSError:
            # __guard_target__ 拦下的目标(内网跳转/畸形协议)按 error 处理
            return "error"

    def run(self):
        threadLock = threading.Lock()
        try:
            self.__get_Http_info__(threadLock)
        except Exception:
            cores.thread_failed = True
            cores.logexc("[!] NetThread %s aborted" % self.name)
