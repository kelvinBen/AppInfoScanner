#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
import os
import tempfile
import threading
import requests
import libs.core as cores
from requests.packages import urllib3
from requests.adapters import HTTPAdapter


class DownloadThreads(threading.Thread):

    def __init__(self, input_path, file_name, cache_path, types):
        threading.Thread.__init__(self)
        self.url = input_path
        self.types = types
        # 防御路径穿越：文件名只保留路径末段并过滤 ..，固定写入下载目录
        safe_name = os.path.basename(str(cache_path or file_name))
        safe_name = safe_name.replace("..", "_")
        download_dir = str(cores.download_path)
        self.cache_path = os.path.join(download_dir, safe_name)
        self.file_name = file_name

    def __requset__(self):
        staged = None  # 暂存文件: 中途异常要清掉, 否则残料永久堆在 download/
        try:
            session = requests.Session()
            session.mount('http://', HTTPAdapter(max_retries=3))
            session.mount('https://', HTTPAdapter(max_retries=3))
            session.keep_alive = False
            urllib3.disable_warnings()

            if cores.config.method.upper() == "POST":
                # POST 走请求体(data=)、GET 走查询串(params=), 语义不能颠倒
                resp = session.post(
                    url=self.url, data=cores.config.data, headers=cores.config.headers, timeout=30)
            else:
                resp = session.get(url=self.url, params=cores.config.data,
                                   headers=cores.config.headers, timeout=30)

            if resp.status_code == requests.codes.ok:
                if self.types == "Android" or self.types == "iOS":
                    count = 0
                    progress_tmp = -1
                    # chunked 响应无 content-length, 取 0 走不定长进度, 不能放弃下载
                    length = float(resp.headers.get('content-length') or 0)
                    # mkstemp 暂存写完归位: 半途中断不留残文件
                    fd, staged = tempfile.mkstemp(dir=str(cores.download_path))
                    with os.fdopen(fd, "wb") as f:
                        for chunk in resp.iter_content(chunk_size=512):
                            if chunk:
                                f.write(chunk)
                                count += len(chunk)
                                if length > 0:
                                    progress = int(count / length * 100)
                                    tip = "{}% {}".format(progress, "▋" * (progress // 2))
                                else:
                                    progress = int(count / 1024)
                                    tip = "{}KB".format(progress)
                                if progress != progress_tmp:
                                    progress_tmp = progress
                                    cores.progress(cores.i18n.t(
                                        "[*] Download progress: {}", tip))
                        f.close()
                    os.replace(staged, self.cache_path)
                    staged = None
                else:
                    html = resp.text
                    fd, staged = tempfile.mkstemp(dir=str(cores.download_path))
                    with os.fdopen(fd, "w", encoding='utf-8') as f:
                        f.write(html)
                        f.close()
                    os.replace(staged, self.cache_path)
                    staged = None
                cores.download_flag = True
        except Exception as e:
            if staged and os.path.exists(staged):
                try:
                    os.unlink(staged)
                except OSError:
                    pass
            cores.logp(cores.i18n.t("[-] Download failed ({}): {}", self.url, e))
            raise

    def run(self):
        try:
            self.__requset__()
        except Exception:
            cores.thread_failed = True
            cores.logexc("[!] DownloadThread aborted: {}".format(self.url))
