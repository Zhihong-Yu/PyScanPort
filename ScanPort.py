#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
端口扫描工具 - 高性能网络扫描器

核心功能：
  - 多目标支持：单IP、多IP、IP段(CIDR)、IP范围、域名
  - 智能主机检测：ICMP+ARP(局域网黄金标准)、TCP端口探测
  - 多线程扫描：默认50线程，支持主机级和端口级并发
  - 端口扫描：单端口、多端口、端口范围、常用端口预设
  - 服务识别：Banner抓取和服务版本检测
  - 输出格式：text、json、csv、xml

特色功能：
  ✓ 局域网自动ARP表查询（绕过防火墙，100%准确）
  ✓ ICMP检测失败自动TCP端口fallback
  ✓ 混合网段智能识别（局域网+公网）
  ✓ 多线程并发：主机并发 + 端口并发
  ✓ 检测前配置预览和用户确认

作者: Zhihong
版本: 3.0
"""

import socket
import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Set, Tuple, Dict
import argparse
import sys
import time
import json
import csv
import random
from datetime import datetime
import subprocess
import re
import platform

# ============================================================
# 配置常量区域 - 所有默认值统一放在这里，方便修改
# ============================================================

class Config:
    """
    配置类 - 集中管理所有默认参数
    
    修改这里的值可以全局调整工具行为，无需修改多处代码。
    所有参数都有合理的默认值，可直接使用。
    """
    
    # 基础扫描参数
    DEFAULT_PORT = '80'
    DEFAULT_THREADS = 50  # 默认线程数（同时用于端口扫描和主机检测）
    DEFAULT_TIMEOUT = 1
    DEFAULT_RETRY = 1
    
    # 性能参数
    DEFAULT_DELAY = 0  # 请求间延迟（毫秒）
    DEFAULT_RATE_LIMIT = 0  # 每秒最大请求数（0表示不限制）
    
    # 输出格式
    DEFAULT_FORMAT = 'text'  # text, json, csv, xml
    DEFAULT_COLOR_OUTPUT = True
    DEFAULT_QUIET_MODE = False
    
    # 服务识别
    DEFAULT_SERVICE_DETECTION = False
    SERVICE_DETECTION_TIMEOUT = 3  # 服务识别超时时间
    
    # 扫描模式
    DEFAULT_SCAN_TYPE = 'tcp'  # tcp, udp, both
    DEFAULT_UDP_TIMEOUT = 2  # UDP扫描超时时间（秒）
    
    # 主机检测
    DEFAULT_SKIP_PING = False
    PING_TIMEOUT = 1  # ping超时时间
    DEFAULT_PING_METHOD = 'auto'  # auto, icmp, tcp, both
    
    # ICMP检测配置（包含ARP表查询）
    ICMP_USE_ARP = True  # ICMP模式下自动启用ARP表查询（局域网黄金标准，100%准确）
    ARP_SWEEP_TIMEOUT = 1  # ARP激活时的ping超时（秒，用于批量ping激活ARP表）
    
    # 主机存活检测端口列表（按常见程度排序）
    ALIVE_CHECK_PORTS = [
        80, 443,      # Web服务
        22, 23,       # SSH, Telnet
        21, 20,       # FTP
        25, 587,      # SMTP
        445, 139,     # SMB
        3389,         # RDP
        3306, 5432,   # MySQL, PostgreSQL
        1433,         # MSSQL
        8080, 8000, 8443,  # 备用Web端口
    ]
    
    # 高级选项
    DEFAULT_RANDOMIZE = False  # 随机化扫描顺序
    DEFAULT_ALL_PORTS = False  # 扫描所有65535个端口
    
    # 常用端口定义
    TOP_10_PORTS = [80, 443, 22, 21, 25, 3389, 110, 445, 139, 143]
    TOP_20_PORTS = [80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900, 1025]
    TOP_50_PORTS = [80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900, 1025,
                     587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768,
                     554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000]
    TOP_100_PORTS = TOP_50_PORTS + [5001, 9100, 3128, 1028, 9999, 32769, 5901, 49153, 1029, 6000,
                                     1110, 49155, 8009, 3000, 5903, 2103, 8010, 8181, 2105, 3001,
                                     49156, 1030, 5000, 2107, 9102, 8200, 8100, 3128, 9080, 8180,
                                     8088, 49157, 3333, 5432, 1521, 2049, 1023, 1755, 2121, 1581,
                                     1719, 49158, 2380, 6002, 1024, 7000, 1022, 9001, 4662, 8290]
    
    COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
    
    # 颜色代码
    COLOR_RESET = '\033[0m'
    COLOR_RED = '\033[91m'
    COLOR_GREEN = '\033[92m'
    COLOR_YELLOW = '\033[93m'
    COLOR_BLUE = '\033[94m'
    COLOR_CYAN = '\033[96m'
    COLOR_WHITE = '\033[97m'

# ============================================================


class PortScanner:
    """端口扫描器类"""
    
    def __init__(self, max_threads: int = 10, timeout: int = 1, log_file: str = None, verbose: bool = False, 
                 retry: int = 1, delay: float = 0, output_format: str = 'text', no_color: bool = False,
                 quiet: bool = False, service_detection: bool = False, exclude_ports: Set[int] = None,
                 scan_type: str = 'tcp', skip_ping: bool = False, randomize: bool = False, 
                 ping_method: str = 'auto'):
        """
        初始化扫描器
        
        Args:
            max_threads: 最大线程数（同时控制主机检测和端口扫描），默认50
            timeout: 连接超时时间（秒），默认1秒
            log_file: 日志文件路径（可选）
            verbose: 显示详细输出（可选）
            retry: 每个端口重试次数，默认1次
            delay: 请求间延迟（毫秒），默认0
            output_format: 输出格式（text/json/csv/xml），默认text
            no_color: 禁用彩色输出，默认False
            quiet: 静默模式，默认False
            service_detection: 服务识别，默认False
            exclude_ports: 排除的端口集合
            scan_type: 扫描类型（tcp/udp/both），默认tcp
            skip_ping: 跳过主机存活检测，默认False
            randomize: 随机化扫描顺序，默认False
            ping_method: 主机检测方式（auto/icmp/tcp/both），默认auto
        """
        self.max_threads = max_threads
        self.timeout = timeout
        self.log_file = log_file
        self.verbose = verbose
        self.retry = retry
        self.delay = delay / 1000.0  # 转换为秒
        self.output_format = output_format.lower()
        self.no_color = no_color
        self.quiet = quiet
        self.service_detection = service_detection
        self.exclude_ports = exclude_ports if exclude_ports else set()
        self.scan_type = scan_type.lower()
        self.skip_ping = skip_ping
        self.randomize = randomize
        self.ping_method = ping_method.lower()
        self.lock = threading.Lock()
        self.open_ports = []  # 存储开放的端口信息 [(target, port, service_info, protocol)]
        self.scan_results = []  # 存储所有扫描结果，用于导出
        
        # 如果指定了日志文件，清空或创建文件
        if self.log_file:
            with open(self.log_file, 'w', encoding='utf-8') as f:
                f.write('')
    
    def colorize(self, text: str, color: str) -> str:
        """添加颜色代码"""
        if self.no_color:
            return text
        return f"{color}{text}{Config.COLOR_RESET}"
    
    def print_log(self, message, end='\n', force: bool = False):
        """
        打印到控制台和日志文件
        :param message: 要输出的消息
        :param end: 行尾字符
        :param force: 强制输出（即使在quiet模式下）
        """
        # 在quiet模式下，只输出强制消息
        if not self.quiet or force:
            # 打印到控制台（移除颜色代码如果输出到文件）
            print(message, end=end)
        
        # 如果指定了日志文件，写入文件（移除颜色代码）
        if self.log_file:
            # 移除ANSI颜色代码
            import re
            clean_message = re.sub(r'\033\[[0-9;]+m', '', message)
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(clean_message + end)
        
    def parse_ports(self, port_str: str) -> Set[int]:
        """
        解析端口字符串，支持单个、多个、范围
        
        Args:
            port_str: 端口字符串，例如 "80" 或 "80,443,8080" 或 "1-1000" 或 "80,443,8000-9000"
            
        Returns:
            端口集合（已排除exclude_ports中的端口）
        """
        ports = set()
        
        for part in port_str.split(','):
            part = part.strip()
            
            if '-' in part:
                # 端口范围
                try:
                    start, end = map(int, part.split('-'))
                    if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                        ports.update(range(start, end + 1))
                    else:
                        print(f"[警告] 无效的端口范围: {part}")
                except ValueError:
                    print(f"[警告] 无效的端口范围格式: {part}")
            else:
                # 单个端口
                try:
                    port = int(part)
                    if 1 <= port <= 65535:
                        ports.add(port)
                    else:
                        print(f"[警告] 端口号超出范围 (1-65535): {port}")
                except ValueError:
                    print(f"[警告] 无效的端口号: {part}")
        
        # 排除指定端口
        if self.exclude_ports:
            excluded = ports & self.exclude_ports
            if excluded:
                self.print_log(f"[*] 排除端口: {', '.join(map(str, sorted(excluded)))}")
            ports -= self.exclude_ports
        
        return ports
    
    def parse_targets(self, target_str: str) -> List[str]:
        """
        解析目标字符串，支持单个/多个IP、IP段、IP范围、域名
        
        Args:
            target_str: 目标字符串，例如:
                       - "192.168.1.1" (单个IP)
                       - "example.com" (域名)
                       - "192.168.1.1,192.168.1.2" (多个IP)
                       - "192.168.1.0/24" (IP段CIDR)
                       - "192.168.1.1-100" (IP范围，简写)
                       - "192.168.1.1-192.168.1.100" (IP范围，完整)
                       - "example.com,test.com" (多个域名)
                       
        Returns:
            目标IP/域名列表
        """
        targets = []
        
        for part in target_str.split(','):
            part = part.strip()
            
            # 检查是否是IP段（CIDR格式）
            if '/' in part:
                try:
                    network = ipaddress.ip_network(part, strict=False)
                    targets.extend([str(ip) for ip in network.hosts()])
                except ValueError:
                    self.print_log(f"[警告] 无效的IP段格式: {part}")
            # 检查是否是IP范围（如 192.168.1.1-100 或 192.168.1.1-192.168.1.100）
            elif '-' in part and not part.startswith('-'):
                try:
                    parts = part.split('-')
                    start_ip = parts[0].strip()
                    end_part = parts[1].strip()
                    
                    # 提取起始IP的网络前缀
                    start_octets = start_ip.split('.')
                    if len(start_octets) != 4:
                        raise ValueError("起始IP格式错误")
                    
                    # 如果结束部分是完整IP
                    if '.' in end_part:
                        end_ip = end_part
                        end_octets = end_ip.split('.')
                        if len(end_octets) != 4:
                            raise ValueError("结束IP格式错误")
                        
                        # 确保前三段相同
                        if start_octets[:3] != end_octets[:3]:
                            self.print_log(f"[警告] 范围跨越不同网段，仅支持最后一段的范围: {part}")
                            continue
                        
                        start_last = int(start_octets[3])
                        end_last = int(end_octets[3])
                    else:
                        # 如果只是最后一段数字
                        start_last = int(start_octets[3])
                        end_last = int(end_part)
                    
                    # 生成IP列表
                    prefix = '.'.join(start_octets[:3])
                    for i in range(start_last, end_last + 1):
                        if 0 <= i <= 255:
                            targets.append(f"{prefix}.{i}")
                    
                except (ValueError, IndexError) as e:
                    self.print_log(f"[警告] 无效的IP范围格式: {part} - {e}")
            else:
                # 单个IP或域名
                targets.append(part)
        
        return targets
    
    def ping_icmp(self, target: str) -> bool:
        """
        使用ICMP协议ping主机（跨平台支持）
        
        Args:
            target: 目标IP或域名
            
        Returns:
            主机是否响应ICMP
        """
        import platform
        import subprocess
        
        try:
            # 根据操作系统选择ping命令
            system = platform.system().lower()
            if system == 'windows':
                # Windows: -n 包数, -l 数据大小(字节), -w 超时(毫秒)
                command = ['ping', '-n', '2', '-l', '8', '-w', str(Config.PING_TIMEOUT * 1000), target]
            else:
                # Linux/Mac: -c 包数, -s 数据大小(字节), -W 超时(秒)
                command = ['ping', '-c', '2', '-s', '8', '-W', str(Config.PING_TIMEOUT), target]
            
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=Config.PING_TIMEOUT + 2)
            
            return result.returncode == 0
        except Exception as e:
            if self.verbose:
                self.print_log(f"[DEBUG] ICMP ping失败: {e}")
            return False
    
    def get_arp_table(self) -> Dict[str, str]:
        """
        获取系统ARP表
        
        Returns:
            字典 {ip: mac_address}
        """
        arp_table = {}
        system = platform.system()
        
        try:
            if system == "Windows":
                result = subprocess.run(['arp', '-a'], 
                                      capture_output=True, 
                                      text=True, 
                                      encoding='gbk',
                                      timeout=5)
                # Windows格式: 192.168.1.1    00-1a-2b-3c-4d-5e    动态
                pattern = r'(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2})'
            else:  # Linux/Mac
                # 先尝试 ip neighbor
                try:
                    result = subprocess.run(['ip', 'neighbor', 'show'], 
                                          capture_output=True, 
                                          text=True, 
                                          timeout=5)
                    if result.returncode == 0:
                        # 格式: 192.168.1.1 dev eth0 lladdr 00:1a:2b:3c:4d:5e REACHABLE
                        pattern = r'(\d+\.\d+\.\d+\.\d+)\s+.*lladdr\s+([\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2})'
                    else:
                        raise FileNotFoundError
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    # 回退到 arp -n
                    result = subprocess.run(['arp', '-n'], 
                                          capture_output=True, 
                                          text=True, 
                                          timeout=5)
                    # Linux格式: 192.168.1.1  ether  00:1a:2b:3c:4d:5e  C  eth0
                    pattern = r'(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2}:[\da-fA-F]{2})'
            
            for line in result.stdout.split('\n'):
                match = re.search(pattern, line)
                if match:
                    ip, mac = match.groups()
                    arp_table[ip] = mac
        except Exception as e:
            if self.verbose:
                self.print_log(f"[DEBUG] 读取ARP表失败: {e}")
        
        return arp_table
    
    def ping_sweep_for_arp(self, targets: List[str]) -> None:
        """
        批量ping目标列表以激活ARP表
        
        工作原理：
          - 并发启动多个ping进程（非阻塞）
          - 发送2个ICMP包，每包8字节数据
          - 即使ping失败，ARP缓存也会更新（二层通信）
          - 跨平台兼容（Windows/Linux/Mac）
        
        Args:
            targets: 目标IP列表（通常为局域网IP）
        
        注意：
          - 此函数仅激活ARP表，不关心ping结果
          - 实际存活检测通过查询ARP表完成
        """
        system = platform.system()
        if system == "Windows":
            # Windows: -n 包数, -l 数据大小(字节), -w 超时(毫秒)
            ping_cmd = ['ping', '-n', '2', '-l', '8', '-w', str(Config.ARP_SWEEP_TIMEOUT * 1000)]
        else:
            # Linux/Mac: -c 包数, -s 数据大小(字节), -W 超时(秒)
            ping_cmd = ['ping', '-c', '2', '-s', '8', '-W', str(Config.ARP_SWEEP_TIMEOUT)]
        
        # 并发ping
        processes = []
        for target in targets:
            try:
                p = subprocess.Popen(
                    ping_cmd + [target],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                processes.append(p)
            except:
                pass
        
        # 等待所有ping完成
        for p in processes:
            try:
                p.wait(timeout=Config.ARP_SWEEP_TIMEOUT + 1)
            except subprocess.TimeoutExpired:
                p.kill()
    
    def check_arp(self, targets: List[str]) -> List[str]:
        """
        使用ARP表检测存活主机（仅限局域网，黄金标准）
        
        检测流程：
          1. 批量并发ping所有目标（激活ARP表）
          2. 读取系统ARP表（Windows: arp -a / Linux: arp -n）
          3. 匹配目标IP与ARP表中的条目
        
        优势：
          ✓ 绕过Windows防火墙（即使ICMP被拦截）
          ✓ 准确率100%（二层协议，无法屏蔽）
          ✓ 批量检测速度快
          ✓ 同时获取MAC地址信息
        
        Args:
            targets: 目标IP列表（仅局域网IP有效）
            
        Returns:
            存活主机列表（在ARP表中的IP）
        """
        # 先ping激活ARP表
        if self.verbose:
            self.print_log(f"[DEBUG] 激活ARP表中... (ping {len(targets)} 个目标)")
        self.ping_sweep_for_arp(targets)
        
        # 读取ARP表
        arp_table = self.get_arp_table()
        
        if not arp_table and self.verbose:
            self.print_log(f"[DEBUG] ARP表为空或读取失败")
        
        # 匹配存活主机
        alive_hosts = []
        for target in targets:
            if target in arp_table:
                alive_hosts.append(target)
                if self.verbose:
                    self.print_log(f"[DEBUG] {target} 在ARP表中 (MAC: {arp_table[target]})")
        
        return alive_hosts
    
    def check_tcp_ports(self, target: str, max_ports: int = 5) -> bool:
        """
        通过并发尝试连接常用TCP端口来检测主机存活
        
        并发策略：
          - 多线程同时测试多个端口（max_ports个线程）
          - 任意端口开放即判定主机存活
          - 发现开放端口后立即取消其他任务（早停机制）
        
        Args:
            target: 目标IP或域名
            max_ports: 最多测试多少个端口（默认5个，auto模式；both模式10个；tcp模式17个）
            
        Returns:
            主机是否存活（True: 至少有一个端口开放）
        """
        # 使用配置的端口列表
        test_ports = Config.ALIVE_CHECK_PORTS[:max_ports]
        
        def test_single_port(port):
            """测试单个端口"""
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(Config.PING_TIMEOUT)
                result = sock.connect_ex((target, port))
                sock.close()
                if result == 0:
                    if self.verbose:
                        self.print_log(f"[DEBUG] {target} 端口 {port} 响应")
                    return port  # 返回端口号表示成功
                return None
            except:
                return None
        
        # 并发测试所有端口，任意一个成功即返回True
        with ThreadPoolExecutor(max_workers=max_ports) as executor:
            futures = {executor.submit(test_single_port, port): port for port in test_ports}
            for future in as_completed(futures):
                result = future.result()
                if result is not None:  # 有端口开放
                    # 取消其他未完成的任务
                    for f in futures:
                        f.cancel()
                    return True
        
        return False
    
    def is_local_network_ip(self, target: str) -> bool:
        """
        判断目标是否是局域网IP
        
        Args:
            target: 目标IP地址
            
        Returns:
            是否是局域网IP
        """
        local_networks = ['192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
                         '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                         '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.']
        return any(target.startswith(prefix) for prefix in local_networks)
    
    def ping_with_arp(self, target: str) -> bool:
        """
        使用ICMP ping（局域网IP自动使用ARP表）
        
        Args:
            target: 目标IP或域名
            
        Returns:
            主机是否存活
        """
        # 如果启用ARP且是局域网IP，使用ARP表检测
        if Config.ICMP_USE_ARP and self.is_local_network_ip(target):
            alive_hosts = self.check_arp([target])
            if alive_hosts:
                if self.verbose:
                    self.print_log(f"[DEBUG] {target} 在ARP表中 (存活)")
                return True
            if self.verbose:
                self.print_log(f"[DEBUG] {target} 不在ARP表中")
            return False
        else:
            # 非局域网IP，使用标准ICMP
            return self.ping_icmp(target)
    
    def check_host_alive(self, target: str) -> bool:
        """
        检查主机是否存活（支持多种检测方式）
        
        检测方式说明：
        - auto: 自动选择（优先ICMP+ARP，失败则TCP）
        - icmp: 仅使用ICMP ping（局域网自动使用ARP）
        - tcp: 仅使用TCP端口探测
        - both: ICMP+ARP和TCP都使用（任一成功即判定存活）
        
        Args:
            target: 目标IP或域名
            
        Returns:
            主机是否存活
        """
        method = self.ping_method
        
        # auto模式：优先ICMP+ARP，失败则TCP
        if method == 'auto':
            if self.verbose:
                self.print_log(f"[DEBUG] 检测 {target} (auto模式: ICMP+ARP优先)")
            if self.ping_with_arp(target):
                if self.verbose:
                    self.print_log(f"[DEBUG] {target} ICMP/ARP响应")
                return True
            # ICMP/ARP失败，尝试TCP
            if self.verbose:
                self.print_log(f"[DEBUG] {target} ICMP/ARP无响应，尝试TCP端口探测")
            return self.check_tcp_ports(target, max_ports=5)
        
        # icmp模式：仅ICMP+ARP
        elif method == 'icmp':
            if self.verbose:
                self.print_log(f"[DEBUG] 检测 {target} (ICMP+ARP模式)")
            return self.ping_with_arp(target)
        
        # tcp模式：仅TCP端口探测
        elif method == 'tcp':
            if self.verbose:
                self.print_log(f"[DEBUG] 检测 {target} (TCP模式)")
            return self.check_tcp_ports(target, max_ports=10)
        
        # both模式：ICMP+ARP或TCP任一成功
        elif method == 'both':
            if self.verbose:
                self.print_log(f"[DEBUG] 检测 {target} (both模式: ICMP+ARP + TCP)")
            icmp_result = self.ping_with_arp(target)
            tcp_result = self.check_tcp_ports(target, max_ports=10)
            
            if self.verbose:
                self.print_log(f"[DEBUG] {target} ICMP/ARP: {icmp_result}, TCP: {tcp_result}")
            
            return icmp_result or tcp_result
        
        # 默认使用TCP
        return self.check_tcp_ports(target, max_ports=5)
    
    def scan_udp_port(self, target: str, port: int) -> Tuple[str, int, bool, str]:
        """
        UDP端口扫描
        
        Args:
            target: 目标IP或域名
            port: 端口号
            
        Returns:
            (目标, 端口, 是否开放, 服务信息)
        """
        if self.delay > 0:
            time.sleep(self.delay)
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(Config.DEFAULT_UDP_TIMEOUT)
            
            # 发送空数据包
            sock.sendto(b'', (target, port))
            
            try:
                # 尝试接收响应
                data, addr = sock.recvfrom(1024)
                sock.close()
                
                # 收到响应，端口可能开放
                service_info = 'Unknown'
                if self.service_detection:
                    # UDP服务识别
                    udp_services = {
                        53: 'DNS', 67: 'DHCP', 68: 'DHCP', 69: 'TFTP',
                        123: 'NTP', 161: 'SNMP', 162: 'SNMP', 514: 'Syslog'
                    }
                    service_info = udp_services.get(port, 'Unknown')
                
                with self.lock:
                    self.open_ports.append((target, port, service_info, 'UDP'))
                    msg = f"[✓] {target}:{port}/UDP - {self.colorize('开放/过滤', Config.COLOR_YELLOW)}"
                    if service_info:
                        msg += f" [{service_info}]"
                    self.print_log(msg, force=True)
                return (target, port, True, service_info)
            
            except socket.timeout:
                # 超时，端口可能开放但没有响应（open|filtered）
                sock.close()
                if self.verbose:
                    self.print_log(f"[?] {target}:{port}/UDP - 开放/过滤")
                return (target, port, False, '')
            
        except Exception as e:
            if self.verbose:
                self.print_log(f"[×] {target}:{port}/UDP - 错误: {e}")
            return (target, port, False, '')
    
    def detect_service(self, target: str, port: int) -> str:
        """
        检测端口服务和banner信息
        
        Args:
            目标IP或域名
            port: 端口号
            
        Returns:
            服务信息字符串
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(Config.SERVICE_DETECTION_TIMEOUT)
            sock.connect((target, port))
            
            # 尝试接收banner
            try:
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                if banner:
                    # 截取前50个字符
                    banner = banner[:50].replace('\n', ' ').replace('\r', '')
                    sock.close()
                    return banner
            except:
                pass
            
            # 如果没有自动发送banner，尝试发送HTTP请求
            if port in [80, 8080, 8000, 8888, 8008]:
                try:
                    sock.send(b'GET / HTTP/1.0\r\n\r\n')
                    response = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if response:
                        # 提取Server头
                        lines = response.split('\n')
                        for line in lines:
                            if 'server:' in line.lower():
                                server = line.split(':', 1)[1].strip()[:50]
                                sock.close()
                                return f"HTTP - {server}"
                except:
                    pass
            
            sock.close()
            
            # 根据端口号推测服务
            common_services = {
                21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
                80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
                3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
                6379: 'Redis', 8080: 'HTTP-Proxy', 27017: 'MongoDB'
            }
            return common_services.get(port, 'Unknown')
            
        except Exception as e:
            return 'Unknown'
    
    def scan_port(self, target: str, port: int) -> Tuple[str, int, bool, str]:
        """
        扫描单个端口
        
        Args:
            target: 目标IP或域名
            port: 端口号
            
        Returns:
            (目标, 端口, 是否开放, 服务信息)
        """
        # 添加延迟
        if self.delay > 0:
            time.sleep(self.delay)
        
        # 重试逻辑：尝试指定次数
        for attempt in range(self.retry):
            try:
                if self.verbose:
                    retry_info = f" (尝试 {attempt + 1}/{self.retry})" if self.retry > 1 else ""
                    self.print_log(f"[DEBUG] 正在扫描 {target}:{port}{retry_info}")
                
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((target, port))
                sock.close()
                
                is_open = (result == 0)
                
                # 如果端口开放，立即返回成功
                if is_open:
                    # 服务识别
                    service_info = ''
                    if self.service_detection:
                        service_info = self.detect_service(target, port)
                    
                    with self.lock:
                        self.open_ports.append((target, port, service_info, 'TCP'))
                        retry_info = f" (第{attempt + 1}次成功)" if self.retry > 1 and attempt > 0 else ""
                        service_text = f" [{service_info}]" if service_info else ""
                        msg = f"[✓] {target}:{port} - {self.colorize('开放', Config.COLOR_GREEN)}{retry_info}{service_text}"
                        self.print_log(msg, force=True)  # 在quiet模式下也显示开放端口
                    return (target, port, True, service_info)
                
                # 如果端口关闭且还有重试次数，继续尝试
                if attempt < self.retry - 1:
                    if self.verbose:
                        self.print_log(f"[×] {target}:{port} - {self.colorize('关闭', Config.COLOR_RED)} (将重试)")
                    continue
                
                # 最后一次尝试仍然失败
                if self.verbose:
                    self.print_log(f"[×] {target}:{port} - {self.colorize('关闭', Config.COLOR_RED)}")
                return (target, port, False, '')
                
            except socket.gaierror:
                self.print_log(f"{self.colorize('[错误]', Config.COLOR_RED)} 无法解析主机: {target}")
                return (target, port, False, '')
            except socket.error as e:
                # 连接错误，如果还有重试次数则继续
                if attempt < self.retry - 1:
                    if self.verbose:
                        self.print_log(f"[×] {target}:{port} - 连接错误 (将重试)")
                    continue
                # 最后一次尝试仍然失败
                if self.verbose:
                    self.print_log(f"[×] {target}:{port} - 连接错误")
                return (target, port, False, '')
            except Exception as e:
                self.print_log(f"{self.colorize('[错误]', Config.COLOR_RED)} 扫描 {target}:{port} 时发生异常: {e}")
                return (target, port, False, '')
        
        return (target, port, False, '')
    
    def scan(self, targets: List[str], ports: Set[int]) -> List[Tuple[str, int, bool]]:
        """
        多线程扫描多个目标（一个端口一个线程）
        
        Args:
            targets: 目标列表
            ports: 端口集合
            
        Returns:
            所有扫描结果
        """
        all_results = []
        
        # 主机存活检测
        if not self.skip_ping and len(targets) > 1:
            self.print_log(f"\n{self.colorize('[*] 主机存活检测配置', Config.COLOR_CYAN)}")
            
            # 显示检测配置信息
            self.print_log(f"[*] 目标数量: {len(targets)}")
            self.print_log(f"[*] 检测方法: {self.ping_method}")
            
            # 计算检测线程数
            if self.ping_method in ['icmp', 'auto', 'both']:
                local_networks = ['192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
                                 '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                                 '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.']
                local_targets = [t for t in targets if any(t.startswith(prefix) for prefix in local_networks)]
                non_local_targets = [t for t in targets if t not in local_targets]
                
                # 显示线程配置
                if self.ping_method == 'icmp' and Config.ICMP_USE_ARP:
                    # ICMP模式：ARP不需要线程，但非局域网IP需要
                    if local_targets and non_local_targets:
                        # 混合网段
                        icmp_threads = min(self.max_threads, len(non_local_targets))
                        self.print_log(f"[*] 检测线程: ARP(批量并发) + ICMP({icmp_threads}线程)")
                    elif local_targets:
                        # 纯局域网
                        self.print_log(f"[*] 检测线程: ARP批量并发检测")
                    else:
                        # 纯公网
                        icmp_threads = min(self.max_threads, len(non_local_targets))
                        self.print_log(f"[*] 检测线程: ICMP({icmp_threads}线程)")
                else:
                    # auto/both模式或纯ICMP：可能需要多线程
                    detect_threads = min(self.max_threads, len(targets))
                    # 计算TCP阶段的最大并发数
                    if self.ping_method == 'auto':
                        tcp_max_threads = detect_threads * 5  # auto模式5个端口
                        self.print_log(f"[*] 并发线程: {detect_threads}线程(ICMP) → {tcp_max_threads}线程(TCP探测: {detect_threads}主机×5端口)")
                    elif self.ping_method == 'both':
                        tcp_max_threads = detect_threads * 10  # both模式10个端口
                        self.print_log(f"[*] 并发线程: {detect_threads}线程(ICMP) + {tcp_max_threads}线程(TCP: {detect_threads}主机×10端口)")
                    else:
                        self.print_log(f"[*] 主机并发: {detect_threads}线程")
            else:
                # TCP模式
                detect_threads = min(self.max_threads, len(targets))
                tcp_max_threads = detect_threads * 17  # TCP模式17个端口
                self.print_log(f"[*] 并发线程: {tcp_max_threads}线程 (TCP探测: {detect_threads}主机×17端口)")
            
            # 预分析目标类型（ICMP相关模式）
            if self.ping_method in ['icmp', 'auto', 'both'] and Config.ICMP_USE_ARP:
                local_networks = ['192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
                                 '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                                 '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.']
                local_targets = [t for t in targets if any(t.startswith(prefix) for prefix in local_networks)]
                non_local_targets = [t for t in targets if t not in local_targets]
                
                if self.ping_method == 'icmp':
                    if local_targets and non_local_targets:
                        self.print_log(f"[*] 检测策略: ICMP(2包×8B) + ARP表查询（混合模式）")
                        self.print_log(f"    - 局域网IP ({len(local_targets)}个): ICMP激活ARP → 查询ARP表")
                        self.print_log(f"    - 公网/域名 ({len(non_local_targets)}个): ICMP Ping(2包)")
                    elif local_targets:
                        self.print_log(f"[*] 检测策略: ICMP(2包×8B)激活ARP → ARP表查询（局域网黄金标准）")
                    else:
                        self.print_log(f"[*] 检测策略: ICMP Ping(2包×8B)")
                elif self.ping_method == 'auto':
                    if local_targets and non_local_targets:
                        self.print_log(f"[*] 检测策略: ICMP(2包)+ARP优先，失败则TCP(5个端口)")
                        self.print_log(f"    - 局域网IP ({len(local_targets)}个): ICMP激活ARP → ARP表 → TCP探测")
                        self.print_log(f"    - 公网/域名 ({len(non_local_targets)}个): ICMP(2包) → TCP探测")
                    elif local_targets:
                        self.print_log(f"[*] 检测策略: ICMP(2包×8B)激活ARP → ARP表优先，失败则TCP端口探测(5个端口)")
                    else:
                        self.print_log(f"[*] 检测策略: ICMP(2包×8B)优先，失败则TCP端口探测(5个端口)")
                elif self.ping_method == 'both':
                    if local_targets and non_local_targets:
                        self.print_log(f"[*] 检测策略: (ICMP+ARP) + TCP(10个端口)双重检测（混合模式）")
                        self.print_log(f"    - 局域网IP ({len(local_targets)}个): ICMP激活ARP → ARP表 + TCP(10个端口)")
                        self.print_log(f"    - 公网/域名 ({len(non_local_targets)}个): ICMP(2包) + TCP(10个端口)")
                    elif local_targets:
                        self.print_log(f"[*] 检测策略: ICMP(2包)激活ARP → ARP表 + TCP(10个端口)双重检测")
                    else:
                        self.print_log(f"[*] 检测策略: ICMP(2包×8B) + TCP(10个端口)双重检测")
            elif self.ping_method == 'tcp':
                self.print_log(f"[*] 检测策略: TCP端口探测(17个端口)")
            
            # 等待用户确认
            try:
                input(f"\n💡 按{self.colorize('回车', Config.COLOR_GREEN)}键开始检测（{self.colorize('Ctrl+C', Config.COLOR_RED)}取消）...")
                print()
            except KeyboardInterrupt:
                print("\n\n已取消检测")
                sys.exit(0)
            
            self.print_log(f"{self.colorize('[*] 开始执行主机存活检测...', Config.COLOR_CYAN)}")
            
            # ICMP模式：先查ARP表（局域网），再ICMP补充
            if self.ping_method == 'icmp' and Config.ICMP_USE_ARP:
                # 检查是否有局域网IP
                local_networks = ['192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
                                 '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                                 '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.']
                local_targets = [t for t in targets if any(t.startswith(prefix) for prefix in local_networks)]
                
                alive_targets = []
                
                if local_targets:
                    # 局域网目标：使用ARP表（黄金标准）
                    non_local_targets = [t for t in targets if t not in local_targets]
                    
                    try:
                        arp_alive = self.check_arp(local_targets)
                        alive_targets.extend(arp_alive)
                        
                        if self.verbose:
                            for target in local_targets:
                                if target in arp_alive:
                                    self.print_log(f"[✓] {target} - 存活 (ARP)")
                        
                        # 非局域网目标：使用ICMP（多线程）
                        if non_local_targets:
                            # 使用线程池并发检测
                            with ThreadPoolExecutor(max_workers=min(self.max_threads, len(non_local_targets))) as executor:
                                future_to_target = {executor.submit(self.ping_icmp, target): target for target in non_local_targets}
                                for future in as_completed(future_to_target):
                                    target = future_to_target[future]
                                    try:
                                        if future.result():
                                            alive_targets.append(target)
                                            if self.verbose:
                                                self.print_log(f"[✓] {target} - 存活 (ICMP)")
                                        elif self.verbose:
                                            self.print_log(f"[×] {target} - 无响应")
                                    except Exception as e:
                                        if self.verbose:
                                            self.print_log(f"[×] {target} - 检测异常: {e}")
                    except KeyboardInterrupt:
                        print("\n\n[!] 检测已中断")
                        sys.exit(0)
                else:
                    # 全部是非局域网目标，使用ICMP（多线程）
                    try:
                        with ThreadPoolExecutor(max_workers=min(self.max_threads, len(targets))) as executor:
                            future_to_target = {executor.submit(self.ping_icmp, target): target for target in targets}
                            for future in as_completed(future_to_target):
                                target = future_to_target[future]
                                try:
                                    if future.result():
                                        alive_targets.append(target)
                                        if self.verbose:
                                            self.print_log(f"[✓] {target} - 存活 (ICMP)")
                                    elif self.verbose:
                                        self.print_log(f"[×] {target} - 无响应")
                                except Exception as e:
                                    if self.verbose:
                                        self.print_log(f"[×] {target} - 检测异常: {e}")
                    except KeyboardInterrupt:
                        print("\n\n[!] 检测已中断")
                        sys.exit(0)
            else:
                # 其他模式：多线程逐个检测
                alive_targets = []
                try:
                    with ThreadPoolExecutor(max_workers=min(self.max_threads, len(targets))) as executor:
                        future_to_target = {executor.submit(self.check_host_alive, target): target for target in targets}
                        for future in as_completed(future_to_target):
                            target = future_to_target[future]
                            try:
                                if future.result():
                                    alive_targets.append(target)
                                    if self.verbose:
                                        self.print_log(f"[✓] {target} - 存活")
                                elif self.verbose:
                                    self.print_log(f"[×] {target} - 无响应")
                            except Exception as e:
                                if self.verbose:
                                    self.print_log(f"[×] {target} - 检测异常: {e}")
                except KeyboardInterrupt:
                    print("\n\n[!] 检测已中断")
                    sys.exit(0)
            
            if not alive_targets:
                self.print_log(f"{self.colorize('[!] 没有发现存活的主机', Config.COLOR_YELLOW)}", force=True)
                return all_results
            
            self.print_log(f"[*] 发现 {len(alive_targets)}/{len(targets)} 个存活主机")
            
            # 显示存活主机列表
            self.print_log(f"[{self.colorize('✓', Config.COLOR_GREEN)}] 存活主机列表:")
            try:
                for target in alive_targets:
                    # 检查是否是域名（包含字母）
                    if any(c.isalpha() for c in target):
                        # 是域名，解析IP
                        try:
                            ip = socket.gethostbyname(target)
                            self.print_log(f"    {self.colorize('●', Config.COLOR_GREEN)} {target} → {ip}")
                        except:
                            self.print_log(f"    {self.colorize('●', Config.COLOR_GREEN)} {target}")
                    else:
                        # 是IP地址
                        self.print_log(f"    {self.colorize('●', Config.COLOR_GREEN)} {target}")
            except KeyboardInterrupt:
                print("\n\n[!] 已中断")
                sys.exit(0)
            
            targets = alive_targets
        
        # 随机化扫描顺序
        if self.randomize:
            random.shuffle(targets)
            ports_list = list(ports)
            random.shuffle(ports_list)
            ports = set(ports_list)
            self.print_log(f"{self.colorize('[*] 已启用随机化扫描', Config.COLOR_YELLOW)}")
        
        # 计算总任务数
        tasks_multiplier = 1
        if self.scan_type == 'both':
            tasks_multiplier = 2
        total_tasks = len(targets) * len(ports) * tasks_multiplier
        
        # 调整线程数：最大不超过总任务数（一个端口一个线程）
        actual_threads = min(self.max_threads, total_tasks)
        
        # 格式化端口列表显示
        sorted_ports = sorted(ports)
        if len(sorted_ports) <= 10:
            # 端口数量少，直接显示
            ports_display = ', '.join(map(str, sorted_ports))
        else:
            # 端口数量多，显示前10个和省略
            first_10 = ', '.join(map(str, sorted_ports[:10]))
            ports_display = f"{first_10}... (共{len(sorted_ports)}个)"
        
        # 格式化目标IP列表显示
        sorted_targets = sorted(targets)
        if len(sorted_targets) <= 10:
            # IP数量少，直接显示
            targets_display = ', '.join(sorted_targets)
        else:
            # IP数量多，显示前10个和省略
            first_10_targets = ', '.join(sorted_targets[:10])
            targets_display = f"{first_10_targets}... (共{len(sorted_targets)}个)"
        
        self.print_log(f"\n{'='*60}")
        self.print_log(f"[*] {self.colorize('扫描配置:', Config.COLOR_CYAN)}")
        self.print_log(f"[*] 目标IP: {targets_display}")
        self.print_log(f"[*] IP数量: {len(targets)}")
        self.print_log(f"[*] 扫描端口: {ports_display}")
        self.print_log(f"[*] 端口数量: {len(ports)}")
        self.print_log(f"[*] 扫描类型: {self.scan_type.upper()}")
        self.print_log(f"[*] 总扫描数: {total_tasks} (IP × 端口{' × 协议' if self.scan_type == 'both' else ''})")
        self.print_log(f"[*] 线程数: {actual_threads}")
        if actual_threads < self.max_threads:
            self.print_log(f"    (已从 {self.max_threads} 自动调整，因总扫描数为 {total_tasks})")
        self.print_log(f"[*] 连接超时: {self.timeout}秒")
        self.print_log(f"[*] 重试次数: {self.retry}次")
        if self.delay > 0:
            self.print_log(f"[*] 请求延迟: {self.delay*1000:.0f}毫秒")
        if self.service_detection:
            self.print_log(f"[*] 服务识别: {self.colorize('已启用', Config.COLOR_GREEN)}")
        if self.skip_ping:
            self.print_log(f"[*] 主机检测: {self.colorize('已跳过', Config.COLOR_YELLOW)}")
        else:
            method_desc = {
                'auto': 'ICMP优先(失败则TCP)',
                'icmp': '仅ICMP Ping',
                'tcp': '仅TCP端口探测',
                'both': 'ICMP + TCP双重检测'
            }
            self.print_log(f"[*] 主机检测: {self.colorize(method_desc.get(self.ping_method, self.ping_method), Config.COLOR_CYAN)}")
        if self.randomize:
            self.print_log(f"[*] 随机化: {self.colorize('已启用', Config.COLOR_YELLOW)}")
        if self.exclude_ports:
            self.print_log(f"[*] 排除端口: {', '.join(map(str, sorted(self.exclude_ports)))}")
        if self.output_format != 'text':
            self.print_log(f"[*] 输出格式: {self.output_format.upper()}")
        if self.log_file:
            self.print_log(f"[*] 日志文件: {self.log_file}")
        if self.verbose:
            self.print_log(f"[*] 详细输出: 已启用")
        if self.quiet:
            self.print_log(f"[*] 静默模式: {self.colorize('已启用', Config.COLOR_YELLOW)}")
        self.print_log(f"{'='*60}")
        
        # 等待用户确认
        try:
            input("\n💡 请确认配置信息...\n按\033[92m回车\033[0m键开始扫描（\033[91mCtrl+C\033[0m取消）...")
            print("\n开始扫描...\n")
        except KeyboardInterrupt:
            print("\n\n已取消扫描")
            sys.exit(0)
        
        start_time = time.time()
        
        # 使用线程池，每个端口一个线程
        executor = ThreadPoolExecutor(max_workers=actual_threads)
        try:
            # 为每个目标和端口的组合创建一个任务
            futures = {}
            
            for target in targets:
                for port in ports:
                    # TCP扫描
                    if self.scan_type in ['tcp', 'both']:
                        future = executor.submit(self.scan_port, target, port)
                        futures[future] = (target, port, 'TCP')
                    
                    # UDP扫描
                    if self.scan_type in ['udp', 'both']:
                        future = executor.submit(self.scan_udp_port, target, port)
                        futures[future] = (target, port, 'UDP')
            
            # 处理完成的任务
            for future in as_completed(futures):
                target, port, protocol = futures[future]
                try:
                    result = future.result()
                    all_results.append(result)
                except Exception as e:
                    self.print_log(f"[错误] 扫描 {target}:{port}/{protocol} 时发生异常: {e}")
        except KeyboardInterrupt:
            self.print_log("\n\n[!] 用户中断扫描")
            # 取消所有未完成的任务
            for future in futures:
                future.cancel()
            # 立即关闭线程池
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        finally:
            # 确保线程池被关闭
            executor.shutdown(wait=True)
        
        end_time = time.time()
        
        # 输出扫描结果摘要
        self.print_log(f"\n{'='*60}", force=True)
        self.print_log(f"[*] {self.colorize('扫描完成！', Config.COLOR_GREEN)}", force=True)
        self.print_log(f"[*] 总耗时: {end_time - start_time:.2f}秒", force=True)
        self.print_log(f"[*] 开放端口数量: {self.colorize(str(len(self.open_ports)), Config.COLOR_YELLOW)}", force=True)
        
        if self.open_ports:
            self.print_log(f"\n[+] {self.colorize('开放端口列表:', Config.COLOR_GREEN)}", force=True)
            # 按目标分组显示
            target_ports = {}
            for target, port, service_info, protocol in self.open_ports:
                if target not in target_ports:
                    target_ports[target] = []
                target_ports[target].append((port, service_info, protocol))
            
            for target, port_list in target_ports.items():
                port_list.sort()
                if self.service_detection or self.scan_type in ['udp', 'both']:
                    port_info = ', '.join([
                        f"{port}/{protocol}" + (f"({service})" if service else "")
                        for port, service, protocol in port_list
                    ])
                else:
                    port_info = ', '.join([str(port) for port, _, _ in port_list])
                self.print_log(f"    {target}: {port_info}", force=True)
        else:
            self.print_log(f"\n[*] 未发现开放端口", force=True)
        
        self.print_log(f"{'='*60}\n", force=True)
        
        # 导出结果到指定格式
        if self.output_format != 'text' and self.open_ports:
            self.export_results(target_ports, end_time - start_time)
        
        return all_results
    
    def export_results(self, target_ports: Dict[str, List[Tuple[int, str, str]]], elapsed_time: float):
        """导出扫描结果到文件"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if self.output_format == 'json':
            filename = f"scan_result_{timestamp}.json"
            results = {
                'scan_time': datetime.now().isoformat(),
                'elapsed_time': elapsed_time,
                'total_open_ports': len(self.open_ports),
                'results': {}
            }
            for target, port_list in target_ports.items():
                results['results'][target] = [
                    {'port': port, 'service': service, 'protocol': protocol} for port, service, protocol in port_list
                ]
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            self.print_log(f"[*] 结果已导出到: {filename}", force=True)
        
        elif self.output_format == 'csv':
            filename = f"scan_result_{timestamp}.csv"
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['Target', 'Port', 'Protocol', 'Service', 'Status'])
                for target, port_list in target_ports.items():
                    for port, service, protocol in port_list:
                        writer.writerow([target, port, protocol, service, 'Open'])
            self.print_log(f"[*] 结果已导出到: {filename}", force=True)
        
        elif self.output_format == 'xml':
            filename = f"scan_result_{timestamp}.xml"
            with open(filename, 'w', encoding='utf-8') as f:
                f.write('<?xml version="1.0" encoding="UTF-8"?>\n')
                f.write('<scan_results>\n')
                f.write(f'  <scan_time>{datetime.now().isoformat()}</scan_time>\n')
                f.write(f'  <elapsed_time>{elapsed_time:.2f}</elapsed_time>\n')
                f.write(f'  <total_open_ports>{len(self.open_ports)}</total_open_ports>\n')
                f.write('  <results>\n')
                for target, port_list in target_ports.items():
                    f.write(f'    <host name="{target}">\n')
                    for port, service, protocol in port_list:
                        f.write(f'      <port number="{port}" protocol="{protocol}" service="{service}" status="open"/>\n')
                    f.write('    </host>\n')
                f.write('  </results>\n')
                f.write('</scan_results>\n')
            self.print_log(f"[*] 结果已导出到: {filename}", force=True)


def main():
    """主函数 - 命令行接口"""
    parser = argparse.ArgumentParser(
        description='端口扫描工具 - 支持单个/多个IP、IP段、域名的端口扫描',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  基础扫描:
    python ScanPort.py 192.168.1.1                    # 扫描单个IP的默认端口（80）
    python ScanPort.py 192.168.1.1 -p 80,443,8080    # 扫描多个端口
    python ScanPort.py 192.168.1.1 -p 1-1000         # 扫描端口范围
    python ScanPort.py 192.168.1.0/24 -p 80,443      # 扫描IP段（CIDR）
    python ScanPort.py example.com -p 80,443,8080    # 扫描域名
  
  常用端口扫描:
    python ScanPort.py 192.168.1.1 --top-ports 100   # 扫描最常用的100个端口
    python ScanPort.py 192.168.1.1 --common-ports    # 扫描常用端口
    python ScanPort.py 192.168.1.1 --all-ports       # 扫描所有65535个端口
  
  扫描类型:
    python ScanPort.py 192.168.1.1 -p 80,443 --scan-type tcp    # TCP扫描（默认）
    python ScanPort.py 192.168.1.1 -p 53,161 --scan-type udp    # UDP扫描
    python ScanPort.py 192.168.1.1 -p 53,80 --scan-type both    # TCP+UDP扫描
  
  高级选项:
    python ScanPort.py 192.168.1.1 -p 1-65535 --threads 50 --timeout 2  # 调整线程和超时
    python ScanPort.py 192.168.1.1 -p 80,443 --retry 3                  # 设置重试次数
    python ScanPort.py 192.168.1.1 -p 80,443 --delay 100                # 添加延迟（毫秒）
    python ScanPort.py 192.168.1.1 -p 80 --exclude-ports 22,3389        # 排除特定端口
    python ScanPort.py 192.168.1.1 -p 1-1000 --randomize                # 随机化扫描顺序
  
  主机存活检测:
    python ScanPort.py 192.168.1.0/24 -p 80 --skip-ping                 # 跳过主机检测
    python ScanPort.py 192.168.1.0/24 -p 80 --ping-method icmp          # 🏆局域网推荐：ICMP+ARP
    python ScanPort.py 192.168.1.0/24 -p 80 --ping-method tcp           # 使用TCP探测
    python ScanPort.py 192.168.1.0/24 -p 80 --ping-method both          # ICMP+TCP双重
  
  服务识别:
    python ScanPort.py 192.168.1.1 -p 1-1000 -sV     # 启用服务识别
  
  输出格式:
    python ScanPort.py 192.168.1.1 -p 80 --format json    # JSON格式输出
    python ScanPort.py 192.168.1.1 -p 80 --format csv     # CSV格式输出
    python ScanPort.py 192.168.1.1 -p 80 --format xml     # XML格式输出
    python ScanPort.py 192.168.1.1 -p 80 -o result.txt    # 输出到日志文件
  
  显示选项:
    python ScanPort.py 192.168.1.1 -p 1-100 -v       # 详细输出
    python ScanPort.py 192.168.1.1 -p 1-100 --quiet  # 静默模式
    python ScanPort.py 192.168.1.1 -p 1-100 --no-color   # 禁用彩色输出
        """
    )
    
    parser.add_argument(
        'targets',
        help='目标地址（支持单个/多个IP、IP段、域名，用逗号分隔）'
    )
    
    parser.add_argument(
        '-p', '--ports',
        default=Config.DEFAULT_PORT,
        help=f'端口（支持单个/多个端口、端口范围，用逗号分隔，默认: {Config.DEFAULT_PORT}）'
    )
    
    parser.add_argument(
        '--threads',
        type=int,
        default=Config.DEFAULT_THREADS,
        help=f'最大线程数（默认{Config.DEFAULT_THREADS}，实际线程数不超过总任务数）'
    )
    
    parser.add_argument(
        '--timeout',
        type=int,
        default=Config.DEFAULT_TIMEOUT,
        help=f'连接超时时间（秒，默认{Config.DEFAULT_TIMEOUT}秒）'
    )
    
    parser.add_argument(
        '--retry',
        type=int,
        default=Config.DEFAULT_RETRY,
        help=f'每个端口重试次数（默认{Config.DEFAULT_RETRY}次，端口开放则立即停止重试）'
    )
    
    parser.add_argument(
        '--delay',
        type=float,
        default=Config.DEFAULT_DELAY,
        help=f'请求间延迟（毫秒，默认{Config.DEFAULT_DELAY}ms，用于避免触发防火墙限制）'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        default=None,
        help='日志文件路径（可选，将扫描结果同时输出到文件）'
    )
    
    parser.add_argument(
        '--format',
        type=str,
        choices=['text', 'json', 'csv', 'xml'],
        default=Config.DEFAULT_FORMAT,
        help=f'输出格式（text/json/csv/xml，默认{Config.DEFAULT_FORMAT}）'
    )
    
    parser.add_argument(
        '--no-color',
        action='store_true',
        help='禁用彩色输出'
    )
    
    parser.add_argument(
        '--quiet',
        action='store_true',
        help='静默模式，只输出开放端口'
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='显示详细输出（包括关闭的端口和调试信息）'
    )
    
    parser.add_argument(
        '--service-detection', '-sV',
        action='store_true',
        help='启用服务识别（尝试检测端口运行的服务）'
    )
    
    parser.add_argument(
        '--top-ports',
        type=int,
        choices=[10, 20, 50, 100],
        help='扫描最常用的N个端口（10/20/50/100）'
    )
    
    parser.add_argument(
        '--common-ports',
        action='store_true',
        help='扫描常用端口（等同于预设的20个常用端口）'
    )
    
    parser.add_argument(
        '--exclude-ports',
        type=str,
        default=None,
        help='排除指定端口（用逗号分隔，例如: 22,3389）'
    )
    
    parser.add_argument(
        '--scan-type',
        type=str,
        choices=['tcp', 'udp', 'both'],
        default=Config.DEFAULT_SCAN_TYPE,
        help=f'扫描类型（tcp/udp/both，默认{Config.DEFAULT_SCAN_TYPE}）'
    )
    
    parser.add_argument(
        '--skip-ping',
        action='store_true',
        help='跳过主机存活检测（默认会先ping主机）'
    )
    
    parser.add_argument(
        '--ping-method',
        type=str,
        choices=['auto', 'icmp', 'tcp', 'both'],
        default=Config.DEFAULT_PING_METHOD,
        help=f'主机存活检测方式（默认{Config.DEFAULT_PING_METHOD}）\n'
             'auto: ICMP优先，失败则TCP | icmp: ICMP ping + ARP表查询（🏆局域网推荐）\n'
             'tcp: 仅TCP端口探测 | both: ICMP+TCP双重检测'
    )
    
    parser.add_argument(
        '--randomize',
        action='store_true',
        help='随机化扫描顺序（避免触发IDS/IPS）'
    )
    
    parser.add_argument(
        '--all-ports',
        action='store_true',
        help='扫描所有65535个端口（等同于 -p 1-65535）'
    )
    
    args = parser.parse_args()
    
    # 处理端口参数
    ports_str = args.ports
    
    # 如果指定了all-ports，扫描所有端口
    if args.all_ports:
        ports_str = '1-65535'
    # 如果指定了top-ports或common-ports，使用预设端口
    elif args.top_ports:
        if args.top_ports == 10:
            ports_str = ','.join(map(str, Config.TOP_10_PORTS))
        elif args.top_ports == 20:
            ports_str = ','.join(map(str, Config.TOP_20_PORTS))
        elif args.top_ports == 50:
            ports_str = ','.join(map(str, Config.TOP_50_PORTS))
        elif args.top_ports == 100:
            ports_str = ','.join(map(str, Config.TOP_100_PORTS))
    elif args.common_ports:
        ports_str = ','.join(map(str, Config.COMMON_PORTS))
    
    # 处理排除端口
    exclude_ports = set()
    if args.exclude_ports:
        for part in args.exclude_ports.split(','):
            try:
                port = int(part.strip())
                if 1 <= port <= 65535:
                    exclude_ports.add(port)
            except ValueError:
                print(f"[警告] 忽略无效的排除端口: {part}")
    
    # 创建扫描器
    scanner = PortScanner(
        max_threads=args.threads,
        timeout=args.timeout,
        log_file=args.output,
        verbose=args.verbose,
        retry=args.retry,
        delay=args.delay,
        output_format=args.format,
        no_color=args.no_color,
        quiet=args.quiet,
        service_detection=args.service_detection,
        exclude_ports=exclude_ports,
        scan_type=args.scan_type,
        skip_ping=args.skip_ping,
        randomize=args.randomize,
        ping_method=args.ping_method
    )
    
    # 解析目标和端口
    targets = scanner.parse_targets(args.targets)
    ports = scanner.parse_ports(ports_str)
    
    if not targets:
        print(f"{scanner.colorize('[错误]', Config.COLOR_RED)} 没有有效的目标地址")
        sys.exit(1)
    
    if not ports:
        print(f"{scanner.colorize('[错误]', Config.COLOR_RED)} 没有有效的端口")
        sys.exit(1)
    
    # 执行扫描
    try:
        scanner.scan(targets, ports)
    except KeyboardInterrupt:
        print("\n[!] 扫描已终止")
        sys.exit(0)
    except Exception as e:
        print(f"\n[错误] 发生异常: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
