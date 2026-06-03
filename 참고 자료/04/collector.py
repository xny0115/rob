import os
import sys
import ctypes
import struct
from datetime import datetime
from collections import defaultdict

import scapy.all as scapy
import psutil

ROOT_DIR = r"E:\_project\rob"
PARSER_DIR = os.path.join(ROOT_DIR, "parser")
os.makedirs(PARSER_DIR, exist_ok=True)

TARGET_PROCESS = "ragexe.exe"

class PacketCollector:
    def __init__(self):
        self.packet_count = 0
        self.log_file = None
        self.server_ip = None
        self.detected_ports = set()
        self.opcode_stats = defaultdict(lambda: {"count": 0, "total_len": 0, "max_len": 0, "last_time": ""})

    def find_ragexe_connection(self):
        for proc in psutil.process_iter(['pid', 'name']):
            if proc.info['name'] and TARGET_PROCESS.lower() in proc.info['name'].lower():
                try:
                    for conn in proc.net_connections(kind='tcp'):
                        if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                            self.server_ip = conn.raddr.ip
                            print(f"[+] ragexe.exe 발견 (PID: {proc.info['pid']})")
                            print(f"[+] 서버 IP: {self.server_ip}")
                            return True
                except:
                    continue
        return False

    def packet_handler(self, pkt):
        try:
            if scapy.IP not in pkt or scapy.TCP not in pkt:
                return
            if pkt[scapy.IP].src != self.server_ip and pkt[scapy.IP].dst != self.server_ip:
                return

            payload = bytes(pkt[scapy.TCP].payload)
            if len(payload) < 2:
                return

            self.packet_count += 1
            opcode = struct.unpack('<H', payload[:2])[0]
            sport = pkt[scapy.TCP].sport
            dport = pkt[scapy.TCP].dport

            if pkt[scapy.IP].src == self.server_ip:
                self.detected_ports.add(sport)
            if pkt[scapy.IP].dst == self.server_ip:
                self.detected_ports.add(dport)

            stat = self.opcode_stats[opcode]
            stat["count"] += 1
            stat["total_len"] += len(payload)
            stat["max_len"] = max(stat["max_len"], len(payload))
            stat["last_time"] = datetime.now().strftime("%H:%M:%S")

            try:
                with open(self.log_file, "a", encoding="utf-8") as f:
                    ts = datetime.now().strftime("%H:%M:%S")
                    f.write(f"[{ts}] 0x{opcode:04X} | Len:{len(payload)} | Port:{sport}->{dport} | Raw:{payload.hex()[:512]}\n")
            except Exception as log_err:
                print(f"[로그 기록 실패] {log_err}")

            if self.packet_count % 20 == 0 or opcode in [0x0087, 0x035F, 0x0317, 0x09FF, 0x09FD]:
                os.system('cls' if os.name == 'nt' else 'clear')
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 패킷 수집 중... Total: {self.packet_count}")
                print("=" * 85)
                print(f"{'Opcode':<10} {'Count':>6} {'AvgLen':>8} {'MaxLen':>8} {'LastTime':>12}")
                print("=" * 85)
                sorted_stats = sorted(self.opcode_stats.items(), key=lambda x: x[1]["count"], reverse=True)
                for op, s in sorted_stats[:25]:
                    avg = s["total_len"] // s["count"] if s["count"] > 0 else 0
                    print(f"0x{op:04X}     {s['count']:6d}   {avg:8d}   {s['max_len']:8d}   {s['last_time']}")

        except Exception as e:
            print(f"[패킷 처리 오류] {e}")

    def start(self):
        if not self.find_ragexe_connection():
            print("[!] ragexe.exe 연결을 찾을 수 없습니다.")
            return

        self.log_file = os.path.join(PARSER_DIR, datetime.now().strftime("[%y%m%d_%H%M]rawPacket.log"))

        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(f"[시작] {datetime.now()} 로그 파일 생성 성공\n")
            print(f"[✅ 로그 파일 생성 성공] {self.log_file}")
        except Exception as e:
            print(f"[❌ 로그 파일 생성 실패] {e}")
            return

        print(f"[+] Packet Collector v3.5 (롤백+로그고정) 시작")
        print(f"[+] 로그 파일: {os.path.basename(self.log_file)}")
        print(f"[+] 서버 IP: {self.server_ip}")
        print("[+] 수집 시작... (Ctrl+C로 종료)\n")

        try:
            filter_str = f"tcp and host {self.server_ip}"
            scapy.sniff(filter=filter_str, prn=self.packet_handler, store=False)
        except KeyboardInterrupt:
            print(f"\n[+] 수집 종료. 총 {self.packet_count}개 패킷 수집됨.")
            if self.detected_ports:
                print(f"[+] 최종 감지된 포트: {sorted(self.detected_ports)}")
        except Exception as e:
            print(f"[!] 오류: {e}")


if __name__ == "__main__":
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("[!] 관리자 권한으로 실행해주세요.")
        sys.exit(1)

    collector = PacketCollector()
    collector.start()