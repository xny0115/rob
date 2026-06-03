"""
[라그나로크 온라인 MessageTokenizer v2.1]
- packet_db.yml 자동 로드
- 가변/고정 길이 패킷 처리
"""

import os
import struct
import yaml
from collections import defaultdict

class MessageTokenizer:
    def __init__(self):
        self.buffer = b''
        self.rpackets = self._load_packet_db()
        self.stats = defaultdict(int)

    def _load_packet_db(self):
        """parser 폴더에 있는 packet_db.yml 로드"""
        db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "packet_db.yml")
        try:
            with open(db_path, 'r', encoding='utf-8') as f:
                db = yaml.safe_load(f)
            print(f"[+] packet_db.yml 로드 완료 ({len(db.get('packets', {}))}개 패킷)")
            return db.get('packets', {})
        except Exception as e:
            print(f"[!] packet_db.yml 로드 실패: {e}")
            return {}

    def add(self, data: bytes):
        if data:
            self.buffer += data

    def clear(self, size=None):
        if size is None:
            self.buffer = b''
        elif size > 0 and len(self.buffer) >= size:
            self.buffer = self.buffer[size:]

    def read_next(self):
        if len(self.buffer) < 2:
            return None, None

        opcode = struct.unpack('<H', self.buffer[:2])[0]
        opcode_hex = f"0x{opcode:04X}"

        self.stats[opcode_hex] += 1

        packet_info = self.rpackets.get(opcode_hex)
        size = packet_info.get('length') if packet_info else None

        if size is None or size == 0:
            packet = self.buffer[:2]
            self.clear(2)
            return packet, 'UNKNOWN'

        elif size > 0:  # 고정 길이
            if len(self.buffer) < size:
                return None, None
            packet = self.buffer[:size]
            self.clear(size)
            return packet, 'KNOWN'

        else:  # 가변 길이 (-1)
            if len(self.buffer) < 4:
                return None, None
            var_size = struct.unpack('<H', self.buffer[2:4])[0]
            if len(self.buffer) < var_size:
                return None, None
            packet = self.buffer[:var_size]
            self.clear(var_size)
            return packet, 'VARIABLE'

    def get_stats(self):
        return dict(self.stats)

    def reset(self):
        self.buffer = b''
        self.stats.clear()