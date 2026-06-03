import os
import re
from datetime import datetime
from analysis_core import AnalysisCore

class ParserInterpreter:
    def __init__(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        db_path = os.path.join(script_dir, "packet_db.yml")
        self.core = AnalysisCore(db_path) # 보완된 코어 엔진 인스턴스화
        self.output_dir = os.path.join(script_dir, "logs")
        os.makedirs(self.output_dir, exist_ok=True)

    def hex_to_bytes(self, hex_str: str) -> bytes:
        """헥스 문자열을 순수 바이트 객체로 변환"""
        clean_hex = re.sub(r'[^0-9a-fA-F]', '', hex_str)
        return bytes.fromhex(clean_hex)

    def analyze_file(self, log_path: str):
        output_log = os.path.join(self.output_dir, f"result_{os.path.basename(log_path)}")
        print(f"[+] 분석 시작: {os.path.basename(log_path)}")
        
        with open(log_path, 'r', encoding='utf-8', errors='ignore') as f, \
             open(output_log, 'w', encoding='utf-8') as out:
            
            for line in f:
                if 'Raw:' not in line: continue
                
                # [보완] 원본 로그 라인 자체에 보존된 수집 시간([HH:MM:SS]) 검출 및 추출
                # 로그에 타임스탬프가 없는 환경이라면 예외 대책으로 실시간 시스템 시각 활용
                time_match = re.search(r'\[(\d{2}:\d{2}:\d{2})\]', line)
                if time_match:
                    timestamp = time_match.group(1)
                else:
                    timestamp = datetime.now().strftime("%H:%M:%S")
                
                try:
                    # Raw: 구분자 우측편의 유효 헥사 데이터 스트림 파싱
                    match = re.search(r'Raw:\s*([0-9a-fA-F\s\.]+)', line)
                    if not match: continue
                    pkt = self.hex_to_bytes(match.group(1))
                except Exception:
                    continue
                
                # 개선된 코어 엔진으로 원본 추출 타임스탬프와 함께 연동 요청
                res = self.core.process_packet(pkt, timestamp)
                
                # 결과가 생성되면 한 줄씩 콘솔 모니터링 및 결과 파일에 동시 기록
                if res:
                    print(res)
                    out.write(res + "\n")
                    
        print(f"[+] 분석 완료 데이터 저장 장소: {output_log}")

if __name__ == "__main__":
    interpreter = ParserInterpreter()
    script_dir = os.path.dirname(os.path.abspath(__file__))
    
    # 작업 디렉토리 내에 수집된 원본 파일(.log)을 스캔하여 배치식 일괄 연산 처리 수행
    for f in os.listdir(script_dir):
        if f.endswith('.log') and not f.startswith('result_'):
            interpreter.analyze_file(os.path.join(script_dir, f))