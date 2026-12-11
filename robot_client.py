#!/usr/bin/env python3
"""
로봇 번호판 — 로봇 쪽 클라이언트. 제어 코드에서 import 해서 쓴다.

    from robot_client import report_state, seal_incident
    report_state("작업 중 · 그리퍼 교체", camera=True)   # 제어 루프를 막지 않음 (백그라운드 전송)
    report_state("대기 중")
    seal_incident(buffer)                               # 충격 감지 시, 전후 센서 버퍼

명령줄:
    python robot_client.py demo                  가짜 충격 기록 → incident_log.bin 저장 + 해시 봉인
    python robot_client.py state "작업 중" [--camera]
    python robot_client.py idle

환경변수: PLATE_SERVER (기본 http://127.0.0.1:8000), PLATE_ROBOT_ID (기본 SJ-DEMO-01)
서버가 꺼져 있거나 네트워크가 끊겨도 예외를 던지지 않는다 — 로봇 제어에는 영향 없음.
"""

import hashlib
import hmac
import json
import math
import os
import random
import sys
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = os.environ.get("PLATE_SERVER", "http://127.0.0.1:8000").rstrip("/")
ROBOT_ID = os.environ.get("PLATE_ROBOT_ID", "SJ-DEMO-01")
INCIDENT_PATH = HERE / "incident_log.bin"
TIMEOUT = 1.0

os.system("")  # 윈도우 콘솔 ANSI 색
for _s in (sys.stdout, sys.stderr):  # 윈도우 cp949 콘솔에서도 한글·기호가 깨지지 않게
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
G, R, Y, B, X = "\033[92m", "\033[91m", "\033[93m", "\033[1m", "\033[0m"
_warned = False


def _key():
    p = HERE / f"robot_{ROBOT_ID}.key"
    return p.read_text().strip() if p.exists() else None


def _post(path: str, body: dict):
    """서명해서 POST. 실패하면 None (예외 없음)."""
    global _warned
    key = _key()
    if key is None:
        if not _warned:
            print(f"[번호판] robot_{ROBOT_ID}.key 없음 — server.py 를 먼저 한 번 실행하세요", flush=True)
            _warned = True
        return None
    raw = json.dumps(body, separators=(",", ":")).encode()  # ASCII 이스케이프: 인코딩 문제 없음
    req = urllib.request.Request(
        SERVER + path,
        data=raw,
        headers={
            "Content-Type": "application/json",
            "X-Robot-Sig": hmac.new(key.encode(), raw, hashlib.sha256).hexdigest(),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read())
    except Exception as e:
        if not _warned:
            print(f"[번호판] 서버 전송 실패 ({SERVER}): {e}", flush=True)
            _warned = True
        return None


def report_state(task: str, camera: bool = False, block: bool = False):
    """현재 업무를 관제에 보고. 기본은 백그라운드 전송이라 호출 즉시 반환."""
    body = {"rid": ROBOT_ID, "task": task, "camera": bool(camera), "robot_ts": time.time()}
    if block:
        return _post("/api/state", body)
    threading.Thread(target=_post, args=("/api/state", body), daemon=True).start()
    return None


def seal_incident(buffer, reason: str = "충격 감지", path=None, block: bool = True):
    """
    사고 전후 센서 버퍼를 원본 파일로 남기고 SHA-256 해시만 관제에 봉인.
    buffer: 리스트/딕셔너리 등 JSON 으로 직렬화 가능한 것, 또는 bytes.
    반환: 해시 문자열 (block=True 면 서버 봉인 결과를 출력).
    """
    path = Path(path) if path else INCIDENT_PATH
    data = buffer if isinstance(buffer, (bytes, bytearray)) else json.dumps(
        buffer, ensure_ascii=False, default=str
    ).encode()
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    body = {"rid": ROBOT_ID, "sha256": digest, "n_bytes": len(data), "reason": reason, "robot_ts": time.time()}

    if not block:
        threading.Thread(target=_post, args=("/api/incident", body), daemon=True).start()
        return digest

    print(f"\n{B}[사고 감지]{X} {reason} — 전후 30초 센서 기록 저장 → {path.name} ({len(data):,} bytes)")
    print(f"  SHA-256  {digest}")
    res = _post("/api/incident", body)
    if res and res.get("ok"):
        t = time.strftime("%H:%M:%S", time.localtime(res["sealed_at"]))
        print(f"{G}{B}  ✔ 관제 서버에 봉인됨 — 기록 #{res['seal_no']}  {t}{X}\n")
    else:
        print(f"{R}{B}  ✘ 봉인 실패 — 서버 연결 확인{X}\n")
    return digest


class ShockDetector:
    """
    센서 값을 계속 넣어 주면 급변(충격)을 감지해 전후 window 초를 봉인한다.
    예) det = ShockDetector(threshold=300); 매 주기 det.feed(current_or_accel)
    """

    def __init__(self, threshold: float, window: float = 30.0, cooldown: float = 10.0, reason="충격 감지"):
        self.threshold, self.window, self.cooldown, self.reason = threshold, window, cooldown, reason
        self.buf, self.prev, self.trigger_at, self.last_seal = [], None, None, 0.0

    def feed(self, value: float, t: float | None = None):
        t = time.time() if t is None else t
        self.buf.append((round(t, 3), value))
        while self.buf and self.buf[0][0] < t - 2 * self.window:
            self.buf.pop(0)
        if (self.trigger_at is None and self.prev is not None
                and abs(value - self.prev) >= self.threshold and t - self.last_seal > self.cooldown):
            self.trigger_at = t
            print(f"{Y}[번호판] 충격 감지 Δ={abs(value - self.prev):.0f} — 이후 {self.window:.0f}초 기록 후 봉인{X}", flush=True)
        self.prev = value
        if self.trigger_at is not None and t >= self.trigger_at + self.window:
            seg = [s for s in self.buf if self.trigger_at - self.window <= s[0] <= t]
            seal_incident({"rid": ROBOT_ID, "trigger": self.trigger_at, "samples": seg},
                          reason=self.reason, block=False)
            self.trigger_at, self.last_seal = None, t


def _demo_buffer():
    """전후 30초, 10 Hz 가짜 IMU·모터 전류. 0초 지점에 충격."""
    t0 = time.time() - 30
    rows = []
    for i in range(600):
        dt = i / 10 - 30
        hit = math.exp(-((dt) ** 2) / 0.02) if dt > -1 else 0.0
        rows.append({
            "t": round(t0 + i / 10, 2),
            "acc": [round(random.gauss(0, 0.03) + 2.8 * hit, 3), round(random.gauss(0, 0.03) - 1.9 * hit, 3),
                    round(9.81 + random.gauss(0, 0.02), 3)],
            "current_mA": round(410 + random.gauss(0, 6) + 900 * hit),
            "speed_mps": round(max(0.0, 0.35 - 0.35 * (dt > 0.2)), 2),
        })
    return {"rid": ROBOT_ID, "trigger": round(t0 + 30, 2), "hz": 10, "samples": rows}


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["demo"]:
        seal_incident(_demo_buffer())
    elif a[:1] == ["state"] and len(a) >= 2:
        r = report_state(a[1], camera="--camera" in a, block=True)
        print(f"{G}상태 보고: {a[1]}{X}" if r else f"{R}상태 보고 실패{X}")
    elif a[:1] == ["idle"]:
        r = report_state("대기 중", block=True)
        print(f"{G}상태 보고: 대기 중{X}" if r else f"{R}상태 보고 실패{X}")
    else:
        print(__doc__)
