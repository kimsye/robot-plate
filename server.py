#!/usr/bin/env python3
"""
로봇 번호판 데모 — 도시 로봇 등록 서버 (표준 라이브러리만 사용, QR 생성에만 qrcode 패키지).

  python server.py                         서버 실행 (0.0.0.0:8000), 폰은 같은 와이파이에서 접속
  python server.py qr <로봇ID> [기본URL]    qr_<ID>.png + 인쇄용 번호판 plate_<ID>.png 생성
  python server.py verify <로봇ID> <파일>   봉인된 사고 기록 해시와 파일을 대조 (서버 없이 동작)

동작 요약
  - 로봇은 발급받은 로봇 키(robot_<ID>.key)로 HMAC 서명한 상태를 POST 한다.
  - 서버는 "이 로봇이 지금 이 업무를 한다"를 서버 비밀키로 서명한 짧은 토큰으로 만든다.
  - 번호판 페이지(/p/<ID>)는 토큰을 검증한 뒤 표시하고 1초마다 갱신한다.
  - 등록부에 없는 태그는 빨간 '미등록' 화면.
  - 사고 기록은 로봇이 SHA-256 해시만 올리고 원본은 로봇에 남긴다. 원본을 고치면 verify 가 실패한다.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

HERE = Path(__file__).resolve().parent
DB_PATH = HERE / "plate_db.json"
SECRET_PATH = HERE / "plate_secret.key"
DEFAULT_PORT = 8000
TOKEN_TTL = 30  # 초

# 등록부. 영상에 실제 기관·팀 이름이 나오지 않도록 운영사는 일반 명칭만 쓴다.
SEED_ROBOTS = {
    "SJ-DEMO-01": {
        "plate": "세종-시범-01",
        "kind": "양팔 작업 로봇",
        "operator": "시범도시 로봇 운영사 (데모)",
        "cert": "운행안전인증 완료",
        "cert_no": "DEMO-2026-0001",
        "camera_policy": {
            "보관": "72시간 후 자동 삭제",
            "보관처": "도시 통합관제 서버",
            "열람": "관제 담당자 · 사고 당사자(신청 시)",
        },
    }
}

# ---------------------------------------------------------------- 콘솔 출력
os.system("")  # 윈도우 콘솔 ANSI 색
for _s in (sys.stdout, sys.stderr):  # 윈도우 cp949 콘솔에서도 한글·기호가 깨지지 않게
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
C = {"g": "\033[92m", "r": "\033[91m", "y": "\033[93m", "c": "\033[96m", "b": "\033[1m", "x": "\033[0m"}


def log(tag, msg, color="c"):
    print(f"{C[color]}{C['b']}[{tag}]{C['x']} {time.strftime('%H:%M:%S')}  {msg}", flush=True)


# ---------------------------------------------------------------- 저장소
_lock = threading.Lock()


def load_secret() -> bytes:
    if not SECRET_PATH.exists():
        SECRET_PATH.write_text(secrets.token_hex(32))
    return bytes.fromhex(SECRET_PATH.read_text().strip())


def load_db() -> dict:
    if DB_PATH.exists():
        return json.loads(DB_PATH.read_text(encoding="utf-8"))
    now = time.time()
    return {
        "robots": SEED_ROBOTS,
        "state": {rid: {"task": "대기 중", "camera": False, "updated": now} for rid in SEED_ROBOTS},
        "incidents": [],
        "reports": [],
    }


def save_db(db: dict) -> None:
    tmp = DB_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(db, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(DB_PATH)


# ---------------------------------------------------------------- 서명
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def robot_key(secret: bytes, rid: str) -> str:
    """관제가 로봇마다 발급하는 키. 로봇 쪽은 robot_<ID>.key 파일로 받는다."""
    return hmac.new(secret, b"robot-key:" + rid.encode(), hashlib.sha256).hexdigest()


def sign_token(secret: bytes, payload: dict) -> str:
    body = _b64(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_token(secret: bytes, token: str):
    try:
        body, sig = token.split(".")
        good = _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            return None, "서명 불일치"
        payload = json.loads(_unb64(body))
        if payload.get("exp", 0) < time.time():
            return None, "토큰 만료"
        return payload, "ok"
    except Exception:
        return None, "형식 오류"


def seal_sig(secret: bytes, inc: dict) -> str:
    msg = f"{inc['rid']}|{inc['sha256']}|{inc['sealed_at']:.3f}|{inc['n_bytes']}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "RobotPlate/1.0"
    secret: bytes = b""
    db: dict = {}

    def log_message(self, *a):  # 기본 접근 로그는 끔 (촬영용 터미널을 깔끔하게)
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode()
        )
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw or b"{}")
            return raw, body if isinstance(body, dict) else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            return raw, None

    def _robot_auth(self, raw: bytes, rid: str) -> bool:
        if rid not in self.db["robots"]:
            return False
        good = hmac.new(robot_key(self.secret, rid).encode(), raw, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.headers.get("X-Robot-Sig", ""), good)

    # ----- GET
    def do_GET(self):
        u = urlparse(self.path)
        parts = [unquote(p) for p in u.path.strip("/").split("/") if p]

        if not parts:
            items = "".join(
                f'<li><a href="/p/{rid}">{r["plate"]}</a> ({rid})</li>'
                for rid, r in self.db["robots"].items()
            )
            return self._send(200, f"<!DOCTYPE html><meta charset=utf-8><h3>등록 로봇</h3><ul>{items}</ul>",
                              "text/html; charset=utf-8")

        if parts[0] == "p" and len(parts) == 2:
            rid = parts[1]
            known = rid in self.db["robots"]
            log("조회", f"{rid}  {'등록 로봇' if known else '미등록 태그!'}", "c" if known else "r")
            return self._send(200, PAGE_HTML, "text/html; charset=utf-8")

        if parts[:2] == ["api", "plate"] and len(parts) == 3:
            rid = parts[2]
            with _lock:
                robot = self.db["robots"].get(rid)
                if not robot:
                    return self._send(200, {"registered": False, "rid": rid})
                st = dict(self.db["state"][rid])
                incs = [i for i in self.db["incidents"] if i["rid"] == rid]
            now = time.time()
            token = sign_token(self.secret, {
                "rid": rid, "task": st["task"], "camera": st["camera"],
                "updated": round(st["updated"], 3), "iat": round(now, 3), "exp": round(now + TOKEN_TTL, 3),
            })
            inc = incs[-1] if incs else None
            if inc:
                inc = {k: inc[k] for k in ("seal_no", "sha256", "sealed_at", "reason", "n_bytes")}
            return self._send(200, {
                "registered": True, "rid": rid, "robot": robot, "state": st,
                "token": token, "incident": inc, "incident_count": len(incs), "server_time": now,
            })

        if parts[:2] == ["api", "verify"]:
            t = parse_qs(u.query).get("t", [""])[0]
            payload, why = verify_token(self.secret, t)
            return self._send(200, {"valid": payload is not None, "why": why, "payload": payload})

        self._send(404, {"error": "not found"})

    # ----- POST
    def do_POST(self):
        path = urlparse(self.path).path
        raw, body = self._body()
        if body is None:
            return self._send(400, {"error": "bad json"})
        rid = str(body.get("rid", ""))

        if path == "/api/state":
            if not self._robot_auth(raw, rid):
                log("거부", f"{rid} 상태 보고 — 로봇 서명 불일치", "r")
                return self._send(403, {"error": "robot signature"})
            with _lock:
                self.db["state"][rid] = {
                    "task": str(body.get("task", ""))[:60],
                    "camera": bool(body.get("camera")),
                    "updated": time.time(),
                }
                save_db(self.db)
            cam = "카메라 ON" if body.get("camera") else "카메라 OFF"
            log("상태", f"{rid} → {body.get('task')} · {cam}  (관제 서명 토큰 재발급)", "y")
            return self._send(200, {"ok": True})

        if path == "/api/incident":
            if not self._robot_auth(raw, rid):
                log("거부", f"{rid} 사고 기록 — 로봇 서명 불일치", "r")
                return self._send(403, {"error": "robot signature"})
            sha = str(body.get("sha256", "")).lower()
            if len(sha) != 64:
                return self._send(400, {"error": "sha256"})
            with _lock:
                inc = {
                    "seal_no": len(self.db["incidents"]) + 1,
                    "rid": rid,
                    "sha256": sha,
                    "n_bytes": int(body.get("n_bytes", 0)),
                    "reason": str(body.get("reason", "충격 감지"))[:40],
                    "robot_ts": body.get("robot_ts"),
                    "sealed_at": time.time(),
                }
                inc["server_sig"] = seal_sig(self.secret, inc)
                self.db["incidents"].append(inc)
                save_db(self.db)
            log("봉인", f"{rid} 사고 기록 #{inc['seal_no']}  SHA-256 {sha[:16]}…  ({inc['reason']})", "g")
            return self._send(200, {"ok": True, "seal_no": inc["seal_no"], "sealed_at": inc["sealed_at"]})

        if path == "/api/report":  # 시민 버튼: 신고 / 동행 / 열람 — 인증 없음
            kind = {"report": "신고", "escort": "동행 요청", "view": "사고 기록 열람 신청"}.get(body.get("kind"), "신고")
            with _lock:
                no = len(self.db["reports"]) + 1
                self.db["reports"].append({"no": no, "rid": rid, "kind": kind, "at": time.time()})
                save_db(self.db)
            log("시민", f"{kind} #{no}  대상 {rid}", "r" if kind == "신고" else "c")
            return self._send(200, {"ok": True, "no": no, "kind": kind})

        self._send(404, {"error": "not found"})


# ---------------------------------------------------------------- 명령
def lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # 패킷은 안 나감, 라우팅 인터페이스만 확인
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def cmd_serve(port: int):
    secret = load_secret()
    db = load_db()
    save_db(db)
    for rid in db["robots"]:
        (HERE / f"robot_{rid}.key").write_text(robot_key(secret, rid))
    Handler.secret, Handler.db = secret, db
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    ip = lan_ip()
    print(f"\n{C['b']}로봇 번호판 등록 서버{C['x']}  http://{ip}:{port}/")
    for rid, r in db["robots"].items():
        print(f"  {r['plate']:<12} http://{ip}:{port}/p/{rid}")
    print("  (폰은 같은 와이파이. 안 열리면 윈도우 방화벽에서 Python 허용)\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n종료")


def cmd_qr(rid: str, base: str | None, label: str | None):
    try:
        import qrcode
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        sys.exit("qrcode 패키지가 필요합니다:  python -m pip install qrcode")

    base = (base or f"http://{lan_ip()}:{DEFAULT_PORT}").rstrip("/")
    url = f"{base}/p/{rid}"
    db = load_db()
    if label is None:
        label = db["robots"].get(rid, {}).get("plate", rid)

    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=12, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    qimg = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    qpath = Path.cwd() / f"qr_{rid}.png"
    qimg.save(qpath)

    # 인쇄용 번호판: 흰 바탕, 굵은 검은 테두리, 큰 글씨 + 오른쪽 QR (가로 약 13cm로 인쇄)
    W, H, pad = 1600, 440, 28
    plate = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(plate)
    d.rounded_rectangle([6, 6, W - 7, H - 7], radius=36, outline="black", width=14)
    qs = H - 2 * pad - 20
    plate.paste(qimg.resize((qs, qs), Image.NEAREST), (W - qs - pad - 18, (H - qs) // 2))

    def font(bold, size):
        for name in (["malgunbd.ttf", "AppleSDGothicNeo.ttc", "NotoSansCJK-Bold.ttc"] if bold
                     else ["malgun.ttf", "AppleSDGothicNeo.ttc", "NotoSansCJK-Regular.ttc"]):
            for root in ("C:/Windows/Fonts", "/System/Library/Fonts", "/usr/share/fonts/opentype/noto", ""):
                try:
                    return ImageFont.truetype(str(Path(root) / name) if root else name, size)
                except OSError:
                    continue
        return ImageFont.load_default()

    text_w = W - qs - pad * 2 - 60
    size = 190
    while size > 60:
        f_big = font(True, size)
        if d.textlength(label, font=f_big) <= text_w:
            break
        size -= 6
    d.text((60, 70), "도시 로봇 등록", font=font(False, 44), fill="black")
    d.text((52, 125), label, font=f_big, fill="black")
    d.text((60, H - 92), "폰 카메라로 찍어 확인하세요", font=font(False, 40), fill="#333")
    ppath = Path.cwd() / f"plate_{rid}.png"
    plate.save(ppath, dpi=(300, 300))

    print(f"QR       {qpath.name}   →  {url}")
    print(f"번호판   {ppath.name}  (가로 13cm 정도로 인쇄)")
    if rid not in db["robots"]:
        print(f"{C['y']}※ {rid} 는 등록부에 없는 ID — 찍으면 빨간 '미등록' 화면이 뜹니다{C['x']}")


def cmd_verify(rid: str, path: str):
    p = Path(path)
    if not p.exists():
        sys.exit(f"파일 없음: {p}")
    if not DB_PATH.exists():
        sys.exit("plate_db.json 이 없습니다 (서버를 한 번 실행하고 봉인부터)")
    secret = load_secret()
    db = load_db()
    incs = [i for i in db["incidents"] if i["rid"] == rid]
    if not incs:
        sys.exit(f"{rid} 의 봉인된 사고 기록이 없습니다")
    inc = incs[-1]
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    seal_ok = hmac.compare_digest(inc.get("server_sig", ""), seal_sig(secret, inc))
    sealed_at = time.strftime("%H:%M:%S", time.localtime(inc["sealed_at"]))

    print(f"\n사고 기록 #{inc['seal_no']}  {rid}  봉인 {sealed_at}  ({inc['reason']})")
    print(f"  봉인된 해시  {inc['sha256']}")
    print(f"  현재 파일    {actual}")
    if seal_ok and hmac.compare_digest(actual, inc["sha256"]):
        print(f"\n{C['g']}{C['b']}  ✔ 검증 성공 — 봉인된 기록과 일치합니다{C['x']}\n")
        return 0
    why = "봉인 이후 기록이 수정되었습니다" if seal_ok else "봉인 레코드 자체가 변조되었습니다"
    print(f"\n{C['r']}{C['b']}  ✘ 검증 실패 — {why}{C['x']}\n")
    return 1


# ---------------------------------------------------------------- 번호판 페이지
PAGE_HTML = r"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#f4f5f7">
<title>로봇 번호판</title>
<style>
:root{--ink:#111;--mute:#666;--ok:#0a7a3d;--okbg:#e5f5eb;--warn:#c62828;--bg:#f4f5f7}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,"Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;-webkit-text-size-adjust:100%}
.wrap{max-width:480px;margin:0 auto;padding:14px 16px 110px}
.top{font-size:13px;color:var(--mute);display:flex;justify-content:space-between;align-items:center;margin:2px 2px 10px}
.live{display:inline-flex;align-items:center;gap:6px}
.live i{width:8px;height:8px;border-radius:50%;background:#2e7d32;display:inline-block}
.live.off i{background:#aaa}
.plate{background:#fff;border:4px solid #111;border-radius:12px;padding:14px 10px 12px;text-align:center}
.plate .cap{font-size:12px;color:var(--mute);letter-spacing:2px}
.plate .no{font-size:40px;font-weight:800;line-height:1.15;margin-top:2px}
.plate .kind{font-size:14px;color:var(--mute);margin-top:4px}
.badges{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0 2px}
.badge{font-size:13px;font-weight:700;padding:6px 10px;border-radius:999px;background:var(--okbg);color:var(--ok)}
.card{background:#fff;border-radius:12px;padding:13px 16px;margin-top:10px}
.label{font-size:12px;color:var(--mute);margin-bottom:4px}
.val{font-size:17px;font-weight:600}
.task{font-size:23px;font-weight:800;border-radius:6px;margin:0 -6px;padding:0 6px}
.flash{animation:fl 1.8s ease-out}
@keyframes fl{0%{background:#ffe36b}100%{background:transparent}}
.sub{font-size:13px;color:var(--mute);margin-top:4px}
.cam{display:inline-flex;align-items:center;gap:7px;font-weight:800;font-size:18px}
.cam.on{color:var(--warn)}
.cam.on::before{content:"";width:10px;height:10px;border-radius:50%;background:var(--warn);animation:bl 1s infinite}
.cam.offc{color:var(--mute)}
@keyframes bl{50%{opacity:.2}}
.pol{margin:8px 0 0;padding:0;list-style:none;font-size:14px}
.pol li{padding:2px 0}
.pol b{display:inline-block;width:56px;color:var(--mute);font-weight:500}
.hash{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--mute);word-break:break-all;margin-top:4px}
.mini{font:inherit;font-size:13px;font-weight:700;padding:7px 12px;border-radius:8px;border:1px solid #bbb;background:#fff;margin-top:8px;cursor:pointer}
.sig{font-size:12px;color:var(--mute);margin-top:14px;text-align:center}
.sig.ok{color:var(--ok)} .sig.bad{color:var(--warn)}
.btns{position:fixed;left:0;right:0;bottom:0;background:rgba(244,245,247,.96);padding:12px 16px calc(12px + env(safe-area-inset-bottom))}
.btns .in{display:flex;gap:10px;max-width:448px;margin:0 auto}
.btns button{flex:1;font:inherit;font-size:17px;font-weight:800;border:0;border-radius:12px;padding:16px 0;cursor:pointer}
.b-rep{background:#111;color:#fff}
.b-go{background:#fff;color:#111;box-shadow:inset 0 0 0 2px #111}
.toast{position:fixed;left:50%;bottom:94px;transform:translateX(-50%);background:#111;color:#fff;padding:12px 16px;border-radius:10px;font-size:15px;opacity:0;transition:opacity .2s;width:max-content;max-width:90%;text-align:center;pointer-events:none}
.toast.show{opacity:1}
body.fake{background:#c62828;color:#fff}
body.fake .btns{background:transparent}
body.fake .b-rep{background:#fff;color:#c62828}
body.fake .top{color:#fff}
.fakebox{text-align:center;padding:36px 6px}
.fakebox .ic{font-size:64px;line-height:1}
.fakebox .big{font-size:30px;font-weight:800;line-height:1.3;margin:16px 0 12px}
.fakebox .why{font-size:17px;line-height:1.5}
.fakebox .tag{font-family:ui-monospace,Consolas,monospace;margin-top:22px;opacity:.85;font-size:14px}
</style></head>
<body>
<div class="wrap">
  <div class="top"><span>도시 로봇 번호판 조회</span><span class="live off" id="live"><i></i><span id="livet">연결 중</span></span></div>
  <div id="main"></div>
</div>
<div class="btns"><div class="in" id="btns"></div></div>
<div class="toast" id="toast"></div>
<script>
const rid = decodeURIComponent(location.pathname.split('/').filter(Boolean).pop() || '');
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const hms = t => { const d=new Date(t*1000), p=n=>String(n).padStart(2,'0'); return p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds()); };
let mode = null, lastTask = null, skew = 0;

function toast(msg){ const t=$('toast'); t.textContent=msg; t.classList.add('show'); clearTimeout(t._h); t._h=setTimeout(()=>t.classList.remove('show'),2600); }
async function send(kind){
  try{
    const r = await fetch('/api/report',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({rid,kind})});
    const d = await r.json();
    const msg = {report:`신고 접수 #${d.no} · 관제에 전달됨`, escort:`동행 요청 #${d.no} · 가까운 등록 로봇 배차 중`, view:`열람 신청 #${d.no} · 3일 이내 회신`}[kind];
    toast(msg);
  }catch(e){ toast('전송 실패 — 연결 확인'); }
}

function buildReal(){
  mode='real'; document.body.classList.remove('fake');
  $('main').innerHTML = `
  <div class="plate"><div class="cap">도시 로봇 등록번호</div><div class="no" id="no"></div><div class="kind" id="kind"></div></div>
  <div class="badges"><span class="badge" id="cert"></span><span class="badge">관제 등록</span></div>
  <div class="card"><div class="label">운영사</div><div class="val" id="op"></div></div>
  <div class="card"><div class="label">현재 업무</div><div class="task" id="task"></div><div class="sub" id="upd"></div></div>
  <div class="card"><div class="label">카메라</div><div id="cam"></div><ul class="pol" id="pol"></ul></div>
  <div class="card"><div class="label">최근 사고 기록</div><div id="inc"></div></div>
  <div class="sig" id="sig">서명 확인 중…</div>`;
  $('btns').innerHTML = `<button class="b-rep" onclick="send('report')">이 로봇 신고</button><button class="b-go" onclick="send('escort')">동행 요청</button>`;
}
function buildFake(){
  mode='fake'; document.body.classList.add('fake');
  $('main').innerHTML = `<div class="fakebox"><div class="ic">⚠</div>
    <div class="big">등록되지 않은<br>로봇입니다</div>
    <div class="why"><b>위치 불일치</b> — 이 태그는 도시 로봇 등록부에 없습니다.<br>가까이 가지 말고 신고해 주세요.</div>
    <div class="tag">조회한 태그: ${esc(rid)}</div></div>`;
  $('btns').innerHTML = `<button class="b-rep" onclick="send('report')">이 로봇 신고</button>`;
}

function render(d){
  if(mode!=='real') buildReal();
  const r=d.robot, s=d.state;
  $('no').textContent=r.plate; $('kind').textContent=r.kind;
  $('cert').textContent='✓ '+r.cert; $('op').textContent=r.operator;
  if(lastTask!==null && lastTask!==s.task){ const el=$('task'); el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash'); }
  lastTask=s.task; $('task').textContent=s.task;
  const ago=Math.max(0,Math.round(d.server_time-s.updated));
  $('upd').textContent=`갱신 ${hms(s.updated)} · ${ago<60?ago+'초 전':Math.round(ago/60)+'분 전'}`;
  $('cam').innerHTML = s.camera ? '<span class="cam on">촬영 중 (ON)</span>' : '<span class="cam offc">촬영 안 함 (OFF)</span>';
  $('pol').innerHTML = Object.entries(r.camera_policy).map(([k,v])=>`<li><b>${esc(k)}</b>${esc(v)}</li>`).join('');
  const i=d.incident;
  $('inc').innerHTML = i ? `<div class="val">봉인됨 ${hms(i.sealed_at)} · ${esc(i.reason)}</div>
      <div class="hash">SHA-256 ${esc(i.sha256.slice(0,32))}…</div>
      <div class="sub">운영사도 수정할 수 없는 기록 · 총 ${d.incident_count}건</div>
      <button class="mini" onclick="send('view')">열람 신청</button>`
    : '<div class="val">없음</div>';
}

async function tick(){
  try{
    const d = await (await fetch('/api/plate/'+encodeURIComponent(rid),{cache:'no-store'})).json();
    $('live').classList.remove('off'); $('livet').textContent='실시간';
    if(!d.registered){ if(mode!=='fake') buildFake(); return; }
    render(d);
    const v = await (await fetch('/api/verify?t='+encodeURIComponent(d.token),{cache:'no-store'})).json();
    const sig=$('sig');
    sig.className='sig '+(v.valid?'ok':'bad');
    sig.textContent = v.valid ? `✓ 도시 통합관제 서명 확인 · 토큰 ${d.token.split('.')[1].slice(0,10)}…` : `✗ 서명 검증 실패 (${v.why})`;
  }catch(e){ $('live').classList.add('off'); $('livet').textContent='연결 끊김'; }
}
tick(); setInterval(tick,1000);
</script>
</body></html>"""


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a or a[0] == "serve" or a[0].startswith("--port"):
        port = DEFAULT_PORT
        for x in a:
            if x.startswith("--port="):
                port = int(x.split("=", 1)[1])
        cmd_serve(port)
    elif a[0] == "qr" and len(a) >= 2:
        cmd_qr(a[1], a[2] if len(a) > 2 else None, a[3] if len(a) > 3 else None)
    elif a[0] == "verify" and len(a) == 3:
        sys.exit(cmd_verify(a[1], a[2]))
    else:
        print(__doc__)
        sys.exit(2)
