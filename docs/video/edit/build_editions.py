# 에디션별 최종 합본: 저장소 안의 편집 완료 클립 · 정지 화면 · 명령 캡처만으로 만든다 (다른 PC 의 원본 녹화가 필요 없다).
#   python build_editions.py submit   -> clips/RTU_시연_제출판.mp4  (10분 이하, 과제 요건 5~10분)
#   python build_editions.py full     -> clips/RTU_시연_전체판.mp4  (선택 장면 A · B · C 를 파일이 있을 때만 넣는다)
# 선택 장면 파일(없으면 건너뛰고 알려 준다 - 가짜로 채우지 않는다):
#   A 계량 불일치     clips/A_계량불일치.mp4  또는 captures/cmd_A.png
#   B MicroPython 전송 clips/B_micropython_전송.mp4
#   C 정수장 보안 관제  clips/C_정수장_보안관제.mp4
# build_final.py 는 11:10 판(다른 PC 경로)을 만든 원래 스크립트라 그대로 둔다.
import shutil, subprocess, sys, tempfile
from pathlib import Path
import imageio_ffmpeg

FF = imageio_ffmpeg.get_ffmpeg_exe()
V = Path(__file__).resolve().parent.parent          # docs/video
CL, CAP, ST = V / "clips", V / "captures", V / "stills"
W, H = 1920, 1080
edition = sys.argv[1] if len(sys.argv) > 1 else "submit"
assert edition in ("submit", "full"), "submit 또는 full"
OUT = CL / ("RTU_시연_제출판.mp4" if edition == "submit" else "RTU_시연_전체판.mp4")
if len(sys.argv) > 2:       # 다른 곳에 쓰기 (원래 파일을 재생기가 열고 있어 덮어쓸 수 없을 때)
    OUT = Path(sys.argv[2])

work = Path(tempfile.mkdtemp(prefix="rtu_edit_"))
shutil.copy(r"C:\Windows\Fonts\malgunbd.ttf", work / "font.ttf")   # 맑은 고딕 굵게 (저장소에는 넣지 않는다)
(work / "f0.txt").write_text(
    "무인 배수지 RTU - 원격 단말 보안 시연\n\nESP32 (Wokwi) · 서명 사건 · 서버 탐지 · 대응 · 관제\n\n"
    "모든 장면은 이 PC 안의 시뮬레이션 · 합성 사건 (실제 시설 아님)\n2026-12", encoding="utf-8")
(work / "f9.txt").write_text(
    "끝\n\n소스 · 개발 문서 · 시험 결과는 제출 자료에\n모든 장면은 이 PC 안의 시뮬레이션 · 합성 사건 (실제 시설 아님)", encoding="utf-8")

(work / "f7e.txt").write_text(
    "7e. 같은 필드버스 공격을 관제 대시보드(Grafana)로\n\n수위 실제 vs 보고 · 물질수지 잔차 · 경보 종류별 · 센서 오류 카운터(TEC)\n\n"
    "지표: fieldbus/live/server.py --metrics-port 9106 → Prometheus (시뮬레이션)", encoding="utf-8")

S = edition == "submit"
# 종류: card(글자파일, 초) · img(경로, 초) · vid(경로, 시작, 끝, 배속). 배속은 화면 녹화(무음)에만 쓴다.
CD = CL / "CD_작업분리_전후.mp4"
J = CL / "J_장치_서버_관제.mp4"
parts = [
    ("card", "f0.txt", 4 if S else 6),
    ("img", ST / "A_circuit.png", 6 if S else 8),                           # 1 회로
    ("vid", CL / "B_정상운전_잠금_침입.mp4", 0, 90.80, 1),                    # 2~4
]
if S:   # 5 작업 분리: 'D 분리 전' 구간(62~124초)만 2배속
    parts += [("vid", CD, 0, 62, 1), ("vid", CD, 62, 124, 2), ("vid", CD, 124, 131.03, 1)]
else:
    parts += [("vid", CD, 0, 131.03, 1)]
parts += [
    ("img", CAP / "cmd_E6.png", 7 if S else 12),                            # 6 Modbus 무인증 쓰기 -> 차단
    ("vid", CL / "F_사이드카.mp4", 0, 38.37, 1),                             # 7 사이드카
    ("img", CAP / "cmd_F.png", 7 if S else 12),
    ("vid", CL / "7b_2차고도화_제출본.mp4", 0, 133.00, 1),                    # 7b
]
if S:   # 7c J: 'SLOW_BRUTEFORCE 탐지' 구간(47.75~77.75초)만 2배속
    parts += [("vid", J, 0, 47.75, 1), ("vid", J, 47.75, 77.75, 2), ("vid", J, 77.75, 127.10, 1)]
else:
    parts += [("vid", J, 0, 127.10, 1)]
parts += [("vid", CL / "7d_필드버스_공격확장.mp4", 1.0, 34.0, 1)]             # 7d 필드버스 버스오프 · 사칭 · 물질수지 · ECU 별 키 (2026-12-13)
if not S:   # 전체판만: 7e 같은 공격을 Grafana 로 · 7f 리눅스 SocketCAN(vcan) + candump/cansend (2026-12-13, 제출판은 10분 제한으로 뺌)
    parts += [("card", "f7e.txt", 4), ("vid", CL / "7e_필드버스_Grafana.mp4", 0, 19.1, 1), ("vid", CL / "7f_필드버스_vcan_합친화면.mp4", 1.0, 35.4, 1)]
parts += [("img", CAP / "cmd_E8.png", 7 if S else 10)]                       # 8 서버 탐지

missing = []
def optional(label, video=None, img=None, img_sec=12):
    if video and video.exists():
        parts.append(("vid", video, 0, None, 1)); return
    if img and img.exists():
        parts.append(("img", img, img_sec)); return
    missing.append(label)

if not S:
    optional("A 계량 불일치", CL / "A_계량불일치.mp4", CAP / "cmd_A.png")
    optional("B MicroPython 전송", CL / "B_micropython_전송.mp4")
    optional("C 정수장 보안 관제", CL / "C_정수장_보안관제.mp4")

parts += [
    ("img", ST / "H1_process_ml.png", 7 if S else 10),                      # 9 ML
    ("img", ST / "H2_agent_ml.png", 7 if S else 10),
    ("vid", CL / "I_AI보고서.mp4", 0, 54.93, 2 if S else 1),                  # 9b (제출판은 7d 를 넣으려고 2배속, 12-13)
    ("img", ST / "G1_topology.png", 6 if S else 10),                        # 10 정리
    ("img", ST / "G2_summary.png", 8 if S else 12),
    ("card", "f9.txt", 4 if S else 5),
]

fit = f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:black,fps=30,setsar=1,format=yuv420p"
args, f, i_in, total = [], [], 0, 0.0
for k, p in enumerate(parts):
    if p[0] == "card":
        dur = p[2]
        f.append(f"color=black:s={W}x{H}:d={dur}:r=30,drawtext=fontfile=font.ttf:textfile={p[1]}:fontsize=46:expansion=none:"
                 f"fontcolor=white:line_spacing=16:x=(w-tw)/2:y=(h-th)/2,setsar=1,format=yuv420p[v{k}]")
    elif p[0] == "img":
        dur = p[2]
        args += ["-loop", "1", "-framerate", "30", "-t", str(dur), "-i", str(p[1])]
        f.append(f"[{i_in}:v]trim=0:{dur},setpts=PTS-STARTPTS,{fit}[v{k}]")
        i_in += 1
    else:
        _, src, s, e, sp = p
        args += ["-i", str(src)]
        rng = f"trim=start={s}" + (f":end={e}" if e else "")
        dur = ((e - s) if e else 0) / sp
        f.append(f"[{i_in}:v]{rng},setpts=(PTS-STARTPTS)/{sp},{fit}[v{k}]")
        i_in += 1
    f.append(f"anullsrc=r=48000:cl=stereo,atrim=0:{dur or 60}[a{k}]" if dur else f"anullsrc=r=48000:cl=stereo,atrim=0:60[a{k}]")
    total += dur
n = len(parts)
f.append("".join(f"[v{k}][a{k}]" for k in range(n)) + f"concat=n={n}:v=1:a=1:unsafe=1[v][a]")
subprocess.run([FF, "-hide_banner", "-loglevel", "error", "-y", *args, "-filter_complex", ";".join(f),
                "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-crf", "24", "-preset", "medium", "-pix_fmt", "yuv420p",
                "-c:a", "aac", "-b:a", "64k", "-movflags", "+faststart", str(OUT)], check=True, cwd=work)
print("ok", OUT, "예상 길이", f"{int(total // 60)}:{int(total % 60):02d}")
if missing:
    print("자료가 없어 넣지 못한 선택 장면:", ", ".join(missing))
shutil.rmtree(work, ignore_errors=True)
