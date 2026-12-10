# 최종 합본: 대본 순서(1 회로 → 2~4 B → 5 C·D → 6 Modbus → 7 사이드카 → 7b → 7c J → 8 서버 탐지 → 9 ML → 9b AI 보고서 → 10 정리)
# 모든 조각을 1920x1080 · 30fps 로 맞추고(비율 유지 + 검은 여백) 무음 오디오를 붙여 이어 붙인다.
import subprocess, imageio_ffmpeg
FF = imageio_ffmpeg.get_ffmpeg_exe()
V = r"C:\Users\zeldaim\Videos"
R = r"D:\reservoir-rtu-lab\docs\video"
ST = r"C:\Users\zeldaim\Videos\rtu_edit\stills"
OUT = V + r"\RTU_시연_최종.mp4"
W, H = 1920, 1080

open("f0.txt", "w", encoding="utf-8").write(
    "무인 배수지 RTU - 원격 단말 보안 시연\n\nESP32 (Wokwi) · 서명 사건 · 서버 탐지 · 대응 · 관제\n\n"
    "모든 장면은 이 PC 안의 시뮬레이션 · 합성 사건 (실제 시설 아님)\n2026-12")
open("f9.txt", "w", encoding="utf-8").write(
    "끝\n\n소스 · 개발 문서 · 시험 결과는 제출 자료에\n모든 장면은 이 PC 안의 시뮬레이션 · 합성 사건 (실제 시설 아님)")

# (종류, 경로 또는 글자 파일, 길이 초)
parts = [
    ("card", "f0.txt", 6),
    ("img", ST + r"\A_circuit.png", 8),                      # 1 회로
    ("vid", V + r"\RTU_B2_편집.mp4", 90.80),                  # 2~4 정상 운전 · 잠금 · 침입 · 급변
    ("vid", V + r"\RTU_CD_편집.mp4", 131.03),                 # 5 작업 분리 전 · 후
    ("img", R + r"\captures\cmd_E6.png", 12),                # 6 Modbus 무인증 쓰기 -> 차단
    ("vid", R + r"\clips\F_사이드카.mp4", 38.37),              # 7 사이드카
    ("img", R + r"\captures\cmd_F.png", 12),
    ("vid", R + r"\clips\7b_2차고도화_제출본.mp4", 133.00),     # 7b 센서 위조 · 명령 주입 · 통신 단절
    ("vid", V + r"\RTU_J_편집.mp4", 127.10),                  # 7c 장치 -> 서버 -> 대시보드
    ("img", R + r"\captures\cmd_E8.png", 10),                # 8 서버 탐지 · 사고 보고서
    ("img", ST + r"\H1_process_ml.png", 10),                 # 9 ML
    ("img", ST + r"\H2_agent_ml.png", 10),
    ("vid", R + r"\clips\I_AI보고서.mp4", 54.93),              # 9b 생성형 AI 보고서
    ("img", ST + r"\G1_topology.png", 10),                   # 10 정리
    ("img", ST + r"\G2_summary.png", 12),
    ("card", "f9.txt", 5),
]

fit = f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:black,fps=30,setsar=1,format=yuv420p"
args, f, i_in = [], [], 0
for k, (kind, src, dur) in enumerate(parts):
    if kind == "card":
        f.append(f"color=black:s={W}x{H}:d={dur}:r=30,drawtext=fontfile=font.ttf:textfile={src}:fontsize=46:expansion=none:"
                 f"fontcolor=white:line_spacing=16:x=(w-tw)/2:y=(h-th)/2,setsar=1,format=yuv420p[v{k}]")
    else:
        if kind == "img":
            args += ["-loop", "1", "-framerate", "30", "-t", str(dur), "-i", src]
        else:
            args += ["-i", src]
        f.append(f"[{i_in}:v]trim=0:{dur},setpts=PTS-STARTPTS,{fit}[v{k}]")
        i_in += 1
    f.append(f"anullsrc=r=48000:cl=stereo,atrim=0:{dur}[a{k}]")
n = len(parts)
f.append("".join(f"[v{k}][a{k}]" for k in range(n)) + f"concat=n={n}:v=1:a=1[v][a]")
subprocess.run([FF, "-hide_banner", "-loglevel", "error", "-y", *args, "-filter_complex", ";".join(f),
                "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-crf", "24", "-preset", "medium", "-pix_fmt", "yuv420p", "-color_range", "tv",
                "-c:a", "aac", "-b:a", "64k", "-movflags", "+faststart", OUT], check=True)
print("ok", OUT, "예상 길이", round(sum(p[2] for p in parts)), "초")
