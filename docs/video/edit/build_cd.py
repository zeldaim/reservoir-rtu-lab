# 클립 C · D 편집: 작업 분리 후(C) / 전(D) 비교. 원본 한 녹화에 C 실행 → 설정 변경 → D 실행이 들어 있다
import subprocess, imageio_ffmpeg
FF = imageio_ffmpeg.get_ffmpeg_exe()
SRC = r"C:\Users\zeldaim\Videos\RTU_CD_원본_20261210-0926.mp4"
OUT = r"C:\Users\zeldaim\Videos\RTU_CD_편집.mp4"
W, H, BAR = 1234, 1092, 70
TXT = {
    "cd0.txt": "클립 C · D · 통신을 따로 떼면 제어가 멈추지 않는가 (Wokwi · MicroPython)",
    "cd1.txt": "C 준비: ENV_READ_MS = 600000 (온습도 읽기 영향 빼기) · NET_IN_LOOP = False (작업 분리)",
    "cd2.txt": "C 분리 후: 가짜 전송 1건 = 약 2초 걸려도 공정 간격 process = 210~272ms 유지 (2배속)",
    "cd3.txt": "D 준비: NET_IN_LOOP = True 로 바꿔 다시 실행 (사건을 만든 작업이 전송 끝까지 기다림)",
    "cd4.txt": "D 분리 전: 사건(PLANT_TEL)이 있던 창은 process 2,095 · 2,142ms - 그동안 입력도 2,033ms 멈춤",
    "cd5.txt": "process 최대 간격 (목표 200ms)\n\nC 분리 후          210 ~ 272 ms\nD 분리 전 (사건 있는 창)   2,095 ~ 2,142 ms\nD 분리 전 (사건 없는 창)     211 ~ 256 ms\n\n같은 날 Wokwi 실측 · 시뮬레이터 값",
}
for k, v in TXT.items():
    open(k, "w", encoding="utf-8").write(v)


def cap(tf, size=23):
    return f"drawtext=fontfile=font.ttf:textfile={tf}:fontsize={size}:expansion=none:fontcolor=white:x=(w-tw)/2:y={H}+({BAR}-th)/2"


def card(tf, size, dur, i):
    return (f"color=black:s={W}x{H+BAR}:d={dur}:r=30,drawtext=fontfile=font.ttf:textfile={tf}:fontsize={size}:expansion=none:"
            f"fontcolor=white:line_spacing=12:x=(w-tw)/2:y=(h-th)/2,setsar=1,format=yuv420p[v{i}]",
            f"anullsrc=r=48000:cl=stereo,atrim=0:{dur}[a{i}]")


pad = f"pad={W}:{H+BAR}:0:0:black"
segs = [(22, 38, "cd1.txt", 1), (38, 100, "cd2.txt", 2), (106, 118, "cd3.txt", 1), (138, 200, "cd4.txt", 1)]
f = list(card("cd0.txt", 34, 3, 0))
for i, (s, e, tf, sp) in enumerate(segs, 1):
    f.append(f"[0:v]trim={s}:{e},setpts=(PTS-STARTPTS)/{sp},{pad},{cap(tf)},setsar=1,format=yuv420p[v{i}]")
    at = ",atempo=2" if sp == 2 else ""
    f.append(f"[0:a]atrim={s}:{e},asetpts=PTS-STARTPTS{at}[a{i}]")
k = len(segs) + 1
f += list(card("cd5.txt", 36, 7, k))
n = k + 1
f.append("".join(f"[v{i}][a{i}]" for i in range(n)) + f"concat=n={n}:v=1:a=1[v][a]")
subprocess.run([FF, "-hide_banner", "-loglevel", "error", "-y", "-i", SRC, "-filter_complex", ";".join(f),
                "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-crf", "23", "-preset", "medium", "-c:a", "aac", "-b:a", "128k", OUT], check=True)
print("ok", OUT)
