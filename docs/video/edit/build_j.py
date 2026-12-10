# 클립 J 편집: Wokwi C++ 장치 -> 서명 사건 -> 서버 탐지 · 대응 -> Grafana. 두 테이크 (수위 = 테이크 2, PIN = 테이크 1)
import subprocess, imageio_ffmpeg
FF = imageio_ffmpeg.get_ffmpeg_exe()
REC = r"C:\Users\zeldaim\AppData\Local\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\TempState\Recordings"
T1 = REC + r"\20261210-1139-01.4786804.mp4"   # PIN 시도 · 서버 탐지 (LEVEL_TEL 없는 판)
T2 = REC + r"\20261210-1208-52.2136091.mp4"   # 수위 30초 보고 (LEVEL_TEL 고친 판)
OUT = r"C:\Users\zeldaim\Videos\RTU_J_편집.mp4"
W, H, BAR = 1600, 952, 70
TXT = {
    "j0.txt": "클립 J · 실제 장치 연동\nWokwi C++ (실제 Wi-Fi) → HMAC 서명 사건 → 터널 → 서버 탐지 · 대응 → Grafana",
    "j1.txt": "고친 뒤 다시 실행: 수위를 30초마다 보고 (LEVEL_TEL) - 대시보드 수위가 장치를 따라간다 (3배속)",
    "j2.txt": "장치 자체 방어: 60초에 PIN 5번 틀리면 30초 잠금 (LOCKOUT) - 사건은 서버로도 간다 (2배속)",
    "j3.txt": "잠금을 피해 천천히: 60초에 4번 이하로 계속 시도 - 장치 규칙에는 안 걸린다 (8배속)",
    "j4.txt": "서버: 30분에 PIN 실패 10회 → SLOW_BRUTEFORCE 탐지 → 운전원 알림 (NOTIFY)",
    "j5.txt": ("J 결과 (2026-12-10, Wokwi 실측)\n\n"
               "전송 63건 모두 status 200 · 실패 0\n"
               "수위 30초 주기 보고 → 관제 수위가 낡지 않음\n"
               "PIN 5회 연속 → 장치가 잠금\n"
               "느린 시도 30분 10회 → 서버가 탐지 · 운전원 알림\n\n"
               "대응이 알림뿐인 이유: 현장 키패드라 서버가 막을 수단이 없다"),
}
for k, v in TXT.items():
    open(k, "w", encoding="utf-8").write(v)


def cap(tf, size=30):
    return f"drawtext=fontfile=font.ttf:textfile={tf}:fontsize={size}:expansion=none:fontcolor=white:x=(w-tw)/2:y={H}+({BAR}-th)/2"


def card(tf, size, dur, i):
    return (f"color=black:s={W}x{H+BAR}:d={dur}:r=30,drawtext=fontfile=font.ttf:textfile={tf}:fontsize={size}:expansion=none:"
            f"fontcolor=white:line_spacing=14:x=(w-tw)/2:y=(h-th)/2,setsar=1,format=yuv420p[v{i}]",
            f"anullsrc=r=48000:cl=stereo,atrim=0:{dur}[a{i}]")


# (입력, 시작, 끝, 자막, 배속)
segs = [(0, 300, 360, "j2.txt", 2), (0, 380, 490, "j3.txt", 8), (0, 490, 520, "j4.txt", 1), (1, 0, 124, "j1.txt", 3)]   # 찍은 순서대로
f = list(card("j0.txt", 40, 4, 0))
for i, (src, s, e, tf, sp) in enumerate(segs, 1):
    f.append(f"[{src}:v]trim={s}:{e},setpts=(PTS-STARTPTS)/{sp},fps=30,scale={W}:{H},pad={W}:{H+BAR}:0:0:black,{cap(tf)},setsar=1,format=yuv420p[v{i}]")
    f.append(f"anullsrc=r=48000:cl=stereo,atrim=0:{(e - s) / sp}[a{i}]")   # 화면 녹화라 소리 없음
k = len(segs) + 1
f += list(card("j5.txt", 38, 8, k))
n = k + 1
f.append("".join(f"[v{i}][a{i}]" for i in range(n)) + f"concat=n={n}:v=1:a=1[v][a]")
subprocess.run([FF, "-hide_banner", "-loglevel", "error", "-y", "-i", T1, "-i", T2, "-filter_complex", ";".join(f),
                "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-crf", "23", "-preset", "medium", "-c:a", "aac", "-b:a", "128k", OUT], check=True)
print("ok", OUT)
