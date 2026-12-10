# 클립 B 편집: 원본 녹화에서 네 장면을 잘라 붙이고 아래 띠에 자막
import subprocess, imageio_ffmpeg
FF = imageio_ffmpeg.get_ffmpeg_exe()
SRC = r"C:\Users\zeldaim\Videos\RTU_B2_원본_20261210-0915.mp4"
OUT = r"C:\Users\zeldaim\Videos\RTU_B2_편집.mp4"
W, H, BAR = 1072, 1006, 70
def cap(tf, size=23):
    return f"drawtext=fontfile=font.ttf:textfile={tf}:fontsize={size}:expansion=none:fontcolor=white:x=(w-tw)/2:y={H}+({BAR}-th)/2"
pad = f"pad={W}:{H+BAR}:0:0:black"
segs = [(18, 30, "c1.b2.txt", 1), (30, 44, "c2.b2.txt", 1), (44, 57, "c3.b2.txt", 1), (57, 73, "c4.b2.txt", 1), (73, 96, "c5.b2.txt", 4), (96, 110, "c6.b2.txt", 1)]
f = [f"color=black:s={W}x{H+BAR}:d=3:r=30,{cap('b0.txt', 34).replace(f'y={H}+({BAR}-th)/2', 'y=(h-th)/2')},setsar=1,format=yuv420p[v0]",
     "anullsrc=r=48000:cl=stereo,atrim=0:3[a0]"]
for i, (s, e, tf, sp) in enumerate(segs, 1):
    f.append(f"[0:v]trim={s}:{e},setpts=(PTS-STARTPTS)/{sp},{pad},{cap(tf)},setsar=1,format=yuv420p[v{i}]")
    at = ",atempo=2,atempo=2" if sp == 4 else ""
    f.append(f"[0:a]atrim={s}:{e},asetpts=PTS-STARTPTS{at}[a{i}]")
k = len(segs) + 1      # 첫 테이크(0908)의 래치 해제 장면 - 해상도가 달라 맞춰 넣음
f.append(f"[1:v]trim=108:121,setpts=PTS-STARTPTS,scale={W}:-2,pad={W}:{H}:0:(oh-ih)/2:black,{pad},{cap('c7.b2.txt')},setsar=1,format=yuv420p[v{k}]")
f.append(f"[1:a]atrim=108:121,asetpts=PTS-STARTPTS[a{k}]")
n = len(segs) + 2
f.append("".join(f"[v{i}][a{i}]" for i in range(n)) + f"concat=n={n}:v=1:a=1[v][a]")
subprocess.run([FF, "-hide_banner", "-loglevel", "error", "-y", "-i", SRC, "-i", r"C:\Users\zeldaim\Videos\RTU_B_원본_20261210-0908.mp4", "-filter_complex", ";".join(f),
                "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-crf", "23", "-preset", "medium", "-c:a", "aac", "-b:a", "128k", OUT], check=True)
print("ok", OUT)
