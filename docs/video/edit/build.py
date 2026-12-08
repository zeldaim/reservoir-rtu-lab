import subprocess
FF = r"C:\Users\zeldaim\AppData\Roaming\Python\Python315\site-packages\imageio_ffmpeg\binaries\ffmpeg-win-x86_64-v9.0.2.exe"
SRC = r"C:\Users\zeldaim\AppData\Local\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\TempState\Recordings\20261208-1145-00.3338659.mp4"
W, H, BG = 1920, 1096, "0x0b1220"
def dt(tf, size, y, box=True):
    b = ":box=1:boxcolor=black@0.65:boxborderw=18" if box else ""
    return f"drawtext=fontfile=font.ttf:textfile={tf}:fontsize={size}:expansion=none:fontcolor=white:x=(w-tw)/2:y={y}{b}"
norm = f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:color={BG},setsar=1,fps=30,format=yuv420p"
inputs = ["-f", "lavfi", "-t", "4", "-i", f"color=c={BG}:s={W}x{H}:r=30",
          "-i", SRC,
          "-loop", "1", "-t", "8", "-i", "cmd_S1.png",
          "-loop", "1", "-t", "8", "-i", "cmd_S4.png",
          "-loop", "1", "-t", "8", "-i", "cmd_S6.png"]
fc = ";".join([
    f"[0:v]{dt('title.txt',72,'h/2-110',False)},{dt('sub.txt',34,'h/2+10',False)},format=yuv420p,setsar=1[t]",
    f"[1:v]trim=0:31,setpts=PTS-STARTPTS,{norm},{dt('l1.txt',34,'h-th-36')}[a]",
    f"[1:v]trim=31:51,setpts=PTS-STARTPTS,{norm},{dt('l4.txt',34,'h-th-36')}[b]",
    f"[1:v]trim=51:105,setpts=PTS-STARTPTS,{norm},{dt('l6.txt',34,'h-th-36')}[c]",
    f"[2:v]{norm},{dt('c1.txt',40,'40')}[s1]",
    f"[3:v]{norm},{dt('c4.txt',40,'40')}[s4]",
    f"[4:v]{norm},{dt('c6.txt',36,'40')}[s6]",
    "[t][a][s1][b][s4][c][s6]concat=n=7:v=1:a=0[out]"])
cmd = [FF, "-v", "error", "-y", *inputs, "-filter_complex", fc, "-map", "[out]", "-c:v", "libx264", "-preset", "medium",
       "-crf", "22", "-movflags", "+faststart", r"C:\Users\zeldaim\Videos\RTU_2차고도화_시연_제출.mp4"]
r = subprocess.run(cmd, capture_output=True, text=True)
print(r.returncode, r.stderr[-1500:])
