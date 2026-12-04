#!/usr/bin/env python3
"""Turns a recording (work/rec/frames + frames.json + cues.json written by
record.js) into the published media:

  ladon-showcase.mp4             captions burned in
  ladon-showcase-nocaptions.mp4  same cut, clean
  ladon-showcase.en.srt / .vtt   caption tracks
  ladon-teaser.gif               25 s loop, 960 px wide
  ladon-poster.jpg               dashboard still

Usage: python3 source/assemble.py [rec_dir] [out_dir]   (needs ffmpeg with libass)
"""
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "work", "rec")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..")
FONT = os.environ.get("CAPTION_FONT", "Helvetica Neue")
GAP = 0.27  # seconds between consecutive captions


def run(*args):
    subprocess.run(args, check=True)


def stamp(t, sep):
    h, rem = divmod(max(t, 0), 3600)
    m, s = divmod(rem, 60)
    return f"{int(h):02d}:{int(m):02d}:{int(s):02d}{sep}{int(round((s % 1) * 1000)) % 1000:03d}"


def ass_stamp(t):
    h, rem = divmod(max(t, 0), 3600)
    m, s = divmod(rem, 60)
    return f"{int(h)}:{int(m):02d}:{s:05.2f}"


def main():
    meta = json.load(open(os.path.join(REC, "frames.json")))
    frames, end = meta["frames"], meta["end"]
    cues = json.load(open(os.path.join(REC, "cues.json")))

    # Captions: each cue lasts until the next one starts (an empty text ends the run).
    spans = []
    for i, c in enumerate(cues):
        if not c["text"]:
            continue
        stop = cues[i + 1]["t"] - GAP if i + 1 < len(cues) else end
        spans.append((c["t"], max(stop, c["t"] + 1.0), c["text"]))
    srt = "".join(f"{i}\n{stamp(a, ',')} --> {stamp(b, ',')}\n{t}\n\n" for i, (a, b, t) in enumerate(spans, 1))
    vtt = "WEBVTT\n\n" + "".join(f"{stamp(a, '.')} --> {stamp(b, '.')}\n{t}\n\n" for a, b, t in spans)
    ass = (
        "[Script Info]\nScriptType: v4.00+\nPlayResX: 1920\nPlayResY: 1080\nWrapStyle: 0\n\n"
        "[V4+ Styles]\nFormat: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding\n"
        f"Style: Cap,{FONT},40,&H00FFFFFF,&H00FFFFFF,&H28140F0B,&H00000000,0,0,0,0,100,100,0,0,3,16,0,2,120,120,64,1\n\n"
        "[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
        + "".join(f"Dialogue: 0,{ass_stamp(a)},{ass_stamp(b)},Cap,,0,0,0,,{{\\fad(220,180)}}{t}\n" for a, b, t in spans)
    )
    open(os.path.join(OUT, "ladon-showcase.en.srt"), "w").write(srt)
    open(os.path.join(OUT, "ladon-showcase.en.vtt"), "w").write(vtt)
    open(os.path.join(HERE, "caps.ass"), "w").write(ass)

    # Screencast frames arrive at a variable rate: hold each one until the next.
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as lst:
        for i, f in enumerate(frames):
            nxt = frames[i + 1]["t"] if i + 1 < len(frames) else end
            lst.write(f"file '{os.path.join(os.path.abspath(REC), 'frames', f['name'])}'\nduration {max(nxt - f['t'], 1 / 60):.4f}\n")
        lst.write(f"file '{os.path.join(os.path.abspath(REC), 'frames', frames[-1]['name'])}'\n")
        listfile = lst.name
    base = ["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", listfile]
    enc = ["-r", "30", "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-pix_fmt", "yuv420p", "-movflags", "+faststart"]
    scale = "scale=1920:1080:flags=lanczos,setsar=1"
    clean = os.path.join(OUT, "ladon-showcase-nocaptions.mp4")
    run(*base, "-vf", scale, *enc, clean)
    run("ffmpeg", "-y", "-loglevel", "error", "-i", clean, "-vf", f"ass={os.path.join(HERE, 'caps.ass')}", *enc, os.path.join(OUT, "ladon-showcase.mp4"))

    # Teaser: 25 s from the sign-in scene, palette-optimised GIF.
    start = next((a for a, _, t in spans if t.startswith("Sign in")), 0.0)
    gif = os.path.join(OUT, "ladon-teaser.gif")
    vf = "fps=12,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle"
    run("ffmpeg", "-y", "-loglevel", "error", "-ss", f"{start:.2f}", "-t", "25", "-i", clean, "-vf", vf, "-loop", "0", gif)

    # Poster: the dashboard, a moment after it appears.
    dash = next((a for a, _, t in spans if "dashboard" in t.lower()), 30.0)
    run("ffmpeg", "-y", "-loglevel", "error", "-ss", f"{dash + 1.6:.2f}", "-i", clean, "-frames:v", "1", "-q:v", "3", os.path.join(OUT, "ladon-poster.jpg"))
    os.unlink(listfile)
    print(f"{len(frames)} frames, {end:.1f} s, {len(spans)} captions -> {os.path.abspath(OUT)}")


if __name__ == "__main__":
    main()
