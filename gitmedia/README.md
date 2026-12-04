# gitmedia

Showcase media for Ladon.

| File | What it is |
|---|---|
| `ladon-showcase.mp4` | 1:54 walkthrough, 1920×1080, captions burned in |
| `ladon-showcase-nocaptions.mp4` | Same cut without burned-in captions (pair with the .srt/.vtt) |
| `ladon-showcase.en.srt` / `.en.vtt` | Caption tracks |
| `ladon-teaser.gif` | 25 s, 960 px loop for the top of the README |
| `ladon-poster.jpg` | Dashboard still, for a video thumbnail |
| `source/` | Seed data, recorder and caption files used to make all of the above |

## Embedding in the main README

```markdown
![Ladon](gitmedia/ladon-teaser.gif)

[▶ Watch the full walkthrough (1:54)](gitmedia/ladon-showcase.mp4)
```

GitHub doesn't play a repo-relative `.mp4` inline. To get an inline player,
drag the mp4 into an issue or PR comment and paste the
`https://github.com/user-attachments/...` URL it gives you onto its own line
in the README.

## What the video covers

1. Title card
2. Stock `huggingface_hub` against the server: `whoami`, `snapshot_download`, `create_repo`, `upload_folder`, `list_repo_files`
3. Sign-in, dashboard (storage, dedup savings, downloads)
4. Repositories: type filters and search
5. Repository page: files with LFS badges, client snippets, per-group access
6. APT: hosted repo with signed indexes, apt setup line, uploaded packages
7. Settings: remotes (pull-through caches), air-gapped transfer, OIDC SSO, users, groups, API tokens
8. Branding: switching to the Junkyard theme, then dark mode
9. Outro with quick-start commands

## Re-recording

The media is reproducible from `source/`. Start a fresh, empty instance
that serves a UI built for its own origin, then seed, record and assemble:

```bash
cd ladon
(cd frontend && VITE_API_BASE_URL= VITE_V1_BASE_URL= npx vite build --outDir /tmp/ladon-demo-ui)
HF_STORAGE_DIR=/tmp/ladon-demo HF_STATIC_DIR=/tmp/ladon-demo-ui HF_PORT=8095 \
  JWT_SECRET=demo HF_ADMIN_PASSWORD=admin123 HF_SYNC_TICK=0 ./ladon &

cd gitmedia
export LADON_URL=http://127.0.0.1:8095
python3 source/seed.py          # demo users, groups, repos, APT packages, remotes
python3 source/client_demo.py   # the edge-copy repo shown in the terminal scene
npm i --prefix /tmp/rec-tools playwright-core
NODE_PATH=/tmp/rec-tools/node_modules \
CHROME_PATH="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  node source/record.js         # CDP screencast -> work/rec/frames + cues
python3 source/assemble.py      # ffmpeg (with libass) -> mp4, srt/vtt, gif, poster
```

`seed.py` and `client_demo.py` need `huggingface_hub`; `seed.py` builds the
demo `.deb` packages itself, so `dpkg-deb` is not required. `record.js`
works with `playwright` or `playwright-core`; without `CHROME_PATH` it uses
Playwright's own Chromium. `assemble.py` sets `CAPTION_FONT` (default
Helvetica Neue) for burned-in captions. `work/` holds the raw frames and is
not committed.

All the data is synthetic: random weight bytes and example.com users.
