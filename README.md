# Tencent PAK Tool — Vercel Edition

Web port of the BeyzaStudios PUBG/PAK tool. Focus: game patch files.

## Endpoints
- `POST /api/info` — PAK metadata
- `POST /api/list` — file paths
- `POST /api/extract` — extract to ZIP
- `POST /api/unlock` — remove key (decrypt everything)
- `POST /api/create` — new PAK without key
- `POST /api/inject` — replace/add files
- `POST /api/patch` — auto-patch with modskin.txt

## Deploy
1. Push to GitHub
2. Vercel → New Project → pick repo → Framework: Other → Deploy

## Limits
Upload 100 MB · Download 4.5 MB (Hobby) / 10 MB (Pro) · Timeout 10s (Hobby) / 60s (Pro)
