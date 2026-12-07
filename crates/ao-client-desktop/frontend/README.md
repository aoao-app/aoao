# aoao desktop frontend

Vue 3 + Vite surface for the Tauri v2 shell. No UI framework, no router, no
state library: one composable store (`src/store.js`) plus SFC props/emits.

```sh
npm install
npm run dev     # http://localhost:5173 (tauri dev calls this)
npm run build   # -> dist/ (tauri.conf.json frontendDist is ../frontend/dist)
```

Every backend call is a semantic Tauri command from `../src/main.rs`; the
WebView never asks for a signature, plaintext key or key export.

Opening `http://localhost:5173` in a plain browser without Tauri enables the
dev-only IPC stub in `src/mock.js` (sample data, banner shown). It is excluded
from production builds.

## Layout

Single page: session rail + message stream, with a right-side slide-over
drawer for details (members, devices, access points, treaty, invite approval).
The drawer is the only secondary surface; there is no third column and no
settings page.
