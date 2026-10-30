# Habitus dashboard

The web dashboard: React, TypeScript, Vite, Tailwind CSS, ECharts and Three.js. The Habitus server (`python -m telemetry.gateway`) serves the built files from `frontend/dist`, so production needs only the build.

```bash
npm ci               # install exactly what package-lock.json lists
npm run dev          # development server with hot reload (proxy the API to a running Habitus server)
npm run build        # type-check (tsc -b) and build to dist/
npm run lint         # oxlint (the acceptance tests also run it with --deny-warnings)
```

Layout:

| Path | Contents |
|---|---|
| `src/components/views/` | one file per page (Command centre, Overview, Alerts, Activity, Security, Metrics, Timeline, Logs, Settings, Account) |
| `src/components/` | shared pieces: layout, common controls, device and security widgets |
| `src/context/`, `src/hooks/` | session, theme and telemetry state |
| `src/services/api.ts` | every call to the server; failed requests surface as errors, never as empty data |
| `static/`, `serve.py` | a small dependency-free fallback page and its local static server, covered by the acceptance tests |

The dashboard shows times in the viewer's local time zone, draws missing data as gaps, and treats a failed request as an error rather than as "nothing found".
