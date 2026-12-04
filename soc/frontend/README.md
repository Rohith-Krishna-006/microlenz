# MicrolenZ front end

The MicrolenZ SOC analyst workspace as a React + TypeScript project. It renders and behaves the same as the approved HTML demo: same screens, fonts, spacing, Mail/Teams notifications, incident windows (half-page, side-by-side compare), explainable-AI analysis and SIR flow.

## Run it

Requirements: Node.js 20.19+ (or 22+) and npm 10+.

```bash
npm install
npm run dev          # http://localhost:5173
```

Other commands (run from the project root):

| Command | What it does |
| --- | --- |
| `npm run dev` | Development server with hot reload |
| `npm run build` | Type-check, then production build into `apps/analyst/dist` |
| `npm run preview` | Serve the production build locally |
| `npm run typecheck` | TypeScript check only |

## Demo data on/off

Settings live in `apps/analyst/.env.development` (copy `.env.example` to `.env` for your own overrides):

| Variable | Meaning |
| --- | --- |
| `VITE_USE_MOCK_DATA` | `true` = built-in demo incidents, Mail/Teams messages, statistics and SOC overview. `false` = no demo data at all; screens show real data from the API, or empty states ("No incidents available", "No messages", zero counts) until it is connected. |
| `VITE_API_BASE_URL` | Backend base URL, e.g. `https://api.microlenz.example/v1`. Leave empty until the backend exists. |
| `VITE_DEFAULT_ANALYST_NAME` | Name shown for the signed-in analyst until Microsoft Entra ID sign-in is connected. |

All demo data sits in `apps/analyst/src/data/mock/` and is only loaded when `VITE_USE_MOCK_DATA=true`. The demo and live audit trails are stored under separate keys, so demo entries never mix with real ones.

## Technology

| Layer | Technology |
| --- | --- |
| Framework | React 19 with TypeScript |
| Build tool | Vite 7 (Node.js) |
| Shared packages | `packages/ui`, `packages/charts`, `packages/api-client`, `packages/auth`, `packages/config` (npm workspaces) |
| Routing | React Router 7 (hash routes: `#/incidents`, `#/escalated`, …) |
| Server state | TanStack Query 5 |
| App state | Zustand 5 |
| Styling | Tailwind CSS 4 |
| Components | shadcn/ui (Radix UI) |
| Charts | ECharts 5.6 via `echarts-for-react`, with ECharts-GL registered for 3D charts |

### How the existing look is preserved

The workspace keeps its original stylesheets (`apps/analyst/src/styles/app.css` and `workspace-overrides.css`), so every font, colour and spacing value is unchanged. Tailwind and shadcn/ui are installed and ready for new screens:

- Tailwind's preflight (CSS reset) is deliberately **not** loaded, because it would change the existing spacing. Tailwind utilities and theme tokens are available.
- shadcn's colour tokens (`bg-primary`, `border`, `text-muted-foreground`, …) are mapped onto the MicrolenZ variables (`--primary`, `--border`, …) in `packages/ui/src/styles.css`. New shadcn components therefore match the existing palette.
- Ready-made shadcn components: `Button`, `Dialog`, `Tooltip` (import from `@microlenz/ui`). `components.json` is configured, so `npx shadcn@latest add <component>` adds more.

Before delivery, every main screen and modal was compared against the approved HTML demo in Chrome at 1440×900. All were pixel-identical:

- **Pages:** Dashboard, My Queue, Escalations, Incident Reports, Audit Trail, Settings.
- **Notifications:** the bell dropdown and the full Notifications page.
- **Incident windows:** all five tabs, side-by-side compare, collapsed menu.
- **Modals:** Transfer, Escalate, Resolve, Escalate to SME, SIR.

## Project structure

```
apps/analyst/                 SOC analyst workspace (Vite app)
  index.html                  Entry HTML (applies saved theme/size before React starts)
  public/favicon.svg
  src/
    main.tsx                  Bootstraps React
    app/                      App root and route table (router.tsx)
    pages/                    One file per page: Dashboard, My Queue, Escalations, Incident Reports, Audit Trail, Notifications, Settings
    components/
      layout/                 AppShell, AppHeader (search, settings, bell), Sidebar, SettingsPanel
      dashboard/              Incident activity overview (typewriter, 30-min updates), Client Statistics, charts
      queue/                  My Queue filters and table
      incident/               Incident windows, tabs (Overview, AI verdict, Evidence, Analysis, SIR), affected entities, explainable AI
      modals/                 Transfer, Escalate, Resolve, SME review, escalation updates, SIR email/editor
      notifications/          Bell dropdown and Mail/Teams feed
      common/                 Icon, badges, page header, modal, toast, info tip
    domain/                   Business rules: verdicts, escalations, investigation analysis, statistics, SIR building
    services/
      workspaceApi.ts         Data access used by TanStack Query (demo or API)
      workspaceDb.ts          In-browser workspace store and change notifications
      actions/                Claim, transfer, escalate, resolve, SME decisions, SIR actions, Ask AI
      notifications.ts        Outlook/Teams messages (demo or API)
      overviewFeed.ts         Whole-SOC 24-hour overview (demo or API)
      auditLog.ts             Analyst audit trail
    store/                    Zustand app store (UI state, filters, modals, settings)
    hooks/                    useWorkspace, useIncidentActions, useApplySettings
    data/mock/                All demo data (only loaded when VITE_USE_MOCK_DATA=true)
    types/domain.ts           Domain types, with every short field name documented
    styles/                   Original workspace CSS + Tailwind/shadcn entry
    assets/                   Logos, SVG icon sprite, fonts (Inter, Exo 2)
packages/
  config/                     Environment configuration (mock switch, API URL)
  auth/                       Current user + access-token provider hook (for MSAL / Entra ID later)
  api-client/                 Fetch wrapper with bearer token + endpoint list
  charts/                     ECharts + ECharts-GL + React wrapper
  ui/                         shadcn/ui components, cn() helper, Tailwind theme
```

## Connecting the backend

Live mode (`VITE_USE_MOCK_DATA=false` with `VITE_API_BASE_URL` set) calls these endpoints, defined in `packages/api-client/src/index.ts`:

| Endpoint | Returns | Used by |
| --- | --- | --- |
| `GET /analyst/workspace` | `{ incidents, notifications, reports, sirs, shots }`: the shapes in `src/types/domain.ts` | Every page (refreshed every 60 s) |
| `GET /analyst/notifications` | `InboxMessage[]` (Outlook + Teams) | Bell and Notifications page |
| `GET /soc/overview` | `{ tp, fp, nw, pend }` for the last 24 h, whole SOC | Incident activity overview |

Analyst actions (claim, transfer, escalate, resolve, SME decisions, SIR) update the in-browser workspace through `src/services/actions/*`. When the backend endpoints for those actions are defined, each function there is the single place to add the API call.

Sign-in: call `setTokenProvider()` from `@microlenz/auth` with your MSAL token function, and every API request will send `Authorization: Bearer …`.

## Notes

- **ECharts version:** ECharts is pinned to 5.6.0 to keep the charts pixel-identical. `npm audit` reports a moderate advisory for ECharts below 6.1 (tooltip HTML handling). The charts only render the workspace's own numbers, but plan to move to ECharts 6 and re-check the charts.
- **Harmless dev warning:** in development only, the browser console shows `geo3D exists.` from ECharts-GL's registration. Production builds don't show it.
- **Code origin:** the source was recovered from the approved demo build and reorganised into this structure. Files, components, functions and props have descriptive names, and the domain types are documented. Some function bodies still use short local variable names from the recovery; rename them as you work in each file.
