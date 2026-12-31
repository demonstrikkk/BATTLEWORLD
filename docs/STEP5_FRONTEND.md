# BATTLEWORLD Step 5 - Arena Frontend

Status: implemented and verified. The frontend is a React + Vite + TypeScript
application with a complete simulated Arena flow, deterministic seed records,
and an explicit unavailable live transport. Frontend tests pass (`9/9`), the
production build succeeds, and the complete backend baseline remains green
(`155 passed`). No live Arena Runner, live event transport, or live approval
endpoint is implemented in this repository.

Authoritative directory:

- `frontend/`
- `frontend/src/services/mockArenaGateway.ts`
- `frontend/src/services/liveArenaGateway.ts`
- `frontend/src/state/battleReducer.ts`
- `frontend/src/test/App.test.tsx`
- `frontend/src/services/mockArenaGateway.test.ts`

## 1. Stack and Commands

- React `19.3.1` + React Router `7.18.8`
- Vite `8.4.6` + TypeScript `7.1.2`
- Vitest `5.1.2` + Testing Library + jsdom
- Local fonts via `@fontsource/orbitron` and `@fontsource-variable/manrope`

Run from `frontend/`:

```powershell
npm install
npm run dev        # local Vite development server
npm test           # 9 Vitest tests
npm run build      # tsc --noEmit && vite build
npm run preview    # preview the production build
```

`npm run build` outputs `frontend/dist/`. The app is client-side routed; SPA
route fallback is handled by Vite dev/preview servers.

## 2. Modes and Honesty Contract

The frontend exposes two transport modes through `ArenaGateway`:

| Mode | Implementation | Behavior |
|---|---|---|
| `mock` | `MockArenaGateway` | Deterministic local simulation with no network calls, seed archive records, timed battle events, Gate 1, Gate 2, and local approval handling |
| `live` | `LiveArenaGateway` | Explicitly unavailable stub; emits `LIVE ARENA UNAVAILABLE` / `simulation_error` and rejects approval requests instead of fabricating live backend behavior |

Mode is selected by `createArenaGateway()`; set `VITE_ARENA_MODE=live` to select
the live stub. The mode badge, arena banner, archive labels, and approval panel
all state clearly when data is simulated. Approval controls remain disabled in
live mode until a real approval API exists.

## 3. Routes

| Route | View | Purpose |
|---|---|---|
| `/` | `LandingPage` | Cinematic introduction, combatant dossiers, protocol, four phases, dual verification gates, evidence chain, and entry into the arena |
| `/arena` | `ArenaPage` | Battlefield, global HP HUD, agent panels, Battle Core, command console, verification gates, activity timeline, approval flow, and archive links |
| `/history` | `HistoryPage` | Investigation history with outcome filters and aggregate counts |
| `/patches` | `PatchLogsPage` | Patch attempts across battles with status and vulnerability filters |
| `/approvals` | `ApprovalsPage` | Human authorization history and decision state |
| `/vulnerabilities` | `VulnerabilitiesPage` | V01-V12 matrix grouped by escalation phase |
| `/vulnerabilities/:vulnerabilityId` | `VulnerabilityDetailPage` | Full vulnerability brief, evidence identifier, legitimate behavior, and remediation expectations |
| `/results` | `ResultsPage` | Completed battle reports with outcome, HP, phase, exploits, accepted patches, and max strike chain |
| `*` | `NotFoundPage` | Explicit not-found route |

The logo links to `/`. `BattleProvider` wraps the routed views and persists the
current simulated session while navigating between the arena and record pages.

## 4. Design System and Assets

- Dark cinematic battlefield palette: void/charcoal panels, crimson for
  EMPEROR DOOM, electric blue/cyan and silver for NOMAD GLADIATOR, and restrained
  gold for operator actions.
- Reusable layout and effects in `frontend/src/styles/`:
  `global.css`, `landing.css`, `arena.css`, and `records.css`.
- Original inline SVG combatant artwork:
  `frontend/src/assets/emperor-doom.svg` and
  `frontend/src/assets/nomad-gladiator.svg`.
- Core visual components include `AgentCharacter`, `BattleField`, `BattleCore`,
  `BattleHud`, `AgentStatus`, `AttackTimeline`, `VerificationGate`,
  `CommandConsole`, `ApprovalPanel`, and `MissionHistory`.
- Accessibility and motion: skip link, semantic landmarks, labelled regions,
  focus-visible outlines, `aria-live` mission feed, keyboard-accessible controls,
  explicit button disabled states, and `prefers-reduced-motion` overrides that
  neutralize animations and smooth scrolling.
- Responsive layout verified at desktop and 390px mobile widths without
  horizontal document overflow.

## 5. Mock Battle Semantics

`MockArenaGateway` is deterministic and locally generated:

- Command includes `"drill"`, `"defensive"`, or `"harden"`:
  - Scenario: `defense-drill`
  - Engaged vulnerabilities: `V01`, `V04`, `V08`, `V12`
  - Outcome: `VICTORY`, `blueHpRemaining: 50`
  - `exploitsLanded: 4`, `patchesAccepted: 4`, `maxStrikeChain: 1`
  - Each accepted patch is followed by an `ATTACK_BLOCKED` replay.
- Other commands:
  - Scenario: `full-audit`
  - Escalates through V01-V10 until Blue HP reaches 0 at V10
  - Outcome: `DEFEAT`, `blueHpRemaining: 0`
  - `exploitsLanded: 10`, `patchesAccepted: 9`, `maxStrikeChain: 10`
- V04 requires human approval. Its first patch passes Gate 1 but fails Gate 2,
  then a revised attempt is verified by both gates.
- V10 requires human approval and is shown as a simulated diagnostic response;
  it is never executed against a real system.
- Rejecting V04 records the rejection, reverts the patch, restores inconclusive
  gate state, and triggers a revised patch and new approval request.
- Failed gates emit `patch_activity` updates so the feed and patch state show
  the failed attempt before revision.
- Blocked exploit replays reset the consecutive strike chain to `00`.
- The archive is pre-populated with deterministic seed battles, patches, and
  approvals; completed local simulations are added to the same in-memory store.
- Fresh Vite page reload resets mock in-memory records to the deterministic
  seeds; there is no server-side persistence.

## 6. Automated Verification

Frontend:

- `src/services/mockArenaGateway.test.ts` covers full-audit defeat, defense-drill
  victory with strike-chain reset, V04 gate failure/revision, approval rejection
  and revision, and record updates.
- `src/test/App.test.tsx` covers landing and navigation, complete simulated
  defense drill with approval, HUD state, session persistence across History and
  Arena navigation, live-mode unavailable behavior, history filters, vulnerability
  detail rendering, and record views.
- Result: `2` test files, `9` tests passed.

Backend regression after frontend completion:

```powershell
python -m pytest -q
# 155 passed
```

Browser verification:

- Production preview checked with headless Chrome at 1440px desktop and 390px
  mobile widths.
- Landing, Arena, History, Vulnerabilities, and Results checked for layout and
  horizontal overflow.
- Live browser smoke test clicked the Defense drill prompt, observed the V04
  approval panel with enabled Approve/Reject actions, approved the patch, and
  observed `BLUE VICTORY` with 50 HP, strike chain reset, and no console errors.

## 7. Scope Boundaries and Remaining Work

- Live Arena Runner integration is intentionally not implemented. The live
  transport is an explicit stub, not a mock pretending to be live.
- No WebSocket/SSE event stream or backend approval API exists yet.
- No backend persistence is wired to the frontend; archive state is local
  deterministic mock data.
- Docker daemon was unavailable during implementation, so container runtime
  verification remains outstanding on a machine with Docker running.
- Future live integration should implement `ArenaGateway` against the Arena
  Runner and approval APIs without changing the view-layer components or
  honesty labels.
