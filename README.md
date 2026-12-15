# CALLISTO ECHO

Frontend: Next.js (App Router) · TypeScript · Tailwind CSS v4 · ESLint · Lucide React

## Commands

```bash
npm install
npm run dev        # http://localhost:3000
npm run typecheck  # tsc --noEmit
npm run lint
npm test           # logic tests (node:test, Node 22.6+)
npm run test:neia  # Native Browser tests (needs Chrome, else browser tests skip)
npm run build
```

## Structure

- `app/` routes, layout, global CSS
- `components/ui/` primitive UI components
- `components/layout/` layout components
- `hooks/` custom React hooks
- `lib/` utilities
- `types/` shared TypeScript types
- `config/` app configuration
- `public/` static assets
- `tests/` logic tests (`node:test`, no extra dependencies)
- `docs/` phase reports
- `neia/` Native Agentic Browser ([architecture](docs/neia/ARCHITECTURE.md))

## Backend

Python/FastAPI backend lives in `backend/` (independent of the frontend). See
[`backend/README.md`](backend/README.md).

```bash
cd backend && pip install -r requirements-dev.txt && cp .env.example .env
uvicorn app.main:app --reload --port 8000   # http://localhost:8000/docs
```
