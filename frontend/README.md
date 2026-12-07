# RepoSentry Frontend

The RepoSentry frontend is a React and TypeScript application that provides an interactive interface for exploring repository analysis results.

## Technology Stack

- React 19
- TypeScript
- Vite
- Recharts
- Lucide React
- CSS
- ESLint

## Features

The frontend provides interfaces for:

- Repository analysis overview
- Python code intelligence
- Security findings
- Risk analytics
- Remediation guidance
- Scan history
- Code quality insights

The interface communicates with the local RepoSentry backend API.

## Requirements

- Node.js
- npm

## Installation

From the `frontend` directory:

```bash
npm ci
```

## Development

Start the Vite development server:

```bash
npm run dev
```

## Production Build

Compile TypeScript and generate the production build:

```bash
npm run build
```

## Code Quality

Run ESLint:

```bash
npm run lint
```

## Preview Production Build

```bash
npm run preview
```

## Project Structure

```text
frontend/
├── public/
├── src/
├── index.html
├── package.json
├── package-lock.json
├── tsconfig.json
├── vite.config.ts
└── eslint.config.js
```

## Development Notes

- The frontend is designed to work with the local RepoSentry backend.
- Repository analysis is performed by the backend.
- Production assets are generated in `dist/`.
- `node_modules/` and `dist/` are generated locally and are not committed to version control.
