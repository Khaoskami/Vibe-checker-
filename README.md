# AI Detector™

Multi-modal AI content forensics tool that analyzes websites, documents, text, images, and code to detect AI-generated content using heuristic analysis.

## Features

- **Website Analysis** — Scans live websites for AI-generated markup patterns (utility-class density, framework fingerprints, component library markers, glassmorphism, buzzword saturation)
- **Text Analysis** — Detects AI-written text via linguistic markers, sentence structure, passive voice ratio, and formulaic phrasing
- **Code Analysis** — Identifies AI-generated code through over-documentation, generic naming, step-numbered comments, and structural patterns
- **Image Analysis** — Checks image metadata for AI model signatures and generation parameters
- **Document Analysis** — Combines text analysis with document metadata inspection
- **AI Tool Attribution** — Estimates which AI tool likely generated the content (ChatGPT, Claude, Copilot, v0.dev, etc.)

## Tech Stack

- React 18
- Vite
- [Puter.js](https://puter.com) for cross-origin website fetching

## Getting Started

### Prerequisites

- Node.js 18+
- npm

### Local Development

```bash
npm install
npm run dev
```

The app will be available at `http://localhost:5173`.

### Production Build

```bash
npm run build
npm run preview
```

## Deploying to Vercel

1. Push this repo to GitHub
2. Import the project in [Vercel](https://vercel.com)
3. Vercel auto-detects Vite — no extra configuration needed
4. Deploy

The `vercel.json` config is included for explicit settings but Vercel's Vite preset handles everything automatically.

## How It Works

All analysis runs **client-side in the browser**. For website scanning, [Puter.js](https://js.puter.com/v2/) handles cross-origin fetching. No server-side processing or API keys required.

The detector produces:
- An **AI Score** (0–100) with a human-readable verdict
- Categorized **flags** with severity and confidence ratings
- A **roast** summarizing the findings
- **AI tool attribution** when patterns are strong enough

## Project Structure

```
├── index.html          # Entry HTML (loads Puter.js SDK)
├── src/
│   ├── main.jsx        # React entry point
│   └── AIDetector.jsx  # Main component + analysis engine
├── package.json
├── vite.config.js
└── vercel.json         # Vercel deployment config
```

## License

MIT
