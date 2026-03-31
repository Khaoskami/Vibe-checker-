import { useState, useEffect, useRef, useCallback, useMemo } from "react";

/* ═══════════════════════════════════════════════════════════════
   AI DETECTOR™ — Multi-modal AI content forensics
   Build 2026.03 · Revision 2026-03-31
   Formerly VibeDetector™ — now expanded to analyze websites,
   documents, raw text, images, and code.
   ═══════════════════════════════════════════════════════════════ */

// ── Constants ──────────────────────────────────────────────────

const categoryColors = {
  VISUAL: "#f59e0b", CODE: "#3b82f6", CONTENT: "#10b981",
  TECHNICAL: "#f43f5e", LINGUISTIC: "#a855f7", STRUCTURAL: "#06b6d4"
};
const categoryIcons = {
  VISUAL: "◈", CODE: "◉", CONTENT: "◎",
  TECHNICAL: "◆", LINGUISTIC: "◇", STRUCTURAL: "▣"
};
const severityBar = { low: 1, medium: 2, high: 3, critical: 4 };
const MAX_HTML_CHARS = 400000;
const MAX_CSS_CHARS = 200000;
const MAX_TEXT_CHARS = 100000;

const BLOCK_PAGE_HINTS = [
  "attention required", "verify you are human", "enable javascript",
  "just a moment", "checking your browser", "cf-browser-verification",
  "cloudflare", "access denied", "403 forbidden", "captcha"
];

const BUZZ_PHRASES = [
  "revolutionize", "transform", "unlock", "streamline", "seamless", "effortless",
  "boost productivity", "trusted by", "ship faster", "build faster", "join thousands",
  "next generation", "all-in-one", "supercharge", "game changer", "cutting-edge",
  "redefine", "scale effortlessly", "workflow", "productivity"
];

const CTA_PHRASES = [
  "get started", "book a demo", "start free", "learn more", "contact sales",
  "try now", "join now", "schedule a call"
];

// AI-text linguistic markers
const AI_TEXT_MARKERS = [
  "it's important to note", "it's worth noting", "it is important to note",
  "in today's fast-paced", "in today's digital", "in the realm of",
  "dive into", "delve into", "deep dive", "let's explore",
  "at the end of the day", "in conclusion", "to summarize",
  "leverage", "utilize", "facilitate", "implement", "optimize",
  "comprehensive", "robust", "cutting-edge", "state-of-the-art",
  "harness the power", "navigate the complexities",
  "embark on a journey", "tapestry of", "landscape of",
  "multifaceted", "paradigm", "synergy", "holistic",
  "encompasses", "moreover", "furthermore", "additionally",
  "it should be noted", "it goes without saying",
  "a testament to", "serves as a reminder",
  "in the ever-evolving", "as we navigate",
  "plays a crucial role", "plays a pivotal role",
  "fosters a sense of", "sheds light on",
  "paves the way", "underscores the importance"
];

const AI_SENTENCE_STARTERS = [
  "in conclusion,", "moreover,", "furthermore,", "additionally,",
  "it's important to", "it is worth", "that being said,",
  "having said that,", "with that in mind,", "on the other hand,",
  "in other words,", "as a result,", "consequently,",
  "nevertheless,", "nonetheless,", "in essence,",
  "ultimately,", "interestingly,"
];

const AI_CODE_PATTERNS = {
  todoComments: /\/\/\s*TODO:?\s/gi,
  genericVarNames: /\b(data|result|response|item|element|value|temp|tmp|foo|bar|baz)\b/g,
  excessiveComments: /\/\/.+/g,
  aiExplainerComments: /\/\/\s*(this|here|we|the|create|define|set|get|check|handle|process|update|initialize|render)/gi,
  overlyDescriptiveFunc: /function\s+(handle|process|calculate|validate|format|transform|convert|generate|create|update|delete|fetch|get|set|render|display|show|hide|toggle|enable|disable)[A-Z]\w{15,}/g,
  consoleLogDebug: /console\.(log|debug|info)\(/g,
  emptyErrorHandlers: /catch\s*\([^)]*\)\s*\{\s*\}/g,
  typicalAiStructure: /\/\/ (Step|Phase|Part) \d/gi,
  redundantTypeAnnotations: /:\s*(string|number|boolean|any)\s*=/g,
  unusedImports: /^import\s.+from\s.+;?\s*$/gm,
};

// AI image metadata / artifact patterns
const AI_IMAGE_MODELS = [
  "stable diffusion", "midjourney", "dall-e", "dalle", "sd xl", "sdxl",
  "flux", "leonardo", "firefly", "ideogram", "playground"
];

const AI_IMAGE_VISUAL_TELLS = [
  "extra fingers", "merged fingers", "distorted hands",
  "asymmetric eyes", "melted text", "garbled text",
  "smooth skin texture", "plastic skin", "uncanny symmetry",
  "oversaturated colors", "hyperdetailed background",
  "floating objects", "disconnected limbs"
];

// ── Utility helpers ────────────────────────────────────────────

function clamp(v, min, max) { return Math.max(min, Math.min(max, v)); }
function uniq(arr) { return [...new Set(arr)]; }
function countBy(items) {
  const m = {};
  items.forEach(i => { m[i] = (m[i] || 0) + 1; });
  return m;
}

function normalizeUrl(input) {
  let u = (input || "").trim();
  if (!u) throw new Error("No URL provided.");
  if (u.length > 2048) throw new Error("URL exceeds 2048 characters.");
  const lower = u.toLowerCase();
  for (const s of ["javascript:", "data:", "file:", "blob:", "vbscript:"]) {
    if (lower.startsWith(s)) throw new Error(`Dangerous scheme rejected: ${s}`);
  }
  if (!/^https?:\/\//i.test(u)) u = "https://" + u;
  try { new URL(u); } catch { throw new Error("Invalid URL format."); }
  const host = new URL(u).hostname;
  if (/^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|0\.0\.0\.0|::1|\[::1\])/.test(host)) {
    throw new Error("Private/localhost addresses are not allowed.");
  }
  return u;
}

function buildAccessDenied(summary) {
  return {
    aiScore: -1, verdict: "Access Denied", verdictEmoji: "🚫",
    summary: summary || "The target returned an access-denied or anti-bot challenge page.",
    flags: [], positives: [], mostDamningSentence: "",
    humanScore: -1, aiToolGuess: "Unknown",
    roast: "Even the robots can't see this one.", mode: "website"
  };
}

function verdictForScore(score) {
  if (score <= 15) return { verdict: "Certified Human", emoji: "🛠️" };
  if (score <= 25) return { verdict: "Human Touch Detected", emoji: "🫀" };
  if (score <= 40) return { verdict: "Mild AI Hints", emoji: "🧐" };
  if (score <= 60) return { verdict: "Moderate AI Detected", emoji: "⚠️" };
  if (score <= 80) return { verdict: "Heavy AI Energy", emoji: "🔥" };
  return { verdict: "Terminal AI Case", emoji: "☢️" };
}

function severityRank(s) { return severityBar[s] || 0; }
function pick(arr, n = 5) { return [...arr].sort(() => Math.random() - 0.5).slice(0, n); }
function findPhraseHits(text, phrases) {
  const lower = text.toLowerCase();
  return phrases.filter(p => lower.includes(p.toLowerCase()));
}

function extractVisibleText(doc) {
  const skip = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "SVG"]);
  let text = "";
  const walk = (node) => {
    if (node.nodeType === 3) { text += node.textContent + " "; return; }
    if (node.nodeType === 1 && skip.has(node.tagName)) return;
    node.childNodes.forEach(walk);
  };
  walk(doc.body || doc.documentElement);
  return text.replace(/\s+/g, " ").trim();
}

function extractClassTokens(doc) {
  const tokens = [];
  doc.querySelectorAll("*[class]").forEach(el => {
    el.classList.forEach(c => tokens.push(c));
  });
  return tokens;
}

const UTILITY_RE = /^(-?)(sm|md|lg|xl|2xl)?:?(hover|focus|active|disabled|first|last|odd|even|group-hover|dark)?:?(m|p|mx|my|mt|mb|ml|mr|px|py|pt|pb|pl|pr|w|h|min-w|min-h|max-w|max-h|flex|grid|col|row|gap|space|text|font|leading|tracking|bg|border|rounded|shadow|opacity|z|top|right|bottom|left|inset|overflow|cursor|select|resize|transition|duration|ease|delay|animate|transform|translate|rotate|scale|absolute|relative|fixed|sticky|static|block|inline|hidden|visible|invisible|float|clear|truncate|break|whitespace|align|justify|items|self|place|content|order|grow|shrink|basis|fill|stroke|ring|outline|divide|aspect|container|prose|backdrop|filter|blur|brightness|contrast|grayscale|saturate|sepia|snap|scroll|touch|appearance|accent|caret)(-|$)/;

function isUtilityClass(token) {
  if (UTILITY_RE.test(token)) return true;
  if (/^[a-z]+-\[.+\]$/.test(token)) return true;
  if (/^(hover|focus|active|dark|sm|md|lg|xl|2xl):/.test(token)) return true;
  return false;
}

function guessAiTool({ utilityDensity, nextMarkers, radixMarkers, tailwindCssMarkers, buzzHits }) {
  const hasNext = nextMarkers?.length > 0;
  const hasRadix = radixMarkers?.length > 0;
  const hasTw = tailwindCssMarkers?.length >= 3;
  if (utilityDensity >= 0.45 && hasNext && hasRadix && hasTw) return "v0.dev (78% confidence)";
  if (utilityDensity >= 0.45 && hasNext) return "Cursor or ChatGPT (66% confidence)";
  if (utilityDensity >= 0.4 && buzzHits >= 4) return "ChatGPT or Claude (60% confidence)";
  return "Unknown — signals present but insufficient fingerprints for attribution.";
}

function guessTextAiTool(markerCount, avgSentenceLen, passiveRatio) {
  if (markerCount >= 12 && avgSentenceLen > 22) return "ChatGPT (72% confidence) — high marker density with characteristic sentence structure";
  if (markerCount >= 8 && passiveRatio > 0.15) return "Claude (65% confidence) — elevated formality and hedging patterns";
  if (markerCount >= 6) return "AI-assisted (60% confidence) — multiple linguistic markers but no strong model fingerprint";
  return "Insufficient markers for tool attribution.";
}

function guessCodeAiTool(flags) {
  const indicators = flags.map(f => f.indicator);
  const hasTodo = indicators.some(i => i.includes("TODO"));
  const hasOverComment = indicators.some(i => i.includes("Comment"));
  const hasStepComments = indicators.some(i => i.includes("Step-by-Step"));
  const hasGenericNames = indicators.some(i => i.includes("Generic"));
  if (hasStepComments && hasOverComment && hasTodo) return "ChatGPT (70% confidence) — step-numbered comments and over-documentation pattern";
  if (hasOverComment && hasGenericNames) return "Copilot or Cursor (62% confidence) — autocomplete-style naming with inline explanations";
  if (flags.length >= 4) return "AI-assisted (58% confidence) — multiple code-smell patterns typical of generated output";
  return "Insufficient patterns for tool attribution.";
}

function buildSummary(aiScore, mode, details) {
  const parts = [];
  if (mode === "website") {
    if (aiScore > 60) {
      parts.push("This markup radiates strong AI-generated energy.");
      if (details.utilityDensity >= 0.45) parts.push(`Utility-class saturation is at ${(details.utilityDensity * 100).toFixed(0)}%, well above organic thresholds.`);
      if (details.nextMarkers?.length) parts.push("Next.js framework fingerprints are present in the DOM.");
      if (details.radixMarkers?.length) parts.push("Shadcn/Radix-style component markers confirm a templated component library.");
      if (details.glassCount >= 2) parts.push("Glassmorphism and gradient patterns add to the algorithmic aesthetic.");
      if (details.buzzHitCount >= 4) parts.push("The copy reads like a startup buzzword generator reached sentience.");
    } else if (aiScore > 40) {
      parts.push("Moderate signals suggest parts of this markup may have been AI-assisted.");
    } else if (aiScore > 20) {
      parts.push("Mild hints of AI influence, but mostly within normal range.");
    } else {
      parts.push("This markup looks human-authored. Organic structure, intentional choices, minimal template fingerprints.");
    }
  } else if (mode === "text") {
    if (aiScore > 60) {
      parts.push("This text exhibits strong indicators of AI generation.");
      parts.push(`${details.markerCount || 0} linguistic markers detected including characteristic hedging phrases, formulaic transitions, and unnaturally consistent sentence structure.`);
      if (details.passiveRatio > 0.15) parts.push("Elevated passive voice usage further suggests machine authorship.");
    } else if (aiScore > 40) {
      parts.push("Moderate AI signals in this text. Some formulaic phrasing and structural patterns, but mixed with organic elements.");
    } else if (aiScore > 20) {
      parts.push("Mild AI hints. A few phrases match common AI patterns, but the overall writing feels mostly human-authored.");
    } else {
      parts.push("This text reads as authentically human-written. Natural voice, varied sentence structure, and personal style.");
    }
  } else if (mode === "code") {
    if (aiScore > 60) {
      parts.push("This code shows strong signs of AI generation.");
      parts.push("Over-documentation, generic naming, and structural patterns are consistent with LLM-generated output.");
    } else if (aiScore > 40) {
      parts.push("Moderate AI indicators in this code. Some patterns suggest AI assistance, but hand-editing is apparent.");
    } else if (aiScore > 20) {
      parts.push("Mild signals — a few AI-typical patterns, but the code largely reads as manually authored.");
    } else {
      parts.push("This code appears hand-written. Idiomatic patterns, intentional naming, and organic structure.");
    }
  } else if (mode === "image") {
    if (aiScore > 60) {
      parts.push("Multiple indicators suggest this image was AI-generated.");
    } else if (aiScore > 30) {
      parts.push("Some signals present, but inconclusive. The image may be AI-generated or heavily edited.");
    } else {
      parts.push("No strong AI generation indicators detected in the available metadata and visual analysis notes.");
    }
  } else if (mode === "document") {
    if (aiScore > 60) {
      parts.push("This document's text content shows strong AI-generation signals across linguistic and structural dimensions.");
    } else if (aiScore > 40) {
      parts.push("Moderate AI signals detected in the document's textual content.");
    } else {
      parts.push("The document's content appears largely human-authored based on available textual analysis.");
    }
  }
  return parts.join(" ");
}

function buildRoast(score, mode) {
  if (mode === "text") {
    if (score > 80) return "This was written by a language model pretending to be a thought leader. Nobody talks like this in real life.";
    if (score > 60) return "Somewhere, a ChatGPT window is still open with this exact prompt in it.";
    if (score > 40) return "Half human, half autocomplete. The cyborg writing style of our era.";
    if (score > 20) return "A few robotic turns of phrase, but there's a real person behind this keyboard.";
    return "Beautifully, messily, imperfectly human. No AI could write with this much personality.";
  }
  if (mode === "code") {
    if (score > 80) return "This code has 'I asked ChatGPT to build my entire app' energy. The TODO comments are a cry for help.";
    if (score > 60) return "Copilot was driving and the human was just along for the ride.";
    if (score > 40) return "AI-assisted but someone clearly went back and cleaned things up. Teamwork.";
    if (score > 20) return "Mostly hand-crafted code with maybe a few autocompleted lines. Respectable.";
    return "Written by a developer who reads documentation and types their own code. A dying breed.";
  }
  if (mode === "image") {
    if (score > 60) return "This image has more artificial fingerprints than a crime scene in a sci-fi movie.";
    if (score > 30) return "Could be AI, could be a very talented artist with Photoshop. The jury is out.";
    return "If this is AI-generated, the model deserves an art degree.";
  }
  // website / document fallback
  if (score > 80) return "This was mass-produced in an AI factory and shipped same-day. The robots didn't even proofread.";
  if (score > 60) return "Someone typed 'make me a landing page' and hit Enter. The AI did its thing.";
  if (score > 40) return "Half human, half machine. Like a centaur, but for web development.";
  if (score > 20) return "A few robotic fingerprints, but mostly the work of human hands.";
  return "Artisanally crafted. This developer writes CSS by hand and isn't sorry about it.";
}

function buildMostDamningSentence(flags) {
  if (!flags.length) return "No significant indicators detected.";
  const top = [...flags].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence)[0];
  return `${top.indicator}: ${top.detail} (${top.confidence}% confidence, ${top.severity} severity)`;
}

function sanitizeError(msg) {
  return String(msg || "Unknown error").replace(/<[^>]*>/g, "").slice(0, 300);
}

// ── Analysis Engines ───────────────────────────────────────────

// Website markup analysis (original VibeDetector engine, expanded)
export function analyzeMarkup(targetUrl, rawHtml, rawCss = "") {
  let html = (rawHtml || "").slice(0, MAX_HTML_CHARS);
  let css = (rawCss || "").slice(0, MAX_CSS_CHARS);
  const combined = (html + " " + css).toLowerCase();

  const blockHits = BLOCK_PAGE_HINTS.filter(h => combined.includes(h));
  if (blockHits.length >= 2) return buildAccessDenied(`Anti-bot or access-denied page detected (matched: ${blockHits.join(", ")}).`);

  const parser = new DOMParser();
  const doc = parser.parseFromString(html, "text/html");
  const visibleText = extractVisibleText(doc);
  const classTokens = extractClassTokens(doc);
  const allEls = doc.querySelectorAll("*");
  const classStrings = [];
  allEls.forEach(el => { if (el.className && typeof el.className === "string") classStrings.push(el.className); });

  if (visibleText.length < 20 && classTokens.length < 5 && allEls.length < 10) {
    return buildAccessDenied("No useful visible content — likely a JS-rendered shell or blocked page.");
  }

  const utilityMatches = classTokens.filter(isUtilityClass);
  const utilityDensity = classTokens.length > 0 ? utilityMatches.length / classTokens.length : 0;

  const tailwindCssMarkers = (css.match(/--tw-[\w-]+/g) || []);
  const nextMarkers = [];
  if (html.includes("__next_data__")) nextMarkers.push("__next_data__");
  if (html.includes("/_next/static")) nextMarkers.push("/_next/static");
  if (doc.getElementById("__next")) nextMarkers.push('id="__next"');
  if (html.includes("next-route-announcer")) nextMarkers.push("next-route-announcer");
  if (html.includes("data-nextjs")) nextMarkers.push("data-nextjs");

  const radixMarkers = [];
  ["data-radix", "radix-portal", "data-slot=", "cmdk-", "vaul-", "data-state="].forEach(m => {
    if (html.includes(m)) radixMarkers.push(m);
  });

  const glassMarkers = [];
  ["backdrop-blur", "backdrop-filter", "bg-gradient-to", "linear-gradient", "glassmorphism", "rgba(255,255,255,0.08)"].forEach(m => {
    if (combined.includes(m)) glassMarkers.push(m);
  });

  const buzzHits = findPhraseHits(visibleText, BUZZ_PHRASES);
  const ctaHits = findPhraseHits(visibleText, CTA_PHRASES);
  const customVarMatches = css.match(/--(?:brand|accent|surface|font|radius|shadow|space|color)[\w-]*/g) || [];
  const customVars = uniq(customVarMatches);
  const classGroups = countBy(classStrings.filter(s => s.split(/\s+/).length >= 3));
  const duplicateGroups = Object.values(classGroups).filter(c => c >= 3).length;
  const semanticTags = ["article", "aside", "figure", "figcaption", "blockquote", "details", "summary", "time", "cite", "code", "pre", "table"];
  const semanticCount = semanticTags.reduce((sum, tag) => sum + doc.querySelectorAll(tag).length, 0);
  const wordCount = visibleText.split(/\s+/).filter(Boolean).length;

  // Also run text analysis on the visible copy
  const textMarkerHits = findPhraseHits(visibleText, AI_TEXT_MARKERS);

  let aiScore = 12;
  const flags = [];
  const positives = [];

  if (utilityDensity >= 0.6 && utilityMatches.length >= 50) {
    aiScore += 28;
    flags.push({ category: "CODE", indicator: "Tailwind Utility Saturation", detail: `${(utilityDensity * 100).toFixed(0)}% of class tokens are utility classes (${utilityMatches.length} matches). This density is virtually impossible without AI scaffolding.`, confidence: 92, severity: "critical" });
  } else if (utilityDensity >= 0.4 && utilityMatches.length >= 25) {
    aiScore += 16;
    flags.push({ category: "CODE", indicator: "Utility-Class Heavy Markup", detail: `${(utilityDensity * 100).toFixed(0)}% utility-class density with ${utilityMatches.length} matches.`, confidence: 74, severity: "high" });
  }

  if (tailwindCssMarkers.length >= 3) {
    aiScore += 14;
    flags.push({ category: "TECHNICAL", indicator: "Tailwind CSS Runtime Markers", detail: `${tailwindCssMarkers.length} --tw-* custom properties found in stylesheets.`, confidence: 88, severity: "high" });
  }

  if (nextMarkers.length > 0) {
    aiScore += 8;
    flags.push({ category: "TECHNICAL", indicator: "Next.js Fingerprints", detail: `Detected: ${nextMarkers.join(", ")}. Next.js is the default framework for most AI code generators.`, confidence: 65, severity: "medium" });
  }

  if (radixMarkers.length > 0) {
    aiScore += 12;
    flags.push({ category: "TECHNICAL", indicator: "Shadcn/Radix-ish Patterns", detail: `Detected: ${radixMarkers.join(", ")}. Radix primitives are the go-to for AI-generated UIs.`, confidence: 80, severity: "high" });
  }

  if (glassMarkers.length >= 2) {
    aiScore += 14;
    flags.push({ category: "VISUAL", indicator: "Gradient / Glass Overclocking", detail: `${glassMarkers.length} glassmorphism/gradient markers detected (${glassMarkers.join(", ")}).`, confidence: glassMarkers.length >= 4 ? 82 : 68, severity: glassMarkers.length >= 4 ? "high" : "medium" });
  }

  if (buzzHits.length >= 4) {
    aiScore += 18;
    flags.push({ category: "CONTENT", indicator: "Startup Buzzword Spill", detail: `${buzzHits.length} marketing buzzwords: ${buzzHits.slice(0, 6).join(", ")}.`, confidence: 78, severity: "high" });
  } else if (buzzHits.length >= 2) {
    aiScore += 10;
    flags.push({ category: "CONTENT", indicator: "Template-ish Marketing Copy", detail: `${buzzHits.length} AI-favored phrases: ${buzzHits.join(", ")}.`, confidence: 55, severity: "medium" });
  }

  if (ctaHits.length >= 4) {
    aiScore += 8;
    flags.push({ category: "CONTENT", indicator: "CTA Carpet Bombing", detail: `${ctaHits.length} call-to-action phrases: ${ctaHits.join(", ")}.`, confidence: 60, severity: "medium" });
  }

  if (duplicateGroups >= 3) {
    aiScore += 7;
    flags.push({ category: "CODE", indicator: "Repeating Template Blocks", detail: `${duplicateGroups} class-string groups appear 3+ times each.`, confidence: 58, severity: "medium" });
  }

  // Text markers in website copy
  if (textMarkerHits.length >= 5) {
    aiScore += 12;
    flags.push({ category: "LINGUISTIC", indicator: "AI Linguistic Patterns in Copy", detail: `${textMarkerHits.length} AI-characteristic phrases found in page text: ${textMarkerHits.slice(0, 4).join(", ")}, and more.`, confidence: 70, severity: "high" });
  } else if (textMarkerHits.length >= 2) {
    aiScore += 6;
    flags.push({ category: "LINGUISTIC", indicator: "Mild AI Phrasing in Copy", detail: `${textMarkerHits.length} AI-typical phrases: ${textMarkerHits.join(", ")}.`, confidence: 45, severity: "low" });
  }

  // Positives
  if (customVars.length >= 4) { aiScore -= 12; positives.push(`Custom design tokens detected (${customVars.length} CSS variables like ${customVars.slice(0, 3).join(", ")}). Suggests intentional, bespoke theming.`); }
  if (semanticCount >= 4) { aiScore -= 8; positives.push(`Rich semantic HTML structure (${semanticCount} semantic elements). Hand-authored markup tends to use more varied elements.`); }
  if (wordCount >= 900 && buzzHits.length <= 2) { aiScore -= 10; positives.push(`Substantial body copy (${wordCount} words) with minimal buzzword density. Suggests real editorial content.`); }
  if (classTokens.length < 30 && customVars.length >= 2) { aiScore -= 6; positives.push("Lean markup with custom properties — not relying on utility-class spam."); }

  aiScore = clamp(aiScore, 0, 100);
  const humanScore = 100 - aiScore;
  const { verdict, emoji: verdictEmoji } = verdictForScore(aiScore);
  const sortedFlags = [...flags].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence);
  const summary = buildSummary(aiScore, "website", { utilityDensity, nextMarkers, radixMarkers, glassCount: glassMarkers.length, buzzHitCount: buzzHits.length });
  const roast = buildRoast(aiScore, "website");
  const mostDamningSentence = buildMostDamningSentence(sortedFlags);
  const aiToolGuess = guessAiTool({ utilityDensity, nextMarkers, radixMarkers, tailwindCssMarkers, buzzHits: buzzHits.length });

  return { aiScore, verdict, verdictEmoji, summary, flags: sortedFlags, positives, mostDamningSentence, humanScore, aiToolGuess, roast, mode: "website" };
}

// Text analysis engine
export function analyzeText(rawText) {
  const text = (rawText || "").slice(0, MAX_TEXT_CHARS);
  if (text.trim().length < 30) {
    return { aiScore: 0, verdict: "Insufficient Content", verdictEmoji: "❓", summary: "Not enough text to analyze. Provide at least a few sentences.", flags: [], positives: [], mostDamningSentence: "", humanScore: 100, aiToolGuess: "N/A", roast: "Can't judge a book by its... single word.", mode: "text" };
  }

  const sentences = text.split(/[.!?]+/).map(s => s.trim()).filter(s => s.length > 5);
  const words = text.split(/\s+/).filter(Boolean);
  const wordCount = words.length;
  const avgSentenceLen = sentences.length > 0 ? words.length / sentences.length : 0;

  const markerHits = findPhraseHits(text, AI_TEXT_MARKERS);
  const starterHits = sentences.filter(s => AI_SENTENCE_STARTERS.some(st => s.toLowerCase().startsWith(st)));

  // Sentence length variance (AI tends toward uniformity)
  const sentenceLengths = sentences.map(s => s.split(/\s+/).length);
  const meanLen = sentenceLengths.reduce((a, b) => a + b, 0) / (sentenceLengths.length || 1);
  const variance = sentenceLengths.reduce((sum, l) => sum + Math.pow(l - meanLen, 2), 0) / (sentenceLengths.length || 1);
  const coeffOfVariation = meanLen > 0 ? Math.sqrt(variance) / meanLen : 0;

  // Passive voice detection (simplified)
  const passiveMatches = text.match(/\b(is|are|was|were|been|being|be)\s+(being\s+)?\w+ed\b/gi) || [];
  const passiveRatio = sentences.length > 0 ? passiveMatches.length / sentences.length : 0;

  // Paragraph structure analysis
  const paragraphs = text.split(/\n\s*\n/).filter(p => p.trim().length > 20);
  const paraLengths = paragraphs.map(p => p.split(/\s+/).length);
  const paraVariance = paraLengths.length > 2 ? (() => {
    const m = paraLengths.reduce((a, b) => a + b, 0) / paraLengths.length;
    return paraLengths.reduce((s, l) => s + Math.pow(l - m, 2), 0) / paraLengths.length;
  })() : 999;

  // Repetitive transition stacking
  const transitionWords = ["however", "moreover", "furthermore", "additionally", "consequently", "nevertheless", "therefore", "thus", "hence"];
  const transitionCount = transitionWords.reduce((count, tw) => {
    const regex = new RegExp(`\\b${tw}\\b`, "gi");
    return count + (text.match(regex) || []).length;
  }, 0);
  const transitionDensity = sentences.length > 0 ? transitionCount / sentences.length : 0;

  // Hedging language
  const hedges = ["arguably", "perhaps", "it could be said", "one might argue", "it is possible", "it seems", "it appears", "in some cases", "to some extent"];
  const hedgeHits = findPhraseHits(text, hedges);

  // Exclamation / question diversity (humans use more varied punctuation emotionally)
  const exclamations = (text.match(/!/g) || []).length;
  const questions = (text.match(/\?/g) || []).length;
  const emotionalPunctuation = exclamations + questions;

  // Contraction usage (AI often avoids contractions)
  const contractions = (text.match(/\b\w+'\w+\b/g) || []).length;
  const contractionDensity = wordCount > 0 ? contractions / wordCount : 0;

  // First-person usage
  const firstPerson = (text.match(/\b(I|I'm|I've|I'll|I'd|my|mine|me|myself)\b/g) || []).length;
  const firstPersonDensity = wordCount > 0 ? firstPerson / wordCount : 0;

  let aiScore = 8;
  const flags = [];
  const positives = [];

  // Marker hits
  if (markerHits.length >= 10) {
    aiScore += 25;
    flags.push({ category: "LINGUISTIC", indicator: "Heavy AI Phrase Saturation", detail: `${markerHits.length} known AI-characteristic phrases detected: ${markerHits.slice(0, 5).join(", ")}, and ${markerHits.length - 5} more.`, confidence: 85, severity: "critical" });
  } else if (markerHits.length >= 5) {
    aiScore += 16;
    flags.push({ category: "LINGUISTIC", indicator: "Elevated AI Phrase Count", detail: `${markerHits.length} AI-typical phrases: ${markerHits.slice(0, 4).join(", ")}.`, confidence: 72, severity: "high" });
  } else if (markerHits.length >= 2) {
    aiScore += 8;
    flags.push({ category: "LINGUISTIC", indicator: "Some AI Phrasing Detected", detail: `${markerHits.length} matches: ${markerHits.join(", ")}.`, confidence: 50, severity: "medium" });
  }

  // Formulaic sentence starters
  if (starterHits.length >= 5) {
    aiScore += 14;
    flags.push({ category: "STRUCTURAL", indicator: "Formulaic Sentence Starters", detail: `${starterHits.length} sentences begin with AI-characteristic transition phrases. Human writing varies openings more.`, confidence: 75, severity: "high" });
  } else if (starterHits.length >= 3) {
    aiScore += 8;
    flags.push({ category: "STRUCTURAL", indicator: "Repetitive Transitions", detail: `${starterHits.length} sentences use formulaic AI-style openers.`, confidence: 55, severity: "medium" });
  }

  // Low sentence length variance
  if (coeffOfVariation < 0.25 && sentences.length >= 8) {
    aiScore += 14;
    flags.push({ category: "STRUCTURAL", indicator: "Uniform Sentence Length", detail: `Coefficient of variation is ${coeffOfVariation.toFixed(2)}. Human writing typically shows more varied rhythm (>0.35). This monotone cadence is characteristic of LLM output.`, confidence: 70, severity: "high" });
  } else if (coeffOfVariation < 0.35 && sentences.length >= 6) {
    aiScore += 6;
    flags.push({ category: "STRUCTURAL", indicator: "Somewhat Uniform Cadence", detail: `Sentence length variation (${coeffOfVariation.toFixed(2)}) is below typical human range.`, confidence: 48, severity: "low" });
  }

  // Elevated passive voice
  if (passiveRatio > 0.25) {
    aiScore += 10;
    flags.push({ category: "LINGUISTIC", indicator: "Heavy Passive Voice", detail: `${(passiveRatio * 100).toFixed(0)}% of sentences use passive constructions. AI models often default to passive voice for a formal, hedged tone.`, confidence: 62, severity: "medium" });
  }

  // Transition word stacking
  if (transitionDensity > 0.3 && sentences.length >= 6) {
    aiScore += 10;
    flags.push({ category: "STRUCTURAL", indicator: "Transition Word Overload", detail: `${transitionCount} formal transition words across ${sentences.length} sentences (${(transitionDensity * 100).toFixed(0)}% density). AI text often over-relies on logical connectors.`, confidence: 65, severity: "medium" });
  }

  // Paragraph uniformity
  if (paraVariance < 100 && paragraphs.length >= 4) {
    aiScore += 8;
    flags.push({ category: "STRUCTURAL", indicator: "Cookie-Cutter Paragraphs", detail: `${paragraphs.length} paragraphs with very similar lengths. AI tends to produce evenly-sized text blocks.`, confidence: 58, severity: "medium" });
  }

  // Hedging
  if (hedgeHits.length >= 4) {
    aiScore += 8;
    flags.push({ category: "LINGUISTIC", indicator: "Excessive Hedging Language", detail: `${hedgeHits.length} hedging phrases: ${hedgeHits.slice(0, 4).join(", ")}. AI models over-qualify to appear balanced.`, confidence: 55, severity: "medium" });
  }

  // Positives
  if (contractionDensity > 0.015) { aiScore -= 8; positives.push(`Natural contraction usage (${contractions} contractions) — AI-generated text often avoids contractions for a formal tone.`); }
  if (firstPersonDensity > 0.02) { aiScore -= 6; positives.push(`First-person voice detected. Personal perspective and self-reference are strong human indicators.`); }
  if (emotionalPunctuation >= 3 && wordCount < 1000) { aiScore -= 4; positives.push(`Emotional punctuation (${exclamations} exclamations, ${questions} questions) suggests authentic voice.`); }
  if (coeffOfVariation > 0.5 && sentences.length >= 5) { aiScore -= 6; positives.push(`High sentence-length variation (CoV ${coeffOfVariation.toFixed(2)}) — organic, varied rhythm typical of human writing.`); }
  if (markerHits.length === 0 && sentences.length >= 5) { aiScore -= 8; positives.push("Zero AI-characteristic phrases detected across the full text."); }

  aiScore = clamp(aiScore, 0, 100);
  const humanScore = 100 - aiScore;
  const { verdict, emoji: verdictEmoji } = verdictForScore(aiScore);
  const sortedFlags = [...flags].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence);
  return {
    aiScore, verdict, verdictEmoji,
    summary: buildSummary(aiScore, "text", { markerCount: markerHits.length, passiveRatio }),
    flags: sortedFlags, positives,
    mostDamningSentence: buildMostDamningSentence(sortedFlags),
    humanScore, aiToolGuess: guessTextAiTool(markerHits.length, avgSentenceLen, passiveRatio),
    roast: buildRoast(aiScore, "text"), mode: "text"
  };
}

// Code analysis engine
export function analyzeCode(rawCode, language = "auto") {
  const code = (rawCode || "").slice(0, MAX_TEXT_CHARS);
  if (code.trim().length < 30) {
    return { aiScore: 0, verdict: "Insufficient Content", verdictEmoji: "❓", summary: "Not enough code to analyze.", flags: [], positives: [], mostDamningSentence: "", humanScore: 100, aiToolGuess: "N/A", roast: "One line of code does not a diagnosis make.", mode: "code" };
  }

  const lines = code.split("\n");
  const nonEmptyLines = lines.filter(l => l.trim().length > 0);

  let aiScore = 8;
  const flags = [];
  const positives = [];

  // TODO comments
  const todoCount = (code.match(AI_CODE_PATTERNS.todoComments) || []).length;
  if (todoCount >= 4) {
    aiScore += 12;
    flags.push({ category: "CODE", indicator: "Excessive TODO Comments", detail: `${todoCount} TODO comments. AI generators often leave placeholder TODOs for features they can't implement.`, confidence: 65, severity: "medium" });
  }

  // Over-commenting
  const commentLines = (code.match(AI_CODE_PATTERNS.excessiveComments) || []).length;
  const commentRatio = nonEmptyLines.length > 0 ? commentLines / nonEmptyLines.length : 0;
  if (commentRatio > 0.35 && nonEmptyLines.length >= 15) {
    aiScore += 16;
    flags.push({ category: "CODE", indicator: "Over-Documentation Pattern", detail: `${(commentRatio * 100).toFixed(0)}% of lines are comments. AI generators over-explain every step, while experienced devs comment selectively.`, confidence: 72, severity: "high" });
  } else if (commentRatio > 0.25 && nonEmptyLines.length >= 10) {
    aiScore += 8;
    flags.push({ category: "CODE", indicator: "Comment-Heavy Code", detail: `${(commentRatio * 100).toFixed(0)}% comment density — somewhat above typical hand-written ratios.`, confidence: 50, severity: "medium" });
  }

  // AI explainer-style comments
  const aiComments = (code.match(AI_CODE_PATTERNS.aiExplainerComments) || []).length;
  if (aiComments >= 6) {
    aiScore += 14;
    flags.push({ category: "CODE", indicator: "AI-Style Explainer Comments", detail: `${aiComments} comments that read like inline tutorials ("// This creates...", "// Handle the..."). AI models explain obvious operations.`, confidence: 74, severity: "high" });
  }

  // Step-by-step numbered comments
  const stepComments = (code.match(AI_CODE_PATTERNS.typicalAiStructure) || []).length;
  if (stepComments >= 3) {
    aiScore += 14;
    flags.push({ category: "STRUCTURAL", indicator: "Step-by-Step Comment Structure", detail: `${stepComments} numbered step comments (// Step 1, // Step 2...). This pattern is a strong LLM fingerprint.`, confidence: 82, severity: "high" });
  }

  // Generic variable names
  const genericNames = (code.match(AI_CODE_PATTERNS.genericVarNames) || []).length;
  if (genericNames >= 8) {
    aiScore += 10;
    flags.push({ category: "CODE", indicator: "Generic Variable Naming", detail: `${genericNames} instances of generic names (data, result, response, item, temp, etc.). AI defaults to vague names without domain context.`, confidence: 58, severity: "medium" });
  }

  // Overly long descriptive function names
  const longFuncNames = (code.match(AI_CODE_PATTERNS.overlyDescriptiveFunc) || []).length;
  if (longFuncNames >= 3) {
    aiScore += 8;
    flags.push({ category: "CODE", indicator: "Overly Verbose Function Names", detail: `${longFuncNames} excessively long handler/processor function names. AI tends toward over-descriptive naming.`, confidence: 52, severity: "low" });
  }

  // Console.log debugging left in
  const consoleLogs = (code.match(AI_CODE_PATTERNS.consoleLogDebug) || []).length;
  if (consoleLogs >= 5) {
    aiScore += 6;
    flags.push({ category: "CODE", indicator: "Debug Logging Left In", detail: `${consoleLogs} console.log/debug statements. AI-generated code often includes debugging output that wasn't cleaned up.`, confidence: 45, severity: "low" });
  }

  // Empty catch blocks
  const emptyCatches = (code.match(AI_CODE_PATTERNS.emptyErrorHandlers) || []).length;
  if (emptyCatches >= 2) {
    aiScore += 8;
    flags.push({ category: "CODE", indicator: "Empty Error Handlers", detail: `${emptyCatches} empty catch blocks. AI generators stub error handling without real recovery logic.`, confidence: 60, severity: "medium" });
  }

  // Positives
  const hasCustomNames = genericNames < 3 && nonEmptyLines.length >= 20;
  if (hasCustomNames) { aiScore -= 8; positives.push("Domain-specific variable naming throughout — suggests a developer with context, not a generic generator."); }
  if (commentRatio < 0.1 && nonEmptyLines.length >= 20) { aiScore -= 6; positives.push("Minimal, selective commenting. Experienced developers let clean code speak for itself."); }
  if (stepComments === 0 && nonEmptyLines.length >= 30) { aiScore -= 4; positives.push("No numbered step-comments — organic code structure without tutorial scaffolding."); }
  const hasErrorMessages = (code.match(/catch\s*\([^)]*\)\s*\{[^}]*(?:throw|console\.error|log|notify|alert|reject)/g) || []).length;
  if (hasErrorMessages >= 2) { aiScore -= 4; positives.push("Meaningful error handling with actual recovery logic — a sign of production-minded authorship."); }

  aiScore = clamp(aiScore, 0, 100);
  const humanScore = 100 - aiScore;
  const { verdict, emoji: verdictEmoji } = verdictForScore(aiScore);
  const sortedFlags = [...flags].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence);
  return {
    aiScore, verdict, verdictEmoji,
    summary: buildSummary(aiScore, "code", {}),
    flags: sortedFlags, positives,
    mostDamningSentence: buildMostDamningSentence(sortedFlags),
    humanScore, aiToolGuess: guessCodeAiTool(sortedFlags),
    roast: buildRoast(aiScore, "code"), mode: "code"
  };
}

// Image analysis engine (metadata + user-provided visual notes)
export function analyzeImage(metadata = {}, visualNotes = "") {
  let aiScore = 5;
  const flags = [];
  const positives = [];

  const allMeta = JSON.stringify(metadata).toLowerCase();
  const notes = (visualNotes || "").toLowerCase();

  // Check metadata for AI model references
  const modelHits = AI_IMAGE_MODELS.filter(m => allMeta.includes(m) || notes.includes(m));
  if (modelHits.length > 0) {
    aiScore += 35;
    flags.push({ category: "TECHNICAL", indicator: "AI Model Metadata Detected", detail: `References to AI generation tools found: ${modelHits.join(", ")}. This is direct evidence of AI origin.`, confidence: 95, severity: "critical" });
  }

  // Check for common metadata tells
  if (allMeta.includes("comfyui") || allMeta.includes("automatic1111") || allMeta.includes("a1111")) {
    aiScore += 25;
    flags.push({ category: "TECHNICAL", indicator: "AI Pipeline Tool Metadata", detail: "ComfyUI or Automatic1111 references found in metadata — these are AI image generation interfaces.", confidence: 92, severity: "critical" });
  }

  if (allMeta.includes("cfg scale") || allMeta.includes("cfg_scale") || allMeta.includes("sampler") || allMeta.includes("negative prompt")) {
    aiScore += 20;
    flags.push({ category: "TECHNICAL", indicator: "Generation Parameters in Metadata", detail: "CFG scale, sampler, or negative prompt parameters detected — artifacts of AI image generation workflows.", confidence: 90, severity: "high" });
  }

  // Metadata anomalies
  if (!metadata.camera && !metadata.lens && !metadata.focalLength && !metadata.iso) {
    if (metadata.width && metadata.height) {
      aiScore += 8;
      flags.push({ category: "TECHNICAL", indicator: "Missing Camera EXIF Data", detail: "No camera, lens, focal length, or ISO data. Real photographs almost always carry EXIF from the capturing device.", confidence: 50, severity: "medium" });
    }
  }

  // Unusual aspect ratios common in AI (1024x1024 etc)
  if (metadata.width && metadata.height) {
    const w = parseInt(metadata.width);
    const h = parseInt(metadata.height);
    if (w === h && [512, 768, 1024, 2048].includes(w)) {
      aiScore += 10;
      flags.push({ category: "VISUAL", indicator: "AI-Typical Square Resolution", detail: `${w}x${h} — a standard AI model output resolution. Photos rarely have these exact square dimensions.`, confidence: 55, severity: "medium" });
    }
  }

  // Visual notes analysis
  const visualTellHits = AI_IMAGE_VISUAL_TELLS.filter(t => notes.includes(t));
  if (visualTellHits.length >= 3) {
    aiScore += 20;
    flags.push({ category: "VISUAL", indicator: "Multiple Visual Artifacts", detail: `${visualTellHits.length} known AI visual tells reported: ${visualTellHits.slice(0, 4).join(", ")}.`, confidence: 75, severity: "high" });
  } else if (visualTellHits.length >= 1) {
    aiScore += 10;
    flags.push({ category: "VISUAL", indicator: "Some Visual Artifacts", detail: `${visualTellHits.length} AI visual tells: ${visualTellHits.join(", ")}.`, confidence: 50, severity: "medium" });
  }

  // Check notes for general AI language
  if (notes.includes("too perfect") || notes.includes("uncanny") || notes.includes("plastic") || notes.includes("hyper-detailed")) {
    aiScore += 8;
    flags.push({ category: "VISUAL", indicator: "Subjective Uncanny Quality", detail: "Observer notes describe uncanny, too-perfect, or hyper-detailed qualities often associated with AI imagery.", confidence: 45, severity: "low" });
  }

  // Positives
  if (metadata.camera) { aiScore -= 10; positives.push(`Camera identified: ${metadata.camera}. Real camera EXIF data is a strong authenticity signal.`); }
  if (metadata.gps || metadata.location) { aiScore -= 8; positives.push("GPS or location data present — AI-generated images don't carry geolocation."); }
  if (metadata.lens) { aiScore -= 6; positives.push(`Lens data: ${metadata.lens}. Optical metadata is nearly impossible to fake convincingly.`); }
  if (metadata.iso && metadata.shutterSpeed) { aiScore -= 4; positives.push("Full exposure data (ISO, shutter speed) present — consistent with a real camera capture."); }

  aiScore = clamp(aiScore, 0, 100);
  const humanScore = 100 - aiScore;
  const { verdict, emoji: verdictEmoji } = verdictForScore(aiScore);
  const sortedFlags = [...flags].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence);
  return {
    aiScore, verdict, verdictEmoji,
    summary: buildSummary(aiScore, "image", {}),
    flags: sortedFlags, positives,
    mostDamningSentence: buildMostDamningSentence(sortedFlags),
    humanScore, aiToolGuess: modelHits.length > 0 ? `${modelHits[0]} (direct metadata match)` : "Insufficient metadata for tool attribution.",
    roast: buildRoast(aiScore, "image"), mode: "image"
  };
}

// Document analysis (extracts text and runs text engine + structural checks)
export function analyzeDocument(rawText, metadata = {}) {
  const textResult = analyzeText(rawText);
  const flags = [...textResult.flags];
  const positives = [...textResult.positives];
  let aiScore = textResult.aiScore;

  // Document-level structural analysis
  const lines = rawText.split("\n");
  const headings = lines.filter(l => /^#{1,3}\s/.test(l.trim()) || /^[A-Z][A-Za-z\s]{3,50}$/.test(l.trim()));
  const bulletLists = (rawText.match(/^[\s]*[-*•]\s/gm) || []).length;
  const numberedLists = (rawText.match(/^[\s]*\d+[.)]\s/gm) || []).length;

  // Over-structured (AI loves headers + bullets)
  const structureRatio = (headings.length + bulletLists + numberedLists) / Math.max(lines.length, 1);
  if (structureRatio > 0.2 && lines.length >= 20) {
    aiScore += 10;
    flags.push({ category: "STRUCTURAL", indicator: "Over-Structured Document", detail: `${headings.length} headings, ${bulletLists} bullet points, ${numberedLists} numbered items across ${lines.length} lines. AI-generated documents tend to over-organize with excessive formatting.`, confidence: 60, severity: "medium" });
  }

  // Consistent section sizing
  if (headings.length >= 4) {
    const sections = [];
    let current = 0;
    lines.forEach(l => {
      if (/^#{1,3}\s/.test(l.trim())) { sections.push(current); current = 0; }
      else { current++; }
    });
    sections.push(current);
    const sectionSizes = sections.filter(s => s > 3);
    if (sectionSizes.length >= 3) {
      const avgSection = sectionSizes.reduce((a, b) => a + b, 0) / sectionSizes.length;
      const sectionVar = sectionSizes.reduce((s, l) => s + Math.pow(l - avgSection, 2), 0) / sectionSizes.length;
      if (sectionVar < 30) {
        aiScore += 8;
        flags.push({ category: "STRUCTURAL", indicator: "Uniform Section Lengths", detail: `${sectionSizes.length} content sections with very similar sizes. AI generates evenly-proportioned document sections.`, confidence: 55, severity: "medium" });
      }
    }
  }

  // Metadata checks
  if (metadata.author && /^(user|assistant|chatgpt|claude|ai|copilot|gemini)$/i.test(metadata.author)) {
    aiScore += 15;
    flags.push({ category: "TECHNICAL", indicator: "AI Author Metadata", detail: `Document author field contains "${metadata.author}" — direct AI attribution.`, confidence: 88, severity: "high" });
  }

  aiScore = clamp(aiScore, 0, 100);
  const humanScore = 100 - aiScore;
  const { verdict, emoji: verdictEmoji } = verdictForScore(aiScore);
  const sortedFlags = [...flags].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence);
  return {
    aiScore, verdict, verdictEmoji,
    summary: buildSummary(aiScore, "document", {}),
    flags: sortedFlags, positives,
    mostDamningSentence: buildMostDamningSentence(sortedFlags),
    humanScore, aiToolGuess: textResult.aiToolGuess,
    roast: buildRoast(aiScore, "text"), mode: "document"
  };
}

// ── Fetch Logic ────────────────────────────────────────────────

async function fetchText_puter(url, cookies = null) {
  if (typeof puter === "undefined" || !puter?.net?.fetch) {
    throw new Error("Puter networking unavailable. Ensure @heyputer/puter.js is loaded.");
  }
  const opts = {};
  if (cookies) {
    opts.headers = { "Cookie": cookies };
  }
  const resp = await puter.net.fetch(url, opts);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} from ${url}`);
  return await resp.text();
}

async function fetchSiteAssets(targetUrl, cookies = null) {
  const html = await fetchText_puter(targetUrl, cookies);
  const parser = new DOMParser();
  const doc = parser.parseFromString(html, "text/html");
  let css = "";
  doc.querySelectorAll("style").forEach(s => { css += s.textContent + "\n"; });
  const linkEls = doc.querySelectorAll('link[rel*="stylesheet"], link[as="style"]');
  const sheetUrls = [];
  linkEls.forEach(link => {
    const href = link.getAttribute("href");
    if (href && sheetUrls.length < 4) {
      try { sheetUrls.push(new URL(href, targetUrl).href); } catch {}
    }
  });
  const chunks = await Promise.allSettled(sheetUrls.map(u => fetchText_puter(u, cookies)));
  chunks.forEach(c => { if (c.status === "fulfilled") css += c.value + "\n"; });
  return { html, css };
}

// ── Styles ─────────────────────────────────────────────────────

const CSS = `
:root {
  --ink: #e4e4e7;
  --ink-muted: #a1a1aa;
  --ink-dim: #52525b;
  --panel: #18181b;
  --panel-alt: #1c1c20;
  --panel-border: #2e2e33;
  --shell: #0c0c0e;
  --accent: #f59e0b;
  --accent-soft: rgba(245,158,11,0.10);
  --danger: #f43f5e;
  --success: #10b981;
  --blue: #3b82f6;
  --purple: #a855f7;
  --cyan: #06b6d4;
  --shadow-soft: 0 2px 16px rgba(0,0,0,0.5);
  --radius-panel: 6px;
  --space-unit: 8px;
  --font-mono: 'Courier New', Courier, monospace;
  --font-body: Georgia, 'Times New Roman', serif;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--shell);
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 14px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: var(--shell); }
::-webkit-scrollbar-thumb { background: var(--panel-border); border-radius: 3px; }

@keyframes blink { 0%,100%{opacity:1} 50%{opacity:0} }
@keyframes fadeIn { from{opacity:0;transform:translateY(6px)} to{opacity:1;transform:translateY(0)} }
@keyframes entry-settle { from{opacity:0;transform:translateY(10px)} to{opacity:1;transform:translateY(0)} }
@keyframes sweep { 0%{left:-30%} 100%{left:130%} }
@keyframes pulse-ring { 0%{box-shadow:0 0 0 0 rgba(245,158,11,0.3)} 70%{box-shadow:0 0 0 8px rgba(245,158,11,0)} 100%{box-shadow:0 0 0 0 rgba(245,158,11,0)} }

.scanline-overlay {
  position:fixed; top:0; left:0; right:0; bottom:0; pointer-events:none; z-index:9999;
  background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(255,255,255,0.006) 2px,rgba(255,255,255,0.006) 4px);
}

.detector-shell { max-width:960px; margin:0 auto; padding:16px 24px; min-height:100vh; }

/* Header */
.instrument-header { display:flex; justify-content:space-between; align-items:flex-start; padding:16px 0; border-bottom:1px solid var(--panel-border); margin-bottom:24px; gap:16px; flex-wrap:wrap; }
.instrument-header-left { flex:1; min-width:280px; }
.instrument-build-tag { font-size:10px; color:var(--ink-dim); letter-spacing:2px; text-transform:uppercase; }
.instrument-title { font-size:28px; font-weight:700; letter-spacing:3px; margin:4px 0; }
.instrument-title-ai { color:var(--accent); }
.instrument-title-detector { color:var(--ink); }
.instrument-title-tm { font-size:11px; color:var(--ink-muted); vertical-align:super; }
.instrument-subtitle { font-size:12px; color:var(--ink-muted); }
.instrument-status-panel { text-align:right; font-size:11px; color:var(--ink-dim); line-height:1.8; min-width:200px; }
.status-connected { color:var(--success); opacity:0.7; }

/* Mode selector */
.mode-selector { display:flex; gap:0; margin-bottom:24px; border:1px solid var(--panel-border); border-radius:var(--radius-panel); overflow:hidden; }
.mode-button {
  flex:1; background:var(--panel); border:none; color:var(--ink-dim);
  font-family:var(--font-mono); font-size:12px; padding:12px 8px;
  cursor:pointer; transition:all 0.2s; text-align:center; letter-spacing:0.5px;
  border-right:1px solid var(--panel-border);
}
.mode-button:last-child { border-right:none; }
.mode-button:hover { color:var(--ink-muted); background:var(--panel-alt); }
.mode-button-active { color:var(--accent); background:rgba(245,158,11,0.06); }
.mode-icon { display:block; font-size:18px; margin-bottom:4px; }
.mode-label { display:block; font-size:11px; }

/* Input panel */
.input-panel { background:var(--panel); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:16px 24px; margin-bottom:24px; }
.input-label { font-size:11px; color:var(--ink-dim); letter-spacing:1px; text-transform:uppercase; margin-bottom:8px; display:block; }
.input-row { display:flex; align-items:center; gap:12px; }
.input-chevron { color:var(--accent); font-size:14px; flex-shrink:0; }
.input-field {
  flex:1; background:var(--shell); border:1px solid var(--panel-border); border-radius:4px;
  padding:10px 14px; color:var(--ink); font-family:var(--font-mono); font-size:14px; outline:none; transition:border-color 0.2s;
}
.input-field:focus { border-color:var(--accent); }
.input-field::placeholder { color:var(--ink-dim); }
.scan-button {
  background:var(--accent); color:var(--shell); border:none; border-radius:4px;
  padding:10px 20px; font-family:var(--font-mono); font-size:13px; font-weight:700;
  cursor:pointer; letter-spacing:0.5px; transition:opacity 0.2s; white-space:nowrap;
}
.scan-button:hover { opacity:0.85; }
.scan-button:disabled { opacity:0.5; cursor:not-allowed; }
.input-hint { font-size:11px; color:var(--ink-dim); margin-top:12px; line-height:1.6; font-family:var(--font-body); }

/* Textarea input */
.input-textarea {
  width:100%; min-height:180px; background:var(--shell); border:1px solid var(--panel-border);
  border-radius:4px; padding:12px 14px; color:var(--ink); font-family:var(--font-mono);
  font-size:13px; line-height:1.6; outline:none; resize:vertical; transition:border-color 0.2s;
}
.input-textarea:focus { border-color:var(--accent); }
.input-textarea::placeholder { color:var(--ink-dim); }
.input-actions { display:flex; justify-content:space-between; align-items:center; margin-top:12px; gap:12px; }
.char-count { font-size:11px; color:var(--ink-dim); }

/* Auth panel */
.auth-panel {
  background:rgba(245,158,11,0.04); border:1px solid rgba(245,158,11,0.15);
  border-radius:var(--radius-panel); padding:16px 20px; margin-bottom:16px;
}
.auth-toggle {
  display:flex; align-items:center; gap:10px; cursor:pointer;
  background:none; border:none; color:var(--accent); font-family:var(--font-mono);
  font-size:12px; padding:0; letter-spacing:0.5px;
}
.auth-toggle-chevron { transition:transform 0.2s; display:inline-block; }
.auth-toggle-chevron-open { transform:rotate(90deg); }
.auth-fields { margin-top:12px; display:flex; flex-direction:column; gap:10px; }
.auth-field-label { font-size:11px; color:var(--ink-dim); text-transform:uppercase; letter-spacing:1px; margin-bottom:4px; display:block; }
.auth-field-input {
  width:100%; background:var(--shell); border:1px solid var(--panel-border);
  border-radius:4px; padding:8px 12px; color:var(--ink); font-family:var(--font-mono); font-size:12px; outline:none;
}
.auth-field-input:focus { border-color:var(--accent); }
.auth-hint { font-size:10px; color:var(--ink-dim); margin-top:4px; font-family:var(--font-body); line-height:1.5; }

/* Image input */
.image-upload-zone {
  border:2px dashed var(--panel-border); border-radius:var(--radius-panel);
  padding:32px; text-align:center; cursor:pointer; transition:border-color 0.2s;
  margin-bottom:12px;
}
.image-upload-zone:hover { border-color:var(--accent); }
.image-upload-icon { font-size:32px; color:var(--ink-dim); margin-bottom:8px; }
.image-upload-text { font-size:13px; color:var(--ink-muted); }
.image-upload-sub { font-size:11px; color:var(--ink-dim); margin-top:4px; }
.image-preview-strip { display:flex; align-items:center; gap:12px; margin-bottom:12px; padding:12px; background:var(--panel-alt); border-radius:var(--radius-panel); }
.image-preview-thumb { width:64px; height:64px; object-fit:cover; border-radius:4px; border:1px solid var(--panel-border); }
.image-preview-info { flex:1; font-size:12px; color:var(--ink-muted); }
.image-preview-name { color:var(--ink); font-weight:600; margin-bottom:2px; }
.image-preview-remove { background:none; border:none; color:var(--danger); cursor:pointer; font-size:18px; padding:4px; }

.visual-notes-label { font-size:11px; color:var(--ink-dim); text-transform:uppercase; letter-spacing:1px; margin:12px 0 6px; display:block; }
.visual-notes-textarea {
  width:100%; min-height:80px; background:var(--shell); border:1px solid var(--panel-border);
  border-radius:4px; padding:10px 12px; color:var(--ink); font-family:var(--font-body);
  font-size:13px; line-height:1.6; outline:none; resize:vertical;
}
.visual-notes-textarea:focus { border-color:var(--accent); }
.visual-notes-textarea::placeholder { color:var(--ink-dim); }

/* Sweep bar */
.sweep-bar-track { position:relative; height:2px; background:var(--panel-border); overflow:hidden; margin-bottom:24px; border-radius:1px; }
.sweep-bar-fill { position:absolute; top:0; height:100%; width:30%; background:linear-gradient(90deg,transparent,var(--accent),transparent); animation:sweep 1.4s ease-in-out infinite; }

/* Loading terminal */
.loading-terminal { background:var(--panel); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:24px; font-size:12px; line-height:2; }
.terminal-line { color:var(--ink-muted); }
.terminal-line-active { color:var(--accent); }
.terminal-cursor { display:inline-block; width:8px; height:14px; background:var(--accent); vertical-align:middle; animation:blink 0.9s step-end infinite; margin-left:4px; }

/* Error box */
.error-box { background:rgba(244,63,94,0.08); border:1px solid rgba(244,63,94,0.3); border-radius:var(--radius-panel); padding:16px 24px; color:var(--danger); font-size:13px; margin-bottom:24px; }

/* Idle notice */
.idle-notice { border:1px dashed var(--panel-border); border-radius:var(--radius-panel); padding:40px 24px; text-align:center; color:var(--ink-muted); margin-bottom:32px; }
.idle-glyph { font-size:36px; color:var(--ink-dim); margin-bottom:8px; }
.idle-title { font-size:16px; color:var(--ink); margin-bottom:4px; }
.idle-sub { font-size:12px; }

/* Editorial */
.editorial-section { background:var(--panel); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:24px 32px; margin-bottom:24px; animation:fadeIn 0.4s ease; }
.editorial-heading { font-size:15px; color:var(--accent); font-weight:700; letter-spacing:1px; margin-bottom:16px; }
.editorial-prose { font-family:var(--font-body); font-size:14px; color:var(--ink-muted); line-height:1.75; margin-bottom:12px; }
.editorial-prose strong { color:var(--ink); font-weight:600; }
.editorial-subhead { font-size:13px; color:var(--ink); font-weight:700; margin:16px 0 8px; }
.editorial-list { font-family:var(--font-body); font-size:13px; color:var(--ink-muted); line-height:1.8; padding-left:24px; margin-bottom:12px; }
.editorial-list li { margin-bottom:4px; }
.version-entry { margin-bottom:16px; }
.version-tag { font-size:12px; color:var(--accent); font-weight:700; }
.version-date { font-size:11px; color:var(--ink-dim); margin-left:8px; }
.version-desc { font-family:var(--font-body); font-size:13px; color:var(--ink-muted); line-height:1.6; margin-top:2px; }

/* Result card */
.result-card { background:var(--panel); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:24px; margin-bottom:16px; animation:entry-settle 0.5s ease; }
.result-top-grid { display:flex; gap:32px; align-items:flex-start; }
.result-gauge-col { flex-shrink:0; }
.result-detail-col { flex:1; min-width:0; }
.result-verdict { font-size:22px; font-weight:700; margin-bottom:4px; }
.result-verdict-emoji { margin-right:8px; }
.result-summary { font-family:var(--font-body); font-size:14px; color:var(--ink-muted); line-height:1.7; margin-bottom:16px; }
.result-meta-row { display:flex; gap:24px; font-size:12px; color:var(--ink-dim); flex-wrap:wrap; }
.result-meta-label { color:var(--ink-muted); }
.result-meta-val { color:var(--ink); font-weight:600; }
.result-mode-badge { display:inline-block; background:var(--accent-soft); color:var(--accent); padding:2px 10px; border-radius:3px; font-size:11px; letter-spacing:1px; text-transform:uppercase; margin-left:12px; }

/* Roast strip */
.roast-strip { background:rgba(245,158,11,0.06); border:1px solid rgba(245,158,11,0.15); border-radius:var(--radius-panel); padding:12px 20px; font-family:var(--font-body); font-size:13px; font-style:italic; color:var(--accent); margin-bottom:24px; animation:fadeIn 0.6s ease; }

/* Tabs */
.tab-bar { display:flex; gap:0; border-bottom:1px solid var(--panel-border); margin-bottom:24px; }
.tab-button { background:none; border:none; color:var(--ink-dim); font-family:var(--font-mono); font-size:13px; padding:12px 24px; cursor:pointer; border-bottom:2px solid transparent; transition:color 0.2s, border-color 0.2s; letter-spacing:0.5px; }
.tab-button:hover { color:var(--ink-muted); }
.tab-button-active { color:var(--accent); border-bottom-color:var(--accent); }

/* Category breakdown */
.category-breakdown { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:24px; }
.category-card { background:var(--panel-alt); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:16px; }
.category-card-header { display:flex; align-items:center; gap:8px; margin-bottom:8px; }
.category-icon { font-size:16px; }
.category-name { font-size:12px; color:var(--ink-muted); letter-spacing:1px; text-transform:uppercase; }
.category-count { font-size:11px; color:var(--ink-dim); margin-left:auto; }
.category-avg-conf { font-size:11px; color:var(--ink-dim); margin-bottom:6px; }
.category-bar-track { height:4px; background:var(--shell); border-radius:2px; overflow:hidden; }
.category-bar-fill { height:100%; border-radius:2px; transition:width 0.6s ease; }

/* Signal box */
.signal-box { background:var(--panel-alt); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:16px 24px; margin-bottom:24px; }
.signal-box-heading { font-size:11px; color:var(--ink-dim); letter-spacing:1px; text-transform:uppercase; margin-bottom:8px; }
.signal-box-text { font-family:var(--font-body); font-size:13px; color:var(--ink-muted); line-height:1.6; }

/* Evidence rail */
.evidence-rail { margin-bottom:24px; }
.evidence-rail-heading { font-size:11px; color:var(--success); letter-spacing:1px; text-transform:uppercase; margin-bottom:12px; }
.evidence-note { background:rgba(16,185,129,0.06); border-left:3px solid var(--success); padding:12px 16px; margin-bottom:8px; border-radius:0 var(--radius-panel) var(--radius-panel) 0; font-family:var(--font-body); font-size:13px; color:var(--ink-muted); line-height:1.6; }

/* Flag card */
.flag-card { background:var(--panel-alt); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:16px 20px; margin-bottom:12px; border-left:3px solid var(--ink-dim); animation:entry-settle 0.4s ease both; }
.flag-card-top { display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; }
.flag-category-badge { font-size:11px; letter-spacing:1px; text-transform:uppercase; display:flex; align-items:center; gap:6px; }
.flag-severity-bars { display:flex; gap:3px; }
.severity-pip { width:10px; height:4px; border-radius:1px; background:var(--panel-border); }
.severity-pip-active { background:var(--danger); }
.flag-indicator { font-size:14px; color:var(--ink); font-weight:600; margin-bottom:4px; }
.flag-detail { font-family:var(--font-body); font-size:13px; color:var(--ink-muted); line-height:1.6; margin-bottom:6px; }
.flag-confidence { font-size:11px; color:var(--ink-dim); }

/* Intel tab */
.intel-attribution { background:var(--panel-alt); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:24px; margin-bottom:24px; }
.intel-attribution-heading { font-size:11px; color:var(--ink-dim); letter-spacing:1px; text-transform:uppercase; margin-bottom:8px; }
.intel-attribution-value { font-size:16px; color:var(--accent); font-weight:600; line-height:1.5; }
.intel-metrics-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
.intel-metric { background:var(--panel); border:1px solid var(--panel-border); border-radius:var(--radius-panel); padding:16px; text-align:center; }
.intel-metric-value { font-size:22px; font-weight:700; color:var(--ink); }
.intel-metric-label { font-size:11px; color:var(--ink-dim); letter-spacing:0.5px; text-transform:uppercase; margin-top:4px; }

.flags-heading { font-size:13px; color:var(--ink-muted); margin-bottom:16px; }
.no-flags-message { font-family:var(--font-body); color:var(--ink-dim); font-size:14px; text-align:center; padding:32px 0; }

.instrument-footer { border-top:1px solid var(--panel-border); padding:24px 0; margin-top:32px; font-size:11px; color:var(--ink-dim); text-align:center; letter-spacing:0.5px; }

.score-gauge-wrap { text-align:center; }
.score-gauge-svg { width:140px; height:140px; }
.score-gauge-label { font-size:10px; color:var(--ink-dim); letter-spacing:2px; text-transform:uppercase; margin-top:4px; }

@media (max-width:700px) {
  .result-top-grid { flex-direction:column; align-items:center; }
  .category-breakdown, .intel-metrics-grid { grid-template-columns:1fr; }
  .instrument-header { flex-direction:column; }
  .instrument-status-panel { text-align:left; }
  .detector-shell { padding:8px 16px; }
  .mode-selector { flex-wrap:wrap; }
  .mode-button { min-width:calc(50% - 1px); }
}
`;

// ── Components ─────────────────────────────────────────────────

function ScanLine() { return <div className="scanline-overlay" />; }

function ScoreGauge({ score, label }) {
  const [displayed, setDisplayed] = useState(0);
  const isError = score === -1;
  const target = isError ? 0 : score;
  useEffect(() => {
    if (isError) { setDisplayed(0); return; }
    let raf, start = null;
    const dur = 1200;
    const animate = (ts) => {
      if (!start) start = ts;
      const p = Math.min((ts - start) / dur, 1);
      setDisplayed(Math.round(p * target));
      if (p < 1) raf = requestAnimationFrame(animate);
    };
    raf = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(raf);
  }, [target, isError]);

  let color = "#a1a1aa";
  if (!isError) {
    if (score < 30) color = "#10b981";
    else if (score < 60) color = "#f59e0b";
    else if (score < 80) color = "#f97316";
    else color = "#f43f5e";
  }
  const r = 54, circ = 2 * Math.PI * r, offset = circ * (1 - (isError ? 0 : displayed / 100));
  return (
    <div className="score-gauge-wrap">
      <svg className="score-gauge-svg" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r={r} fill="none" stroke="#27272a" strokeWidth="8" />
        <circle cx="70" cy="70" r={r} fill="none" stroke={color} strokeWidth="8"
          strokeDasharray={circ} strokeDashoffset={offset} strokeLinecap="round"
          transform="rotate(-90 70 70)" style={{ transition: "stroke-dashoffset 0.3s ease" }} />
        <text x="70" y="74" textAnchor="middle" fill={color}
          fontFamily="'Courier New',monospace" fontSize={isError ? "22" : "32"} fontWeight="700">
          {isError ? "ERR" : displayed}
        </text>
      </svg>
      <div className="score-gauge-label">{label || "AI Score"}</div>
    </div>
  );
}

function FlagCard({ flag, index }) {
  const borderColor = categoryColors[flag.category] || "#71717a";
  const rank = severityRank(flag.severity);
  return (
    <div className="flag-card" style={{ borderLeftColor: borderColor, animationDelay: `${index * 80}ms` }}>
      <div className="flag-card-top">
        <span className="flag-category-badge" style={{ color: borderColor }}>
          {categoryIcons[flag.category]} {flag.category}
        </span>
        <div className="flag-severity-bars">
          {[1,2,3,4].map(i => <span key={i} className={`severity-pip ${i <= rank ? "severity-pip-active" : ""}`} />)}
        </div>
      </div>
      <div className="flag-indicator">{flag.indicator}</div>
      <div className="flag-detail">{flag.detail}</div>
      <div className="flag-confidence">Confidence: {flag.confidence}%</div>
    </div>
  );
}

function LoadingTerminal({ url, mode }) {
  const baseLines = mode === "website" ? [
    "INITIATING AI SCAN", `TARGET: ${url}`, "DEPLOYING CORS-FREE HTTP PROBES",
    "FETCHING HTML SOURCE", "PULLING STYLESHEETS", "SCANNING CSS UTILITY CLASS DENSITY",
    "CHECKING FOR NEXT/SHADCN FINGERPRINTS", "READING COPY FOR BUZZWORD SATURATION",
    "ANALYZING LINGUISTIC PATTERNS", "DETECTING GLASSMORPHISM EXCESS",
    "CALCULATING AI PROBABILITY INDEX", "COMPILING DIAGNOSTIC REPORT"
  ] : mode === "text" ? [
    "INITIATING TEXT ANALYSIS", "TOKENIZING INPUT", "MEASURING SENTENCE VARIANCE",
    "SCANNING FOR AI PHRASE MARKERS", "ANALYZING TRANSITION PATTERNS",
    "EVALUATING PASSIVE VOICE RATIO", "CHECKING CONTRACTION DENSITY",
    "ASSESSING PARAGRAPH UNIFORMITY", "COMPUTING AI PROBABILITY", "COMPILING REPORT"
  ] : mode === "code" ? [
    "INITIATING CODE ANALYSIS", "PARSING SOURCE", "SCANNING COMMENT PATTERNS",
    "ANALYZING NAMING CONVENTIONS", "DETECTING STEP-COMMENT STRUCTURES",
    "EVALUATING ERROR HANDLING", "CHECKING FOR AI SCAFFOLDING", "COMPILING REPORT"
  ] : mode === "image" ? [
    "INITIATING IMAGE ANALYSIS", "READING EXIF METADATA", "CHECKING FOR AI MODEL TAGS",
    "ANALYZING RESOLUTION PATTERNS", "SCANNING FOR GENERATION PARAMETERS",
    "EVALUATING VISUAL ARTIFACTS", "COMPILING REPORT"
  ] : [
    "INITIATING DOCUMENT ANALYSIS", "EXTRACTING TEXT CONTENT", "ANALYZING STRUCTURE",
    "SCANNING FOR AI MARKERS", "EVALUATING SECTION UNIFORMITY", "COMPILING REPORT"
  ];

  const [visibleCount, setVisibleCount] = useState(0);
  useEffect(() => {
    let i = 0;
    const iv = setInterval(() => { i++; setVisibleCount(i); if (i >= baseLines.length) clearInterval(iv); }, 280);
    return () => clearInterval(iv);
  }, []);

  return (
    <div className="loading-terminal">
      {baseLines.slice(0, visibleCount).map((line, i) => (
        <div key={i} className={i === visibleCount - 1 ? "terminal-line-active" : "terminal-line"}>&gt; {line}</div>
      ))}
      {visibleCount < baseLines.length && <span className="terminal-cursor" />}
    </div>
  );
}

function verdictColor(verdict) {
  if (verdict.includes("Terminal")) return "#f43f5e";
  if (verdict.includes("Heavy")) return "#f97316";
  if (verdict.includes("Moderate")) return "#f59e0b";
  if (verdict.includes("Mild")) return "#eab308";
  if (verdict.includes("Human Touch")) return "#10b981";
  if (verdict.includes("Certified")) return "#3b82f6";
  if (verdict.includes("Access")) return "#71717a";
  if (verdict.includes("Insufficient")) return "#71717a";
  return "#e4e4e7";
}

const MODE_LABELS = {
  website: { icon: "🌐", label: "Website", desc: "Analyze a public URL's HTML, CSS, and copy" },
  text: { icon: "📝", label: "Text", desc: "Paste text to detect AI writing patterns" },
  code: { icon: "💻", label: "Code", desc: "Paste source code to detect AI generation patterns" },
  image: { icon: "🖼️", label: "Image", desc: "Upload an image for metadata and visual analysis" },
  document: { icon: "📄", label: "Document", desc: "Paste document text for deep structural analysis" },
};

// ── Tab content ──

function OverviewTab({ result }) {
  const allCats = Object.keys(categoryColors);
  const usedCats = allCats.filter(c => result.flags.some(f => f.category === c));
  const cats = usedCats.length > 0 ? usedCats : allCats.slice(0, 4);
  const grouped = {};
  cats.forEach(c => { grouped[c] = result.flags.filter(f => f.category === c); });
  return (
    <div>
      <div className="category-breakdown">
        {cats.map(cat => {
          const items = grouped[cat] || [];
          const count = items.length;
          const avgConf = count > 0 ? Math.round(items.reduce((s, f) => s + f.confidence, 0) / count) : 0;
          return (
            <div key={cat} className="category-card">
              <div className="category-card-header">
                <span className="category-icon" style={{ color: categoryColors[cat] }}>{categoryIcons[cat]}</span>
                <span className="category-name">{cat}</span>
                <span className="category-count">{count} flag{count !== 1 ? "s" : ""}</span>
              </div>
              <div className="category-avg-conf">{count > 0 ? `Avg confidence: ${avgConf}%` : "No flags"}</div>
              <div className="category-bar-track">
                <div className="category-bar-fill" style={{ width: `${Math.min(avgConf, 100)}%`, background: categoryColors[cat] }} />
              </div>
            </div>
          );
        })}
      </div>
      {result.mostDamningSentence && result.flags.length > 0 && (
        <div className="signal-box">
          <div className="signal-box-heading">Strongest Signal</div>
          <div className="signal-box-text">{result.mostDamningSentence}</div>
        </div>
      )}
      {result.positives.length > 0 && (
        <div className="evidence-rail">
          <div className="evidence-rail-heading">Evidence of Human Authorship</div>
          {result.positives.map((p, i) => <div key={i} className="evidence-note">{p}</div>)}
        </div>
      )}
    </div>
  );
}

function FlagsTab({ result }) {
  return (
    <div>
      <div className="flags-heading">{result.flags.length} indicator{result.flags.length !== 1 ? "s" : ""} detected</div>
      {result.flags.length === 0 ? (
        <div className="no-flags-message">No flags detected — the content appears authentically human-authored.</div>
      ) : result.flags.map((f, i) => <FlagCard key={i} flag={f} index={i} />)}
    </div>
  );
}

function IntelTab({ result }) {
  return (
    <div>
      <div className="intel-attribution">
        <div className="intel-attribution-heading">Tool Attribution Estimate</div>
        <div className="intel-attribution-value">{result.aiToolGuess}</div>
      </div>
      <div className="intel-metrics-grid">
        <div className="intel-metric">
          <div className="intel-metric-value" style={{ color: result.aiScore === -1 ? "#71717a" : undefined }}>
            {result.aiScore === -1 ? "N/A" : result.aiScore}
          </div>
          <div className="intel-metric-label">AI Score</div>
        </div>
        <div className="intel-metric">
          <div className="intel-metric-value" style={{ color: result.humanScore === -1 ? "#71717a" : "#10b981" }}>
            {result.humanScore === -1 ? "N/A" : result.humanScore}
          </div>
          <div className="intel-metric-label">Human Score</div>
        </div>
        <div className="intel-metric">
          <div className="intel-metric-value">{result.flags.length}</div>
          <div className="intel-metric-label">Flags Raised</div>
        </div>
        <div className="intel-metric">
          <div className="intel-metric-value">{result.verdictEmoji}</div>
          <div className="intel-metric-label">{result.verdict}</div>
        </div>
      </div>
    </div>
  );
}

function IdleEditorial() {
  return (
    <>
      <section className="editorial-section">
        <h2 className="editorial-heading">What This Instrument Does</h2>
        <p className="editorial-prose">
          AI Detector is a multi-modal forensic tool that analyzes content across five dimensions: <strong>websites</strong> (HTML/CSS markup and copy), <strong>text</strong> (prose and writing patterns), <strong>code</strong> (source code structure and commenting), <strong>images</strong> (metadata and visual artifact analysis), and <strong>documents</strong> (structural and linguistic deep-scan). Everything runs locally in the browser — no content is sent to external servers for analysis.
        </p>
        <p className="editorial-prose">
          For website scanning, the tool supports <strong>authenticated access</strong> — you can provide session cookies or authorization headers to scan pages behind login walls, dashboards, and gated content that would otherwise return access-denied pages.
        </p>
      </section>

      <section className="editorial-section">
        <h2 className="editorial-heading">Analysis Modes</h2>

        <h3 className="editorial-subhead">Website Analysis</h3>
        <p className="editorial-prose">
          Fetches the target URL's HTML and up to four linked stylesheets via the Puter runtime proxy. Analyzes CSS class-token density, framework fingerprints (Next.js, Radix, Tailwind), glassmorphism patterns, buzzword copy, CTA saturation, and AI linguistic markers in page text. Optional authentication headers enable scanning of login-protected pages.
        </p>

        <h3 className="editorial-subhead">Text Analysis</h3>
        <p className="editorial-prose">
          Scans prose for <strong>AI linguistic markers</strong> — characteristic phrases like "it's important to note," formulaic sentence starters, sentence-length uniformity, passive voice density, hedging language, transition-word stacking, and paragraph uniformity. Also checks for human indicators: contractions, first-person voice, emotional punctuation, and natural rhythm variation.
        </p>

        <h3 className="editorial-subhead">Code Analysis</h3>
        <p className="editorial-prose">
          Detects AI code-generation patterns: over-documentation, step-numbered comments, generic variable naming, overly descriptive function names, empty error handlers, leftover TODO stubs, and debug logging. Positive signals include domain-specific naming, selective commenting, and meaningful error recovery.
        </p>

        <h3 className="editorial-subhead">Image Analysis</h3>
        <p className="editorial-prose">
          Reads image metadata for AI model references (Stable Diffusion, Midjourney, DALL-E, etc.), generation parameters (CFG scale, samplers, negative prompts), and missing camera EXIF data. Also accepts user-provided visual observations about artifacts like distorted hands, garbled text, or uncanny symmetry.
        </p>

        <h3 className="editorial-subhead">Document Analysis</h3>
        <p className="editorial-prose">
          Combines full text analysis with document-level structural checks: section uniformity, over-structuring (excessive headings and bullet lists), and metadata author field inspection. Useful for analyzing reports, articles, essays, and longer-form content.
        </p>
      </section>

      <section className="editorial-section">
        <h2 className="editorial-heading">Authenticated Site Scanning</h2>
        <p className="editorial-prose">
          Many sites require authentication — dashboards, admin panels, gated content, membership areas. The Website mode includes an optional authentication panel where you can provide:
        </p>
        <ul className="editorial-list">
          <li><strong>Session cookies:</strong> Copy your browser's cookie string (from DevTools → Application → Cookies) to pass session authentication.</li>
          <li><strong>Authorization header:</strong> Provide a Bearer token or API key for sites that use header-based auth.</li>
        </ul>
        <p className="editorial-prose">
          These credentials are sent only through the Puter proxy fetch and are never stored or transmitted elsewhere. The tool uses them once for the scan and discards them.
        </p>
      </section>

      <section className="editorial-section">
        <h2 className="editorial-heading">Known Limitations</h2>
        <ul className="editorial-list">
          <li><strong>JavaScript-rendered content:</strong> SPAs may return empty shells since the tool analyzes raw fetched markup without executing JavaScript.</li>
          <li><strong>Bot protection:</strong> Cloudflare challenges and CAPTCHAs will block access even with valid cookies.</li>
          <li><strong>Heuristic confidence:</strong> All scoring is correlative, not causal. False positives and negatives are possible across all modes.</li>
          <li><strong>Image analysis:</strong> Without server-side ML, image analysis relies on metadata and user-reported visual observations rather than pixel-level neural analysis.</li>
          <li><strong>Text length:</strong> Very short texts (under 5 sentences) don't provide enough signal for reliable analysis.</li>
        </ul>
      </section>

      <section className="editorial-section">
        <h2 className="editorial-heading">Version Notes</h2>
        <div className="version-entry">
          <span className="version-tag">v3.0.0</span>
          <span className="version-date">(31 March 2026)</span>
          <p className="version-desc">Major expansion: rebranded from VibeDetector to AI Detector. Added text, code, image, and document analysis engines. Introduced authenticated site scanning with cookie/header support. Added linguistic pattern detection (AI markers, sentence variance, passive voice, hedging). Added code pattern analysis (over-commenting, step-comments, generic naming). Added image metadata forensics.</p>
        </div>
        <div className="version-entry">
          <span className="version-tag">v2.4.1</span>
          <span className="version-date">(10 March 2026)</span>
          <p className="version-desc">Rewrote front-end to semantic HTML and bespoke CSS, removed Tailwind/component library deps, added editorial text.</p>
        </div>
        <div className="version-entry">
          <span className="version-tag">v2.2.0</span>
          <span className="version-date">(30 January 2026)</span>
          <p className="version-desc">Initial public release with Puter fetch, marker detection, scoring engine, and animated gauge.</p>
        </div>
      </section>
    </>
  );
}

// ── Main App ───────────────────────────────────────────────────

export default function AIDetector() {
  const [mode, setMode] = useState("website");
  const [url, setUrl] = useState("");
  const [textInput, setTextInput] = useState("");
  const [codeInput, setCodeInput] = useState("");
  const [docInput, setDocInput] = useState("");
  const [imageFile, setImageFile] = useState(null);
  const [imagePreview, setImagePreview] = useState(null);
  const [imageMeta, setImageMeta] = useState({});
  const [visualNotes, setVisualNotes] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");

  // Auth state
  const [showAuth, setShowAuth] = useState(false);
  const [authCookies, setAuthCookies] = useState("");
  const [authHeader, setAuthHeader] = useState("");

  const fileInputRef = useRef(null);

  const handleImageSelect = useCallback((e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.type.startsWith("image/")) { setError("Please select an image file."); return; }
    setImageFile(file);
    setImagePreview(URL.createObjectURL(file));

    // Extract what metadata we can client-side
    const meta = {
      name: file.name, size: file.size, type: file.type,
      lastModified: new Date(file.lastModified).toISOString()
    };

    // Try to read dimensions
    const img = new Image();
    img.onload = () => {
      meta.width = img.naturalWidth;
      meta.height = img.naturalHeight;
      setImageMeta(meta);
    };
    img.src = URL.createObjectURL(file);

    // Try to read EXIF-like text from file (simplified - reads raw bytes for common strings)
    const reader = new FileReader();
    reader.onload = (ev) => {
      try {
        const arr = new Uint8Array(ev.target.result);
        const textChunk = new TextDecoder("utf-8", { fatal: false }).decode(arr.slice(0, Math.min(arr.length, 65536)));
        // Check for AI model mentions in raw file data
        AI_IMAGE_MODELS.forEach(model => {
          if (textChunk.toLowerCase().includes(model)) {
            meta["ai_model_detected"] = model;
          }
        });
        if (textChunk.includes("cfg") || textChunk.includes("sampler") || textChunk.includes("negative prompt")) {
          meta["generation_params"] = "detected";
        }
        // Simple EXIF camera detection
        const cameraMatch = textChunk.match(/(Canon|Nikon|Sony|Fujifilm|Olympus|Panasonic|Leica|Pentax|Samsung|Apple|Google|Pixel|iPhone)\s?[\w\d\s-]{0,30}/i);
        if (cameraMatch) meta.camera = cameraMatch[0].trim();
        setImageMeta({ ...meta });
      } catch {}
    };
    reader.readAsArrayBuffer(file);
  }, []);

  const runAnalysis = useCallback(async () => {
    if (loading) return;
    setError(null); setResult(null); setActiveTab("overview");

    if (mode === "website") {
      let normalized;
      try { normalized = normalizeUrl(url); } catch (e) { setError(sanitizeError(e.message)); return; }
      setLoading(true);
      try {
        const cookies = authCookies.trim() || null;
        const authH = authHeader.trim() || null;
        // Build fetch with auth
        const { html, css } = await fetchSiteAssetsWithAuth(normalized, cookies, authH);
        const res = analyzeMarkup(normalized, html, css);
        setResult(res);
      } catch (e) { setError(sanitizeError(e.message)); }
      finally { setLoading(false); }
    } else if (mode === "text") {
      if (textInput.trim().length < 30) { setError("Please provide at least a few sentences of text to analyze."); return; }
      setLoading(true);
      setTimeout(() => { setResult(analyzeText(textInput)); setLoading(false); }, 1200);
    } else if (mode === "code") {
      if (codeInput.trim().length < 30) { setError("Please provide at least a few lines of code to analyze."); return; }
      setLoading(true);
      setTimeout(() => { setResult(analyzeCode(codeInput)); setLoading(false); }, 1000);
    } else if (mode === "image") {
      if (!imageFile) { setError("Please upload an image to analyze."); return; }
      setLoading(true);
      setTimeout(() => { setResult(analyzeImage(imageMeta, visualNotes)); setLoading(false); }, 1000);
    } else if (mode === "document") {
      if (docInput.trim().length < 50) { setError("Please provide document text (at least a few paragraphs) to analyze."); return; }
      setLoading(true);
      setTimeout(() => { setResult(analyzeDocument(docInput)); setLoading(false); }, 1400);
    }
  }, [mode, url, textInput, codeInput, docInput, imageFile, imageMeta, visualNotes, loading, authCookies, authHeader]);

  const handleKey = (e) => { if (e.key === "Enter" && (mode === "website" || e.ctrlKey || e.metaKey)) runAnalysis(); };

  const tabs = [
    { id: "overview", label: "Overview" },
    { id: "flags", label: "Flags" },
    { id: "intel", label: "Intel" }
  ];

  const buttonLabel = loading ? "Analyzing\u2026" : mode === "website" ? "Scan Site" : "Analyze";

  return (
    <>
      <style>{CSS}</style>
      <ScanLine />
      <div className="detector-shell">
        {/* Header */}
        <header className="instrument-header">
          <div className="instrument-header-left">
            <div className="instrument-build-tag">◈ Forensic Instrument · Build 2026.03 ◈</div>
            <h1 className="instrument-title">
              <span className="instrument-title-ai">AI</span>
              <span className="instrument-title-detector">DETECTOR</span>
              <span className="instrument-title-tm">™</span>
            </h1>
            <div className="instrument-subtitle">Multi-modal heuristic analysis of AI-generated content</div>
          </div>
          <div className="instrument-status-panel">
            <div>Revision 2026-03-31</div>
            <div>Proxy-assisted fetch via Puter runtime</div>
            <div className="status-connected">● Connected</div>
          </div>
        </header>

        {/* Mode selector */}
        <nav className="mode-selector">
          {Object.entries(MODE_LABELS).map(([key, { icon, label }]) => (
            <button key={key}
              className={`mode-button ${mode === key ? "mode-button-active" : ""}`}
              onClick={() => { setMode(key); setResult(null); setError(null); }}>
              <span className="mode-icon">{icon}</span>
              <span className="mode-label">{label}</span>
            </button>
          ))}
        </nav>

        {/* Input panel */}
        <div className="input-panel">
          <label className="input-label">{MODE_LABELS[mode].desc}</label>

          {mode === "website" && (
            <>
              <div className="input-row">
                <span className="input-chevron">▶</span>
                <input className="input-field" type="text" placeholder="https://example.com"
                  value={url} onChange={e => setUrl(e.target.value)} onKeyDown={handleKey} disabled={loading} />
                <button className="scan-button" onClick={runAnalysis} disabled={loading}>{buttonLabel}</button>
              </div>
              <div className="input-hint">
                Press Enter or click the button. Fetches publicly visible HTML and up to four stylesheets, then scores locally.
              </div>

              {/* Auth panel */}
              <div className="auth-panel" style={{ marginTop: 16 }}>
                <button className="auth-toggle" onClick={() => setShowAuth(!showAuth)}>
                  <span className={`auth-toggle-chevron ${showAuth ? "auth-toggle-chevron-open" : ""}`}>▶</span>
                  Authentication (for login-protected sites)
                </button>
                {showAuth && (
                  <div className="auth-fields">
                    <div>
                      <label className="auth-field-label" htmlFor="auth-cookies">Session Cookies</label>
                      <input id="auth-cookies" className="auth-field-input" type="text"
                        placeholder="session_id=abc123; token=xyz789"
                        value={authCookies} onChange={e => setAuthCookies(e.target.value)} />
                      <div className="auth-hint">
                        Paste your browser's cookie string. In DevTools: Application tab → Cookies → copy the relevant values.
                      </div>
                    </div>
                    <div>
                      <label className="auth-field-label" htmlFor="auth-header">Authorization Header</label>
                      <input id="auth-header" className="auth-field-input" type="text"
                        placeholder="Bearer eyJhbGciOiJIUzI1NiIs..."
                        value={authHeader} onChange={e => setAuthHeader(e.target.value)} />
                      <div className="auth-hint">
                        Provide a Bearer token or API key. These credentials are used once for the fetch and never stored.
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </>
          )}

          {mode === "text" && (
            <>
              <textarea className="input-textarea" placeholder="Paste text content here to analyze for AI-generation patterns..."
                value={textInput} onChange={e => setTextInput(e.target.value)} onKeyDown={handleKey} disabled={loading} />
              <div className="input-actions">
                <span className="char-count">{textInput.length.toLocaleString()} / {MAX_TEXT_CHARS.toLocaleString()} chars</span>
                <button className="scan-button" onClick={runAnalysis} disabled={loading}>{buttonLabel}</button>
              </div>
            </>
          )}

          {mode === "code" && (
            <>
              <textarea className="input-textarea" placeholder="Paste source code here to analyze for AI-generation patterns..."
                value={codeInput} onChange={e => setCodeInput(e.target.value)} onKeyDown={handleKey} disabled={loading}
                style={{ fontFamily: "var(--font-mono)", fontSize: 12, lineHeight: 1.8 }} />
              <div className="input-actions">
                <span className="char-count">{codeInput.length.toLocaleString()} chars</span>
                <button className="scan-button" onClick={runAnalysis} disabled={loading}>{buttonLabel}</button>
              </div>
            </>
          )}

          {mode === "image" && (
            <>
              {!imageFile ? (
                <div className="image-upload-zone" onClick={() => fileInputRef.current?.click()}>
                  <div className="image-upload-icon">🖼️</div>
                  <div className="image-upload-text">Click to upload an image</div>
                  <div className="image-upload-sub">JPG, PNG, WebP — metadata will be extracted locally</div>
                </div>
              ) : (
                <div className="image-preview-strip">
                  {imagePreview && <img src={imagePreview} alt="Preview" className="image-preview-thumb" />}
                  <div className="image-preview-info">
                    <div className="image-preview-name">{imageFile.name}</div>
                    <div>{(imageFile.size / 1024).toFixed(1)} KB · {imageMeta.width}×{imageMeta.height}</div>
                    {imageMeta.camera && <div>Camera: {imageMeta.camera}</div>}
                  </div>
                  <button className="image-preview-remove" onClick={() => {
                    setImageFile(null); setImagePreview(null); setImageMeta({}); setVisualNotes("");
                  }}>✕</button>
                </div>
              )}
              <input ref={fileInputRef} type="file" accept="image/*" style={{ display: "none" }}
                onChange={handleImageSelect} />

              <label className="visual-notes-label">Visual Observations (optional)</label>
              <textarea className="visual-notes-textarea"
                placeholder="Describe any visual artifacts you notice: distorted hands, garbled text, uncanny symmetry, too-perfect skin, etc."
                value={visualNotes} onChange={e => setVisualNotes(e.target.value)} />

              <div className="input-actions">
                <span className="char-count">{imageFile ? "Image loaded" : "No image"}</span>
                <button className="scan-button" onClick={runAnalysis} disabled={loading || !imageFile}>{buttonLabel}</button>
              </div>
            </>
          )}

          {mode === "document" && (
            <>
              <textarea className="input-textarea"
                placeholder="Paste full document text (article, report, essay, etc.) for deep structural and linguistic analysis..."
                value={docInput} onChange={e => setDocInput(e.target.value)} onKeyDown={handleKey} disabled={loading}
                style={{ minHeight: 220 }} />
              <div className="input-actions">
                <span className="char-count">{docInput.length.toLocaleString()} / {MAX_TEXT_CHARS.toLocaleString()} chars</span>
                <button className="scan-button" onClick={runAnalysis} disabled={loading}>{buttonLabel}</button>
              </div>
            </>
          )}
        </div>

        {/* Loading */}
        {loading && (
          <>
            <div className="sweep-bar-track"><div className="sweep-bar-fill" /></div>
            <LoadingTerminal url={url} mode={mode} />
          </>
        )}

        {/* Error */}
        {error && !loading && <div className="error-box"><strong>Scan error:</strong> {error}</div>}

        {/* Idle */}
        {!loading && !result && !error && (
          <>
            <div className="idle-notice">
              <div className="idle-glyph">◈</div>
              <div className="idle-title">Waiting for input</div>
              <div className="idle-sub">Select a mode above and provide content to begin AI detection analysis.</div>
            </div>
            <IdleEditorial />
          </>
        )}

        {/* Results */}
        {result && !loading && (
          <>
            <article className="result-card">
              <div className="result-top-grid">
                <div className="result-gauge-col">
                  <ScoreGauge score={result.aiScore} label="AI Score" />
                </div>
                <div className="result-detail-col">
                  <div className="result-verdict" style={{ color: verdictColor(result.verdict) }}>
                    <span className="result-verdict-emoji">{result.verdictEmoji}</span>
                    {result.verdict}
                    <span className="result-mode-badge">{MODE_LABELS[result.mode]?.label || result.mode}</span>
                  </div>
                  <p className="result-summary">{result.summary}</p>
                  <div className="result-meta-row">
                    <span><span className="result-meta-label">Human Score: </span><span className="result-meta-val">{result.humanScore === -1 ? "N/A" : result.humanScore + "%"}</span></span>
                    <span><span className="result-meta-label">Flags: </span><span className="result-meta-val">{result.flags.length}</span></span>
                    <span><span className="result-meta-label">Mode: </span><span className="result-meta-val">{result.mode}</span></span>
                  </div>
                </div>
              </div>
            </article>

            {result.roast && <div className="roast-strip">🔥 {result.roast}</div>}

            <nav className="tab-bar">
              {tabs.map(t => (
                <button key={t.id}
                  className={`tab-button ${activeTab === t.id ? "tab-button-active" : ""}`}
                  onClick={() => setActiveTab(t.id)}>
                  {t.label}
                </button>
              ))}
            </nav>

            {activeTab === "overview" && <OverviewTab result={result} />}
            {activeTab === "flags" && <FlagsTab result={result} />}
            {activeTab === "intel" && <IntelTab result={result} />}
          </>
        )}

        <footer className="instrument-footer">
          AI Detector™ · Built by hand · Analyzes content locally in the browser · Results are heuristic estimates, not definitive judgments
        </footer>
      </div>
    </>
  );
}

// Extended fetch with auth support
async function fetchSiteAssetsWithAuth(targetUrl, cookies = null, authHeaderVal = null) {
  if (typeof puter === "undefined" || !puter?.net?.fetch) {
    throw new Error("Puter networking unavailable. Ensure @heyputer/puter.js is loaded.");
  }
  const headers = {};
  if (cookies) headers["Cookie"] = cookies;
  if (authHeaderVal) headers["Authorization"] = authHeaderVal;
  const opts = Object.keys(headers).length > 0 ? { headers } : {};

  const resp = await puter.net.fetch(targetUrl, opts);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} from ${targetUrl}`);
  const html = await resp.text();

  const parser = new DOMParser();
  const doc = parser.parseFromString(html, "text/html");
  let css = "";
  doc.querySelectorAll("style").forEach(s => { css += s.textContent + "\n"; });
  const linkEls = doc.querySelectorAll('link[rel*="stylesheet"], link[as="style"]');
  const sheetUrls = [];
  linkEls.forEach(link => {
    const href = link.getAttribute("href");
    if (href && sheetUrls.length < 4) {
      try { sheetUrls.push(new URL(href, targetUrl).href); } catch {}
    }
  });
  const chunks = await Promise.allSettled(
    sheetUrls.map(async u => {
      const r = await puter.net.fetch(u, opts);
      if (!r.ok) throw new Error(`${r.status}`);
      return await r.text();
    })
  );
  chunks.forEach(c => { if (c.status === "fulfilled") css += c.value + "\n"; });
  return { html, css };
}
