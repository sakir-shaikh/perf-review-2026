#!/usr/bin/env node
/**
 * Build a client-side AES-256-GCM encrypted single-file static bundle
 * from /home/sakir-shaikh/performance_review_v2.html for mobile & web hosting.
 *
 * Security design:
 * - Zero plaintext review content is emitted in the generated index.html.
 * - Uses PBKDF2-HMAC-SHA256 (310,000 iterations) + AES-256-GCM compatible with Web Crypto.
 * - Reads passphrase interactively with masked TTY echo (or first line from piped stdin),
 *   never via CLI flags and never logs or persists the passphrase.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_INPUT = "/home/sakir-shaikh/performance_review_v2.html";
const DEFAULT_OUTPUT = path.join(__dirname, "index.html");
const PBKDF2_ITERATIONS = 310000;
const MIN_PASSPHRASE_LENGTH = 8;

function parseArgs(argv) {
  const opts = { input: DEFAULT_INPUT, output: DEFAULT_OUTPUT };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--in" && argv[i + 1]) {
      opts.input = path.resolve(argv[++i]);
    } else if (arg === "--out" && argv[i + 1]) {
      opts.output = path.resolve(argv[++i]);
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node encrypt.mjs [--in <source.html>] [--out <index.html>]");
      console.log("Prompts interactively for a passphrase (masked) or reads one line from stdin.");
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete option: ${arg}`);
    }
  }
  return opts;
}

/**
 * Extract document title, inline <style>, body HTML markup (without script),
 * and the main inline <script> body from the self-contained source HTML.
 */
function extractDocumentParts(html) {
  const titleStart = html.indexOf("<title>");
  const titleEnd = html.indexOf("</title>", titleStart);
  if (titleStart === -1 || titleEnd === -1) {
    throw new Error("Source HTML missing <title>...</title>");
  }
  const title = html.slice(titleStart + "<title>".length, titleEnd).trim();

  const styleStart = html.indexOf("<style>");
  const styleEnd = html.indexOf("</style>", styleStart);
  if (styleStart === -1 || styleEnd === -1) {
    throw new Error("Source HTML missing <style>...</style>");
  }
  const styles = html.slice(styleStart + "<style>".length, styleEnd);

  const bodyStart = html.indexOf("<body>");
  const bodyEnd = html.lastIndexOf("</body>");
  if (bodyStart === -1 || bodyEnd === -1 || bodyEnd <= bodyStart) {
    throw new Error("Source HTML missing <body>...</body>");
  }
  const innerBody = html.slice(bodyStart + "<body>".length, bodyEnd);

  const scriptTag = "<script>";
  const scriptClose = "</script>";
  const scriptStart = innerBody.lastIndexOf(scriptTag);
  const scriptEnd = innerBody.lastIndexOf(scriptClose);
  if (scriptStart === -1 || scriptEnd === -1 || scriptEnd <= scriptStart) {
    throw new Error("Source HTML missing inline <script>...</script> inside body");
  }

  const bodyHtml = (innerBody.slice(0, scriptStart) + innerBody.slice(scriptEnd + scriptClose.length)).trim();
  const scriptCode = innerBody.slice(scriptStart + scriptTag.length, scriptEnd);

  if (/<script[\s>]/i.test(bodyHtml)) {
    throw new Error("Unexpected additional <script> tag inside bodyHtml");
  }

  return { title, styles, bodyHtml, scriptCode };
}

/**
 * Prompt the user in a TTY without echoing characters to the terminal.
 */
function readMaskedLine(promptText) {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    stdout.write(promptText);

    const wasRaw = Boolean(stdin.isRaw);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");

    let value = "";
    function cleanup() {
      stdin.removeListener("data", onData);
      stdin.setRawMode(wasRaw);
      stdin.pause();
    }

    function onData(chunk) {
      for (const ch of chunk) {
        if (ch === "\u0003") {
          cleanup();
          stdout.write("\n");
          reject(new Error("Cancelled by user"));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          stdout.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) {
            value = value.slice(0, -1);
            stdout.write("\b \b");
          }
          continue;
        }
        if (ch >= " ") {
          value += ch;
          stdout.write("*");
        }
      }
    }

    stdin.on("data", onData);
  });
}

async function readPassphrase() {
  if (process.stdin.isTTY) {
    const first = await readMaskedLine(`Enter encryption passphrase (min ${MIN_PASSPHRASE_LENGTH} chars): `);
    if (first.length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
    }
    const second = await readMaskedLine("Confirm passphrase: ");
    if (first !== second) {
      throw new Error("Passphrases did not match");
    }
    return first;
  }

  const raw = fs.readFileSync(0, "utf8");
  const firstLine = raw.split(/\r?\n/)[0] || "";
  if (firstLine.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase read from stdin must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
  return firstLine;
}

/**
 * Encrypt UTF-8 payload using PBKDF2-SHA256 + AES-256-GCM matching Web Crypto layout.
 */
function encryptPayload(plaintextObj, passphrase) {
  const plaintextBuf = Buffer.from(JSON.stringify(plaintextObj), "utf8");
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(Buffer.from(passphrase, "utf8"), salt, PBKDF2_ITERATIONS, 32, "sha256");

  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const enc = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    const combined = Buffer.concat([enc, tag]);

    return {
      v: 1,
      alg: "AES-256-GCM",
      kdf: "PBKDF2-SHA256",
      iter: PBKDF2_ITERATIONS,
      salt: salt.toString("base64"),
      iv: iv.toString("base64"),
      ct: combined.toString("base64"),
    };
  } finally {
    key.fill(0);
    plaintextBuf.fill(0);
  }
}

/**
 * Render anonymous outer HTML wrapper with mobile-ready AES-GCM unlock gate
 * and native in-DOM mounting (no document.write or iframe wrappers).
 */
function buildOuterShellHtml(encryptedEnvelope) {
  const payloadJson = JSON.stringify(encryptedEnvelope);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex, nofollow, noarchive">
  <title>Protected Document</title>
  <style id="gateStyle">
    :root {
      --g-bg: #faf9f6;
      --g-surface: #ffffff;
      --g-subtle: #f2f1ec;
      --g-border: rgba(15, 23, 42, 0.12);
      --g-text: #111827;
      --g-muted: #526071;
      --g-accent: #2563eb;
      --g-btn-bg: #2563eb;
      --g-btn-hover: #1d4ed8;
      --g-rose: #b91c1c;
      --g-rose-soft: rgba(185, 28, 28, 0.08);
      --g-shadow: 0 18px 46px rgba(15, 23, 42, 0.08);
    }
    html[data-theme="dark"] {
      --g-bg: #0b0e14;
      --g-surface: #121722;
      --g-subtle: #181f2d;
      --g-border: rgba(148, 163, 184, 0.18);
      --g-text: #f1f5f9;
      --g-muted: #94a3b8;
      --g-accent: #60a5fa;
      --g-btn-bg: #2563eb;
      --g-btn-hover: #1d4ed8;
      --g-rose: #f87171;
      --g-rose-soft: rgba(248, 113, 113, 0.12);
      --g-shadow: 0 22px 54px rgba(0, 0, 0, 0.45);
    }
    * { box-sizing: border-box; }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after { transition: none !important; animation: none !important; }
    }
    :is(button, input):focus-visible {
      outline: 2.5px solid var(--g-accent);
      outline-offset: 2px;
    }
    body {
      margin: 0;
      min-height: 100dvh;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      background: var(--g-bg);
      color: var(--g-text);
      display: grid;
      place-items: center;
      padding: max(16px, env(safe-area-inset-top, 0px)) 16px max(16px, env(safe-area-inset-bottom, 0px));
      -webkit-font-smoothing: antialiased;
    }
    .gate-card {
      width: 100%;
      max-width: 420px;
      background: var(--g-surface);
      border: 1px solid var(--g-border);
      border-radius: 16px;
      padding: 28px 24px 24px;
      box-shadow: var(--g-shadow);
    }
    .gate-kicker {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.7rem;
      font-weight: 700;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      color: var(--g-accent);
      margin-bottom: 10px;
    }
    .gate-title {
      margin: 0 0 8px;
      font-size: 1.38rem;
      font-weight: 750;
      letter-spacing: -0.02em;
    }
    .gate-desc {
      margin: 0 0 20px;
      font-size: 0.9rem;
      line-height: 1.5;
      color: var(--g-muted);
    }
    .gate-label {
      display: block;
      font-size: 0.78rem;
      font-weight: 650;
      margin-bottom: 7px;
    }
    .input-row {
      display: flex;
      gap: 8px;
      align-items: stretch;
    }
    .phrase-input {
      flex: 1;
      min-width: 0;
      font-family: inherit;
      font-size: 16px;
      padding: 11px 13px;
      border-radius: 10px;
      border: 1px solid var(--g-border);
      background: var(--g-subtle);
      color: var(--g-text);
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    .phrase-input.is-masked {
      -webkit-text-security: disc;
    }
    .phrase-input:focus {
      border-color: var(--g-accent);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.15);
    }
    .gate-card { transition: box-shadow 0.2s ease, border-color 0.2s ease; }
    .toggle-btn {
      appearance: none;
      border: 1px solid var(--g-border);
      background: var(--g-subtle);
      color: var(--g-text);
      font-family: inherit;
      font-size: 0.84rem;
      font-weight: 600;
      padding: 0 13px;
      min-height: 44px;
      border-radius: 10px;
      cursor: pointer;
      white-space: nowrap;
    }
    .unlock-btn {
      margin-top: 14px;
      width: 100%;
      min-height: 44px;
      appearance: none;
      border: none;
      background: var(--g-btn-bg);
      color: #ffffff;
      font-family: inherit;
      font-size: 0.94rem;
      font-weight: 650;
      padding: 12px 16px;
      border-radius: 10px;
      cursor: pointer;
      transition: background 0.15s ease, opacity 0.15s ease;
    }
    @media (max-width: 400px) {
      .gate-card { padding: 22px 16px 18px; border-radius: 14px; }
    }
    .unlock-btn:hover { background: var(--g-btn-hover); }
    .unlock-btn:disabled { opacity: 0.65; cursor: wait; }
    .gate-status {
      margin-top: 12px;
      min-height: 20px;
      font-size: 0.83rem;
      line-height: 1.4;
      color: var(--g-muted);
    }
    .gate-status.is-error {
      color: var(--g-rose);
      background: var(--g-rose-soft);
      padding: 8px 10px;
      border-radius: 8px;
    }
    .gate-foot {
      margin-top: 18px;
      padding-top: 14px;
      border-top: 1px solid var(--g-border);
      font-size: 0.77rem;
      line-height: 1.45;
      color: var(--g-muted);
    }
  </style>
</head>
<body>
  <main class="gate-card" id="gateWrap">
    <div class="gate-kicker">Encrypted Archive &middot; AES-256-GCM</div>
    <h1 class="gate-title">Protected Document</h1>
    <p class="gate-desc">Enter your passphrase to decrypt and view this document locally in your browser.</p>

    <form id="unlockForm" novalidate>
      <label class="gate-label" for="phraseInput">Passphrase</label>
      <div class="input-row">
        <input
          id="phraseInput"
          class="phrase-input is-masked"
          type="text"
          autocomplete="off"
          autocapitalize="none"
          autocorrect="off"
          spellcheck="false"
          placeholder="Enter passphrase..."
          aria-describedby="gateStatus"
          required
          autofocus
        >
        <button type="button" class="toggle-btn" id="toggleMaskBtn" aria-pressed="false" aria-label="Show passphrase">Show</button>
      </div>
      <button type="submit" class="unlock-btn" id="unlockBtn">Unlock Document</button>
      <div class="gate-status" id="gateStatus" role="alert" aria-live="polite"></div>
    </form>

    <div class="gate-foot">
      Decryption runs 100% locally using the browser Web Crypto API. Your passphrase is never sent to any server.
    </div>
  </main>

  <script id="encPayload" type="application/json">${payloadJson}</script>
  <script>
    (() => {
      try {
        const saved = localStorage.getItem("perf-review-v2-theme");
        const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
        document.documentElement.setAttribute("data-theme", saved || (prefersDark ? "dark" : "light"));
      } catch (_) {}

      const form = document.getElementById("unlockForm");
      const phraseInput = document.getElementById("phraseInput");
      const toggleMaskBtn = document.getElementById("toggleMaskBtn");
      const unlockBtn = document.getElementById("unlockBtn");
      const gateStatus = document.getElementById("gateStatus");

      function fromBase64(b64) {
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
      }

      function setStatus(msg, isError) {
        gateStatus.textContent = msg;
        gateStatus.classList.toggle("is-error", Boolean(isError));
      }

      function attachLockControl(containerSelector, extraClass) {
        const target = document.querySelector(containerSelector);
        if (!target || target.querySelector(".lock-btn")) return;
        const lockBtn = document.createElement("button");
        lockBtn.type = "button";
        lockBtn.className = extraClass ? "btn lock-btn " + extraClass : "btn lock-btn";
        lockBtn.textContent = "Lock";
        lockBtn.setAttribute("aria-label", "Lock and clear decrypted document");
        lockBtn.addEventListener("click", () => window.location.reload());
        target.appendChild(lockBtn);
      }

      let isUnlocking = false;

      toggleMaskBtn.addEventListener("click", () => {
        const currentlyMasked = phraseInput.classList.toggle("is-masked");
        toggleMaskBtn.textContent = currentlyMasked ? "Show" : "Hide";
        toggleMaskBtn.setAttribute("aria-pressed", String(!currentlyMasked));
      });

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (isUnlocking) return;
        if (!window.crypto || !window.crypto.subtle) {
          setStatus("Web Crypto API is unavailable here. Open over HTTPS or localhost.", true);
          return;
        }

        const phrase = phraseInput.value;
        if (!phrase) {
          setStatus("Please enter your passphrase.", true);
          phraseInput.focus();
          return;
        }

        isUnlocking = true;
        unlockBtn.disabled = true;
        setStatus("Decrypting locally — verifying passphrase...", false);

        try {
          const envelope = JSON.parse(document.getElementById("encPayload").textContent);
          const enc = new TextEncoder();
          const keyMaterial = await window.crypto.subtle.importKey(
            "raw",
            enc.encode(phrase),
            "PBKDF2",
            false,
            ["deriveKey"]
          );

          const aesKey = await window.crypto.subtle.deriveKey(
            {
              name: "PBKDF2",
              salt: fromBase64(envelope.salt),
              iterations: envelope.iter,
              hash: "SHA-256",
            },
            keyMaterial,
            { name: "AES-GCM", length: 256 },
            false,
            ["decrypt"]
          );

          const decryptedBuf = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: fromBase64(envelope.iv) },
            aesKey,
            fromBase64(envelope.ct)
          );

          const doc = JSON.parse(new TextDecoder().decode(decryptedBuf));
          phraseInput.value = "";

          document.title = doc.title || "Performance Review";

          const docStyle = document.createElement("style");
          docStyle.id = "docStyle";
          docStyle.textContent = doc.styles;
          document.head.appendChild(docStyle);

          const gateStyle = document.getElementById("gateStyle");
          if (gateStyle) gateStyle.remove();

          document.body.innerHTML = doc.bodyHtml;
          attachLockControl(".sb-footer");
          attachLockControl(".mobile-actions");

          const docScript = document.createElement("script");
          docScript.textContent = doc.scriptCode;
          document.body.appendChild(docScript);

          window.scrollTo(0, 0);
        } catch (_) {
          isUnlocking = false;
          unlockBtn.disabled = false;
          setStatus("Incorrect passphrase or unable to decrypt document.", true);
          phraseInput.focus();
          phraseInput.select();
        }
      });
    })();
  </script>
</body>
</html>
`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(opts.input)) {
    throw new Error(`Input file not found: ${opts.input}`);
  }

  const rawHtml = fs.readFileSync(opts.input, "utf8");
  const parts = extractDocumentParts(rawHtml);
  const passphrase = await readPassphrase();
  const envelope = encryptPayload(parts, passphrase);
  const outputHtml = buildOuterShellHtml(envelope);

  fs.mkdirSync(path.dirname(opts.output), { recursive: true });
  fs.writeFileSync(opts.output, outputHtml, "utf8");
  console.log(`Encrypted ${path.basename(opts.input)} -> ${opts.output} (${Buffer.byteLength(outputHtml, "utf8")} bytes)`);
}

main().catch((err) => {
  console.error("Encryption failed:", err.message);
  process.exit(1);
});
