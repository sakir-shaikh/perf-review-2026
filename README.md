# Live Mobile Performance Review Wrapper

Static AES-256-GCM encrypted shell wrapping `/home/sakir-shaikh/performance_review_v2.html` for mobile access over HTTPS.

## Security Model

- Plaintext HTML is **never** committed or pushed to Git.
- `encrypt.mjs` splits `<style>`, `<body>` markup, and `<script>` into a JSON bundle and encrypts it with `PBKDF2-SHA256` (`310,000` iterations) + `AES-256-GCM`.
- `index.html` contains only the encrypted ciphertext envelope and an anonymous unlock form (`Protected Document`).
- Decryption happens locally in your mobile or desktop browser using the standard Web Crypto API (`crypto.subtle`) and mounts natively into the DOM.

## Build or Refresh `index.html`

Run locally inside `/home/sakir-shaikh/dev/perf-review-live/`:

```bash
node encrypt.mjs
```

You will be prompted interactively (masked input) for your passphrase. Never pass passphrases as CLI arguments or commit unencrypted exports.

## Re-encrypt After Editing Source HTML

Whenever `/home/sakir-shaikh/performance_review_v2.html` changes:

```bash
cd /home/sakir-shaikh/dev/perf-review-live
node encrypt.mjs
git add index.html
git commit -m "chore: update encrypted review snapshot"
git push
```
