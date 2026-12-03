# ScamLens

A responsive, browser-based scam-awareness checker. It performs transparent heuristic checks on pasted messages and URLs, explains matched warning signs, and provides safer next steps.

## MVP features
- Rule-based message and URL checks
- Risk indicator and explanations
- Optional screenshot OCR using Tesseract.js from a public CDN
- Responsive dark/light interface
- PWA manifest and service worker for installability and app-shell caching
- No account, server or API key required

## Important limitations
This is a preliminary heuristic tool, not an AI model, antivirus, reputation service, or guarantee of safety. Low risk does not mean safe. URL checks inspect URL structure only; they do not visit the site or check its reputation. Current rules can produce false positives and false negatives. Screenshot OCR currently supports English and requires an internet connection to load its library. Analysis runs in the browser.

## Run locally
Install Python 3, open a terminal in this folder and run:
```bash
python -m http.server 8000
```
Then open http://localhost:8000. Alternatively, use VS Code Live Server.

## Install/share
Deploy the folder to any HTTPS static host. Users can open the shared URL and use Add to Home Screen / Install app where supported. Share the entire source folder or publish it to GitHub.

## Files
- index.html — structure
- styles.css — design and responsive layout
- app.js — detection rules and interactions
- manifest.webmanifest — PWA metadata
- sw.js — offline app shell
- icon.svg — app icon

## Next milestones
1. Add automated tests and broaden detection rules.
2. Add attributed threat-intelligence sources with update handling.
3. Add multilingual checks and OCR.
4. Add optional Python backend and SQLite only when needed.
5. Conduct security, privacy and accessibility review before public launch.

## License
MIT. See LICENSE.
