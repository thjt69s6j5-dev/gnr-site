# Home Apps – instructions for Claude

The owner writes in Hebrew and refers to herself in the feminine. Answer in Hebrew only, addressing her in the feminine.

## The site is live
Before any change that reaches the live site (deploying a worker, changing D1 data, Cloudflare Access, DNS), write the plan in plain Hebrew (what will change and what it affects) and wait for her approval. Local changes and tests need no approval.

## Share links for every app
The apps sit behind Cloudflare Access, so link-preview bots (WhatsApp etc.) only see the login page.
Each app therefore has a public share link `https://home.gnr-solutions.co.il/share/<key>`. It serves a page with og tags and a 1200x630 JPEG preview image (under 300KB), then sends the visitor on to the app.
- The Access app "Home Apps · share links (public)" bypasses `/share` only; nothing private may be served there.
- When adding an app:
  - Add `share: "<key>"` to its entry in `APPS` in `hub/worker.js`.
  - Add an entry in `SHARES`.
  - Add its preview image `hub/share-<key>.jpg`.
- The "העתקת קישור" button in the admin screen copies the share link.
