# VOTEPARTY 3D

## Run the local preview

In PowerShell from this folder:

```powershell
npm install
npm run dev
```

Open the localhost address Vite prints (usually `http://localhost:5173`).

## What works in this build

- Create and save multiple baby shower events in this browser.
- Generate a unique event code, local invite link, and downloadable QR image.
- Join an event from another tab in the same browser profile.
- Cast one vote per browser tab session, refresh without losing the vote, and see live counts update in the host tab.
- Close voting, reveal the saved winner, replay the reveal, and revisit the saved event.
- Events and votes persist in browser `localStorage`.

## Important limit

This is a **local preview**. Its events are stored only in the browser that created them. A `localhost` invitation link and QR code will not work on a guest's phone or another computer, and local storage is not safe enough for real vote security. For a real party, the app still needs a configured and deployed backend (Supabase or equivalent), authenticated host access, secure guest sessions, server-validated votes, and realtime database subscriptions. The included `supabase/schema.sql` is a starting point only; the current UI does not connect to it.

The Three.js hero loads separately and shows a visual fallback when WebGL is unavailable. No Supabase credentials are needed for the local preview.
