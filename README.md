# PhishGuard

https://github.com/user-attachments/assets/eee6ecdb-02ae-40f5-8fe2-edf30d4f8c76

A browser extension (Chrome, Edge, Brave, Arc — Manifest V3) that stops phishing before anyone types a password:

- **Look-alike domains** — homograph attacks (`nеtflіх.com` written with Cyrillic letters), character swaps (`paypa1.com`, `rnicrosoft.com`), typos (`netfllix.com`), and real domains pasted in front of fake ones (`login.microsoftonline.com.secure-auth.xyz`).
- **Cloned login and payment pages** — a page that presents itself as Microsoft, Google, PayPal, a bank, Netflix, … on a domain that brand does not own is replaced by a full-page warning.
- **Links and sender addresses** — in any page, including webmail: phishing links are outlined and clicking them asks first; links whose text shows one site but open another are marked; look-alike sender addresses are highlighted. Outlook SafeLinks, Google and Proofpoint redirects are unwrapped first.
- **Password lock** — on a site this browser has not used before, password and card fields are held until you have confirmed the address.
- **Clipboard traps** — fake “verify you are human” pages that copy a hidden command for you to paste into the Run dialog or a terminal: the copy is dropped.
- **Downloads** — every download is scanned before it is saved. Risky files are stopped before they reach the Downloads folder and the scanner window explains why. Files can also be dropped into the scanner manually.

Everything runs locally in the browser. Nothing is uploaded unless you turn on one of the optional online checks in Settings.

## Install (unpacked)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and choose this folder (the one containing `manifest.json`).
4. Pin PhishGuard to the toolbar.

To hand it to colleagues without the repository: `npm run package` writes `dist/phishguard-<version>.zip`; they unzip it and load the folder the same way.

## Try it

```bash
npm install
npm run demo
```

This starts a local demo site and opens a separate Chromium window with the extension already loaded. The start page lists every scenario (blocked look-alike domains, cloned Microsoft and PayPal pages, a phishing e-mail, sample downloads). All pages and files are inert fixtures.

If the extension is loaded in your own browser instead, run `npm run site` and open <http://demo.localhost:8377/>.

## How a verdict is reached

Every signal is a *finding* with a weight. The weights are summed: **80 or more blocks**, **40 or more shows a caution banner**.

| Stage | When | What it looks at |
| --- | --- | --- |
| URL | before the page loads | The hostname reduced to what it *looks like* in Latin letters (Unicode skeleton, 0/o 1/l rn/m folding) compared against protected brands; brand names in sub-domains; a real brand domain embedded in the hostname or path; mixed alphabets; `user@` tricks; raw IPs; throw-away TLDs |
| Page | once the page has rendered, and again when it changes | Password / card fields plus evidence of *which brand the page claims to be*: field names of the real login page, its distinctive phrases, hot-linked assets, title, logo — also when the name is written with look-alike letters |
| Links | in every page | Each link target (after unwrapping redirectors) through the URL stage; link text vs. real destination; e-mail addresses in the text |
| File | when a download starts | Real type vs. extension, double extensions, right-to-left tricks; PDF actions and scripts (including inside compressed object streams); Office macros, remote templates, DDE; archives with programs or passwords; HTML smuggling; shortcuts; links inside documents run through the URL stage |

A site on a brand's own domain is shown as verified (green ✓ on the toolbar icon) and is never analysed further.

Protected brands live in [`src/lib/brands.js`](src/lib/brands.js). Add your own organisation and vendors in **Settings → Extra protected brands** — that also protects them against homograph and typo domains.

## Settings

| Setting | Default | Notes |
| --- | --- | --- |
| Block phishing pages | on | |
| Mark suspicious links / sender addresses | on | |
| Password lock | on | On a site this browser has not used before, password and card fields are held until you confirm the address shown in a dialog |
| First-visit notice | on | Used when the lock is off: a small note instead of the dialog |
| Scan downloads | on | Scanner window opens for every download, or only for problems |
| Domain-age check | off | Sends the domain of unknown login pages to rdap.org; domains under 30 days old weigh heavily |
| VirusTotal | off | With your API key, the file's SHA-256 (never the file) is looked up |
| Team webhook | off | Slack / Teams incoming webhook; "Report to my team" posts the defanged URL, optionally automatic for every block |

## Limits

- The password lock treats a site as used when the browser history shows a visit older than three days; a look-alike you opened last week is no longer held. It applies to the page in the address bar, not to embedded frames, and it asks for a confirmation that a person can still give wrongly.
- Hidden clipboard commands ("verify you are human: press Win+R, Ctrl+V") are dropped when a page copies them by script and the command is not printed in a visible code block on that page. Copying with Ctrl+C or the context menu is never touched. A copy button for a command that is shown only as ordinary text, not as code, is dropped too.
- The checks are heuristics. A brand that is not in the list, or a clone with no recognisable text, name or field names, is only caught by the domain checks, the password lock and (if enabled) the domain-age check.
- The file scanner is static analysis, not an antivirus. "No threats found" means none of the known tricks were present. Contents of RAR, 7z, ISO and password-protected archives cannot be inspected; such downloads are stopped and offered as "Download anyway".
- Download scanning re-fetches the file to inspect it. One-time links and downloads generated inside a page may only be checked by name and type; drop the saved file into the scanner for a full check.
- Files over 50 MB are checked by name and type only. Documents and archives of that size are stopped and offered as "Download anyway", which fetches them again.

## Development

```bash
npm test                         # unit tests: URL/page engine and file analyzer
npm run e2e                      # loads the extension in Chromium and walks through every scenario
node scripts/e2e-downloads.mjs   # verifies risky downloads never reach the Downloads folder
npm run samples                  # regenerates the inert sample files in test-site/files
```

No build step: the extension is plain ES modules.

```
manifest.json
src/background.js          service worker: navigation blocking, verdicts, downloads, reporting
src/content/content.js     page signals, caution banner, password lock, link and e-mail marking
src/content/early.js       registers the lock's listeners before any page script
src/content/clipboard-guard.js  page-world guard against scripted copies of hidden commands
src/lib/                   unicode · domains · brands · url-analyzer · page-analyzer · file-analyzer · zip · messages · settings
src/pages/                 blocked (warning page) · popup · panel (file scanner) · options
test/                      unit tests and inert file fixtures
test-site/                 local demo site
promo/                     launch film (phishguard.mp4) and its sources: storyboard, screenshot capture, renderer
icons/                     logo.svg and the PNG sizes rendered from it (npm run icons)
```

## License

[Apache License 2.0](LICENSE)
