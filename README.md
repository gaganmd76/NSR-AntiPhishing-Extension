NSR

**Real-time phishing detection in your browser.**

![Version](https://img.shields.io/badge/version-2.0-6f42c1)
![Chrome](https://img.shields.io/badge/Chrome-supported-green)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-blue)
![Brave and Edge](https://img.shields.io/badge/Brave%20%7C%20Edge-Chromium-blue)
![Firefox](https://img.shields.io/badge/Firefox-experimental-orange)
![License](https://img.shields.io/badge/license-All%20Rights%20Reserved-red)

NSR checks the address, page content, sign-in forms and redirects as you browse. It gives each page a **risk score from 0 to 100** and shows which findings contributed to the score. Analysis runs in your browser without an account or a remote scanning service.

[Install NSR](#installation) · [How to use NSR](#how-to-use) · [Screenshots](#screenshots)

## Screenshots
<img width="1917" height="933" alt="Screenshot 2026-12-25 222144" src="https://github.com/user-attachments/assets/f21fe305-3704-441c-87fd-ff8961ac04a3" />
<img width="1917" height="933" alt="image" src="https://github.com/user-attachments/assets/d5d1916d-631c-41a4-b47e-d0df877ecf7e" />

<!-- Add your 2.0 screenshots here. Drag images into GitHub's README editor
or save them in docs/images/ and move the matching lines below outside this comment.

![NSR 2.0 risk score and findings](docs/images/popup.png)
![Warning banner on a local test page](docs/images/warning.png)
![Checking a link in the popup](docs/images/url-tester.png)
![Sensitivity and trusted sites](docs/images/settings.png)
-->

<details>
<summary>View four screenshots from an earlier version</summary>

![NSR preview 1 from an earlier version](https://github.com/user-attachments/assets/1648e741-0a54-489f-85ee-9d59e96694c2)

![NSR preview 2 from an earlier version](https://github.com/user-attachments/assets/cbb62e77-5931-42c2-adf5-e53f38b0c3f0)

![NSR preview 3 from an earlier version](https://github.com/user-attachments/assets/31d0c3a7-5f8d-4fbe-97b9-e20334a53f39)

![NSR preview 4 from an earlier version](https://github.com/user-attachments/assets/a59fe451-b116-4fc9-a117-ae0d774f6a49)

</details>

---

## Table of contents

- [Features](#features)
- [What it detects](#what-it-detects)
- [Installation](#installation)
- [How to use](#how-to-use)
- [How it works](#how-it-works)
- [Technology used](#technology-used)
- [Project structure](#project-structure)
- [Permissions and privacy](#permissions-and-privacy)
- [Testing safely](#testing-safely)
- [Advantages](#advantages)
- [Disadvantages and limitations](#disadvantages-and-limitations)
- [License and usage rules](#license-and-usage-rules)
- [Contributing](#contributing)
- [Disclaimer](#disclaimer)
- [Roadmap](#roadmap)

---

## Features

- **Risk score (0 to 100)** for every page, with the exact reasons listed
- **Toolbar badge:** no badge = below the warning threshold, `!` = suspicious, `!!` = dangerous
- **Warning banner** on dangerous pages, with Shadow DOM to isolate its styles
- **Glass-style popup** with the score, category breakdown, findings and redirect chain
- **URL tester:** check any address without visiting it
- **Settings:** sensitivity (low, medium, high), banner on or off, trusted sites, custom brands
- **Late-loading form detection:** pages that add a login form after loading are rescanned

---

## What it detects

| Signal | Examples |
|---|---|
| **Lookalike domains** | `paypa1.com`, `paypall.com`, `paypal-secure-login.xyz`, `paypal.com.evil.net`, punycode homographs |
| **Suspicious URLs** | raw IP addresses, `@` tricks, too many subdomains, risky TLDs, very long URLs |
| **Credential forms** | password forms posting to another domain, raw IPs or plain HTTP; JavaScript-only logins |
| **Page content** | hidden iframes, pressure language ("your account will be suspended"), brand names in the title that don't match the domain, obfuscated scripts |
| **Redirects** | long chains, hops across many domains, URL shorteners, HTTPS to HTTP downgrades, open-redirect patterns |

---

## Installation

### Download NSR

Open the [GitHub repository](https://github.com/gaganmd76/NSR-AntiPhishing-Extension), select **Code → Download ZIP** and extract the archive. Alternatively, run these commands in a terminal.

```bash
git clone https://github.com/gaganmd76/NSR-AntiPhishing-Extension.git
cd NSR-AntiPhishing-Extension
```

Find the project folder containing `manifest.json` and `build.py`. Follow the instructions for your browser below.

### Chrome, Brave and Edge

1. Enter the address for your browser in the address bar and press **Enter**.
   - **Chrome** — `chrome://extensions`
   - **Brave** — `brave://extensions`
   - **Edge** — `edge://extensions`
2. Turn on **Developer mode**.
3. Select **Load unpacked** and choose the **folder** containing `manifest.json`.
4. Open the browser's **Extensions** menu and pin NSR to the toolbar.

### Firefox (experimental)

1. Make sure Python 3 is installed, then from the project folder run:
   ```bash
   python build.py
   ```
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on** and choose `dist/firefox/manifest.json`.
4. Open `about:addons`, click NSR, then **Permissions**, and allow access to sites.

Temporary Firefox add-ons are removed when Firefox restarts.

> After installing or reloading the extension, **refresh any tabs that were already open**. Open a regular web page and click the NSR icon to check that a score appears.

---

## How to use

1. **Browse normally.** NSR checks each page automatically.
2. **Read the badge:**
   - no badge: the score is below the warning threshold
   - yellow `!`: suspicious, be careful
   - red `!!`: likely phishing, do not enter any information
3. **Click the NSR icon** to see the score, the category breakdown, every finding and the redirect chain.
4. **On a dangerous page,** a red banner appears:
   - **Leave this page** takes you to a blank page
   - **Details** shows why the page was flagged
   - **I trust this site** adds it to your trusted list (verify the domain independently first)
   - **×** hides the banner for this visit
5. **Test a link safely:** type any address into the "Test any URL" box in the popup. NSR checks the address text without opening the link. This test cannot inspect forms, page content or live redirects.
6. **Open Settings** (the ⚙️ button in the popup) to:
   - change **sensitivity** (Low = fewer warnings, High = more warnings and more false alarms)
   - turn the **banner** on or off (the badge always stays)
   - manage **trusted sites**
   - add **your own brands** (for example your company or bank) so lookalikes of them get flagged

---

## How it works

1. **Track redirects.** `background.js` uses `webNavigation` and `webRequest` to record each tab's redirect chain. It keeps the results in `chrome.storage.session` so they survive service worker shutdowns.
2. **Scan the page.** `content.js` checks forms, frames, titles, text and scripts, then sends its findings to the background process.
3. **Calculate the score.** `lib/scoring.js` combines URL, page and redirect findings. It caps points per category, adds points for dangerous combinations and lowers scores for official brand domains.
4. **Display the verdict.** The background process updates the badge. The content script displays the banner for dangerous pages when enabled.

The score measures the strength of the warning signs. A score of 70 does not mean a 70% probability of phishing.

---

## Technology used

| Area | Technology |
|---|---|
| Interface | JavaScript, HTML, CSS and Shadow DOM |
| Browser platform | Manifest V3 with a Chrome service worker and Firefox background scripts |
| Detection | DOM inspection, URL parsing, Levenshtein edit distance and weighted scoring |
| Packaging | Python 3 for `build.py` |

---

## Project structure

```
manifest.json            Chrome manifest (MV3, service worker)
manifest.firefox.json    Firefox manifest (MV3, background scripts)
background.js            Redirect tracking, scoring, toolbar badge
content.js               Page scanner and warning banner
popup.*                  Toolbar popup
options.*                Settings page
banner.css               Banner styles (loaded inside a Shadow DOM)
icons/                   Extension icons
lib/
  brands.js              Commonly impersonated brands
  levenshtein.js         Edit distance for typo detection
  urlAnalyzer.js         URL and domain heuristics
  redirectAnalyzer.js    Redirect chain heuristics
  scoring.js             Combines all signals into one score
  settings.js            Reads user settings from storage
build.py                 Packages Chrome and Firefox builds
```

---

## Permissions and privacy

NSR analyzes URLs and page content locally. It does not send URLs to an external scanning service. The browser stores settings and temporary tab data.

| Access | Purpose |
|---|---|
| Tab information | Read the current address and show the tab's results in the popup. |
| `webNavigation` and `webRequest` | Observe navigation and redirects. |
| `storage` | Save preferences and keep redirect information for each tab. |
| Site access | Inspect forms and page content and display warnings. |

---

## Testing safely

1. Enter `https://login.example.com@account.example.org/` in **Test any URL**. Look for a finding about the `@` character. The host is `account.example.org`.
2. For page and redirect checks, use local test pages. If your checkout includes `redirect_server.py`, run the following command from its folder.

   ```bash
   python redirect_server.py
   ```

3. Open the local test address shown by the server. Inspect the popup's findings and redirect chain.
4. Press **Ctrl+C** in the terminal to stop the server.

**Never visit live phishing sites to test NSR or enter real credentials into a test form.**

---

## Advantages

- Local analysis keeps browsing URLs out of remote scanning services.
- The findings explain which signals contributed to a warning.
- Pattern checks can flag unfamiliar domains without waiting for a blocklist update.
- Custom brands let you extend coverage to organizations you use.

---

## Disadvantages and limitations

- NSR uses heuristics without a live threat feed. A phishing page can escape detection.
- Legitimate single sign-on and payment flows can trigger cross-domain form warnings.
- The built-in brand list is limited. Punycode checks cover only some Unicode lookalikes.
- Firefox requires a separate build and temporary installation.
- A low score does not guarantee that a page is safe.

---

## License and usage rules

**Copyright © 2026 NSR.GaganMD. All rights reserved.**

This repository is published so that people can **view and learn from** the code.
The following rules apply:

1. **No copying, modification or redistribution.** You may not copy, modify, merge, republish, sell, sublicense or distribute this code, in whole or in part, without written permission from the author.
2. **No derivative works.** You may not build products, extensions or services based on this code without permission.
3. **Personal evaluation is allowed.** You may download and run the extension on your own devices to evaluate it.
4. **Attribution.** Any permitted use must credit the original author and link to this repository.
5. **No warranty.** The software is provided "as is", without warranty of any kind. The author is not liable for any damage or loss arising from its use.

To request permission for any other use, contact: **gaganmd218@gmail.com**

---

## Contributing

This is a personal project and the code is **not open for direct editing**.

- Only the repository owner can change the code.
- Bug reports and suggestions are welcome through [GitHub Issues](https://github.com/gaganmd76/NSR-AntiPhishing-Extension/issues).
- Pull requests are reviewed by the owner and may be declined. Submitting one does not grant any rights to the code.

---

## Disclaimer

NSR is an educational project and a heuristic tool. It can miss real phishing sites and can flag legitimate ones. Treat its result as one signal among others, and never rely on it as your only protection. The author is not responsible for any loss resulting from its use.

---

## Roadmap

- [ ] Offer optional Safe Browsing or PhishTank lookups and explain the privacy trade-offs.
- [ ] Expand the brand list using a bundled JSON file.
- [ ] Add logo and visual similarity checks.
- [ ] Add unit tests for the analyzers.
