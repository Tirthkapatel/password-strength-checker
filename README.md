# PassGuard — Password Strength & Breach Checker

Check how strong a password is and whether it has appeared in a known data
breach — without the password ever leaving your browser.

## Why it is private

The breach check uses the [Have I Been Pwned](https://haveibeenpwned.com)
range API with **k-anonymity**:

1. Your browser computes the SHA-1 hash of the password locally.
2. Only the **first 5 characters** of that hash are sent to the API.
3. The API returns every breached hash suffix starting with those
   characters, and your browser looks for an exact match locally.

The password and its full hash are never transmitted, stored, or logged.

## Features

- Live strength meter (Very weak → Excellent) with a plain-language checklist
- Entropy estimate in bits and an estimated crack time (offline attack at
  10 billion guesses per second), labelled as an estimate
- Common-password, keyboard-pattern, sequence, year and repeated-block
  detection — a predictable password is capped at Weak however long it is
- Breach check against the Have I Been Pwned database, with the exact
  number of times the password has been seen in breaches
- Strong password generator (secure `crypto.getRandomValues`, length
  8–64, character-type toggles, no-look-alikes option, one-tap copy,
  and "check this password" to run it through the checker above)
- Dark-first design with a light-mode toggle (choice remembered)
- Loading skeleton, empty state, and friendly error state
- Fully responsive and keyboard accessible (WCAG AA contrast in both
  themes, visible focus, screen-reader checklist status, reduced-motion
  and forced-colors support)

## Screenshots

| Desktop | Mobile |
| :---: | :---: |
| ![PassGuard on desktop](assets/password-strength-checker-screenshot-desktop.png) | ![PassGuard on mobile](assets/password-strength-checker-screenshot-mobile.png) |

## Run it locally

No build step and no dependencies — it is plain HTML, CSS and JavaScript,
chosen so the privacy claim is easy to audit: open the source and you can
see every network request the page can make.

```bash
git clone https://github.com/Tirthkapatel/password-strength-checker.git
cd password-strength-checker
# then open index.html, or serve the folder:
python3 -m http.server 8000
```

## Project structure

```
index.html      Page structure
css/styles.css  Design system (dark-first, 8px grid, one primary colour)
js/strength.js  Local strength evaluation (pure, unit-testable)
js/breach.js    k-anonymity breach check (SHA-1 prefix only)
js/generator.js Secure password generator (pure, unit-testable)
js/app.js       UI wiring: theme, live results, states
assets/         Favicon and screenshots
tests/          Unit tests for the pure modules (node tests/run-tests.js)
```

## Roadmap

- [x] Strength meter + checklist
- [x] Breach check (k-anonymity)
- [x] Entropy estimate and crack-time display
- [x] Common-password and keyboard-pattern detection
- [x] Strong password generator with copy button
- [x] Screenshots
- [x] Unit tests and accessibility audit (AA contrast, screen readers)

## License

MIT — see [LICENSE](LICENSE).

Made by Tirth Kapatel.
