# Clinquiry provider portal: UI modernization note

Copyright 2026 Roy Woods. Research and non-clinical use only.

## Scope

The Flask/Jinja provider portal's presentation was modernized. Every page, route, endpoint name, query parameter, form field, status code, session and security behaviour is unchanged, and all existing tests pass unchanged. No legacy layouts, screen dumps, or form definitions were copied.

## What changed

| Area | Change |
|---|---|
| `src/clinquiry/portal/static/portal.css` | Replaced with the shared "Woods UI" design system (CSS variables, light and dark themes, focus-visible, reduced motion, print, responsive tables) |
| `templates/base.html` | Skip link, app bar navigation with `aria-current` from `request.endpoint`, account area, research banner, footer |
| `templates/login.html`, `loginhelp.html` | Labelled inputs in a card |
| Tables | Wrapped in `.table-wrap` (scroll on narrow screens), `scope="col"` headers |
| Patient tabs | Tab bar with the current tab marked; same links |
| `tests/test_portal_look.py` | New tests: local stylesheet with dark mode, focus and reduced-motion support; labelled log-in fields, skip link and landmarks; `aria-current` and no inline script or style on every main page; accessible patient tabs and table headers |

## Unchanged

* Routes: `/login`, `/logout` (POST), `/welcome`, `/`, `/patients/available`, `/patients/requested`, `/appointments`, `/patient/<id>/<tab>`, `/query`, `/me`, `/help`, `/help/login`.
* Content Security Policy and other security headers, CSRF handling, session handling, audit logging.
* No JavaScript added; no new dependencies; all assets served locally.

## Accessibility

WCAG 2.1 AA colour contrast in both themes, visible focus, skip link, landmarks, labelled inputs, table header scope, and status never conveyed by colour alone.

## AI kill switch

The web UI does not use AI. It never imports or calls the optional AI access layer, and it works the same whether AI access is enabled or disabled. The AI kill switch is unchanged: AI access is **off unless `REPO_AI_ENABLED=1`**, and **`REPO_AI_DISABLED=1` always turns it off**, even when a model URL, model name or API key is configured. With AI disabled, every page and workflow in this manual works exactly as described. See [AI_ACCESS.md](AI_ACCESS.md).

## Screenshots and manual

Before/after screenshots are embedded in [USER_MANUAL.md](USER_MANUAL.md) (`docs/images/ui/`); `USER_MANUAL.docx` is generated from it.

## Residual risks

* Visual-only change; behaviour risk is limited to template rendering, covered by the existing and new tests.
* Browser rendering was checked with headless Chromium only.

---

Copyright 2026 Roy Woods.
