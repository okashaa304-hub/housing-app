# المهندس — خدمات الإسكان

مستودع عام فيه **الكود والصفحات العامة بس** لتطبيق «المهندس» لإدارة بيانات
عملاء خدمات الإسكان والتظلمات. بيانات العملاء **مش موجودة هنا أبداً**:
البيانات مشفرة على جهاز المستخدم، والمزامنة على Google Drive الخاص بيه
بصلاحية `drive.file` بس (الملفات اللي التطبيق نفسه عملها).

## Suggested repo name

`housing-app` → site URL: `https://USERNAME.github.io/housing-app/`

## Layout

| Path | What |
|---|---|
| `index.html` | Public homepage (Google OAuth Branding homepage URL) |
| `privacy.html` | Privacy policy (Google OAuth Branding privacy URL) |
| `terms.html` | Terms of use |
| `app/` | Installable PWA shell (offline, code only) → `…/housing-app/app/` |
| `src/` | Shared app code (UI, storage, sync engine, Drive adapter) |
| `windows/` | Electron Windows wrapper (NSIS installer) |
| `.github/workflows/build-windows.yml` | Builds the Windows `.exe` on a Windows runner |

## GitHub Pages settings

Settings → Pages → Build and deployment → Source: **Deploy from a branch** →
Branch: **main**, folder: **/ (root)** → Save.
Wait a minute, then the site is at `https://USERNAME.github.io/housing-app/`
and the privacy policy at `https://USERNAME.github.io/housing-app/privacy.html`.

> Note: GitHub Pages from a **private** repo needs a paid GitHub plan;
> on the free plan the repo must be **public**. That is safe here because
> the repo contains code and public pages only — never client data,
> encrypted payloads, backups, keystores, passwords, or tokens.

## Windows build

Actions tab → **Build Windows installer** → **Run workflow**.
When it finishes, download the `HousingApp-Windows-Setup` artifact (`.exe`).
The installer is unsigned, so Windows SmartScreen warns on first run
(More info → Run anyway).

## Before publishing

No contact email is published on the public pages, by the owner's
decision. The contact sections in `index.html`, `privacy.html`, and
`terms.html` point visitors to this project's GitHub page instead.
Do not add a personal email address to these pages.
