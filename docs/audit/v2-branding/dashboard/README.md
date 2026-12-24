# Dashboard branding acceptance

The Infinri theme and web fonts are pinned to `73b25d059800c32c3144c8cd73f7a164dffea52d`. The shared palette covers primary actions, focus, charts, tables, dialogs and statuses. The dashboard serves its assets locally. [Theme](https://github.com/infinri/Infinri/blob/73b25d059800c32c3144c8cd73f7a164dffea52d/app/base/view/base/css/theme.css) · [Design tokens](https://github.com/infinri/Infinri/blob/73b25d059800c32c3144c8cd73f7a164dffea52d/app/base/view/base/css/variables.css)

## Verified assets

| Asset | Upstream source or rendering | Bytes |
| --- | --- | ---: |
| `infinri-logo-champagne.webp` | Owner attachment, byte-identical to `pub/assets/base/images/infinri-logo-champagne.webp` | 26,026 |
| `infinri-mark.svg` | `pub/assets/base/images/ram-mark.svg` with whitespace normalized. Existing sidebar URL and favicon use the source geometry. | 31,519 |
| `infinri-ram.png` | Direct raster of the official SVG, centered and proportionally padded on a transparent 512 × 512 canvas for the Slack app avatar. | 64,353 |
| `infinri-ram-email.png` | Direct raster centered and proportionally padded on a transparent 96 × 96 canvas for inline email. | 8,248 |
| `cinzel-variable.woff2` | Exact upstream Cinzel font | 48,008 |
| `sourcesans3-variable.woff2` | Exact upstream Source Sans 3 font | 169,404 |
| `jetbrainsmono-variable.woff2` | Exact upstream JetBrains Mono font | 71,656 |

The font binaries and SIL Open Font License files matched their upstream Git blob IDs. The three exact notices ship in the native archive and Docker image. [Pinned fonts and licenses](https://github.com/infinri/Infinri/tree/73b25d059800c32c3144c8cd73f7a164dffea52d/app/base/view/base/fonts) · [Pinned imagery](https://github.com/infinri/Infinri/tree/73b25d059800c32c3144c8cd73f7a164dffea52d/pub/assets/base/images)

## Browser evidence

The two `owner-before-sign-in` captures came from the actual owner-facing Docker dashboard on loopback port 8787 in a read-only session. The comparison pairs use disposable containers based on the owner's existing Docker image, with the baseline and candidate binaries mounted read-only. Both disposable states came from the same synthetic SQLite fixture. No owner project or credentials were used.

| View | Before | Candidate |
| --- | --- | --- |
| Desktop overview | [Before](before-desktop-overview.png) | [After](after-desktop-overview.png) |
| Mobile overview | [Before](before-mobile-overview.png) | [After](after-mobile-overview.png) |
| Mobile navigation | [Before](before-mobile-navigation.png) | [After](after-mobile-navigation.png) |
| Mobile sign-in | [Before](before-mobile-sign-in.png) | [After](after-mobile-sign-in.png) |
| Account security | [Before](before-desktop-account-security.png) | [After](after-desktop-account-security.png) |
| Assessment evidence | [Before](before-desktop-assessment.png) | [After](after-desktop-assessment.png) |
| Delivery history | [Before](before-desktop-notifications.png) | [After](after-desktop-notifications.png) |

The full Chrome console qualification passed on the candidate, including desktop and 390-pixel mobile navigation, viewport fit, filtering and pagination, scoped Grype links, history, scheduling, delivery configuration, and project purge. The queue view retains its heading while it loads and updates the delivery form and results. The browser authorization fixture passed origin, cookie, CSRF, logout replay, bearer scope, session expiry and rate limiting assertions. The Chrome authentication fixture passed Remember Me through browser restart, password change, session revocation and logout.

The paired visual run confirmed visible keyboard focus, the expected first field in the tab order, the local logo and favicon, all three local font families, no external requests, and sign-in with the logo and fonts blocked. Text contrast was 13.92:1 for primary text and 8.11:1 for muted text on cards. White action text was 11.41:1 at rest and 8.08:1 on active red. Control outlines ranged from 3.48:1 on raised surfaces to 3.75:1 on the primary background.

## Resource measurements

Local Chrome used seven interleaved runs per viewport and version. Times are median elapsed milliseconds to the sign-in or overview content. A cold sign-in starts in a fresh browser context. The return visit uses that context again. The warm overview starts from the authenticated Notifications page.

| Workload | Desktop before / candidate | Mobile before / candidate |
| --- | ---: | ---: |
| Cold sign-in with fonts settled | 56 / 63 ms | 49 / 55 ms |
| Return visit to sign-in | 36 / 40 ms | 31 / 33 ms |
| Authenticated Notifications to Overview | 27 / 28 ms | 26 / 27 ms |

The first visit transferred 244,338 bytes for the logo and two primary fonts, including response headers. The return visit transferred zero bytes for those assets. The 71,656-byte JetBrains Mono font loaded when technical evidence needed it. The candidate caches only the explicit public logo and font routes for one day. HTML and CSS use the pinned source revision in the asset URL so a later asset update can invalidate the cache immediately. Document, script and API cache rules continue to use `no-store`.

After the workload, Docker reported 4.957 MiB before and 5.02 MiB for the candidate. The process anonymous RSS was 4,616 KiB before and 4,688 KiB for the candidate. Both idle CPU samples were 0.00%. These are single post-workload process and container readings. [Browser measurements](measurements.json) · [Asset checksums](asset-checksums.sha256)
