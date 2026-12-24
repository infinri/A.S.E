# V2 repository presentation review

- Base: master `2b162119bf93f093652b833fd2f6f489a36a7f71`; stable source tag `v2.0.0` points to `f979acf2cc826e99330e951aafc0aaafdc99d488`. The tag was not modified.
- The banner (1280 × 366 WebP) and social preview (1280 × 640 JPEG) were created with the existing official ram raster, local Cinzel, Source Sans 3 and JetBrains Mono fonts, and Infinri palette. Reproduce them with [the rendering script](render-v2-branding.sh) from the repository root.
- The dashboard and verification screenshots are existing browser captures from disposable synthetic qualification environments, not newly captured production data. The notification image is an existing local before/after rendering of captured fixture payloads, not a hosted client receipt. See the [branding acceptance](../audit/v2-branding/dashboard/README.md) and [notification correction acceptance](../audit/v2-notification-correction/README.md).
- Local review: relative paths and heading anchors in modified documentation were checked; Markdown converted to HTML with Pandoc's GFM reader; asset dimensions and visual layout checked; `git diff --check` passed. GitHub's Mermaid rendering and light/dark mobile browser layout were not exercised because a working Chromium executable was unavailable.
- No Rust toolchain, Docker engine or installed A.S.E. binary was available in this review environment. The source quick-start follows the existing documented qualification workflow but was not rerun. Do not treat this documentation PR as new runtime qualification. Hosted notification appearance, native signature publication and production deployment remain separate acceptance tasks.
- After owner approval, upload [the social preview](ase-v2-social.jpg) in repository Settings → General → Social preview. The file alone does not update GitHub's social preview setting.

## Approved Veilbreaker artwork

The owner approved *The Veilbreaker* as the README hero. It is an original generated Gothic fantasy illustration, not a product screenshot or a depiction of an existing game asset. The instrument reveals a hidden fracture inside an interconnected relic, a metaphor for identifying vulnerabilities and examining dependency evidence. The artwork does not imply comprehensive assessment or confirmed exploitation.

- [README hero](ase-v2-veilbreaker.webp): 1600 × 800 WebP.
- [Artwork social preview](ase-v2-veilbreaker-social.jpg): 1280 × 640 JPEG.
- The owner-approved source composition is preserved; the two outputs were resized and encoded from the original generated PNG with ImageMagick (WebP quality 86, JPEG quality 90, 4:4:4 sampling). No new visual elements were added to the illustration.
- The heraldry within the illustration was generated using the official Infinri ram as a reference; it is not a pixel-exact copy. The existing [branded banner](ase-v2-banner.webp) and [dashboard social preview](ase-v2-social.jpg) retain the exact official logo and remain available as alternatives.
- The illustrative social preview may be uploaded in Settings → General → Social preview after merge; this PR changes repository files only.
