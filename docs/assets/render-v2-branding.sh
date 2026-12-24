#!/bin/sh
# Run from the repository root with ImageMagick 7 and FreeType WOFF2 support.
set -eu
F=dashboard/fonts
L=dashboard/infinri-ram.png
D=docs/assets
C=docs/audit/v2-branding/dashboard/after-desktop-overview.png

magick -size 1280x366 gradient:'#140909-#090707' \
  -stroke '#401717' -strokewidth 1 -fill none -draw 'rectangle 0,0 1279,365 line 48,90 1232,90 line 48,332 1232,332 line 628,118 628,306' \
  \( "$L" -resize 56x56 \) -geometry +44+17 -composite \
  -stroke none -font "$F/cinzel-variable.woff2" -fill '#DED0B8' -pointsize 24 -annotate +109+58 'INFINRI' \
  -font "$F/jetbrainsmono-variable.woff2" -fill '#B8A69A' -pointsize 17 -gravity northeast -annotate +48+38 'V2.0.0' -gravity northwest \
  -font "$F/cinzel-variable.woff2" -fill '#DED0B8' -pointsize 95 -annotate +48+119 'A.S.E.' \
  -font "$F/sourcesans3-variable.woff2" -fill '#E4DBD3' -pointsize 27 -annotate +50+226 'AUTOMATED SECURITY EVALUATOR' \
  -fill '#A20D0B' -draw 'rectangle 50,276 114,280' \
  -fill '#B8A69A' -stroke '#B8A69A' -strokewidth 0.3 -pointsize 23 -annotate +50+292 'Open-source  ·  Self-hosted  ·  Evidence-driven' \
  -fill '#DED0B8' -stroke '#DED0B8' -strokewidth 0.65 -pointsize 43 -annotate +664+120 'Discover vulnerabilities.' -annotate +664+168 'Prioritize risk.' -annotate +664+216 'Verify remediation.' \
  -fill '#B8A69A' -stroke '#B8A69A' -strokewidth 0.3 -pointsize 24 -annotate +664+277 'Software supply chain security' \
  -strip -quality 92 "$D/ase-v2-banner.webp"

magick -size 1280x640 gradient:'#210D0D-#090707' \
  -stroke '#401717' -strokewidth 1 -fill none -draw 'rectangle 0,0 1279,639 line 48,100 1232,100' \
  \( "$L" -resize 60x60 \) -geometry +45+22 -composite \
  -stroke none -font "$F/cinzel-variable.woff2" -fill '#DED0B8' -pointsize 25 -annotate +117+67 'INFINRI' \
  -font "$F/jetbrainsmono-variable.woff2" -fill '#B8A69A' -pointsize 16 -gravity northeast -annotate +48+45 'V2.0.0 · SOURCE RELEASE' -gravity northwest \
  -font "$F/cinzel-variable.woff2" -fill '#DED0B8' -pointsize 88 -annotate +48+131 'A.S.E.' \
  -font "$F/sourcesans3-variable.woff2" -fill '#E4DBD3' -pointsize 24 -annotate +49+229 'AUTOMATED SECURITY EVALUATOR' \
  -fill '#A20D0B' -draw 'rectangle 48,275 112,279' \
  -fill '#DED0B8' -stroke '#DED0B8' -strokewidth 0.65 -pointsize 39 -annotate +48+298 'Discover vulnerabilities.' -annotate +48+342 'Prioritize risk.' -annotate +48+386 'Verify remediation.' \
  -fill '#B8A69A' -stroke '#B8A69A' -strokewidth 0.3 -pointsize 24 -annotate +48+468 'Open-source, self-hosted software' -annotate +48+496 'supply chain security.' \
  -fill '#DED0B8' -pointsize 21 -annotate +48+584 'github.com/infinri/A.S.E' \
  -stroke '#66302C' -strokewidth 2 -fill '#140909' -draw 'roundrectangle 552,147 1242,609 9,9' \
  \( "$C" -resize 668x445 \) -geometry +563+155 -composite \
  -stroke none -font "$F/sourcesans3-variable.woff2" -fill '#B8A69A' -pointsize 15 -annotate +554+615 'Actual Security Overview · synthetic qualification fixture' \
  -strip -sampling-factor 4:4:4 -quality 92 "$D/ase-v2-social.jpg"
