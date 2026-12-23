# Local Primer subset

The workbench uses GitHub's MIT-licensed Primer CSS **22.3.5** (box, buttons,
labels and branch name), Primer Primitives **11.10.1** (spacing and radii), and
selected 16px Octicons **19.44.0**. See the accompanying original MIT notices
and the exact file inventory in SOURCES.sha256. The runtime serves these inside
its existing same-origin stylesheet and uses only the selected SVG paths
embedded in server HTML. It does not load npm, React, remote fonts or a CDN.

Reproduce offline with:

    python3 -B tools/vendor_forge_workbench.py /path/to/install

The input is the reviewed local install and lockfile identified in that
script; see the build-package-lock.json (build metadata only). The generator rejects external URLs and unrecognized SVG shape data.
Primer's full forms bundle is intentionally not shipped because it includes
embedded image URLs; the app uses native controls and its own source-owned
styles. Upstream default tokens are mapped to Forge's neutral light/dark
semantic colors in forge.css.
