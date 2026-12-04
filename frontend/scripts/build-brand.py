#!/usr/bin/env python3
"""Generates the Ladon mark variants in public/brand from one master drawing.

Ladon, the serpent-dragon coiled around the tree of the Hesperides, guarding
a golden apple. Run after editing the geometry below; PNGs are rendered with
headless Chrome (CHROME_PATH or the default macOS location)."""
import os, subprocess, tempfile

OUT = os.path.join(os.path.dirname(__file__), "..", "public", "brand")

# Geometry on a 64x64 canvas. {tile}, {body}, {apple} and {cut} are colours;
# {cut} is the knockout outline that separates head and apple from the body.
GEOMETRY = """
  <path d="M30.6 30.4c-2-1.4-5.6-1.3-7.3 1.4-2 3.3-1.1 8.7 2 11.4 1.7 1.5 3.3 1.8 5.3.9 2 .9 3.6.6 5.3-.9 3.1-2.7 4-8.1 2-11.4-1.7-2.7-5.3-2.8-7.3-1.4z" fill="{apple}" stroke="{body}" stroke-width="1.6" stroke-linejoin="round"/>
  <path d="M30.6 30.5c0-1.8.5-3.2 1.8-4.3" fill="none" stroke="{body}" stroke-width="1.6" stroke-linecap="round"/>
  <path d="M40.5 48.7A17 17 0 1 1 37.8 18" fill="none" stroke="{body}" stroke-width="6" stroke-linecap="round"/>
  <path d="M37.8 18c3.4 1 5.4 3.6 5.2 7.2" fill="none" stroke="{body}" stroke-width="5.4" stroke-linecap="round"/>
  <path d="M42.4 51.2C46.2 49.4 48.6 45.4 49 39.6 46.6 44 43.4 46.2 39.2 46.4Z" fill="{body}"/>
  <g transform="translate(42.2 26.8) rotate(146)">
    <path d="M-1 2.6 L-4.6 6.2 L1.2 3.4 Z M1.6 3.4 L-0.4 7.6 L3.6 3.6 Z" fill="{body}" stroke="{cut}" stroke-width="0.9" stroke-linejoin="round"/>
    <path d="M-3 -3.6 C-5 -2.2 -5 2.2 -3 3.6 L2.6 3.6 L7.4 1.3 Q8.6 0 7.4 -1.3 L2.6 -3.6 Z" fill="{body}" stroke="{cut}" stroke-width="1.1" stroke-linejoin="round"/>
    <circle cx="1.4" cy="1.4" r="1.2" fill="{cut}"/>
  </g>
"""

VARIANTS = {
    # name: (tile, body, apple, cut, title)
    "ladon-mark": ("#18181b", "#fafafa", "#f5b81f", "#18181b", "Ladon"),
    "ladon-mark-light": ("#fafafa", "#18181b", "#f5b81f", "#fafafa", "Ladon (light)"),
    "ladon-mark-junkyard": ("#161b1f", "#f5a623", "#ffd34d", "#161b1f", "Ladon (Junkyard)"),
    "ladon-mark-grid": ("#060a14", "#00e5ff", "#ff9a3d", "#060a14", "Ladon (Grid)"),
}


def svg(tile, body, apple, cut, title, rounded=True):
    bg = f'<rect width="64" height="64" rx="14" fill="{tile}"/>' if tile else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="{title}">\n'
        f"  <title>{title}</title>\n  {bg}\n" + GEOMETRY.format(body=body, apple=apple, cut=cut) + "</svg>\n"
    )


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, (tile, body, apple, cut, title) in VARIANTS.items():
        open(os.path.join(OUT, name + ".svg"), "w").write(svg(tile, body, apple, cut, title))
    # Single colour, transparent: for engraving, docs, and anywhere colour is set by CSS.
    mono = svg("", "currentColor", "none", "#ffffff00", "Ladon (single colour)")
    mono = mono.replace('fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>', 'fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/>', 1)
    open(os.path.join(OUT, "ladon-mark-mono.svg"), "w").write(mono)

    chrome = os.environ.get("CHROME_PATH", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    if not os.path.exists(chrome):
        print("Chrome not found; skipped PNG rendering")
        return
    for name, size in [("ladon-mark", 512), ("ladon-mark", 192), ("ladon-mark", 180), ("ladon-mark", 32), ("ladon-mark-junkyard", 512), ("ladon-mark-grid", 512)]:
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as f:
            f.write(f'<html><body style="margin:0;background:transparent"><img src="file://{os.path.abspath(os.path.join(OUT, name + ".svg"))}" width="{size}" height="{size}" style="display:block"></body></html>')
            page = f.name
        out = os.path.join(OUT, f"{name}-{size}.png")
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--default-background-color=00000000",
                        f"--window-size={size},{size}", f"--screenshot={out}", "file://" + page], check=True, capture_output=True)
        os.unlink(page)
    print("wrote", sorted(os.listdir(OUT)))


if __name__ == "__main__":
    main()
