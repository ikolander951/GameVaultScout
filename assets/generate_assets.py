from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ASSETS_DIR = Path(__file__).resolve().parent


def _load_app_version() -> str:
    app_paths = ASSETS_DIR.parent / "app" / "app_paths.py"
    match = re.search(r'^APP_VERSION\s*=\s*["\']([^"\']+)["\']', app_paths.read_text(encoding="utf-8"), flags=re.MULTILINE)
    return match.group(1).strip() if match else "2.3.0"
SVG_PATH = ASSETS_DIR / "GameVaultScout.svg"
ICON_SIZES = [16, 24, 32, 48, 64, 128, 256]


def render_svg_png(size: int, out_path: Path) -> None:
    rsvg = shutil.which("rsvg-convert")
    if not rsvg:
        raise RuntimeError("rsvg-convert not found; please install librsvg2-bin.")
    subprocess.run(
        [rsvg, "-w", str(size), "-h", str(size), str(SVG_PATH), "-o", str(out_path)],
        check=True,
    )


def build_ico_and_pngs() -> dict[int, Image.Image]:
    rendered: dict[int, Image.Image] = {}
    tmp_dir = ASSETS_DIR / "_tmp_render"
    tmp_dir.mkdir(exist_ok=True)
    try:
        for sz in ICON_SIZES + [512]:
            png_path = tmp_dir / f"icon_{sz}.png"
            render_svg_png(sz, png_path)
            rendered[sz] = Image.open(png_path).convert("RGBA")

        rendered[256].save(ASSETS_DIR / "icon_256.png", format="PNG")
        rendered[64].save(ASSETS_DIR / "icon_64.png", format="PNG")

        # Pillow writes crisp multi-resolution ICO when append_images is provided
        base_img = rendered[256]
        extra_imgs = [rendered[sz] for sz in ICON_SIZES if sz != 256]
        base_img.save(
            ASSETS_DIR / "GameVaultScout.ico",
            format="ICO",
            sizes=[(sz, sz) for sz in ICON_SIZES],
            append_images=extra_imgs,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return rendered


def _load_font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def build_nsis_bitmaps(rendered: dict[int, Image.Image]) -> None:
    # 1. Sidebar bitmap: 164x314, 24-bit uncompressed RGB BMP for MUI2 Welcome/Finish pages
    w, h = 164, 314
    sidebar = Image.new("RGB", (w, h), (13, 17, 23))
    draw = ImageDraw.Draw(sidebar)

    # Vertical gradient from #141a23 to #0b0f14
    for y in range(h):
        t = y / max(h - 1, 1)
        r = int(20 * (1 - t) + 11 * t)
        g = int(26 * (1 - t) + 15 * t)
        b = int(35 * (1 - t) + 20 * t)
        draw.line([(0, y), (w - 1, y)], fill=(r, g, b))

    # Left and right subtle accent bars
    draw.rectangle([0, 0, 4, h - 1], fill=(47, 129, 247))
    draw.line([(w - 1, 0), (w - 1, h - 1)], fill=(34, 44, 58))

    # Centered app icon
    icon_112 = rendered[256].resize((112, 112), Image.Resampling.LANCZOS)
    sidebar_rgba = sidebar.convert("RGBA")
    sidebar_rgba.alpha_composite(icon_112, dest=((w - 112) // 2, 46))
    sidebar = sidebar_rgba.convert("RGB")
    draw = ImageDraw.Draw(sidebar)

    # Branding text under icon
    title_font = _load_font(15, bold=True)
    sub_font = _load_font(11, bold=False)

    title = "GameVault Scout"
    tb = draw.textbbox((0, 0), title, font=title_font)
    draw.text(((w - (tb[2] - tb[0])) // 2, 176), title, fill=(237, 242, 247), font=title_font)

    sub1 = f"v{_load_app_version()}  Win64"
    s1b = draw.textbbox((0, 0), sub1, font=sub_font)
    draw.text(((w - (s1b[2] - s1b[0])) // 2, 200), sub1, fill=(76, 148, 255), font=sub_font)

    # Subtle separator + feature tags
    draw.line([(24, 228), (w - 24, 228)], fill=(34, 44, 58))
    tags = ["Universal Scraper", "Quarantine Engine", "Security Auditor"]
    y_pos = 242
    for tag in tags:
        bb = draw.textbbox((0, 0), tag, font=sub_font)
        draw.text(((w - (bb[2] - bb[0])) // 2, y_pos), tag, fill=(148, 163, 184), font=sub_font)
        y_pos += 18

    sidebar.save(ASSETS_DIR / "installer_sidebar.bmp", format="BMP")

    # 2. Header bitmap: 150x57, 24-bit uncompressed RGB BMP for MUI2 header
    hw, hh = 150, 57
    header = Image.new("RGB", (hw, hh), (20, 26, 35))
    hdraw = ImageDraw.Draw(header)
    hdraw.line([(0, hh - 1), (hw - 1, hh - 1)], fill=(34, 44, 58))
    hdraw.rectangle([0, 0, hw - 1, 2], fill=(47, 129, 247))

    icon_42 = rendered[128].resize((42, 42), Image.Resampling.LANCZOS)
    header_rgba = header.convert("RGBA")
    header_rgba.alpha_composite(icon_42, dest=(hw - 42 - 12, (hh - 42) // 2))
    header = header_rgba.convert("RGB")
    header.save(ASSETS_DIR / "installer_header.bmp", format="BMP")


def build_ui_chevrons() -> None:
    """Render crisp 24x24 antialiased chevron PNGs for QComboBox (down) and QSpinBox (up and down) QSS."""
    for name, rgba in (
        ("chevron_down_dark.png", (148, 163, 184, 255)),
        ("chevron_down_light.png", (71, 85, 105, 255)),
    ):
        img = Image.new("RGBA", (24, 24), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.line([(6, 9), (12, 15), (18, 9)], fill=rgba, width=3, joint="curve")
        small = img.resize((12, 12), Image.Resampling.LANCZOS)
        small.save(ASSETS_DIR / name, format="PNG")
        up = small.transpose(Image.Transpose.FLIP_TOP_BOTTOM)
        up.save(ASSETS_DIR / name.replace("_down_", "_up_"), format="PNG")


def main() -> None:
    rendered = build_ico_and_pngs()
    build_nsis_bitmaps(rendered)
    build_ui_chevrons()
    print("Generated icons, UI chevrons, and NSIS bitmaps in:", ASSETS_DIR)


if __name__ == "__main__":
    main()

