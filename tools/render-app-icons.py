#!/usr/bin/env python3
"""Render the ClashNext terminal icons for each native asset catalog (requires Pillow)."""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
PAPER = '#F4F4F2'
INK = '#161616'
SIGNAL = '#FFFA00'

def render(kind, size, *, full_bleed=True, template=False):
    canvas = Image.new('RGBA', (1024, 1024), INK if full_bleed and not template else (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)
    material = INK if template else PAPER
    screen = (0, 0, 0, 0) if template else INK
    detail = INK if template else SIGNAL

    def shape(points, color):
        draw.polygon([(10 * x, 10 * y) for x, y in points], fill=color)

    def bar(x, y, width, height, color):
        draw.rectangle((10 * x, 10 * y, 10 * (x + width) - 1, 10 * (y + height) - 1), fill=color)

    if not full_bleed and not template:
        shape([(4, 13), (13, 4), (98, 4), (98, 89), (89, 98), (4, 98)], INK)

    if kind == 'A':
        shape([(25, 20), (34, 11), (65, 11), (75, 21), (75, 80), (66, 89), (31, 89), (25, 82)], material)
        shape([(74, 34), (82, 34), (82, 50), (74, 56)], detail)
        shape([(33, 30), (59, 30), (67, 38), (67, 66), (33, 66)], screen)
        if size >= 32:
            bar(34, 20, 17, 3, screen)
            bar(36, 75, 12, 5, screen)
            bar(53, 75, 11, 5, screen)
            bar(39, 53, 5, 7, material)
            bar(47, 48, 5, 12, material)
            bar(55, 41, 5, 19, material)
        else:
            bar(40, 52, 6, 8, material)
            bar(53, 41, 6, 19, material)
    else:
        shape([(10, 29), (20, 19), (80, 19), (92, 31), (92, 71), (80, 83), (10, 83)], material)
        shape([(20, 29), (74, 29), (82, 37), (82, 62), (20, 62)], screen)
        if size >= 32:
            bar(20, 70, 24, 5, screen)
            bar(62, 69, 7, 7, screen)
            bar(75, 69, 7, 7, screen)
            bar(29, 48, 10, 8, material)
            bar(46, 43, 10, 13, material)
            bar(63, 36, 10, 20, detail)
        else:
            bar(29, 48, 12, 8, material)
            bar(56, 36, 13, 20, detail)
    result = canvas.resize((size, size), Image.Resampling.LANCZOS)
    return result.convert('RGB') if full_bleed and not template else result



def save(path, kind, size, **options):
    destination = ROOT / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    render(kind, size, **options).save(destination, optimize=True)


def main():
    apple = 'apps/apple/Assets.xcassets'
    save(f'{apple}/AppIcon.appiconset/Instrument.png', 'A', 1024)
    for size in (16, 32, 64, 128, 256, 512, 1024):
        save(f'{apple}/AppIcon.appiconset/mac_{size}.png', 'B', size, full_bleed=False)
    for scale in (1, 2, 3):
        save(f'{apple}/RouteStatus.imageset/route-{scale}.png', 'B', 16 * scale, template=True)

    android = 'apps/android/app/src/main/res'
    for density, size in (('mdpi', 48), ('hdpi', 72), ('xhdpi', 96), ('xxhdpi', 144), ('xxxhdpi', 192)):
        save(f'{android}/mipmap-{density}/ic_launcher.png', 'A', size)
    save('apps/harmonyos/AppScope/resources/base/media/app_icon.png', 'A', 128)
    save('apps/linux/clashnext.png', 'B', 256, full_bleed=False)

    sizes = (16, 24, 32, 48, 64, 128, 256)
    render('B', 256, full_bleed=False).save(
        ROOT / 'apps/windows/Instrument/AppIcon.ico',
        sizes=[(size, size) for size in sizes],
        append_images=[render('B', size, full_bleed=False) for size in sizes[:-1]],
    )


if __name__ == '__main__':
    main()
