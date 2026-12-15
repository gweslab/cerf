import argparse
import glob
import json
import os
import shutil
import subprocess
import sys

from board_database import GENERIC_PARTS
from changelog import CHANGELOG_YML
from product_facts import ASSET_ICONS_DIR, LOGO_ASSET
from svg_raster import intrinsic_size, render_svg

ROOT      = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE      = os.path.join(ROOT, 'docs', 'website')
CONTENT   = os.path.join(SITE, 'content')
ICONS_SVG = os.path.join(ROOT, 'assets', ASSET_ICONS_DIR)
ICONS_DIR = 'assets/icons'
SYMBOLS_SVG = os.path.join(ROOT, 'external', 'material_symbols')
SYMBOLS_DIR = 'assets/symbols'
IMG_DIR   = 'assets/img'
LOGO_ICO  = os.path.join(ROOT, 'assets', LOGO_ASSET + '.ico')
LOGO_SVG  = os.path.join(ICONS_SVG, LOGO_ASSET + '.svg')
LOGO_PARTS = os.path.join(ICONS_SVG, 'boot_logo')
PART_FILES = ('frame.svg', 'plate_*.svg', 'box_*.svg')
PARTS_JSON = IMG_DIR + '/logo_parts.json'
BAND_SVG  = os.path.join(ROOT, 'assets', 'icons_sources', 'about_band.svg')
BAND_ZOOM = 2
COPIES    = {
    'main':      ('mkdocs.yml', os.path.join(ROOT, 'build', 'site')),
    'playstore': ('mkdocs.googleplay.yml', os.path.join(ROOT, 'build', 'site-googleplay')),
}

IMAGES = [LOGO_ICO, LOGO_SVG]


def served_path(source):
    return IMG_DIR + '/' + os.path.basename(source)


BAND_PNG = served_path(os.path.splitext(BAND_SVG)[0] + '.png')


def replace_svg_folder(served_dir, sources):
    target = os.path.join(CONTENT, served_dir)
    if os.path.isdir(target):
        shutil.rmtree(target)
    os.makedirs(target)
    for svg in sources:
        shutil.copy2(svg, os.path.join(target, os.path.basename(svg)))


def sync_assets():
    replace_svg_folder(ICONS_DIR, glob.glob(os.path.join(ICONS_SVG, '*.svg')))
    symbols = sorted({part['symbol'] for part in GENERIC_PARTS if 'symbol' in part})
    replace_svg_folder(SYMBOLS_DIR, [os.path.join(SYMBOLS_SVG, name + '.svg') for name in symbols])

    os.makedirs(os.path.join(CONTENT, IMG_DIR), exist_ok=True)
    for src in IMAGES:
        with open(src, 'rb') as f:
            data = f.read()
        with open(os.path.join(CONTENT, served_path(src)), 'wb') as f:
            f.write(data)

    parts = {}
    for pattern in PART_FILES:
        for svg in sorted(glob.glob(os.path.join(LOGO_PARTS, pattern))):
            with open(svg, 'r', encoding='utf-8') as f:
                parts[os.path.splitext(os.path.basename(svg))[0]] = f.read()
    with open(os.path.join(CONTENT, PARTS_JSON), 'w', encoding='utf-8') as f:
        json.dump(parts, f, separators=(',', ':'))

    with open(BAND_SVG, 'r', encoding='utf-8') as f:
        width, height = intrinsic_size(f.read())
    band = render_svg(BAND_SVG, width * BAND_ZOOM, height * BAND_ZOOM, 'RGBA')
    band.save(os.path.join(CONTENT, BAND_PNG), optimize=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--serve', nargs='?', const='main', choices=sorted(COPIES),
                        help='serve one copy locally with live reload instead of building (default: main)')
    parser.add_argument('--port', type=int, default=None,
                        help='port for --serve (default: mkdocs\' own 8000)')
    args = parser.parse_args()
    if args.port is not None and not args.serve:
        parser.error('--port applies to --serve')

    sync_assets()

    if args.serve:
        config = os.path.join(SITE, COPIES[args.serve][0])
        cmd = [sys.executable, '-m', 'mkdocs', 'serve',
               '--livereload',
               '-f', config,
               '-w', SITE,
               '-w', os.path.join(ROOT, 'libCerfCore', 'db'),
               '-w', CHANGELOG_YML,
               '-w', os.path.join(ROOT, 'cerf-qt', 'play_store_links_text.h')]
        if args.port is not None:
            cmd += ['-a', f'127.0.0.1:{args.port}']
        subprocess.check_call(cmd)
        return

    for config_name, out in COPIES.values():
        subprocess.check_call([sys.executable, '-m', 'mkdocs', 'build', '--strict',
                               '-f', os.path.join(SITE, config_name), '-d', out])
        print(f'site built into {out}')


if __name__ == '__main__':
    main()
