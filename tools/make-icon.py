"""Generate the placeholder StoneWall Desktop icon.

Uses Pillow only at development time; the resulting .ico is committed to the repo.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ICON_PATH = Path(__file__).resolve().parents[1] / "src-tauri" / "icons" / "icon.ico"
SIZE = 256
BG_COLOR = (16, 20, 28, 255)
ACCENT_COLOR = (92, 200, 255, 255)
TEXT_COLOR = (230, 237, 247, 255)
ICON_SIZES = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def main() -> None:
    ICON_PATH.parent.mkdir(parents=True, exist_ok=True)

    image = Image.new("RGBA", (SIZE, SIZE), BG_COLOR)
    draw = ImageDraw.Draw(image)

    for row in range(4):
        y = 158 + row * 24
        offset = 0 if row % 2 == 0 else 32
        for x in range(-offset, SIZE, 64):
            draw.rectangle((x + 2, y + 2, x + 62, y + 22), outline=ACCENT_COLOR, width=3)

    font = ImageFont.load_default(size=110)
    draw.text((SIZE // 2, 70), "SW", fill=TEXT_COLOR, font=font, anchor="mm")

    image.save(ICON_PATH, format="ICO", sizes=ICON_SIZES)
    print(ICON_PATH)


if __name__ == "__main__":
    main()
