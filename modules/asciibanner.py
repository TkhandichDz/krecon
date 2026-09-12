"""
krecon :: asciibanner
تحويل صورة البانر إلى ASCII art ملوّن وعرضها في الطرفيّة
"""
from __future__ import annotations
from pathlib import Path


def generate(image_path: str, width: int = 80) -> str:
    """تحويل صورة PNG إلى ASCII art ملوّن بـ ANSI true-color مع half-block characters"""
    try:
        from PIL import Image
    except ImportError:
        return ""

    path = Path(image_path)
    if not path.exists():
        return ""

    img = Image.open(path).convert("RGB")

    # تصغير — كلّ حرف يمثّل بكسلين عموديًّا (▀ = أعلى + أسفل)
    ratio = img.height / img.width
    new_h = int(width * ratio * 0.5)
    # نجعل الارتفاع زوجيًّا
    if new_h % 2 != 0:
        new_h += 1
    img = img.resize((width, new_h), Image.LANCZOS)

    lines = []
    # ندمج كلّ سطرين في سطر واحد باستخدام ▀ (أعلى ملوّن + أسفل ملوّن)
    for y in range(0, img.height, 2):
        line = ""
        for x in range(img.width):
            r1, g1, b1 = img.getpixel((x, y))
            # السطر الثاني (إن وُجد)
            if y + 1 < img.height:
                r2, g2, b2 = img.getpixel((x, y + 1))
            else:
                r2, g2, b2 = 0, 0, 0

            top_dark = (r1 + g1 + b1) < 15
            bot_dark = (r2 + g2 + b2) < 15

            if top_dark and bot_dark:
                line += " "
            elif top_dark:
                # أسفل فقط ملوّن
                line += f"\033[38;2;{r2};{g2};{b2}m▄\033[0m"
            elif bot_dark:
                # أعلى فقط ملوّن
                line += f"\033[38;2;{r1};{g1};{b1}m▀\033[0m"
            else:
                # كلاهما ملوّن: foreground=أعلى، background=أسفل
                line += f"\033[38;2;{r1};{g1};{b1};48;2;{r2};{g2};{b2}m▀\033[0m"
        lines.append(line)

    return "\n".join(lines)


def _hacker_art() -> list[str]:
    """شخصيّة الهاكر بـ ASCII art"""
    return [
        "        \033[95m▄▄▄▄▄▄▄\033[0m        ",
        "      \033[95m▄█\033[0m\033[96m▀▀▀▀▀\033[95m█▄\033[0m      ",
        "     \033[95m█\033[0m\033[96m▀ \033[92m◉\033[96m   \033[92m◉\033[96m ▀\033[95m█\033[0m     ",
        "     \033[95m█\033[0m\033[96m▄▄▄\033[92m▄▄▄\033[96m▄▄▄\033[95m█\033[0m     ",
        "    \033[95m█\033[96m█ \033[92m┌─────┐\033[96m █\033[95m█\033[0m    ",
        "    \033[95m█\033[96m█ \033[92m│\033[32m ⊕ \033[92m│\033[96m █\033[95m█\033[0m    ",
        "    \033[95m█\033[96m█ \033[92m└─────┘\033[96m █\033[95m█\033[0m    ",
        "     \033[95m▀█▄▄▄▄▄█▀\033[0m      ",
        "       \033[95m▀▀▀▀▀\033[0m        ",
    ]


def show(version: str = "2.0.0") -> None:
    """عرض بانر بسيط ونظيف"""
    print(f"\n\033[36m──────────────────── v{version} ── @Kadi Dz ────────────────────\033[0m")
    print(f"\033[95m                 ꓘD Recon — Bug Bounty Recon Tool\033[0m")
    print(f"\033[36m────────────────────────────────────────────────────────────\033[0m\n")
