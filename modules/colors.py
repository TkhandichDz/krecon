"""
krecon :: colors
ألوان ANSI موحّدة لكلّ المخرجات
"""

# ── ألوان أساسيّة ──
CYAN    = "\033[96m"    # عناوين رئيسيّة + أسماء الموديولات
BLUE    = "\033[94m"    # قيم عاديّة (IPs, URLs)
GREEN   = "\033[92m"    # نجاح + أرقام إيجابيّة
YELLOW  = "\033[93m"    # تحذيرات
RED     = "\033[91m"    # أخطاء + أسرار + حرج
MAGENTA = "\033[95m"    # عنوان الأداة
WHITE   = "\033[97m"    # نصّ عادي مُميّز
DIM     = "\033[2m"     # نصّ خافت
BOLD    = "\033[1m"     # عريض
RESET   = "\033[0m"     # إعادة ضبط

# ── دوالّ مساعدة ──
def header(text: str) -> str:
    """عنوان قسم رئيسي"""
    line = "─" * 56
    return f"\n{CYAN}{line}{RESET}\n{CYAN}{BOLD}  {text}{RESET}\n{CYAN}{line}{RESET}"

def info(text: str) -> str:
    """معلومة [*]"""
    return f"{CYAN}[*]{RESET} {text}"

def success(text: str) -> str:
    """نجاح [+]"""
    return f"{GREEN}[+]{RESET} {text}"

def warning(text: str) -> str:
    """تحذير [!]"""
    return f"{YELLOW}[!]{RESET} {text}"

def error(text: str) -> str:
    """خطأ [✗]"""
    return f"{RED}[✗]{RESET} {text}"

def critical(text: str) -> str:
    """حرج"""
    return f"{RED}{BOLD}[!!]{RESET} {RED}{text}{RESET}"

def value(label: str, val: str) -> str:
    """قيمة مع تسمية"""
    return f"{CYAN}[*]{RESET} {WHITE}{label:14s}{RESET}: {BLUE}{val}{RESET}"

def count(label: str, num: int) -> str:
    """عدد ملوّن حسب القيمة"""
    if num == 0:
        color = DIM
    elif num < 10:
        color = GREEN
    elif num < 100:
        color = YELLOW
    else:
        color = RED
    return f"  {WHITE}{label:14s}{RESET}: {color}{num}{RESET}"

def summary_header(text: str) -> str:
    """عنوان الملخّص النهائي"""
    line = "═" * 56
    return f"\n{CYAN}{line}{RESET}\n{CYAN}{BOLD}  {text}{RESET}\n{CYAN}{line}{RESET}"

def hunt_tip(path: str, desc: str) -> str:
    """نصيحة صيد"""
    return f"  {GREEN}→{RESET} {WHITE}{path}{RESET}  {DIM}{desc}{RESET}"
