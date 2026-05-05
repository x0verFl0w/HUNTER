import sys
from datetime import datetime

COLORS = {
    "red":     "\033[91m",
    "green":   "\033[92m",
    "yellow":  "\033[93m",
    "blue":    "\033[94m",
    "magenta": "\033[95m",
    "cyan":    "\033[96m",
    "white":   "\033[97m",
    "dim":     "\033[2m",
    "bold":    "\033[1m",
    "reset":   "\033[0m",
}

USE_COLOR = sys.stdout.isatty()

def c(text: str, col: str) -> str:
    if not USE_COLOR:
        return text
    return f"{COLORS.get(col, '')}{text}{COLORS['reset']}"

def log(*args, level: str = "info"):
    ts  = datetime.now().strftime("%H:%M:%S")
    tag = {
        "info":    c("[*]", "cyan"),
        "ok":      c("[+]", "green"),
        "warn":    c("[!]", "yellow"),
        "error":   c("[-]", "red"),
        "section": c("[=]", "magenta"),
    }.get(level, c("[*]", "cyan"))
    msg = " ".join(str(a) for a in args)
    print(f"{c(ts, 'dim')} {tag} {msg}", flush=True)

def section(title: str):
    bar = "─" * 60
    print(f"\n{c(bar, 'dim')}", flush=True)
    print(f"{c('[HUNTER]', 'magenta')} {c(title, 'bold')}", flush=True)
    print(f"{c(bar, 'dim')}", flush=True)
