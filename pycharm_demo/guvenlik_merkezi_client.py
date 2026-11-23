#!/usr/bin/env python3
"""
PyCharm Tek Tıkla Başlatıcı — GÜVENLİK DUVARI & DENEY MERKEZİ İSTEMCİSİ (GUI)
"""
import os
import subprocess
import sys
import traceback

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE_DIR, "client_app"))


def _ensure_gui_interpreter():
    try:
        import matplotlib  # noqa: F401
        import numpy  # noqa: F401
        import PIL  # noqa: F401
        return
    except ImportError:
        pass

    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Python\Python312\python.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Python\Python311\python.exe"),
    ]
    for py_exe in candidates:
        if os.path.exists(py_exe) and os.path.normcase(py_exe) != os.path.normcase(sys.executable):
            chk = subprocess.run(
                [py_exe, "-c", "import matplotlib, numpy, PIL"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if chk.returncode == 0:
                print(f"[Bilgi] Gerekli kütüphaneler '{py_exe}' içinde bulundu; otomatik geçiş yapılıyor...", flush=True)
                res = subprocess.run([py_exe, os.path.abspath(__file__)] + sys.argv[1:])
                sys.exit(res.returncode)


if __name__ == "__main__":
    try:
        _ensure_gui_interpreter()
        from firewall_client_gui import main
        main()
    except Exception as exc:
        print("\n[HATA] İstemci başlatılırken hata oluştu:", exc, flush=True)
        traceback.print_exc()
        print("\nÇözüm: PyCharm Settings -> Python Interpreter olarak Python 3.12'yi seçin veya 'pip install -r requirements.txt' çalıştırın.", flush=True)
        if sys.stdin and sys.stdin.isatty():
            input("\nKapatmak için Enter'a basın...")
        sys.exit(1)
