"""Desktop app entry point (``webaudit-gui`` or ``webaudit gui``)."""

from __future__ import annotations

import os
import sys


def main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")
    try:
        from PyQt5.QtWidgets import QApplication
    except ImportError:
        print('PyQt5 is not installed. Run: pip install "webaudit-kit[gui]"', file=sys.stderr)
        return 1

    from webaudit.gui.main_window import WebsiteScannerApp

    app = QApplication(argv if argv is not None else sys.argv)
    app.setStyle("Fusion")
    window = WebsiteScannerApp()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    raise SystemExit(main())
