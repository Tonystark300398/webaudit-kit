"""Desktop app entry point (``webaudit-gui`` or ``webaudit gui``)."""

from __future__ import annotations

import os
import sys


def main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")
    try:
        from PyQt6.QtWidgets import QApplication
    except ImportError:
        print('PyQt6 is not installed. Run: pip install "webaudit-kit[gui]"', file=sys.stderr)
        return 1

    from webaudit import __version__
    from webaudit.gui.main_window import MainWindow
    from webaudit.gui.theme import STYLESHEET

    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("webaudit-kit")
    app.setApplicationVersion(__version__)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
