"""Entry point: python main.py"""
import sys
import os

if sys.platform == 'win32':
    os.environ.setdefault('QT_QPA_FONTDIR', 'C:/Windows/Fonts')

from PyQt5.QtWidgets import QApplication

from src.gui.main_window import WebsiteScannerApp


def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')

    scanner = WebsiteScannerApp()
    scanner.show()

    sys.exit(app.exec_())


if __name__ == '__main__':
    main()
