# main.py ở root
import sys
import os
os.environ['QT_QPA_FONTDIR'] = 'C:/Windows/Fonts'
from PyQt5.QtWidgets import *
from PyQt5.QtCore import *
from PyQt5.QtGui import *
from src.gui.main_window import WebsiteScannerApp

def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    
    scanner = WebsiteScannerApp()
    scanner.show()
    
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()