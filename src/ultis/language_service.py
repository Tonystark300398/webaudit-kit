import json
import os
from PyQt5.QtCore import QObject, pyqtSignal
from typing import Dict, Any, Optional

class LanguageService(QObject):
    """
    Dịch vụ quản lý ngôn ngữ cho ứng dụng
    Hỗ trợ tải động, caching và emit signal khi thay đổi
    """
    language_changed = pyqtSignal(str)  # Signal khi ngôn ngữ thay đổi
    translation_loaded = pyqtSignal(dict)  # Signal khi bản dịch được tải
    
    def __init__(self, locale_dir: str = 'src/18in'):
        super().__init__()
        self.locale_dir = locale_dir
        self.current_lang = 'en'
        self.translations: Dict[str, Any] = {}
        self.available_languages = self.detect_available_languages()
        
        # Tự động tải ngôn ngữ mặc định
        self.load_language(self.current_lang)
    
    def detect_available_languages(self) -> Dict[str, str]:
        """Phát hiện các ngôn ngữ có sẵn trong thư mục locales"""
        languages = {}
        
        if not os.path.exists(self.locale_dir):
            return languages
        
        for file_name in os.listdir(self.locale_dir):
            if file_name.endswith('.json'):
                lang_code = file_name.replace('.json', '')
                # Lấy tên ngôn ngữ từ file
                try:
                    with open(os.path.join(self.locale_dir, file_name), 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        lang_name = data.get('_meta', {}).get('language_name', lang_code.upper())
                except:
                    lang_name = lang_code.upper()
                
                languages[lang_code] = lang_name
        
        return languages
    
    def load_language(self, lang_code: str) -> bool:
        """Tải file ngôn ngữ"""
        file_path = os.path.join(self.locale_dir, f'{lang_code}.json')
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                self.translations = json.load(f)
                self.current_lang = lang_code
                
                # Emit signals
                self.language_changed.emit(lang_code)
                self.translation_loaded.emit(self.translations)
                
                print(f"✓ Đã tải ngôn ngữ: {lang_code}")
                return True
                
        except FileNotFoundError:
            print(f"✗ Không tìm thấy file ngôn ngữ: {file_path}")
            return False
        except json.JSONDecodeError as e:
            print(f"✗ Lỗi cú pháp JSON trong {file_path}: {e}")
            return False
        except Exception as e:
            print(f"✗ Lỗi khi tải ngôn ngữ: {e}")
            return False
    
    def get(self, key: str, default: Any = None) -> Any:
        """Lấy giá trị dịch theo key (dot notation)"""
        if not self.translations:
            return default
        
        keys = key.split('.')
        value = self.translations
        
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
            else:
                return default
            
            if value is None:
                return default
        
        return value
    
    def get_text(self, key: str, default: str = "") -> str:
        """Lấy văn bản - luôn trả về string"""
        result = self.get(key, default)
        return str(result) if result is not None else default
    
    def format(self, key: str, **kwargs) -> str:
        """Định dạng văn bản với tham số"""
        template = self.get_text(key)
        try:
            return template.format(**kwargs)
        except (KeyError, ValueError):
            return template
    
    def switch_language(self, lang_code: str) -> bool:
        """Chuyển đổi ngôn ngữ"""
        if lang_code in self.available_languages:
            return self.load_language(lang_code)
        return False
    
    def get_available_languages(self) -> Dict[str, str]:
        """Trả về danh sách ngôn ngữ có sẵn"""
        return self.available_languages
    
    def get_current_language_name(self) -> str:
        """Lấy tên ngôn ngữ hiện tại"""
        return self.available_languages.get(self.current_lang, self.current_lang.upper())