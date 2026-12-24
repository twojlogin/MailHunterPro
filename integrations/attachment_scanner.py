"""Skanowanie metadanych załączników (rozszerzenie, nazwa, rozmiar, MIME)."""

import os
import hashlib
import logging
import mimetypes


class AttachmentScanner:
    def __init__(self, config, database):
        self.config = config
        self.database = database
        self.logger = logging.getLogger(__name__)
        
        # Rozszerzenia plików według kategorii zagrożenia
        self.dangerous_extensions = [
            '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', 
            '.vbs', '.js', '.jar', '.msi', '.dll'
        ]
        
        self.suspicious_extensions = [
            '.zip', '.rar', '.7z', '.iso', '.dmg',
            '.doc', '.docm', '.xls', '.xlsm', '.ppt', '.pptm'
        ]
        
        self.archive_extensions = [
            '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'
        ]
    
    def scan_attachment(self, attachment_data, _email_content=None):
        """Skanuje załącznik"""
        result = {
            'filename': attachment_data['filename'],
            'score': 0,
            'flags': [],
            'file_info': {}
        }
        
        filename = attachment_data['filename'].lower()
        
        # Sprawdź rozszerzenie
        ext_score, ext_flags = self._check_extension(filename)
        result['score'] += ext_score
        result['flags'].extend(ext_flags)
        
        # Sprawdź rozmiar
        size_score, size_flags = self._check_size(attachment_data['size'])
        result['score'] += size_score
        result['flags'].extend(size_flags)
        
        # Sprawdź double extension
        if self._has_double_extension(filename):
            result['score'] += 20
            result['flags'].append('DOUBLE_EXTENSION')
        
        # Sprawdź mismatch MIME type
        declared_type = attachment_data.get('content_type', '')
        expected_type = mimetypes.guess_type(filename)[0]
        
        if expected_type and declared_type and expected_type != declared_type:
            result['score'] += 15
            result['flags'].append('MIME_TYPE_MISMATCH')
        
        # Sprawdź nazwę pliku
        name_score, name_flags = self._check_filename(filename)
        result['score'] += name_score
        result['flags'].extend(name_flags)
        
        # Informacje o pliku
        result['file_info'] = {
            'size': attachment_data['size'],
            'type': declared_type,
            'extension': os.path.splitext(filename)[1]
        }
        
        return result
    
    def _check_extension(self, filename):
        """Sprawdza rozszerzenie pliku"""
        score = 0
        flags = []
        
        # Bardzo niebezpieczne
        for ext in self.dangerous_extensions:
            if filename.endswith(ext):
                score += 40
                flags.append(f'DANGEROUS_EXTENSION_{ext}')
                return score, flags
        
        # Podejrzane
        for ext in self.suspicious_extensions:
            if filename.endswith(ext):
                score += 20
                flags.append(f'SUSPICIOUS_EXTENSION_{ext}')
                return score, flags
        
        return score, flags
    
    def _check_size(self, size):
        """Sprawdza rozmiar pliku"""
        score = 0
        flags = []
        
        # Bardzo małe pliki wykonywalne mogą być złośliwe
        if size < 1024:  # < 1KB
            score += 10
            flags.append('VERY_SMALL_FILE')
        
        # Bardzo duże pliki mogą być mailbombami
        get_setting = getattr(self.config, 'get_security_setting', None)
        raw_max = get_setting('max_attachment_size', '50MB') if callable(get_setting) else '50MB'
        max_size = self._parse_size(raw_max)
        if size > max_size:
            score += 15
            flags.append('OVERSIZED_FILE')
        
        return score, flags
    
    def _parse_size(self, size_str):
        """Parsuje rozmiar z formatu '50MB' na bajty"""
        units = {'B': 1, 'KB': 1024, 'MB': 1024**2, 'GB': 1024**3}
        
        for unit, multiplier in units.items():
            if unit in size_str.upper():
                number = float(size_str.upper().replace(unit, '').strip())
                return int(number * multiplier)
        
        return 50 * 1024 * 1024  # Domyślnie 50MB
    
    def _has_double_extension(self, filename):
        """Sprawdza czy plik ma podwójne rozszerzenie"""
        parts = filename.split('.')
        if len(parts) >= 3:
            # np. file.pdf.exe
            second_ext = '.' + parts[-2]
            last_ext = '.' + parts[-1]
            
            # Jeśli przedostatnie rozszerzenie wygląda jak prawdziwe rozszerzenie
            common_exts = ['.pdf', '.doc', '.xls', '.jpg', '.png', '.txt']
            if second_ext in common_exts and last_ext in self.dangerous_extensions:
                return True
        
        return False
    
    def _check_filename(self, filename):
        """Sprawdza nazwę pliku pod kątem podejrzanych wzorców"""
        score = 0
        flags = []
        
        # Długie nazwy (mogą ukrywać prawdziwe rozszerzenie)
        if len(filename) > 100:
            score += 10
            flags.append('LONG_FILENAME')
        
        # Wiele kropek (obfuskacja)
        if filename.count('.') > 3:
            score += 10
            flags.append('MULTIPLE_DOTS')
        
        # Podejrzane słowa w nazwie
        suspicious_words = ['invoice', 'payment', 'urgent', 'document', 'faktura', 'płatność']
        if any(word in filename for word in suspicious_words):
            score += 5
            flags.append('SUSPICIOUS_FILENAME')
        
        return score, flags
    
    def calculate_file_hash(self, file_content):
        """Oblicza hash pliku (MD5, SHA256)"""
        try:
            md5 = hashlib.md5(file_content).hexdigest()
            sha256 = hashlib.sha256(file_content).hexdigest()
            
            return {
                'md5': md5,
                'sha256': sha256
            }
        except Exception as e:
            self.logger.error(f"Błąd obliczania hash: {str(e)}")
            return None

# =====================================

# utils/email_cleaner.py
"""
Narzędzie do hurtowego czyszczenia skrzynki
"""

import logging
