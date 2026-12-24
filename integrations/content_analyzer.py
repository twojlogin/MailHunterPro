"""Analiza treści HTML/tekstu pod kątem phishingu/obfuskacji."""

import re
import base64
import logging
from bs4 import BeautifulSoup


class ContentAnalyzer:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Wzorce do detekcji
        self.patterns = {
            'javascript': [
                r'<script[^>]*>.*?</script>',
                r'javascript:',
                r'on\w+\s*=\s*["\']',
            ],
            'obfuscation': [
                r'eval\s*\(',
                r'unescape\s*\(',
                r'fromCharCode',
                r'&#x[0-9a-fA-F]+;'
            ],
            'base64': r'[A-Za-z0-9+/]{40,}={0,2}',
            'hex': r'(?:0x)?[0-9a-fA-F]{40,}',
            'urls': r'https?://[^\s<>"\']+',
            'email': r'[\w\.-]+@[\w\.-]+\.\w+',
            'phone': r'(?:\+\d{1,3})?[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}',
        }
        
        # Słowa kluczowe phishingu
        self.phishing_keywords = {
            'urgent': ['urgent', 'immediate', 'pilne', 'natychmiast', 'teraz'],
            'action': ['verify', 'confirm', 'update', 'click', 'zweryfikuj', 'potwierdź', 'kliknij'],
            'threat': ['suspended', 'locked', 'expire', 'zawieszone', 'zablokowane', 'wygasa'],
            'reward': ['won', 'winner', 'prize', 'wygrałeś', 'nagroda', 'bonus'],
            'financial': ['payment', 'refund', 'tax', 'bank', 'płatność', 'zwrot', 'bank']
        }
    
    def analyze_content(self, body_text, body_html):
        """Przeprowadza pełną analizę treści"""
        results = {
            'score': 0,
            'findings': [],
            'statistics': {}
        }
        
        content = body_text + ' ' + body_html
        
        # Analiza JavaScript i skryptów
        js_score, js_findings = self._check_javascript(body_html)
        results['score'] += js_score
        results['findings'].extend(js_findings)
        
        # Analiza obfuskacji
        obf_score, obf_findings = self._check_obfuscation(content)
        results['score'] += obf_score
        results['findings'].extend(obf_findings)
        
        # Analiza payloadów
        payload_score, payload_findings = self._check_payloads(content)
        results['score'] += payload_score
        results['findings'].extend(payload_findings)
        
        # Analiza słów kluczowych phishingu
        phish_score, phish_findings = self._check_phishing_keywords(content.lower())
        results['score'] += phish_score
        results['findings'].extend(phish_findings)
        
        # Analiza struktury HTML
        html_score, html_findings = self._analyze_html_structure(body_html)
        results['score'] += html_score
        results['findings'].extend(html_findings)
        
        # Statystyki
        results['statistics'] = self._gather_statistics(content, body_html)
        
        return results
    
    def _check_javascript(self, html_content):
        """Sprawdza obecność JavaScript"""
        score = 0
        findings = []
        
        if not html_content:
            return score, findings
        
        for pattern in self.patterns['javascript']:
            matches = re.findall(pattern, html_content, re.IGNORECASE | re.DOTALL)
            if matches:
                score += 20
                findings.append(f'JAVASCRIPT_DETECTED: {len(matches)} wystąpień')
                break
        
        return score, findings
    
    def _check_obfuscation(self, content):
        """Sprawdza obfuskację kodu"""
        score = 0
        findings = []
        
        for pattern in self.patterns['obfuscation']:
            if re.search(pattern, content, re.IGNORECASE):
                score += 15
                findings.append(f'OBFUSCATION_DETECTED: {pattern}')
        
        return score, findings
    
    def _check_payloads(self, content):
        """Sprawdza payloady base64 i hex"""
        score = 0
        findings = []
        
        # Base64
        base64_matches = re.findall(self.patterns['base64'], content)
        if len(base64_matches) > 2:
            score += 15
            findings.append(f'BASE64_PAYLOAD: {len(base64_matches)} ciągów')
            
            # Próba dekodowania
            for match in base64_matches[:3]:  # Sprawdź pierwsze 3
                try:
                    decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                    if 'http' in decoded or 'script' in decoded:
                        score += 10
                        findings.append('BASE64_SUSPICIOUS_CONTENT')
                        break
                except Exception:
                    pass
        
        # Hex
        hex_matches = re.findall(self.patterns['hex'], content)
        if len(hex_matches) > 1:
            score += 10
            findings.append(f'HEX_PAYLOAD: {len(hex_matches)} ciągów')
        
        return score, findings
    
    def _check_phishing_keywords(self, content_lower):
        """Sprawdza słowa kluczowe phishingu"""
        score = 0
        findings = []
        categories_found = []
        
        for category, keywords in self.phishing_keywords.items():
            count = sum(1 for keyword in keywords if keyword in content_lower)
            if count > 0:
                categories_found.append(f'{category}({count})')
        
        if len(categories_found) >= 3:
            score += 25
            findings.append(f'PHISHING_KEYWORDS: {", ".join(categories_found)}')
        elif len(categories_found) >= 2:
            score += 15
            findings.append(f'SUSPICIOUS_KEYWORDS: {", ".join(categories_found)}')
        
        return score, findings
    
    def _analyze_html_structure(self, html_content):
        """Analizuje strukturę HTML"""
        score = 0
        findings = []
        
        if not html_content:
            return score, findings
        
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Ukryte elementy
            hidden_elements = soup.find_all(style=re.compile(r'display:\s*none|visibility:\s*hidden'))
            if len(hidden_elements) > 3:
                score += 10
                findings.append(f'HIDDEN_ELEMENTS: {len(hidden_elements)}')
            
            # Iframe (często używane w phishingu)
            iframes = soup.find_all('iframe')
            if iframes:
                score += 15
                findings.append(f'IFRAME_DETECTED: {len(iframes)}')
            
            # Formularze
            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action', '')
                if action and ('http' in action or 'javascript' in action):
                    score += 20
                    findings.append('SUSPICIOUS_FORM_ACTION')
            
            # Meta refresh (przekierowania)
            meta_refresh = soup.find_all('meta', attrs={'http-equiv': 'refresh'})
            if meta_refresh:
                score += 15
                findings.append('META_REFRESH_REDIRECT')
        
        except Exception as e:
            self.logger.warning(f"Błąd analizy HTML: {str(e)}")
        
        return score, findings
    
    def _gather_statistics(self, content, html_content):
        """Zbiera statystyki o treści"""
        stats = {
            'content_length': len(content),
            'url_count': len(re.findall(self.patterns['urls'], content)),
            'email_count': len(re.findall(self.patterns['email'], content)),
            'phone_count': len(re.findall(self.patterns['phone'], content)),
            'has_html': bool(html_content),
            'word_count': len(content.split())
        }
        
        return stats

# =====================================

# security/attachment_scanner.py
"""
Skanowanie załączników
"""

import os
import hashlib
import logging
import mimetypes
