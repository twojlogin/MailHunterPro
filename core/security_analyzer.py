"""
SecurityAnalyzer — bazowa analiza bezpieczeństwa emaila.

Łączy lekkie heurystyki z detektorami (ukryta treść, trackery, prompt injection)
i zwraca wynik 0-100 oraz flagi. Header/brand/URL reputation są liczone osobno
przez warstwę CLI/Web/Batch, więc tutaj ich nie duplikujemy.
"""
import logging
import re

from core.hidden_content_detector import HiddenContentDetector
from core.ioc_extractor import IOCExtractor
from core.prompt_detector import PromptDetector
from core.tracker_detector import TrackerDetector


class SecurityAnalyzer:
    def __init__(self, config, db):
        self.config = config
        self.db = db
        self.logger = logging.getLogger(__name__)
        self.hidden_content_detector = HiddenContentDetector()
        self.tracker_detector = TrackerDetector()
        self.prompt_detector = PromptDetector()
        self.ioc_extractor = IOCExtractor()

    @staticmethod
    def _normalize_detector_result(result):
        """Akceptuje tuple (score, findings) albo dict; zwraca (score, findings)."""
        if isinstance(result, tuple) and len(result) >= 2:
            score, findings = result[0], result[1]
            return int(score or 0), findings or []
        if isinstance(result, dict):
            score = result.get('score', 0)
            findings = result.get('findings', [])
            # Zgodność ze starszym kontraktem dict-owym.
            if not score and any(result.get(k) for k in ('suspicious', 'spoofed', 'found', 'detected')):
                score = 1
            return int(score or 0), findings or []
        if isinstance(result, (int, float)):
            return int(result), []
        return 0, []

    def analyze_email(self, parsed_email):
        """Analizuj email. Zwraca dict z analysis.suspicious_score (0-100)
        i analysis.flags (lista stringów)."""
        parsed_email = parsed_email or {}
        headers = parsed_email.get('headers') or {}
        body = parsed_email.get('body') or {}
        links = parsed_email.get('links') or []
        attachments = parsed_email.get('attachments') or []

        text = str(body.get('text', '') or '')
        html = str(body.get('html', '') or '')
        content = f"{text}\n{html}"

        flags = []
        score = 0

        # Detektory zwracają (score, findings).
        for detector, flag, weight in (
            (self.hidden_content_detector, 'HIDDEN_CONTENT', 15),
            (self.tracker_detector, 'TRACKERS', 10),
            (self.prompt_detector, 'PROMPT_INJECTION', 30),
        ):
            try:
                det_score, det_findings = self._normalize_detector_result(detector.analyze(parsed_email))
                if det_score > 0 or det_findings:
                    flags.append(flag)
                    score += max(weight, min(det_score, 35))
            except Exception as exc:
                self.logger.debug('Detector %s failed: %s', flag, exc)

        # XSS / script tags
        if re.search(r'<script\b', content, re.IGNORECASE) or re.search(r'javascript:', content, re.IGNORECASE):
            if 'XSS_SCRIPT' not in flags:
                flags.append('XSS_SCRIPT')
            score += 25

        # Phishing keywords
        phishing_words = ['verify', 'account', 'suspended', 'urgent', 'click here',
                          'password', 'login', 'bank', 'confirm', 'update']
        content_lower = content.lower()
        phishing_hits = [w for w in phishing_words if w in content_lower]
        if len(phishing_hits) >= 2:
            flags.append('PHISHING_KEYWORDS')
            score += min(len(phishing_hits) * 5 + 10, 30)

        # Suspicious links / attachments already marked by parser
        for link in links:
            if isinstance(link, dict) and link.get('suspicious'):
                flags.append('SUSPICIOUS_LINK')
                score += 15
                break

        for attachment in attachments:
            if isinstance(attachment, dict) and attachment.get('suspicious'):
                flags.append('SUSPICIOUS_ATTACHMENT')
                score += 20
                break

        # Blacklist
        sender = str(headers.get('From', '') or '')
        sender_email = self._extract_email(sender)
        if self.db and hasattr(self.db, 'is_blacklisted'):
            try:
                if self.db.is_blacklisted('email', sender) or (sender_email and self.db.is_blacklisted('email', sender_email)):
                    flags.append('BLACKLISTED_SENDER')
                    score += 40
            except Exception as exc:
                self.logger.debug('Blacklist check failed: %s', exc)

        # IOC extraction (informational, mild signal)
        try:
            iocs = self.ioc_extractor.extract_all(parsed_email)
            total_iocs = sum(len(v) for v in iocs.values() if isinstance(v, list))
            if total_iocs > 10:
                flags.append('MANY_IOCS')
                score += 5
        except Exception as exc:
            self.logger.debug('IOC extraction failed: %s', exc)

        # Deduplicate flags preserving order
        seen = set()
        deduped = []
        for flag in flags:
            if flag not in seen:
                seen.add(flag)
                deduped.append(flag)

        result = {
            'headers': headers,
            'body': body,
            'links': links,
            'attachments': attachments,
            'analysis': {
                'suspicious_score': min(int(score), 100),
                'flags': deduped,
            },
        }
        return result

    @staticmethod
    def _extract_email(value):
        if not value:
            return ''
        match = re.search(r'[\w.+-]+@[\w.-]+', str(value))
        return match.group(0).lower() if match else ''

