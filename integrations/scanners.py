"""Zgodnościowy shim dla integracji (moduł rozdzielony na mniejsze pliki).

Nowe kod powinien importować bezpośrednio:
- integrations.domain_checker.DomainChecker
- integrations.content_analyzer.ContentAnalyzer
- integrations.attachment_scanner.AttachmentScanner
- integrations.email_cleaner.EmailCleaner
"""

from integrations.domain_checker import DomainChecker
from integrations.content_analyzer import ContentAnalyzer
from integrations.attachment_scanner import AttachmentScanner
from integrations.email_cleaner import EmailCleaner

__all__ = [
    "DomainChecker",
    "ContentAnalyzer",
    "AttachmentScanner",
    "EmailCleaner",
]
