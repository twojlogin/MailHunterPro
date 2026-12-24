"""Sprawdzanie reputacji domeny (WHOIS/TLD/heurystyki lokalne)."""

import logging
import socket
from urllib.parse import urlparse

try:
    import whois
except ImportError:
    whois = None


class DomainChecker:
    def __init__(self, database):
        self.database = database
        self.logger = logging.getLogger(__name__)
        self.known_malicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']

    def check_domain(self, url):
        """Sprawdza domenę pod kątem bezpieczeństwa."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path

            result = {
                'domain': domain,
                'suspicious': False,
                'reasons': [],
                'whois_data': None,
            }

            if self.database.is_blacklisted('domain', domain):
                result['suspicious'] = True
                result['reasons'].append('BLACKLISTED')
                return result

            if self.database.is_whitelisted('domain', domain):
                result['suspicious'] = False
                return result

            for tld in self.known_malicious_tlds:
                if domain.endswith(tld):
                    result['suspicious'] = True
                    result['reasons'].append(f'SUSPICIOUS_TLD_{tld}')

            if self._is_ip_address(domain):
                result['suspicious'] = True
                result['reasons'].append('IP_ADDRESS_DOMAIN')

            whois_data = self._get_whois_data(domain)
            if whois_data:
                result['whois_data'] = whois_data
                if (whois_data.get('domain_age_days') or 365) < 30:
                    result['suspicious'] = True
                    result['reasons'].append('YOUNG_DOMAIN')

            return result
        except Exception as e:
            self.logger.error(f"Błąd sprawdzania domeny: {str(e)}")
            return None

    def _is_ip_address(self, domain):
        """Sprawdza czy string jest adresem IP."""
        try:
            socket.inet_aton(domain)
            return True
        except OSError:
            return False

    def _get_whois_data(self, domain):
        """Pobiera dane WHOIS dla domeny."""
        if whois is None:
            return None
        try:
            w = whois.whois(domain)
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            domain_age = None
            if creation_date:
                from datetime import datetime

                domain_age = (datetime.now() - creation_date).days

            return {
                'registrar': w.registrar,
                'creation_date': str(creation_date),
                'expiration_date': str(w.expiration_date),
                'domain_age_days': domain_age,
                'name_servers': w.name_servers,
            }
        except Exception as e:
            self.logger.warning(f"Nie można pobrać WHOIS dla {domain}: {str(e)}")
            return None
