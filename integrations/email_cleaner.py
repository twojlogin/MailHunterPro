"""Operacje porządkowe na skrzynce (dry-run / przyszłe akcje)."""

import logging


class EmailCleaner:
    def __init__(self, email_client, database):
        self.email_client = email_client
        self.database = database
        self.logger = logging.getLogger(__name__)
    
    def delete_by_score(self, account, folder, min_score=80, dry_run=True):
        """Usuwa wiadomości o wysokim score"""
        if not self.email_client.connection:
            if not self.email_client.connect(account):
                self.logger.error("Nie można połączyć z serwerem")
                return 0
        
        self.email_client.select_folder(folder)
        
        # Pobierz listę podejrzanych wiadomości z bazy
        suspicious_emails = self.database.get_suspicious_emails(min_score)
        
        deleted_count = 0
        
        for email_data in suspicious_emails:
            email_id, sender, subject, score, scan_date, flags = email_data
            
            try:
                # Pobierz Message-ID z bazy
                # TODO: Implementacja pobierania Message-ID
                
                if dry_run:
                    self.logger.info(f"[DRY RUN] Usunięto by: {subject} (score: {score})")
                else:
                    # Faktyczne usunięcie
                    # self.email_client.delete_message(message_id)
                    deleted_count += 1
                    self.logger.info(f"Usunięto: {subject} (score: {score})")
            
            except Exception as e:
                self.logger.error(f"Błąd usuwania wiadomości: {str(e)}")
        
        return deleted_count
    
    def move_to_folder(self, account, _source_folder, _dest_folder, min_score=50):
        """Przenosi podejrzane wiadomości do innego folderu"""
        # TODO: Implementacja przenoszenia wiadomości
        pass
    
    def quarantine_dangerous(self, account, folder, min_score=90):
        """Przenosi bardzo niebezpieczne wiadomości do kwarantanny"""
        # TODO: Implementacja kwarantanny
        pass
