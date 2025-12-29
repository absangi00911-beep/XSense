"""
Email Scanner Module
Analyzes emails for phishing and spam threats
"""
import re
from urllib.parse import urlparse

class EmailScanner:
    """Scans emails for phishing and spam threats"""
    
    PHISHING_PHRASES = {
        'verify your account', 'confirm your identity', 'update your password',
        'confirm your payment', 'unusual activity', 'click here immediately',
        'act now', 'urgent action required', 'verify your information',
        'update your information', 'suspended account', 'account will be closed',
        'click below to verify', 'security alert', 'confirm your details'
    }
    
    URGENCY_WORDS = {
        'urgent', 'immediate', 'immediately', 'asap', 'hurry',
        'quickly', 'critical', 'alert', 'warning', 'action required'
    }
    
    SUSPICIOUS_DOMAINS = {
        'paypal', 'amazon', 'apple', 'microsoft', 'google',
        'bank', 'banking', 'finance', 'credit', 'security'
    }
    
    def scan(self, email_content):
        """Scan email for phishing threats"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'details': {}
        }
        
        try:
            # Content analysis
            content_lower = email_content.lower()
            
            # Check for phishing phrases
            phrase_hits = 0
            for phrase in self.PHISHING_PHRASES:
                if phrase in content_lower:
                    phrase_hits += 1
                    result['threats'].append(f'Detected phishing phrase: "{phrase}"')
            
            result['threat_score'] += min(phrase_hits * 10, 30)
            
            # Check for urgency indicators
            urgency_hits = sum(1 for word in self.URGENCY_WORDS if word in content_lower)
            result['threat_score'] += min(urgency_hits * 5, 15)
            
            # URL analysis
            urls = self._extract_urls(email_content)
            result['details']['urls_found'] = len(urls)
            
            for url in urls:
                result['threat_score'] += 5
                parsed = urlparse(url if url.startswith('http') else f'http://{url}')
                
                # Check for suspicious domains
                domain = parsed.netloc.lower()
                if any(susp in domain for susp in self.SUSPICIOUS_DOMAINS):
                    result['threat_score'] += 10
                    result['threats'].append(f'Suspicious domain detected: {domain}')
            
            # Check for attachments
            if 'attachment' in content_lower or 'attach' in content_lower:
                result['threat_score'] += 10
                result['threats'].append('Email mentions attachments')
            
            # Spelling errors
            spelling_errors = self._check_spelling_errors(email_content)
            result['threat_score'] += min(spelling_errors * 2, 15)
            if spelling_errors > 3:
                result['threats'].append(f'Multiple spelling errors detected ({spelling_errors})')
            
            # Check for suspicious sender patterns
            if 'noreply' in content_lower or 'no-reply' in content_lower:
                result['threat_score'] += 10
            
            # Cap threat score
            result['threat_score'] = min(result['threat_score'], 100)
            
            # Categorize
            if result['threat_score'] < 40:
                result['category'] = 'Safe'
            elif result['threat_score'] < 70:
                result['category'] = 'Suspicious'
            else:
                result['category'] = 'Malicious'
            
            result['details']['phrase_hits'] = phrase_hits
            result['details']['urgency_score'] = urgency_hits
            
        except Exception as e:
            result['threats'].append(f'Analysis error: {str(e)}')
        
        return result
    
    def _extract_urls(self, text):
        """Extract URLs from text"""
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        return re.findall(url_pattern, text)
    
    def _check_spelling_errors(self, text):
        """Simple spelling error detection"""
        # Count words with repeated characters (common in misspellings)
        error_count = 0
        words = text.split()
        
        for word in words:
            if len(word) > 2:
                # Check for repeated characters
                if any(word.count(char) >= 3 for char in word):
                    error_count += 1
        
        return error_count

def scan(email_content):
    """Convenience function to scan email"""
    scanner = EmailScanner()
    return scanner.scan(email_content)
