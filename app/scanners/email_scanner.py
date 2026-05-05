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
        """Scan email for phishing threats with detailed analysis"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'threat_indicators': [],  # Detailed indicators
            'confidence': 0.0,
            'analysis': {
                'phishing_phrases': [],
                'urgency_indicators': [],
                'suspicious_urls': [],
                'spelling_quality': 'Good',
                'sender_risks': []
            },
            'details': {}
        }
        
        try:
            # Content analysis
            content_lower = email_content.lower()
            
            # Check for phishing phrases
            phrase_hits = []
            for phrase in self.PHISHING_PHRASES:
                if phrase in content_lower:
                    phrase_hits.append(phrase)
                    result['analysis']['phishing_phrases'].append(phrase)
            
            result['threat_score'] += min(len(phrase_hits) * 10, 30)
            if phrase_hits:
                result['threat_indicators'].append({
                    'type': 'Phishing Indicators',
                    'count': len(phrase_hits),
                    'examples': phrase_hits[:3],
                    'severity': 'High',
                    'description': 'Common phishing phrases detected in email content'
                })
            
            # Check for urgency indicators
            urgency_hits = [word for word in self.URGENCY_WORDS if word in content_lower]
            result['threat_score'] += min(len(urgency_hits) * 5, 15)
            result['analysis']['urgency_indicators'] = urgency_hits
            
            if len(urgency_hits) > 2:
                result['threat_indicators'].append({
                    'type': 'Urgency Pressure',
                    'count': len(urgency_hits),
                    'examples': urgency_hits[:3],
                    'severity': 'Medium',
                    'description': f'{len(urgency_hits)} urgency words used to pressure recipient'
                })
            
            # URL analysis
            urls = self._extract_urls(email_content)
            result['details']['urls_found'] = len(urls)
            
            for url in urls:
                result['threat_score'] += 5
                parsed = urlparse(url if url.startswith('http') else f'http://{url}')
                
                # Check for suspicious domains
                domain = parsed.netloc.lower()
                suspicious_keywords_found = [kw for kw in self.SUSPICIOUS_DOMAINS if kw in domain]
                
                if suspicious_keywords_found:
                    result['threat_score'] += 10
                    result['analysis']['suspicious_urls'].append({
                        'url': url[:50] + '...' if len(url) > 50 else url,
                        'issue': f'Mimics legitimate domain: {", ".join(suspicious_keywords_found)}'
                    })
                    result['threat_indicators'].append({
                        'type': 'Domain Spoofing',
                        'value': domain,
                        'severity': 'High',
                        'description': f'URL domain mimics legitimate service: {suspicious_keywords_found[0]}'
                    })
            
            # Check for attachments
            if 'attachment' in content_lower or 'attach' in content_lower:
                result['threat_score'] += 10
                result['threat_indicators'].append({
                    'type': 'Attachment Mention',
                    'value': 'Yes',
                    'severity': 'Medium',
                    'description': 'Email mentions attachments - potential malware vector'
                })
            
            # Spelling quality analysis
            spelling_errors = self._check_spelling_errors(email_content)
            result['threat_score'] += min(spelling_errors * 2, 15)
            result['analysis']['spelling_quality'] = 'Poor' if spelling_errors > 5 else 'Good'
            
            if spelling_errors > 3:
                result['threat_indicators'].append({
                    'type': 'Poor Spelling Quality',
                    'count': spelling_errors,
                    'severity': 'Low',
                    'description': f'{spelling_errors} spelling/formatting errors detected (common in phishing)'
                })
            
            # Check for suspicious sender patterns
            if 'noreply' in content_lower or 'no-reply' in content_lower:
                result['threat_score'] += 10
                result['analysis']['sender_risks'].append('Generic no-reply sender address')
            
            # Cap threat score
            result['threat_score'] = min(result['threat_score'], 100)
            result['confidence'] = min(len(phrase_hits) * 0.15 + len(urgency_hits) * 0.1, 0.99)
            
            # Categorize
            if result['threat_score'] < 40:
                result['category'] = 'Safe'
            elif result['threat_score'] < 70:
                result['category'] = 'Suspicious'
            else:
                result['category'] = 'Malicious'
            
            result['details']['phrase_count'] = len(phrase_hits)
            result['details']['urgency_count'] = len(urgency_hits)
            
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
