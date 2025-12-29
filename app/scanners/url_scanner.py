"""
URL Scanner Module
Analyzes URLs for threats using static features and threat intelligence
"""
import re
from urllib.parse import urlparse
import requests
from datetime import datetime
from config import config

class URLScanner:
    """Scans URLs for threats"""
    
    # Suspicious TLDs
    SUSPICIOUS_TLDS = {'.tk', '.ml', '.ga', '.cf'}
    
    # Suspicious keywords
    SUSPICIOUS_KEYWORDS = {
        'login', 'verify', 'confirm', 'update', 'secure', 'banking',
        'paypal', 'amazon', 'apple', 'microsoft', 'google'
    }
    
    # URL shortener services
    URL_SHORTENERS = {
        'bit.ly', 'tinyurl.com', 'shorturl.at', 'ow.ly',
        'goo.gl', 't.co', 'adf.ly', 'buff.ly'
    }
    
    def __init__(self):
        self.vt_api_key = config.get('development').VIRUSTOTAL_API_KEY
        self.abuseipdb_api_key = config.get('development').ABUSEIPDB_API_KEY
    
    def scan(self, url):
        """Scan a URL for threats"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'details': {}
        }
        
        try:
            # Parse URL
            parsed = urlparse(url if url.startswith('http') else f'http://{url}')
            
            # Static analysis
            static_score = self._static_analysis(url, parsed)
            result['threat_score'] += static_score
            
            # Check against threat intelligence (if API keys available)
            if self.vt_api_key:
                try:
                    vt_score = self._virustotal_check(url)
                    result['threat_score'] += vt_score
                    if vt_score > 0:
                        result['threats'].append('Detected by VirusTotal')
                except:
                    pass
            
            # Cap threat score at 100
            result['threat_score'] = min(result['threat_score'], 100)
            
            # Categorize
            if result['threat_score'] < 30:
                result['category'] = 'Safe'
            elif result['threat_score'] < 70:
                result['category'] = 'Suspicious'
            else:
                result['category'] = 'Malicious'
            
            # Store details
            result['details'] = {
                'domain': parsed.netloc,
                'path': parsed.path,
                'scheme': parsed.scheme
            }
            
        except Exception as e:
            result['threats'].append(f'Analysis error: {str(e)}')
        
        return result
    
    def _static_analysis(self, url, parsed):
        """Perform static analysis on URL"""
        score = 0
        
        # URL length
        if len(url) > 75:
            score += 10
        
        # Domain length
        if len(parsed.netloc) > 30:
            score += 10
        
        # IP address instead of domain
        if re.match(r'^\d+\.\d+\.\d+\.\d+', parsed.netloc):
            score += 25
        
        # Suspicious TLD
        for tld in self.SUSPICIOUS_TLDS:
            if parsed.netloc.endswith(tld):
                score += 15
                break
        
        # Non-HTTPS protocol
        if parsed.scheme != 'https':
            score += 15
        
        # Port in URL
        if ':' in parsed.netloc and not parsed.netloc.endswith((':80', ':443')):
            score += 15
        
        # URL shortener
        for shortener in self.URL_SHORTENERS:
            if shortener in parsed.netloc:
                score += 10
                break
        
        # Suspicious keywords
        url_lower = url.lower()
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword in url_lower:
                score += 5
                break
        
        # Subdomain depth
        subdomain_count = len(parsed.netloc.split('.'))
        if subdomain_count > 3:
            score += 10
        
        return min(score, 60)  # Cap static score at 60
    
    def _virustotal_check(self, url):
        """Check URL against VirusTotal"""
        try:
            headers = {'x-apikey': self.vt_api_key}
            response = requests.post(
                'https://www.virustotal.com/api/v3/urls',
                data={'url': url},
                headers=headers,
                timeout=5
            )
            
            if response.status_code == 200:
                analysis_id = response.json()['data']['id']
                # Get analysis results
                result_response = requests.get(
                    f'https://www.virustotal.com/api/v3/analyses/{analysis_id}',
                    headers=headers,
                    timeout=5
                )
                
                if result_response.status_code == 200:
                    stats = result_response.json()['data']['attributes']['last_analysis_stats']
                    malicious = stats.get('malicious', 0)
                    if malicious > 0:
                        return 40  # VT detected as malicious
            
        except Exception:
            pass
        
        return 0
    
    def _abuseipdb_check(self, ip):
        """Check IP against AbuseIPDB"""
        try:
            headers = {'Key': self.abuseipdb_api_key}
            response = requests.get(
                'https://api.abuseipdb.com/api/v2/check',
                params={'ipAddress': ip, 'maxAgeInDays': 90},
                headers=headers,
                timeout=5
            )
            
            if response.status_code == 200:
                abuse_score = response.json()['data']['abuseConfidenceScore']
                if abuse_score > 50:
                    return 30
                elif abuse_score > 25:
                    return 15
            
        except Exception:
            pass
        
        return 0

def scan(url):
    """Convenience function to scan a URL"""
    scanner = URLScanner()
    return scanner.scan(url)
