"""
URL Scanner Module
Analyzes URLs for threats using ML model + static features and threat intelligence
Uses trained ensemble model for accurate safe/malicious classification
"""
import re
import numpy as np
import joblib
from pathlib import Path
from urllib.parse import urlparse
import requests
from datetime import datetime
from config import config
from .model_loader import MultiPlatformModelLoader

class URLScanner:
    """Scans URLs for threats using ML model + traditional analysis"""
    
    # Suspicious TLDs
    SUSPICIOUS_TLDS = {'.tk', '.ml', '.ga', '.cf'}
    
    # Phishing/Obfuscation indicators (words commonly used in malicious contexts)
    # Note: These are ACTUAL phishing indicators, not legitimate business terms
    PHISHING_INDICATORS = {
        'urgent', 'action required', 'click here', 'verify account', 'confirm identity',
        'update payment', 'suspended', 'locked', 'unusual activity', 'immediate action'
    }
    
    # URL shortener services
    URL_SHORTENERS = {
        'bit.ly', 'tinyurl.com', 'shorturl.at', 'ow.ly',
        'goo.gl', 't.co', 'adf.ly', 'buff.ly'
    }
    
    # Safe domains whitelist
    SAFE_DOMAINS = {
        'google.com', 'google.co.uk', 'facebook.com', 'twitter.com',
        'amazon.com', 'ebay.com', 'apple.com', 'microsoft.com',
        'github.com', 'stackoverflow.com', 'wikipedia.org',
        'youtube.com', 'instagram.com', 'linkedin.com',
        'paypal.com', 'stripe.com', 'square.com',
        'github.io', 'bitbucket.org', 'gitlab.com'
    }
    
    # Popular legitimate brands (for typosquatting detection)
    LEGITIMATE_BRANDS = {
        'apple', 'icloud', 'google', 'microsoft', 'amazon', 'facebook', 'twitter',
        'paypal', 'pay-pal', 'ebay', 'instagram', 'youtube', 'linkedin', 'github',
        'dropbox', 'onedrive', 'gmail', 'outlook', 'adobe', 'slack', 'zoom',
        'netflix', 'spotify', 'uber', 'airbnb', 'linkedin', 'whatsapp',
        'telegram', 'discord', 'steam', 'twitch', 'reddit', 'pinterest'
    }
    
    # Threat tags (similar to URLhaus)
    THREAT_TAGS = {
        'phishing': {'color': '#FF6B6B', 'icon': 'warning'},
        'malware': {'color': '#C92A2A', 'icon': 'virus'},
        'trojan': {'color': '#A61E4D', 'icon': 'bug'},
        'ransomware': {'color': '#740001', 'icon': 'lock'},
        'spyware': {'color': '#E03131', 'icon': 'eye'},
        'botnet': {'color': '#F76707', 'icon': 'network'},
        'c&c': {'color': '#D6336C', 'icon': 'broadcast'},
        'exploit': {'color': '#FD7E14', 'icon': 'target'},
        'typosquatting': {'color': '#F59F00', 'icon': 'copy'},
        'homograph': {'color': '#FAB005', 'icon': 'eye-off'},
        'suspicious': {'color': '#FFA500', 'icon': 'alert-circle'},
        'scam': {'color': '#E64980', 'icon': 'alert-triangle'},
        'ip-address': {'color': '#9775FA', 'icon': 'hash'},
        'shortener': {'color': '#7950F2', 'icon': 'link'},
        'insecure': {'color': '#5C7CFA', 'icon': 'shield-off'}
    }
    
    def __init__(self):
        self.vt_api_key = config.get('development').VIRUSTOTAL_API_KEY
        self.abuseipdb_api_key = config.get('development').ABUSEIPDB_API_KEY
        self.ml_model = None
        self.ml_scaler = None
        self.model_loader = MultiPlatformModelLoader()
        self._load_ml_model()
    
    def _load_ml_model(self):
        """Load pre-trained ML model for URL classification using multi-platform loader"""
        try:
            # Use multi-platform loader for intelligent model selection
            self.ml_model, self.ml_scaler, source = self.model_loader.load_model('url_scanner')
            print(f"[URL] [OK] Loaded ML model for URL detection from {source}")
        except Exception as e:
            print(f"[URL] [WARN] Error loading ML model: {e} - using traditional analysis only")
    
    def _extract_features(self, url):
        """Extract 20 features from URL for ML model"""
        features = []
        
        try:
            if not url.startswith(('http://', 'https://')):
                url = f'http://{url}'
            
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Feature 1: URL length
            features.append(min(len(url) / 200, 1.0))
            
            # Feature 2: Domain length
            features.append(min(len(domain) / 100, 1.0))
            
            # Feature 3: Dots in domain
            features.append(min(domain.count('.') / 5, 1.0))
            
            # Feature 4: Hyphens in domain
            features.append(min(domain.count('-') / 5, 1.0))
            
            # Feature 5: Subdomain count
            features.append(min(domain.count('.') / 3, 1.0))
            
            # Feature 6: Is IP
            features.append(1.0 if self._is_ip(domain) else 0.0)
            
            # Feature 7: Has port
            features.append(1.0 if ':' in domain else 0.0)
            
            # Feature 8: Uses HTTPS
            features.append(1.0 if parsed.scheme == 'https' else 0.0)
            
            # Feature 9: Query params
            features.append(min(parsed.query.count('=') / 10, 1.0))
            
            # Feature 10: Special characters
            special = sum(1 for c in url if c in '@!$&*()_=[]{}|;:,<>?/')
            features.append(min(special / 20, 1.0))
            
            # Feature 11: Suspicious keywords
            features.append(1.0 if any(kw in url.lower() for kw in self.PHISHING_INDICATORS) else 0.0)
            
            # Feature 12: Path depth
            features.append(min((url.count('/') - 3) / 10, 1.0))
            
            # Feature 13: Encoded chars
            features.append(min(url.count('%') / 10, 1.0))
            
            # Feature 14: Domain entropy
            features.append(min(self._calculate_entropy(domain) / 4, 1.0))
            
            # Feature 15: Numeric chars in domain
            features.append(min(sum(1 for c in domain if c.isdigit()) / 10, 1.0))
            
            # Feature 16: Suspicious TLD
            tld = domain.split('.')[-1]
            features.append(1.0 if tld in {'tk', 'ml', 'ga', 'cf', 'top', 'download'} else 0.0)
            
            # Feature 17: In whitelist
            base_domain = '.'.join(domain.split('.')[-2:])
            features.append(1.0 if base_domain in self.SAFE_DOMAINS else 0.0)
            
            # Feature 18: URL shortener
            features.append(1.0 if domain in self.URL_SHORTENERS else 0.0)
            
            # Feature 19: Digit/letter ratio
            letters = sum(1 for c in domain if c.isalpha())
            digits = sum(1 for c in domain if c.isdigit())
            features.append(min((digits / (letters + 1)), 1.0))
            
            # Feature 20: Has @ symbol
            features.append(1.0 if '@' in url else 0.0)
            
        except:
            features = [0.0] * 20
        
        return features
    
    def _is_ip(self, domain):
        """Check if domain is IP address"""
        parts = domain.split('.')
        if len(parts) != 4:
            return False
        return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy"""
        if not text:
            return 0
        entropy = 0
        for char in set(text):
            p = text.count(char) / len(text)
            entropy -= p * np.log2(p)
        return entropy
    
    def _generate_reasoning(self, result, ml_score=None, static_score=None, vt_score=None):
        """Generate detailed reasoning explaining threat score calculation"""
        reasoning = {
            'summary': '',
            'factors': [],
            'contributing_sources': [],
            'final_score_breakdown': {}
        }
        
        # Analyze contributing factors
        if result.get('indicators'):
            # Count critical indicators
            critical_count = sum(1 for ind_list in result['indicators'].values() 
                               for ind in ind_list if ind.get('severity') == 'Critical')
            high_count = sum(1 for ind_list in result['indicators'].values() 
                           for ind in ind_list if ind.get('severity') == 'High')
            medium_count = sum(1 for ind_list in result['indicators'].values() 
                            for ind in ind_list if ind.get('severity') == 'Medium')
            low_count = sum(1 for ind_list in result['indicators'].values() 
                          for ind in ind_list if ind.get('severity') == 'Low')
            
            if critical_count > 0:
                reasoning['factors'].append(f'{critical_count} critical threat indicator{"s" if critical_count != 1 else ""}')
            if high_count > 0:
                reasoning['factors'].append(f'{high_count} high-severity indicator{"s" if high_count != 1 else ""}')
            if medium_count > 0:
                reasoning['factors'].append(f'{medium_count} medium-severity indicator{"s" if medium_count != 1 else ""}')
            if low_count > 0:
                reasoning['factors'].append(f'{low_count} low-severity indicator{"s" if low_count != 1 else ""}')
        
        # Add specific threat indicators
        if result.get('threat_breakdown'):
            for breakdown in result['threat_breakdown']:
                assessment = breakdown.get('assessment', '')
                if assessment:
                    reasoning['factors'].append(f"ML Analysis: {assessment}")
        
        # Score breakdown
        if ml_score is not None:
            reasoning['contributing_sources'].append(f'ML Model: {ml_score} points')
            reasoning['final_score_breakdown']['ml_model_score'] = ml_score
        
        if static_score is not None:
            reasoning['contributing_sources'].append(f'Static Analysis: {static_score} points')
            reasoning['final_score_breakdown']['static_analysis_score'] = static_score
        
        if vt_score is not None and vt_score > 0:
            reasoning['contributing_sources'].append(f'VirusTotal Check: +{vt_score} points')
            reasoning['final_score_breakdown']['virustotal_score'] = vt_score
        
        # Generate summary
        if result['threat_score'] >= 70:
            reasoning['summary'] = f'URL shows strong malicious indicators with a threat score of {result["threat_score"]}. Multiple detection methods confirm the threat.'
        elif result['threat_score'] >= 30:
            reasoning['summary'] = f'URL shows suspicious characteristics with a threat score of {result["threat_score"]}. Caution is recommended.'
        else:
            reasoning['summary'] = f'URL appears safe with a threat score of {result["threat_score"]}. No significant threats detected.'
        
        # Add primary threat detection method
        model_used = result.get('model_used', 'Traditional Analysis')
        reasoning['final_score_breakdown']['primary_method'] = model_used
        reasoning['final_score_breakdown']['final_threat_score'] = result['threat_score']
        
        return reasoning
    
    def _assign_threat_tags(self, result, parsed):
        """Assign URLhaus-style threat tags based on detected threats"""
        tags = []
        
        # Don't assign threat tags to safe URLs
        if result.get('threat_score', 0) == 0 or result.get('category') == 'Safe':
            return tags
        
        # Helper function to add tag
        def add_tag(tag_name):
            if tag_name in self.THREAT_TAGS:
                tag_info = self.THREAT_TAGS[tag_name]
                tags.append({
                    'name': tag_name.upper(),
                    'color': tag_info['color'],
                    'icon': tag_info['icon']
                })
        
        # Check indicators for specific threats
        for indicator in result['indicators'].get('reputation', []):
            indicator_text = indicator['indicator'].lower()
            
            # Domain spoofing / Typosquatting
            if 'typosquatting' in indicator_text or 'spoofing' in indicator_text:
                add_tag('typosquatting')
            
            # Homograph attack
            if 'homograph' in indicator_text:
                add_tag('homograph')
            
            # IP address usage
            if 'ip address' in indicator_text:
                add_tag('ip-address')
            
            # High-risk TLD
            if 'tld' in indicator_text or 'high-risk' in indicator_text:
                add_tag('suspicious')
        
        for indicator in result['indicators'].get('behavioral', []):
            indicator_text = indicator['indicator'].lower()
            
            # URL shortener
            if 'shortener' in indicator_text or 'short' in indicator_text:
                add_tag('shortener')
            
            # Suspicious keywords
            if 'suspicious keyword' in indicator_text:
                if 'phishing' not in [t['name'].lower() for t in tags]:
                    add_tag('suspicious')
        
        for indicator in result['indicators'].get('structural', []):
            indicator_text = indicator['indicator'].lower()
            
            # Insecure protocol
            if 'insecure' in indicator_text or 'http' in indicator_text and 'https' not in indicator_text:
                add_tag('insecure')
        
        # Check threat_breakdown for additional context
        if result.get('threat_breakdown'):
            for breakdown in result['threat_breakdown']:
                assessment = breakdown.get('assessment', '').lower()
                
                if 'malicious' in assessment:
                    add_tag('malware')
                if 'phishing' in assessment:
                    add_tag('phishing')
                if 'suspicious' in assessment:
                    add_tag('suspicious')
        
        # Check threats array
        threats_text = ' '.join(result.get('threats', [])).lower()
        if 'phishing' in threats_text:
            add_tag('phishing')
        if 'malware' in threats_text:
            add_tag('malware')
        if 'trojan' in threats_text:
            add_tag('trojan')
        if 'ransomware' in threats_text:
            add_tag('ransomware')
        if 'spyware' in threats_text:
            add_tag('spyware')
        if 'botnet' in threats_text or 'c&c' in threats_text or 'c2' in threats_text:
            add_tag('botnet')
        if 'exploit' in threats_text:
            add_tag('exploit')
        if 'scam' in threats_text or 'fraud' in threats_text:
            add_tag('scam')
        
        # Default tags based on threat score and category
        if result['threat_score'] >= 70:
            if not any(t['name'] in ['MALWARE', 'PHISHING', 'TROJAN', 'RANSOMWARE'] for t in tags):
                add_tag('malware')
        elif result['threat_score'] >= 30 and result['threat_score'] < 70:
            if not any(t['name'] in ['PHISHING', 'SUSPICIOUS', 'SCAM', 'TYPOSQUATTING'] for t in tags):
                add_tag('suspicious')
        
        # Remove duplicates while preserving order
        seen = set()
        unique_tags = []
        for tag in tags:
            tag_name = tag['name']
            if tag_name not in seen:
                unique_tags.append(tag)
                seen.add(tag_name)
        
        return unique_tags
    
    def scan(self, url):
        """Scan a URL for threats using ML + traditional analysis with detailed results"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'threat_breakdown': [],  # Detailed threat indicators
            'confidence': 0.0,
            'tags': [],  # URLhaus-style threat tags
            'reasoning': {},  # Why this threat score was assigned
            'indicators': {
                'structural': [],
                'behavioral': [],
                'reputation': []
            },
            'details': {},
            'model_used': 'Traditional Analysis'
        }
        
        ml_score = None
        static_score = None
        vt_score = None
        
        try:
            # Parse URL
            parsed = urlparse(url if url.startswith('http') else f'http://{url}')
            
            # Check if domain is in whitelist early
            base_domain = '.'.join(parsed.netloc.lower().split('.')[-2:])
            is_whitelisted = base_domain in self.SAFE_DOMAINS
            
            # Always perform static analysis for indicators (detailed threat info)
            static_score, indicators = self._static_analysis(url, parsed)
            result['indicators'] = indicators
            
            # Try ML model first if available
            if self.ml_model and self.ml_scaler:
                try:
                    features = self._extract_features(url)
                    features_scaled = self.ml_scaler.transform([features])
                    
                    malicious_prob = self.ml_model.predict_proba(features_scaled)[0][1]
                    ml_score = int(malicious_prob * 100)
                    
                    # For whitelisted domains, override ML score to be at most 5%
                    if is_whitelisted:
                        ml_score = min(ml_score, 5)
                    
                    result['threat_score'] = ml_score
                    result['confidence'] = round(malicious_prob, 3)
                    result['model_used'] = 'ML Ensemble Model'
                    
                    if ml_score < 25:
                        result['category'] = 'Safe'
                        result['threat_breakdown'].append({'type': 'ML Analysis', 'score': ml_score, 'assessment': 'No significant threats detected'})
                    elif ml_score < 50:
                        result['category'] = 'Suspicious'
                        result['threat_breakdown'].append({'type': 'ML Analysis', 'score': ml_score, 'assessment': 'Anomalous patterns detected'})
                    else:
                        result['category'] = 'Malicious'
                        result['threat_breakdown'].append({'type': 'ML Analysis', 'score': ml_score, 'assessment': 'Strong malicious indicators'})
                    
                except Exception as ml_error:
                    # Fallback: use static analysis scores
                    if is_whitelisted:
                        result['threat_score'] = 0
                        result['category'] = 'Safe'
                        result['confidence'] = 1.0
                    else:
                        result['threat_score'] = static_score
                        result['confidence'] = min(static_score / 100, 0.95)
                        if static_score > 0:
                            if static_score < 25:
                                result['category'] = 'Safe'
                            elif static_score < 50:
                                result['category'] = 'Suspicious'
                            else:
                                result['category'] = 'Malicious'
            else:
                # Traditional analysis only
                if is_whitelisted:
                    result['threat_score'] = 0
                    result['category'] = 'Safe'
                    result['confidence'] = 1.0
                else:
                    result['threat_score'] = static_score
                    result['confidence'] = min(static_score / 100, 0.95) if static_score > 0 else 0.0
                    if static_score > 0:
                        result['threat_breakdown'].append({'type': 'Static Analysis', 'score': static_score, 'assessment': 'Pattern matching analysis'})
            
            # FINAL WHITELIST OVERRIDE - Ensure whitelisted domains are always safe
            if is_whitelisted:
                result['threat_score'] = 0
                result['category'] = 'Safe'
                result['confidence'] = 1.0
                result['threat_breakdown'] = []  # Clear any threat indicators
            
            # Check against threat intelligence (if API keys available, but not for whitelisted)
            if not is_whitelisted and self.vt_api_key:
                try:
                    vt_score = self._virustotal_check(url)
                    if vt_score > 0:
                        result['threat_score'] = min(result['threat_score'] + vt_score, 100)
                        result['threats'].append('Detected by VirusTotal')
                except:
                    pass
            
            # Cap threat score at 100
            result['threat_score'] = min(result['threat_score'], 100)
            
            # Final categorization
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
            
            # Generate reasoning for threat score
            result['reasoning'] = self._generate_reasoning(result, ml_score, static_score, vt_score)
            
            # Assign threat tags (URLhaus-style)
            result['tags'] = self._assign_threat_tags(result, parsed)
            
        except Exception as e:
            result['threats'].append(f'Analysis error: {str(e)}')
            result['reasoning'] = self._generate_reasoning(result)
        
        return result
    
    def _static_analysis(self, url, parsed):
        """Perform detailed static analysis on URL with specific indicators"""
        score = 0
        indicators = {'structural': [], 'behavioral': [], 'reputation': []}
        
        # DOMAIN SPOOFING / TYPOSQUATTING DETECTION (HIGH PRIORITY)
        domain_name = parsed.netloc.lower().split('.')[0]  # Get primary domain
        base_domain = '.'.join(parsed.netloc.lower().split('.')[-2:])
        
        # Check if domain is legitimate first
        is_safe_domain = base_domain in self.SAFE_DOMAINS
        
        # Only check for spoofing if NOT a verified safe domain
        if not is_safe_domain:
            spoofing_risk = None
            for brand in self.LEGITIMATE_BRANDS:
                # Check if brand appears in domain (including as part of compound words)
                if brand in domain_name:
                    # Check for variations: prefix/suffix before or after brand
                    if domain_name != brand:  # Not the exact brand name
                        # This is typosquatting attempt (e.g., "br-icloud", "icloud-verify", "pay-pal")
                        score += 45  # Very high penalty for brand name manipulation
                        spoofing_risk = brand
                        indicators['reputation'].append({
                            'indicator': f'Domain Spoofing/Typosquatting - "{brand}" variant',
                            'value': domain_name,
                            'risk': f'Attempts to mimic legitimate brand "{brand}" - common phishing technique',
                            'severity': 'Critical'
                        })
                        break
            
            # Character similarity check for homograph attacks (visually similar domains)
            # e.g., 'rn' looks like 'm', 'l' looks like '1'
            if not spoofing_risk:  # Only if not already flagged for typosquatting
                for legit_domain in self.SAFE_DOMAINS:
                    legit_name = legit_domain.split('.')[0]
                    # Simple similarity check
                    if self._is_domain_similar(domain_name, legit_name, max_distance=2):
                        score += 35
                        indicators['reputation'].append({
                            'indicator': f'Homograph Attack - visually similar to "{legit_domain}"',
                            'value': f'{domain_name} vs {legit_name}',
                            'risk': f'Domain looks similar to "{legit_domain}" - may fool users',
                            'severity': 'Critical'
                        })
                        break
        
        # URL length analysis
        if len(url) > 75:
            score += 10
            indicators['structural'].append({
                'indicator': 'Excessive URL length',
                'value': len(url),
                'risk': 'Long URLs often used for obfuscation',
                'severity': 'Low'
            })
        
        # Domain length analysis
        if len(parsed.netloc) > 30:
            score += 10
            indicators['structural'].append({
                'indicator': 'Excessively long domain name',
                'value': len(parsed.netloc),
                'risk': 'Often used to mimic legitimate domains',
                'severity': 'Medium'
            })
        
        # IP address instead of domain (HIGH RISK)
        if re.match(r'^\d+\.\d+\.\d+\.\d+', parsed.netloc):
            score += 25
            indicators['structural'].append({
                'indicator': 'IP address used instead of domain',
                'value': parsed.netloc,
                'risk': 'Legitimate sites rarely use IP addresses',
                'severity': 'Critical'
            })
        
        # Suspicious TLD analysis
        for tld in self.SUSPICIOUS_TLDS:
            if parsed.netloc.endswith(tld):
                score += 15
                indicators['reputation'].append({
                    'indicator': f'High-risk TLD detected: {tld}',
                    'value': tld,
                    'risk': 'Known for abuse and phishing campaigns',
                    'severity': 'High'
                })
                break
        
        # Non-HTTPS protocol (insecure)
        if parsed.scheme != 'https':
            score += 15
            indicators['structural'].append({
                'indicator': f'Insecure protocol: {parsed.scheme.upper()}',
                'value': parsed.scheme,
                'risk': 'Data transmitted unencrypted; vulnerable to interception',
                'severity': 'High'
            })
        
        # Port in URL (non-standard)
        if ':' in parsed.netloc and not parsed.netloc.endswith((':80', ':443')):
            score += 15
            indicators['behavioral'].append({
                'indicator': f'Non-standard port detected: {parsed.netloc.split(":")[1]}',
                'value': parsed.netloc,
                'risk': 'Non-standard ports may indicate malicious intent',
                'severity': 'High'
            })
        
        # URL shortener (obfuscation)
        for shortener in self.URL_SHORTENERS:
            if shortener in parsed.netloc:
                score += 10
                indicators['behavioral'].append({
                    'indicator': f'URL shortener detected: {shortener}',
                    'value': shortener,
                    'risk': 'Hides true destination URL from user',
                    'severity': 'Medium'
                })
                break
        
        # Phishing keywords (only for unsafe domains, and only real phishing terms)
        url_lower = url.lower()
        base_domain = '.'.join(parsed.netloc.lower().split('.')[-2:])
        is_safe_domain_check = base_domain in self.SAFE_DOMAINS
        
        if not is_safe_domain_check:
            # Only check for actual phishing indicators on unsafe domains
            phishing_found = []
            for indicator in self.PHISHING_INDICATORS:
                if indicator in url_lower:
                    phishing_found.append(indicator)
            
            if phishing_found:
                score += 15  # Moderate penalty for actual phishing keywords
                indicators['behavioral'].append({
                    'indicator': f'Phishing keywords detected',
                    'value': ', '.join(phishing_found),
                    'risk': 'Common in phishing and credential harvesting attacks',
                    'severity': 'High'
                })
        
        # Subdomain depth analysis
        subdomain_count = len(parsed.netloc.split('.'))
        if subdomain_count > 3:
            score += 10
            indicators['structural'].append({
                'indicator': f'Multiple subdomains ({subdomain_count} levels)',
                'value': parsed.netloc,
                'risk': 'Used to evade security filters and mimic legitimate domains',
                'severity': 'Medium'
            })
        
        # Check if domain is in safe whitelist
        base_domain_final = '.'.join(parsed.netloc.lower().split('.')[-2:])
        if base_domain_final in self.SAFE_DOMAINS:
            # For whitelisted domains, completely reset the score to 0
            score = 0
            # Clear behavioral indicators (like suspicious keywords)
            indicators['behavioral'] = []
            # Only keep reputation indicators showing it's safe
            indicators['reputation'] = [{
                'indicator': 'Verified safe domain',
                'value': parsed.netloc,
                'risk': 'None - trusted domain',
                'severity': 'None'
            }]
        
        return score, indicators  # Return actual score (0 for whitelisted, max 60 otherwise)
    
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
    
    def _is_domain_similar(self, domain1, domain2, max_distance=2):
        """Check if two domain names are similar (homograph/typosquatting detection)"""
        # Levenshtein distance for similarity
        if len(domain1) < 3 or len(domain2) < 3:
            return False
        
        # Simple similarity: compare character by character
        distance = 0
        max_len = max(len(domain1), len(domain2))
        
        for i in range(max_len):
            c1 = domain1[i] if i < len(domain1) else ''
            c2 = domain2[i] if i < len(domain2) else ''
            
            if c1 != c2:
                distance += 1
                # Check for homograph character pairs
                homograph_pairs = [
                    ('rn', 'm'), ('0', 'o'), ('1', 'l'), ('l', '1'),
                    ('s', '5'), ('o', '0'), ('g', '9'), ('b', '8')
                ]
                is_homograph = any(
                    (c1, c2) in pair or (c2, c1) in pair 
                    for pair in homograph_pairs
                )
                if is_homograph:
                    distance -= 1  # Reduce penalty for homograph chars
        
        return distance <= max_distance

def scan(url):
    """Convenience function to scan a URL"""
    scanner = URLScanner()
    return scanner.scan(url)
