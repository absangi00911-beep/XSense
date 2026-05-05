"""
Phishing Scanner Module with Hugging Face ML Model
Specialized detection for phishing threats using ML trained on phishing datasets
Hugging Face Model Accuracy: 70.9%
"""
import re
import numpy as np
import joblib
import math
from pathlib import Path
from urllib.parse import urlparse
from .model_loader import MultiPlatformModelLoader


class PhishingFeatureExtractor:
    """Extract features from email/URL for phishing detection"""
    
    PHISHING_KEYWORDS = {
        'verify', 'confirm', 'update', 'urgent', 'immediate', 'action required',
        'click here', 'act now', 'suspended', 'locked', 'limited access',
        'unusual activity', 'compromised', 'security alert', 'confirm identity',
        'validate account', 'update payment', 'reactivate', 'reauthenticate'
    }
    
    SPOOF_INDICATORS = {
        'spoofed', 'spoofing', 'fake', 'impersonat', 'mimic',
        'phishing', 'clone', 'fraudulent', 'forged'
    }
    
    def extract_features(self, subject, body, sender, url=None):
        """Extract 16 features from email/URL for phishing detection"""
        features = []
        
        try:
            full_text = f"{subject} {body} {sender} {url if url else ''}".lower()
            
            # Feature 1: Phishing keywords count
            phishing_count = sum(1 for kw in self.PHISHING_KEYWORDS if kw in full_text)
            features.append(min(phishing_count / 5, 1.0))
            
            # Feature 2: Urgent/action language ratio
            urgent_words = ['urgent', 'immediate', 'asap', 'action required', 'act now']
            urgent_count = sum(1 for w in urgent_words if w in full_text)
            features.append(min(urgent_count / 2, 1.0))
            
            # Feature 3: Credential request indicators
            credential_words = ['password', 'pin', 'credentials', 'login', 'sign in']
            credential_count = sum(1 for w in credential_words if w in full_text)
            features.append(min(credential_count / 2, 1.0))
            
            # Feature 4: Spoofing indicators
            spoofing_count = sum(1 for ind in self.SPOOF_INDICATORS if ind in full_text)
            features.append(min(spoofing_count / 2, 1.0))
            
            # Feature 5: Generic greeting (no personalization)
            generic_greetings = ['dear user', 'dear customer', 'to whom it may concern']
            has_generic = any(g in body.lower() for g in generic_greetings)
            features.append(1.0 if has_generic else 0.0)
            
            # Feature 6: Payment/financial request
            payment_words = ['bank', 'payment', 'transfer', 'credit card', 'paypal', 'stripe']
            payment_count = sum(1 for w in payment_words if w in full_text)
            features.append(min(payment_count / 3, 1.0))
            
            # Feature 7: Account suspension threats
            threat_words = ['suspended', 'locked', 'limited access', 'deactivated', 'closed']
            threat_count = sum(1 for w in threat_words if w in full_text)
            features.append(min(threat_count / 2, 1.0))
            
            # Feature 8: Link count and suspicious URLs
            link_count = len(re.findall(r'https?://', body))
            features.append(min(link_count / 10, 1.0))
            
            # Feature 9: Sender domain mismatch (if URL provided)
            sender_domain_match = 0.0
            if url and '@' in sender:
                sender_domain = sender.split('@')[1].lower()
                try:
                    url_domain = urlparse(url).netloc.lower()
                    sender_domain_match = 0.0 if sender_domain not in url_domain else 1.0
                except:
                    pass
            features.append(sender_domain_match)
            
            # Feature 10: Special character ratio (obfuscation)
            special_count = sum(1 for c in full_text if c in '@!$%^&*()')
            features.append(min(special_count / 20, 1.0))
            
            # Feature 11: Misspelled famous brands (typosquatting)
            brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook']
            misspellings = ['paypol', 'paypa1', 'amazom', 'apples', 'microsft', 'gogle']
            misspell_count = sum(1 for m in misspellings if m in full_text)
            features.append(min(misspell_count / 2, 1.0))
            
            # Feature 12: HTML obfuscation indicators
            html_obfuse = sum(1 for x in ['&#', '&#x', 'style=', 'onclick='] if x in body)
            features.append(min(html_obfuse / 2, 1.0))
            
            # Feature 13: Entropy of domain (if URL provided)
            entropy = 0.0
            if url:
                try:
                    domain = urlparse(url).netloc.lower()
                    entropy = self._calculate_entropy(domain)
                except:
                    pass
            features.append(min(entropy / 7, 1.0))
            
            # Feature 14: Time urgency indicators
            time_urgency = ['today', 'now', 'immediately', '24 hours', '48 hours']
            time_count = sum(1 for t in time_urgency if t in full_text)
            features.append(min(time_count / 2, 1.0))
            
            # Feature 15: Body vs subject length ratio (unusual patterns)
            if subject and body:
                ratio = len(body) / (len(subject) + 1)
                features.append(min(ratio / 100, 1.0))
            else:
                features.append(0.0)
            
            # Feature 16: Reply-to address mismatch
            reply_mismatch = 0.0
            # This would require parsing reply-to header, simplified here
            features.append(reply_mismatch)
            
        except:
            features = [0.0] * 16
        
        return features
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy"""
        if not text:
            return 0
        entropy = 0
        for char in set(text):
            p = text.count(char) / len(text)
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy


class PhishingScannerML:
    """Specialized scanner for phishing threat detection"""
    
    def __init__(self):
        self.feature_extractor = PhishingFeatureExtractor()
        self.ml_model = None
        self.ml_scaler = None
        self.model_loader = MultiPlatformModelLoader()
        self._load_ml_model()
    
    def _load_ml_model(self):
        """Load pre-trained ML model for phishing classification using multi-platform loader"""
        try:
            # Load Hugging Face phishing model (trained on specialized phishing dataset)
            self.ml_model, self.ml_scaler, source = self.model_loader.load_model('phishing_scanner')
            print(f"[Phishing] ✓ Loaded ML model from {source}")
        except Exception as e:
            print(f"[Phishing] ⚠ Error loading ML model: {e} - using traditional analysis only")
    
    def scan(self, subject, body, sender, url=None):
        """Scan for phishing threats"""
        result = {
            'threat_score': 0,
            'category': 'Not Phishing',
            'threats': [],
            'details': {},
            'model_used': 'Traditional Analysis',
            'confidence': 0.0
        }
        
        try:
            # Extract features
            features = self.feature_extractor.extract_features(subject, body, sender, url)
            
            # Use ML model if available
            if self.ml_model and self.ml_scaler:
                try:
                    features_scaled = self.ml_scaler.transform([features])
                    
                    # Get probability of being phishing
                    phishing_prob = self.ml_model.predict_proba(features_scaled)[0][1]
                    phishing_score = int(phishing_prob * 100)
                    
                    result['threat_score'] = phishing_score
                    result['confidence'] = round(phishing_prob, 3)
                    result['model_used'] = f'ML Model ({source})'
                    
                    if phishing_score >= 70:
                        result['category'] = 'High Risk Phishing'
                        result['threats'].append(f'ML: High phishing probability ({phishing_prob:.1%})')
                    elif phishing_score >= 40:
                        result['category'] = 'Suspicious'
                        result['threats'].append(f'ML: Moderate phishing indicators ({phishing_prob:.1%})')
                    else:
                        result['threats'].append(f'ML: Low phishing risk ({phishing_prob:.1%})')
                    
                except Exception as e:
                    result['threats'].append(f'ML analysis error: {str(e)}')
            else:
                # Traditional heuristic analysis
                score = self._traditional_analysis(subject, body, sender)
                result['threat_score'] = score
                if score >= 70:
                    result['category'] = 'High Risk Phishing'
                    result['threats'].append('Traditional: High phishing indicators detected')
                elif score >= 40:
                    result['category'] = 'Suspicious'
                    result['threats'].append('Traditional: Some phishing indicators')
            
            # Add detailed analysis
            result['details'] = {
                'subject_length': len(subject) if subject else 0,
                'body_length': len(body) if body else 0,
                'sender': sender,
                'urls_detected': len(re.findall(r'https?://', body)),
                'urgent_language': self._has_urgent_language(subject, body),
                'credential_request': self._has_credential_request(body),
                'account_threat': self._has_account_threat(body)
            }
            
        except Exception as e:
            result['threats'].append(f'Scan error: {str(e)}')
        
        return result
    
    def _traditional_analysis(self, subject, body, sender):
        """Fallback traditional heuristic analysis"""
        score = 0
        
        full_text = f"{subject} {body}".lower()
        
        # Urgent language
        urgent_words = ['urgent', 'immediate', 'asap', 'action required']
        if any(w in full_text for w in urgent_words):
            score += 20
        
        # Credential request
        if any(w in full_text for w in ['password', 'verify', 'confirm', 'update']):
            score += 25
        
        # Account threats
        if any(w in full_text for w in ['suspended', 'locked', 'limited access']):
            score += 20
        
        # Generic greeting
        if any(g in body.lower() for g in ['dear user', 'dear customer']):
            score += 15
        
        # Payment requests
        if any(w in full_text for w in ['payment', 'transfer', 'credit card']):
            score += 15
        
        return min(score, 100)
    
    def _has_urgent_language(self, subject, body):
        """Check for urgent language"""
        urgent = ['urgent', 'immediate', 'asap', 'action required', 'act now']
        text = f"{subject} {body}".lower()
        return any(u in text for u in urgent)
    
    def _has_credential_request(self, body):
        """Check for credential request"""
        credentials = ['password', 'pin', 'verify', 'confirm', 'login']
        return any(c in body.lower() for c in credentials)
    
    def _has_account_threat(self, body):
        """Check for account threat language"""
        threats = ['suspended', 'locked', 'limited access', 'deactivated']
        return any(t in body.lower() for t in threats)
