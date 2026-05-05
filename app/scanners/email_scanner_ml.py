"""
Enhanced Email Scanner Module with ML 10k Model
Analyzes emails for phishing and spam threats using ML detection
"""
import re
import numpy as np
import joblib
import math
from pathlib import Path
from urllib.parse import urlparse
from .model_loader import MultiPlatformModelLoader

class EmailFeatureExtractor:
    """Extract 18 features from email for ML model"""
    
    def extract_features(self, subject, body, sender):
        """Extract 18 features from email"""
        features = []
        
        try:
            subject_lower = subject.lower() if subject else ""
            body_lower = body.lower() if body else ""
            full_text = (subject_lower + " " + body_lower).lower()
            
            # Feature 1: Subject length
            features.append(min(len(subject) / 100, 1.0))
            
            # Feature 2: Body length
            features.append(min(len(body) / 5000, 1.0))
            
            # Feature 3: Urgent keywords ratio
            urgent_words = ['urgent', 'immediate', 'asap', 'critical', 'alert', 'warning']
            urgent_count = sum(1 for word in urgent_words if word in full_text)
            features.append(min(urgent_count / 3, 1.0))
            
            # Feature 4: Suspicious phrases (phishing indicators)
            phishing_phrases = [
                'verify your account', 'confirm your identity', 'update your password',
                'click here immediately', 'act now', 'unusual activity detected'
            ]
            phishing_count = sum(1 for phrase in phishing_phrases if phrase in full_text)
            features.append(min(phishing_count / 3, 1.0))
            
            # Feature 5: Generic greeting (no personalization)
            generic_greetings = ['dear user', 'dear customer', 'dear valued customer', 'to whom it may concern']
            has_generic = any(greeting in body_lower for greeting in generic_greetings)
            features.append(1.0 if has_generic else 0.0)
            
            # Feature 6: Credential request detection
            credential_words = ['password', 'pin', 'security code', 'credit card', 'social security']
            credential_count = sum(1 for word in credential_words if word in full_text)
            features.append(min(credential_count / 2, 1.0))
            
            # Feature 7: Payment/financial request
            payment_words = ['bank transfer', 'wire transfer', 'paypal', 'credit card', 'payment']
            payment_count = sum(1 for word in payment_words if word in full_text)
            features.append(min(payment_count / 2, 1.0))
            
            # Feature 8: Link count
            links = len(re.findall(r'https?://', body))
            features.append(min(links / 10, 1.0))
            
            # Feature 9: Suspicious URL patterns
            suspicious_urls = len(re.findall(r'https?://[^/]+(tk|ml|ga|cf)/', body))
            features.append(1.0 if suspicious_urls > 0 else 0.0)
            
            # Feature 10: HTML/Script content
            has_html = '<html' in body_lower or '<script' in body_lower
            features.append(1.0 if has_html else 0.0)
            
            # Feature 11: Sender domain legitimacy
            domain = sender.split('@')[1].lower() if '@' in sender else ""
            suspicious_domains = ['gmail', 'yahoo', 'hotmail']  # Generic domains suspicious for bank/PayPal
            domain_suspicious = any(d in domain for d in suspicious_domains)
            features.append(1.0 if domain_suspicious else 0.0)
            
            # Feature 12: Sender mismatch with content
            sender_lower = sender.lower() if sender else ""
            claimed_org = ""
            for org in ['paypal', 'amazon', 'apple', 'microsoft', 'bank']:
                if org in body_lower and org not in sender_lower:
                    claimed_org = org
                    break
            features.append(1.0 if claimed_org else 0.0)
            
            # Feature 13: ALL CAPS ratio
            caps_ratio = sum(1 for c in body if c.isupper()) / max(len(body), 1)
            features.append(min(caps_ratio, 1.0))
            
            # Feature 14: Exclamation mark ratio
            exclaim_ratio = body.count('!') / max(len(body), 1)
            features.append(min(exclaim_ratio * 100, 1.0))
            
            # Feature 15: Email address count
            emails = len(re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', body))
            features.append(min(emails / 5, 1.0))
            
            # Feature 16: Shortened URL detection
            shortened_urls = len(re.findall(r'(bit\.ly|tinyurl|ow\.ly|goo\.gl|t\.co)', body))
            features.append(1.0 if shortened_urls > 0 else 0.0)
            
            # Feature 17: Entropy of body
            entropy = self._calculate_entropy(body)
            features.append(min(entropy / 6, 1.0))
            
            # Feature 18: Known phishing keywords
            phishing_keywords = ['spoofed', 'compromised', 'suspended', 'locked', 'limited access']
            phishing_keyword_count = sum(1 for kw in phishing_keywords if kw in full_text)
            features.append(min(phishing_keyword_count / 2, 1.0))
            
        except:
            features = [0.0] * 18
        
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


class EmailScannerML:
    """Scans emails for phishing and spam threats using ML 10k model"""
    
    def __init__(self):
        self.feature_extractor = EmailFeatureExtractor()
        self.ml_model = None
        self.ml_scaler = None
        self.model_loader = MultiPlatformModelLoader()
        self._load_ml_model()
    
    def _load_ml_model(self):
        """Load pre-trained ML model for email classification using multi-platform loader"""
        try:
            # Use multi-platform loader for intelligent model selection
            # This will prioritize HuggingFace (75.3%) over Kaggle (71%) models
            self.ml_model, self.ml_scaler, source = self.model_loader.load_model('email_scanner')
            print(f"[Email] ✓ Loaded ML model for email detection from {source}")
        except Exception as e:
            print(f"[Email] ⚠ Error loading ML model: {e} - using traditional analysis only")
    
    def scan(self, email_content, subject="", sender="", body=""):
        """Scan email for phishing and spam threats"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'details': {}
        }
        
        try:
            # Parse email if provided as full content
            if email_content and not body:
                subject, sender, body = self._parse_email(email_content)
            
            # ML-based detection
            ml_score = self._ml_detect(subject, body, sender)
            result['threat_score'] = ml_score
            
            # Categorize
            if result['threat_score'] < 30:
                result['category'] = 'Safe'
            elif result['threat_score'] < 70:
                result['category'] = 'Suspicious'
            else:
                result['category'] = 'Malicious'
            
            # Additional traditional analysis for context
            traditional_score = self._traditional_analysis(subject, body, sender)
            if traditional_score > result['threat_score']:
                result['threat_score'] = min(traditional_score, 100)
            
            result['details'] = {
                'subject': subject[:100] if subject else "N/A",
                'sender': sender if sender else "N/A",
                'body_preview': body[:200] if body else "N/A",
                'ml_score': ml_score,
                'traditional_score': traditional_score
            }
            
        except Exception as e:
            result['threats'].append(f'Error scanning email: {str(e)}')
        
        return result
    
    def _ml_detect(self, subject, body, sender):
        """Detect threats using ML model"""
        try:
            features = self.feature_extractor.extract_features(subject, body, sender)
            features_array = np.array([features])
            
            if self.ml_scaler:
                features_array = self.ml_scaler.transform(features_array)
            
            # Get prediction probability
            if hasattr(self.ml_model, 'predict_proba'):
                probs = self.ml_model.predict_proba(features_array)[0]
                # Return probability of malicious (class 1)
                return probs[1] * 100 if len(probs) > 1 else 0
            else:
                pred = self.ml_model.predict(features_array)[0]
                return 95 if pred == 1 else 5
        except:
            return 0
    
    def _traditional_analysis(self, subject, body, sender):
        """Traditional heuristic-based analysis"""
        score = 0
        content = (subject + " " + body).lower()
        
        # Phishing indicators
        phishing_phrases = [
            'verify your account', 'confirm your identity', 'update your password',
            'click here immediately', 'unusual activity', 'account suspended',
            'limited access', 'confirm your details'
        ]
        for phrase in phishing_phrases:
            if phrase in content:
                score += 15
        
        # Urgency indicators
        urgent_words = ['urgent', 'immediate', 'asap', 'now', 'alert']
        for word in urgent_words:
            if word in content:
                score += 10
        
        # Payment request
        if any(x in content for x in ['bank transfer', 'wire transfer', 'credit card', 'payment']):
            score += 20
        
        return min(score, 100)
    
    def _parse_email(self, email_content):
        """Parse email content"""
        subject = ""
        sender = ""
        body = email_content
        
        # Extract subject if present
        lines = email_content.split('\n')
        for line in lines:
            if line.lower().startswith('subject:'):
                subject = line.replace('Subject:', '').replace('subject:', '').strip()
                break
        
        # Extract sender if present
        for line in lines:
            if line.lower().startswith('from:'):
                sender = line.replace('From:', '').replace('from:', '').strip()
                break
        
        return subject, sender, body
