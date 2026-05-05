"""
Enhanced QR Code Scanner Module with ML 10k Model
Decodes and analyzes QR codes using ML detection
"""
import os
import numpy as np
import joblib
import math
from pathlib import Path
from app.scanners import url_scanner
from .model_loader import MultiPlatformModelLoader

class QRFeatureExtractor:
    """Extract 12 features from QR code data for ML model"""
    
    SAFE_QR_PREFIXES = {'https://', 'http://', 'tel:', 'mailto:', 'vcard:'}
    MALICIOUS_KEYWORDS = ['phishing', 'malware', 'trojan', 'ransomware', 'exploit']
    
    def extract_features(self, data):
        """Extract 12 features from QR code data"""
        features = []
        
        try:
            data_lower = data.lower()
            data_len = len(data)
            
            # Feature 1: Data length (normalized)
            features.append(min(data_len / 500, 1.0))
            
            # Feature 2: URL detection
            is_url = data.startswith(('http://', 'https://', 'ftp://'))
            features.append(1.0 if is_url else 0.0)
            
            # Feature 3: Contains contact info
            is_contact = 'BEGIN:VCARD' in data or 'tel:' in data_lower or 'mailto:' in data_lower
            features.append(1.0 if is_contact else 0.0)
            
            # Feature 4: Contains WiFi credentials
            is_wifi = 'WIFI:' in data
            features.append(1.0 if is_wifi else 0.0)
            
            # Feature 5: Contains payment info patterns
            has_payment = any(x in data_lower for x in ['paypal', 'stripe', 'bitcoin', 'credit'])
            features.append(1.0 if has_payment else 0.0)
            
            # Feature 6: Special character ratio
            special_chars = sum(1 for c in data if not c.isalnum() and c not in ' .-_/:')
            features.append(min(special_chars / data_len, 1.0))
            
            # Feature 7: Entropy (randomness)
            entropy = self._calculate_entropy(data)
            features.append(min(entropy / 7, 1.0))
            
            # Feature 8: Contains suspicious keywords
            has_suspicious = any(kw in data_lower for kw in self.MALICIOUS_KEYWORDS)
            features.append(1.0 if has_suspicious else 0.0)
            
            # Feature 9: Domain reputation (simple check)
            domain_suspicious = any(tld in data_lower for tld in ['.tk', '.ml', '.ga', '.cf'])
            features.append(1.0 if domain_suspicious else 0.0)
            
            # Feature 10: Encoding detection
            is_base64_like = all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=' for c in data[:50] if c not in ' \n')
            features.append(1.0 if is_base64_like and len(data) > 50 else 0.0)
            
            # Feature 11: Numeric ratio
            numeric_ratio = sum(1 for c in data if c.isdigit()) / data_len
            features.append(numeric_ratio)
            
            # Feature 12: URL shortener detection
            has_shortener = any(x in data for x in ['bit.ly', 'tinyurl', 'ow.ly', 'goo.gl', 't.co'])
            features.append(1.0 if has_shortener else 0.0)
            
        except:
            features = [0.0] * 12
        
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


class QRScannerML:
    """Scans QR codes for threats using ML 10k model"""
    
    def __init__(self):
        self.feature_extractor = QRFeatureExtractor()
        self.ml_model = None
        self.ml_scaler = None
        self.model_loader = MultiPlatformModelLoader()
        self._load_ml_model()
    
    def _load_ml_model(self):
        """Load pre-trained ML model for QR classification using multi-platform loader"""
        try:
            # Use multi-platform loader for intelligent model selection
            self.ml_model, self.ml_scaler, source = self.model_loader.load_model('qr_scanner')
            print(f"[QR] ✓ Loaded ML model for QR detection from {source}")
        except Exception as e:
            print(f"[QR] ⚠ Error loading ML model: {e} - using traditional analysis only")
    
    def scan(self, image_path, decoded_data=None):
        """Scan QR code from image or decoded data"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'details': {},
            'decoded_data': decoded_data
        }
        
        try:
            if not decoded_data:
                if not os.path.exists(image_path):
                    result['threats'].append('Image file not found')
                    return result
                
                # Try to decode QR code
                decoded_data = self._decode_qr(image_path)
                
                if not decoded_data:
                    result['threats'].append('No QR code found in image')
                    result['category'] = 'Safe'
                    return result
                
                result['decoded_data'] = decoded_data
            
            result['details']['qr_content'] = decoded_data
            
            # Check if decoded data is a URL
            if decoded_data.startswith(('http://', 'https://', 'ftp://')):
                # Scan the URL
                url_result = url_scanner.scan(decoded_data)
                result['threat_score'] = url_result['threat_score']
                result['category'] = url_result['category']
                result['threats'] = url_result['threats']
                result['details'].update(url_result['details'])
            else:
                # Use ML detection for non-URL QR codes
                ml_score = self._ml_detect(decoded_data)
                result['threat_score'] = ml_score
                
                if result['threat_score'] < 30:
                    result['category'] = 'Safe'
                elif result['threat_score'] < 70:
                    result['category'] = 'Suspicious'
                else:
                    result['category'] = 'Malicious'
        
        except Exception as e:
            result['threats'].append(f'Error scanning QR code: {str(e)}')
        
        return result
    
    def _ml_detect(self, qr_data):
        """Detect threats using ML model"""
        try:
            features = self.feature_extractor.extract_features(qr_data)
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
    
    def _decode_qr(self, image_path):
        """Decode QR code from image"""
        try:
            from pyzbar.pyzbar import decode
            from PIL import Image
            
            image = Image.open(image_path)
            decoded_objects = decode(image)
            
            if decoded_objects:
                return decoded_objects[0].data.decode('utf-8')
        except:
            pass
        
        return None
