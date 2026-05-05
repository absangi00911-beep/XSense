"""
Ensemble ML Detector - Multiple threat detection scanners combined
Integrates: URL, Email, File, QR, Phishing, and Malware scanners
"""
import os
import joblib
import numpy as np
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier, AdaBoostClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
import warnings
warnings.filterwarnings('ignore')

# Import all threat-specific scanners
from .url_scanner import URLScanner
from .email_scanner_ml import EmailScannerML
from .file_scanner_ml import FileScannerML
from .qr_scanner_ml import QRScannerML
from .phishing_scanner_ml import PhishingScannerML
from .malware_scanner_ml import MalwareScannerML
from .model_loader import MultiPlatformModelLoader


class EnsembleMLDetector:
    """
    Advanced ensemble ML detector combining multiple algorithms
    - Random Forest (powerful ensemble)
    - Gradient Boosting (sequential learning)
    - SVM (hyperplane separation)
    - Neural Network (deep learning)
    - Logistic Regression (linear baseline)
    - AdaBoost (adaptive boosting)
    - Decision Tree (interpretability)
    """
    
    def __init__(self):
        self.models = {}
        self.scaler = None
        self.voting_classifier = None
        
        # Initialize specialized scanners
        self.url_scanner = None
        self.email_scanner = None
        self.file_scanner = None
        self.qr_scanner = None
        self.phishing_scanner = None
        self.malware_scanner = None
        self.model_loader = None
        
        self._load_models()
        self._initialize_scanners()
    
    def _initialize_scanners(self):
        """Initialize all specialized threat scanners"""
        try:
            self.model_loader = MultiPlatformModelLoader()
            
            # Initialize each scanner
            try:
                self.url_scanner = URLScanner()
                print("[Ensemble] ✓ Initialized URL scanner")
            except Exception as e:
                print(f"[Ensemble] ⚠ URL scanner init failed: {e}")
            
            try:
                self.email_scanner = EmailScannerML()
                print("[Ensemble] ✓ Initialized Email scanner")
            except Exception as e:
                print(f"[Ensemble] ⚠ Email scanner init failed: {e}")
            
            try:
                self.file_scanner = FileScannerML()
                print("[Ensemble] ✓ Initialized File scanner")
            except Exception as e:
                print(f"[Ensemble] ⚠ File scanner init failed: {e}")
            
            try:
                self.qr_scanner = QRScannerML()
                print("[Ensemble] ✓ Initialized QR scanner")
            except Exception as e:
                print(f"[Ensemble] ⚠ QR scanner init failed: {e}")
            
            try:
                self.phishing_scanner = PhishingScannerML()
                print("[Ensemble] ✓ Initialized Phishing scanner")
            except Exception as e:
                print(f"[Ensemble] ⚠ Phishing scanner init failed: {e}")
            
            try:
                self.malware_scanner = MalwareScannerML()
                print("[Ensemble] ✓ Initialized Malware scanner")
            except Exception as e:
                print(f"[Ensemble] ⚠ Malware scanner init failed: {e}")
            
        except Exception as e:
            print(f"[Ensemble] Error initializing scanners: {e}")
    
    def _load_models(self):
        """Load or initialize all ML models"""
        try:
            models_path = Path(__file__).parent.parent.parent / 'ml_models'
            
            # Try to load ensemble if exists
            ensemble_path = models_path / 'ensemble_model.pkl'
            scaler_path = models_path / 'xsense_model_scaler.pkl'
            
            if ensemble_path.exists():
                self.voting_classifier = joblib.load(str(ensemble_path))
                print("[Ensemble] ✓ Loaded ensemble voting classifier")
            
            if scaler_path.exists():
                self.scaler = joblib.load(str(scaler_path))
                print("[Ensemble] ✓ Loaded feature scaler")
            else:
                self.scaler = StandardScaler()
                print("[Ensemble] ⚠ Initialized new scaler")
                
        except Exception as e:
            print(f"[Ensemble] Error loading models: {e}")
            self.scaler = StandardScaler()
    
    def comprehensive_scan(self, filepath=None, url=None, email_data=None, qr_data=None):
        """
        Comprehensive threat scan using all 6 specialized scanners
        Returns combined threat assessment from all detection modules
        """
        scan_results = {
            'timestamp': None,
            'overall_threat_score': 0,
            'overall_category': 'Safe',
            'individual_scans': {},
            'threats_detected': [],
            'details': {}
        }
        
        scores = []
        categories = []
        
        # 1. URL Scan
        if url and self.url_scanner:
            try:
                result = self.url_scanner.scan(url)
                scan_results['individual_scans']['url'] = result
                scores.append(result.get('threat_score', 0))
                categories.append(result.get('category', 'Unknown'))
                if result.get('threat_score', 0) > 50:
                    scan_results['threats_detected'].append(f"URL: {result.get('category', 'Threat detected')}")
            except Exception as e:
                scan_results['individual_scans']['url'] = {'error': str(e)}
        
        # 2. Email Scan
        if email_data and self.email_scanner:
            try:
                subject = email_data.get('subject', '')
                body = email_data.get('body', '')
                sender = email_data.get('sender', '')
                result = self.email_scanner.scan(subject, body, sender)
                scan_results['individual_scans']['email'] = result
                scores.append(result.get('threat_score', 0))
                categories.append(result.get('category', 'Unknown'))
                if result.get('threat_score', 0) > 50:
                    scan_results['threats_detected'].append(f"Email: {result.get('category', 'Threat detected')}")
            except Exception as e:
                scan_results['individual_scans']['email'] = {'error': str(e)}
        
        # 3. File Scan
        if filepath and self.file_scanner:
            try:
                result = self.file_scanner.scan(filepath)
                scan_results['individual_scans']['file'] = result
                scores.append(result.get('threat_score', 0))
                categories.append(result.get('category', 'Unknown'))
                if result.get('threat_score', 0) > 50:
                    scan_results['threats_detected'].append(f"File: {result.get('category', 'Threat detected')}")
            except Exception as e:
                scan_results['individual_scans']['file'] = {'error': str(e)}
        
        # 4. QR Scan
        if qr_data and self.qr_scanner:
            try:
                result = self.qr_scanner.scan(None, qr_data)
                scan_results['individual_scans']['qr'] = result
                scores.append(result.get('threat_score', 0))
                categories.append(result.get('category', 'Unknown'))
                if result.get('threat_score', 0) > 50:
                    scan_results['threats_detected'].append(f"QR Code: {result.get('category', 'Threat detected')}")
            except Exception as e:
                scan_results['individual_scans']['qr'] = {'error': str(e)}
        
        # 5. Phishing Scan (if email data provided)
        if email_data and self.phishing_scanner:
            try:
                subject = email_data.get('subject', '')
                body = email_data.get('body', '')
                sender = email_data.get('sender', '')
                url = email_data.get('url') or url
                result = self.phishing_scanner.scan(subject, body, sender, url)
                scan_results['individual_scans']['phishing'] = result
                scores.append(result.get('threat_score', 0))
                categories.append(result.get('category', 'Unknown'))
                if result.get('threat_score', 0) > 50:
                    scan_results['threats_detected'].append(f"Phishing: {result.get('category', 'Threat detected')}")
            except Exception as e:
                scan_results['individual_scans']['phishing'] = {'error': str(e)}
        
        # 6. Malware Scan (if filepath provided)
        if filepath and self.malware_scanner:
            try:
                result = self.malware_scanner.scan(filepath)
                scan_results['individual_scans']['malware'] = result
                scores.append(result.get('threat_score', 0))
                categories.append(result.get('category', 'Unknown'))
                if result.get('threat_score', 0) > 50:
                    scan_results['threats_detected'].append(f"Malware: {result.get('category', 'Threat detected')}")
            except Exception as e:
                scan_results['individual_scans']['malware'] = {'error': str(e)}
        
        # Calculate overall threat score (average of all scans)
        if scores:
            overall_score = int(np.mean(scores))
            scan_results['overall_threat_score'] = overall_score
            
            # Determine overall category
            if overall_score >= 75:
                scan_results['overall_category'] = 'CRITICAL: Multiple threats detected'
            elif overall_score >= 50:
                scan_results['overall_category'] = 'SUSPICIOUS: Threats detected'
            elif overall_score >= 25:
                scan_results['overall_category'] = 'WARNING: Potential threats'
            else:
                scan_results['overall_category'] = 'SAFE: No significant threats'
        
        scan_results['details'] = {
            'scanners_used': list(scan_results['individual_scans'].keys()),
            'scans_completed': len(scores),
            'average_threat_level': int(np.mean(scores)) if scores else 0,
            'max_threat_level': max(scores) if scores else 0,
            'min_threat_level': min(scores) if scores else 0
        }
        
        return scan_results
        """Detect threat using ensemble of models"""
        try:
            features = self._extract_features(filepath)
            
            if self.voting_classifier is not None and self.scaler is not None:
                # Use trained ensemble
                features_normalized = self.scaler.transform(features)
                
                # Get prediction and probability
                prediction = self.voting_classifier.predict(features_normalized)[0]
                probabilities = self.voting_classifier.predict_proba(features_normalized)[0]
                
                # Get confidence (probability of positive class)
                confidence = float(probabilities[1]) if len(probabilities) > 1 else 0.5
                threat_score = int(confidence * 100)
                
                return {
                    'threat_score': threat_score,
                    'confidence': confidence,
                    'prediction': int(prediction),
                    'is_malicious': prediction == 1
                }
            else:
                # Fallback prediction
                score = self._fallback_predict(features)
                return {
                    'threat_score': score,
                    'confidence': score / 100.0,
                    'prediction': 1 if score > 50 else 0,
                    'is_malicious': score > 50
                }
                
        except Exception as e:
            print(f"[Ensemble] Detection error: {e}")
            return {
                'threat_score': 0,
                'confidence': 0.0,
                'prediction': 0,
                'is_malicious': False
            }
    
    def detect_batch(self, filepaths):
        """Detect threats in multiple files"""
        results = []
        for filepath in filepaths:
            results.append(self.detect(filepath))
        return results
    
    def detect_with_details(self, filepath):
        """Detailed detection with algorithm breakdown"""
        result = self.detect(filepath)
        
        try:
            features = self._extract_features(filepath)
            features_normalized = self.scaler.transform(features)
            
            # Get predictions from different components if available
            details = {
                'overall': result,
                'algorithms': {}
            }
            
            # This can be expanded to show individual algorithm votes
            return details
            
        except Exception as e:
            print(f"[Ensemble] Error in detailed detection: {e}")
            return result
    
    def _extract_features(self, filepath):
        """Extract 34 features from file"""
        features = []
        
        try:
            # Basic file info
            file_size = os.path.getsize(filepath)
            features.append(min(file_size / (50 * 1024 * 1024), 1.0))  # Normalized size
            
            # Entropy analysis
            try:
                with open(filepath, 'rb') as f:
                    data = f.read(min(100000, file_size))
                
                byte_counts = [0] * 256
                for byte in data:
                    byte_counts[byte] += 1
                
                entropy = 0
                for count in byte_counts:
                    if count > 0:
                        p = count / len(data)
                        entropy -= p * np.log2(p)
                
                features.append(entropy / 8.0)  # Normalized entropy
                
                # Byte frequency statistics
                non_zero_bytes = sum(1 for c in byte_counts if c > 0)
                features.append(non_zero_bytes / 256.0)
                
                # ASCII vs binary ratio
                ascii_count = sum(1 for b in data if 32 <= b < 127)
                features.append(ascii_count / len(data))
                
                # Null byte ratio
                null_count = data.count(b'\x00')
                features.append(null_count / len(data))
                
            except:
                features.extend([0.5, 0.5, 0.5, 0.0])
            
            # Extension analysis
            _, ext = os.path.splitext(filepath)
            ext = ext.lower()
            
            # Common executable extensions
            exec_exts = ['.exe', '.dll', '.sys', '.drv', '.scr', '.vbs', '.js', '.bat', '.cmd']
            features.append(1.0 if ext in exec_exts else 0.0)
            
            # Archive extensions
            archive_exts = ['.zip', '.rar', '.7z', '.tar', '.gz']
            features.append(1.0 if ext in archive_exts else 0.0)
            
            # Office extensions
            office_exts = ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx']
            features.append(1.0 if ext in office_exts else 0.0)
            
            # Document extensions
            doc_exts = ['.pdf', '.txt', '.rtf']
            features.append(1.0 if ext in doc_exts else 0.0)
            
            # Image extensions
            img_exts = ['.jpg', '.png', '.gif', '.bmp', '.ico']
            features.append(1.0 if ext in img_exts else 0.0)
            
            # Suspicious keywords in filename
            suspicious_keywords = ['virus', 'trojan', 'malware', 'backdoor', 'payload', 'shell', 'crack', 'keygen']
            filename = os.path.basename(filepath).lower()
            keyword_match = 1.0 if any(kw in filename for kw in suspicious_keywords) else 0.0
            features.append(keyword_match)
            
            # Hidden file indicator (starts with dot)
            features.append(1.0 if filename.startswith('.') else 0.0)
            
            # Double extension check
            base_name = os.path.splitext(os.path.splitext(filename)[0])[1]
            features.append(1.0 if base_name else 0.0)
            
            # File size in different ranges
            features.append(1.0 if file_size < 1024 else 0.0)  # Very small
            features.append(1.0 if 1024 <= file_size < 100*1024 else 0.0)  # Small
            features.append(1.0 if 100*1024 <= file_size < 10*1024*1024 else 0.0)  # Medium
            features.append(1.0 if file_size >= 10*1024*1024 else 0.0)  # Large
            
            # Padding features to reach 34
            while len(features) < 34:
                features.append(0.0)
            
        except Exception as e:
            print(f"[Ensemble] Feature extraction error: {e}")
            features = [0.0] * 34
        
        return np.array(features[:34]).reshape(1, -1)
    
    def _fallback_predict(self, features):
        """Fallback heuristic prediction"""
        size_feature = features[0, 0]
        entropy_feature = features[0, 1]
        exec_feature = features[0, 5]
        
        score = 0
        if entropy_feature > 7.0:  # High entropy
            score += 40
        if exec_feature == 1.0:  # Executable
            score += 30
        if size_feature > 0.8:  # Large file
            score += 10
        
        return min(score, 100)


class MultiAlgorithmComparator:
    """Compare multiple algorithms for threat detection"""
    
    def __init__(self):
        self.algorithms = {
            'random_forest': RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42),
            'gradient_boost': GradientBoostingClassifier(n_estimators=100, max_depth=5, random_state=42),
            'svm': SVC(kernel='rbf', probability=True, random_state=42),
            'neural_network': MLPClassifier(hidden_layer_sizes=(128, 64, 32), max_iter=1000, random_state=42),
            'logistic_regression': LogisticRegression(max_iter=1000, random_state=42),
            'adaboost': AdaBoostClassifier(n_estimators=100, random_state=42),
            'decision_tree': DecisionTreeClassifier(max_depth=20, random_state=42)
        }
        self.scaler = StandardScaler()
        self.trained = False
    
    def train(self, X, y):
        """Train all algorithms"""
        print("[Comparator] Training multiple algorithms...")
        
        X_scaled = self.scaler.fit_transform(X)
        
        for name, model in self.algorithms.items():
            try:
                model.fit(X_scaled, y)
                print(f"[Comparator] ✓ {name.upper()} trained")
            except Exception as e:
                print(f"[Comparator] ✗ {name.upper()} training failed: {e}")
        
        self.trained = True
    
    def evaluate(self, X_test, y_test):
        """Evaluate all algorithms"""
        results = {}
        X_scaled = self.scaler.transform(X_test)
        
        for name, model in self.algorithms.items():
            try:
                score = model.score(X_scaled, y_test)
                results[name] = score
                print(f"[Comparator] {name.upper()}: {score*100:.2f}% accuracy")
            except Exception as e:
                print(f"[Comparator] {name.upper()} evaluation failed: {e}")
                results[name] = 0.0
        
        return results
    
    def predict_all(self, features):
        """Get predictions from all algorithms"""
        predictions = {}
        X_scaled = self.scaler.transform(features)
        
        for name, model in self.algorithms.items():
            try:
                pred = model.predict(X_scaled)[0]
                prob = model.predict_proba(X_scaled)[0] if hasattr(model, 'predict_proba') else [0, 1]
                predictions[name] = {
                    'prediction': int(pred),
                    'confidence': float(prob[1]) if len(prob) > 1 else 0.5
                }
            except:
                predictions[name] = {'prediction': 0, 'confidence': 0.5}
        
        return predictions
    
    def get_ensemble(self):
        """Create voting ensemble from trained algorithms"""
        estimators = [(name, model) for name, model in self.algorithms.items()]
        voting_clf = VotingClassifier(estimators=estimators, voting='soft')
        return voting_clf
