"""
ML Detector Module - Enhanced with Multiple Algorithms
Machine learning-based malware detection using ensemble methods
Supports: Random Forest, Gradient Boosting, SVM, Neural Networks
"""
import os
import joblib
import numpy as np
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')

class MLDetector:
    """Machine learning-based detection with ensemble support"""
    
    def __init__(self):
        self.model = None
        self.ensemble_model = None
        self.scaler = None
        self.individual_models = {}
        self._load_models()
    
    def _load_models(self):
        """Load pre-trained models (ensemble + individual)"""
        try:
            ml_path = Path(__file__).parent.parent.parent / 'ml_models'
            
            # Priority 1: Try large dataset ensemble (better real-world accuracy)
            large_ensemble_path = ml_path / 'large_dataset_ensemble.pkl'
            large_scaler_path = ml_path / 'large_dataset_scaler.pkl'
            
            if large_ensemble_path.exists() and large_scaler_path.exists():
                self.ensemble_model = joblib.load(str(large_ensemble_path))
                self.scaler = joblib.load(str(large_scaler_path))
                print(f"[ML] + Loaded LARGE DATASET ensemble (5000 samples, 6 algorithms)")
                return
            
            # Priority 2: Try original ensemble (backup)
            ensemble_path = ml_path / 'ensemble_model.pkl'
            scaler_path = ml_path / 'xsense_model_scaler.pkl'
            
            if ensemble_path.exists() and scaler_path.exists():
                self.ensemble_model = joblib.load(str(ensemble_path))
                self.scaler = joblib.load(str(scaler_path))
                print(f"[ML] + Loaded ensemble model (Original - 180 samples)")
                return
            
            # Priority 3: Load standard model as fallback
            model_path = ml_path / 'xsense_model.pkl'
            if model_path.exists():
                self.model = joblib.load(str(model_path))
                print(f"[ML] + Loaded standard model (fallback)")
                
                if scaler_path.exists():
                    self.scaler = joblib.load(str(scaler_path))
                    print(f"[ML] + Loaded feature scaler")
            else:
                print(f"[ML] ! No models found, will use heuristic prediction")
                
        except Exception as e:
            print(f"[ML] ! Error loading models: {str(e)}")
            print(f"[ML] Will use fallback heuristic prediction")
    
    def detect(self, filepath):
        """Detect malware using ML (ensemble if available)"""
        try:
            # Extract features
            features = self._extract_features(filepath)
            
            # Use ensemble model if available (better accuracy)
            if self.ensemble_model is not None and self.scaler is not None:
                features_normalized = self.scaler.transform(features)
                prediction = self.ensemble_model.predict(features_normalized)[0]
                probability = self.ensemble_model.predict_proba(features_normalized)[0][1]
                score = int(probability * 100)
                return score
            
            # Fallback to standard model
            elif self.model is not None and self.scaler is not None:
                features_normalized = self.scaler.transform(features)
                prediction = self.model.predict(features_normalized)[0]
                probability = self.model.predict_proba(features_normalized)[0][1]
                score = int(probability * 100)
                return score
            
            # Final fallback
            else:
                score = self._predict_heuristic(features)
                return score
                
        except Exception as e:
            print(f"[ML] Detection error: {str(e)}")
            return 0
    
    def _extract_features(self, filepath):
        """Extract features from file"""
        features = []
        
        try:
            file_size = os.path.getsize(filepath)
            features.append(min(file_size / (50 * 1024 * 1024), 1.0))  # Normalized size
            
            # Entropy (simplified)
            entropy = 0
            try:
                with open(filepath, 'rb') as f:
                    data = f.read(min(100000, file_size))
                byte_counts = [0] * 256
                for byte in data:
                    byte_counts[byte] += 1
                for count in byte_counts:
                    if count > 0:
                        p = count / len(data)
                        entropy -= p * np.log2(p)
                features.append(entropy / 8.0)  # Normalized entropy
            except:
                features.append(0.5)
            
            # Additional placeholder features (34 total to match training dataset)
            features.extend([0.0] * 32)  # 32 more features for model compatibility
            
        except:
            features = [0.0] * 34
        
        return np.array(features).reshape(1, -1)
    
    def _predict_heuristic(self, features):
        """Heuristic-based fallback prediction"""
        size_feature = features[0, 0]
        entropy_feature = features[0, 1]
        
        # High entropy alone is not a strong indicator (images, archives have high entropy)
        # Only flag if both size AND entropy are high (suspicious packed binary pattern)
        threat_score = 0
        if entropy_feature > 0.85 and size_feature > 0.6:
            threat_score += 20  # Only if BOTH indicators present
        elif entropy_feature > 0.9 and size_feature > 0.8:
            threat_score += 30  # Multiple high indicators
        
        return min(threat_score, 100)
    
    def detect_batch(self, filepaths):
        """Detect threats in multiple files"""
        results = []
        for filepath in filepaths:
            results.append(self.detect(filepath))
        return results

