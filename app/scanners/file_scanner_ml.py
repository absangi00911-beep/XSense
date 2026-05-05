"""
Enhanced File Scanner Module with ML 10k Model
Analyzes files for malware threats using static analysis and advanced ML
"""
import hashlib
import os
import re
import math
import numpy as np
import joblib
from pathlib import Path
from .model_loader import MultiPlatformModelLoader

class FileFeatureExtractor:
    """Extract 15 features from file for ML model"""
    
    SAFE_EXTENSIONS = {'.txt', '.pdf', '.docx', '.xlsx', '.png', '.jpg', '.mp4', '.mp3'}
    SUSPICIOUS_EXTENSIONS = {'.exe', '.dll', '.sys', '.bat', '.cmd', '.vbs', '.js', '.jar'}
    
    def extract_features(self, filepath):
        """Extract 15 features from file"""
        features = []
        try:
            # Feature 1: File size (normalized)
            size = os.path.getsize(filepath) / (1024 * 1024)  # Size in MB
            features.append(min(size / 10, 1.0))  # Normalize
            
            # Feature 2: Extension score (0 = safe, 1 = suspicious)
            ext = os.path.splitext(filepath)[1].lower()
            if ext in self.SAFE_EXTENSIONS:
                features.append(0.0)
            elif ext in self.SUSPICIOUS_EXTENSIONS:
                features.append(1.0)
            else:
                features.append(0.5)
            
            # Features 3-5: Entropy-based features
            with open(filepath, 'rb') as f:
                data = f.read(10000)  # Read first 10KB
                if data:
                    entropy = self._calculate_entropy(data)
                    features.append(entropy / 8)  # Normalize to 0-1
                    
                    # Feature 4: Null byte ratio
                    null_ratio = data.count(b'\x00') / len(data)
                    features.append(null_ratio)
                    
                    # Feature 5: High entropy ratio
                    high_entropy = sum(1 for b in data if b > 127) / len(data)
                    features.append(high_entropy)
                else:
                    features.extend([0.0, 0.0, 0.0])
            
            # Feature 6: Archive/Executable characteristics
            with open(filepath, 'rb') as f:
                header = f.read(4)
                is_archive = header.startswith(b'PK\x03\x04')  # ZIP signature
                is_executable = header.startswith(b'MZ')  # EXE signature
                features.append(1.0 if (is_archive or is_executable) else 0.0)
            
            # Feature 7-8: Filename characteristics
            filename = os.path.basename(filepath).lower()
            suspicious_chars = sum(1 for c in filename if c in '!@#$%^&*')
            features.append(min(suspicious_chars / 10, 1.0))
            
            # Feature 8: Double extension
            has_double_ext = filename.count('.') > 1
            features.append(1.0 if has_double_ext else 0.0)
            
            # Features 9-10: Special markers
            features.append(1.0 if 'temp' in filename else 0.0)
            features.append(1.0 if 'system' in filename else 0.0)
            
            # Features 11-12: PE header analysis
            with open(filepath, 'rb') as f:
                data = f.read(1000)
                has_debug = b'Debug' in data
                has_reloc = b'Reloc' in data
                features.append(1.0 if has_debug else 0.0)
                features.append(1.0 if has_reloc else 0.0)
            
            # Features 13-15: Path analysis
            path_depth = len(filepath.split(os.sep))
            features.append(min(path_depth / 20, 1.0))
            
            # Feature 14: Hidden attribute
            is_hidden = os.name == 'nt' and os.stat(filepath).st_file_attributes & 0x02
            features.append(1.0 if is_hidden else 0.0)
            
            # Feature 15: Recently modified
            import time
            mtime = os.path.getmtime(filepath)
            age_days = (time.time() - mtime) / 86400
            features.append(max(0, min(1 - (age_days / 30), 1.0)))
            
        except:
            features = [0.0] * 15
        
        return features
    
    def _calculate_entropy(self, data):
        """Calculate Shannon entropy"""
        if not data:
            return 0
        entropy = 0
        for i in range(256):
            p = data.count(bytes([i])) / len(data)
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy


class FileScannerML:
    """Scans files for malware threats using ML 10k model"""
    
    DANGEROUS_STRINGS = {
        'WinExec', 'CreateProcessA', 'CreateRemoteThread',
        'VirtualAllocEx', 'WriteProcessMemory', 'SetWindowsHookEx',
        'SetWindowHookExA', 'LoadLibrary', 'GetProcAddress',
        'InternetOpenUrl', 'DownloadFile', 'cmd.exe', 'powershell',
        'regsvcs.exe', 'regasm.exe', 'msbuild.exe'
    }
    
    def __init__(self):
        self.feature_extractor = FileFeatureExtractor()
        self.ml_model = None
        self.ml_scaler = None
        self.model_loader = MultiPlatformModelLoader()
        self._load_ml_model()
    
    def _load_ml_model(self):
        """Load pre-trained ML model for file classification using multi-platform loader"""
        try:
            # Use multi-platform loader for intelligent model selection
            self.ml_model, self.ml_scaler, source = self.model_loader.load_model('file_scanner')
            print(f"[File] ✓ Loaded ML model for file detection from {source}")
        except Exception as e:
            print(f"[File] ⚠ Error loading ML model: {e} - using traditional analysis only")
    
    def scan(self, filepath):
        """Scan a file for threats"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'details': {}
        }
        
        try:
            if not os.path.exists(filepath):
                result['threats'].append('File not found')
                return result
            
            # Get file info
            file_size = os.path.getsize(filepath)
            file_name = os.path.basename(filepath)
            
            # Static analysis
            static_score = self._static_analysis(filepath, file_name, file_size)
            result['threat_score'] += static_score * 0.4  # 40% weight
            
            # ML-based detection
            if self.ml_model:
                ml_score = self._ml_detect(filepath)
                result['threat_score'] += ml_score * 0.6  # 60% weight
            
            # Cap threat score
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
                'filename': file_name,
                'size_bytes': file_size,
                'size_kb': round(file_size / 1024, 2),
                'hashes': self._calculate_hashes(filepath)
            }
            
        except Exception as e:
            result['threats'].append(f'Error scanning file: {str(e)}')
        
        return result
    
    def _ml_detect(self, filepath):
        """Detect threats using ML model"""
        try:
            features = self.feature_extractor.extract_features(filepath)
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
    
    def _static_analysis(self, filepath, filename, file_size):
        """Static analysis - traditional file analysis"""
        score = 0
        
        # Check extension
        ext = os.path.splitext(filename)[1].lower()
        dangerous_exts = {'.exe', '.dll', '.sys', '.bat', '.cmd', '.com', '.pif', '.scr', '.vbs', '.js', '.jar', '.app'}
        if ext in dangerous_exts:
            score += 30
        
        # Check file size
        if file_size > 50 * 1024 * 1024:  # > 50MB
            score += 20
        
        # Check for suspicious strings
        try:
            with open(filepath, 'rb') as f:
                data = f.read(50000)
                for dangerous_str in self.DANGEROUS_STRINGS:
                    if dangerous_str.encode() in data:
                        score += 15
                        break
        except:
            pass
        
        return min(score, 100)
    
    def _calculate_hashes(self, filepath):
        """Calculate file hashes"""
        hashes = {}
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
                hashes['md5'] = hashlib.md5(data).hexdigest()
                hashes['sha1'] = hashlib.sha1(data).hexdigest()
                hashes['sha256'] = hashlib.sha256(data).hexdigest()
        except:
            pass
        return hashes
