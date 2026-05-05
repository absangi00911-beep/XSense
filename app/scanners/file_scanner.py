"""
File Scanner Module
Analyzes files for malware threats using static and heuristic analysis
"""
import hashlib
import os
import re
import math
from app.scanners.ml_detector import MLDetector

class FileScanner:
    """Scans files for malware threats"""
    
    DANGEROUS_STRINGS = {
        'WinExec', 'CreateProcessA', 'CreateRemoteThread',
        'VirtualAllocEx', 'WriteProcessMemory', 'SetWindowsHookEx',
        'SetWindowHookExA', 'LoadLibrary', 'GetProcAddress',
        'InternetOpenUrl', 'DownloadFile', 'cmd.exe', 'powershell',
        'regsvcs.exe', 'regasm.exe', 'msbuild.exe'
    }
    
    DANGEROUS_EXTENSIONS = {
        '.exe', '.dll', '.sys', '.bat', '.cmd', '.com',
        '.pif', '.scr', '.vbs', '.js', '.jar', '.app'
    }
    
    # Safe file extensions that are expected to have high entropy
    SAFE_EXTENSIONS = {
        '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg',  # Images
        '.mp3', '.wav', '.aac', '.flac', '.ogg', '.m4a',  # Audio
        '.mp4', '.avi', '.mkv', '.mov', '.wmv', '.flv', '.webm',  # Video
        '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2',  # Archives
        '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',  # Documents
        '.iso', '.dmg', '.bin',  # Disk images
    }
    
    def __init__(self):
        self.ml_detector = MLDetector()
    
    def scan(self, filepath):
        """Scan a file for threats with detailed indicators"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'threat_indicators': [],  # Detailed threat indicators
            'confidence': 0.0,
            'analysis': {
                'file_signature': None,
                'risk_factors': [],
                'malware_patterns': [],
                'behavioral_flags': []
            },
            'details': {}
        }
        
        try:
            if not os.path.exists(filepath):
                result['threats'].append('File not found')
                return result
            
            # Get file info
            file_size = os.path.getsize(filepath)
            file_name = os.path.basename(filepath)
            
            # Static analysis with detailed indicators
            static_score, indicators = self._static_analysis(filepath, file_name, file_size)
            result['threat_score'] += static_score
            result['threat_indicators'].extend(indicators)
            
            # ML-based detection
            ml_score = self.ml_detector.detect(filepath)
            result['threat_score'] += ml_score
            
            # Cap threat score
            result['threat_score'] = min(result['threat_score'], 100)
            result['confidence'] = min(result['threat_score'] / 100, 0.99)
            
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
                'hashes': self._calculate_hashes(filepath),
                'file_extension': os.path.splitext(file_name)[1].lower()
            }
            
        except Exception as e:
            result['threats'].append(f'Scan error: {str(e)}')
        
        return result
    
    def _static_analysis(self, filepath, filename, file_size):
        """Perform detailed static analysis with specific indicators"""
        score = 0
        indicators = []
        
        # Check file extension
        _, ext = os.path.splitext(filename)
        ext_lower = ext.lower()
        
        if ext_lower in self.DANGEROUS_EXTENSIONS:
            score += 15
            indicators.append({
                'type': 'Dangerous File Type',
                'value': ext_lower,
                'severity': 'Critical',
                'description': f'File extension {ext_lower} is commonly used for malware distribution'
            })
        
        # Check for double extension (executable hiding)
        if filename.count('.') > 1:
            parts = filename.split('.')
            if parts[-2].lower() in ['exe', 'dll', 'sys', 'bat', 'cmd']:
                score += 20
                indicators.append({
                    'type': 'Double Extension Masking',
                    'value': filename,
                    'severity': 'Critical',
                    'description': f'File uses double extension to hide true file type - common malware technique'
                })
        
        # File size analysis
        if file_size == 0:
            score += 20
            indicators.append({
                'type': 'Empty File',
                'value': '0 bytes',
                'severity': 'High',
                'description': 'Empty files may be placeholders for injected code'
            })
        elif file_size > 50 * 1024 * 1024:
            score += 10
            indicators.append({
                'type': 'Unusually Large File',
                'value': f'{round(file_size / (1024*1024), 2)} MB',
                'severity': 'Medium',
                'description': 'Very large files may contain embedded malware or compressed payloads'
            })
        
        # Check for suspicious strings in filename
        lower_filename = filename.lower()
        suspicious_terms = [term for term in ['virus', 'malware', 'trojan', 'backdoor', 'ransomware', 'worm'] 
                           if term in lower_filename]
        
        if suspicious_terms:
            score += 15
            indicators.append({
                'type': 'Suspicious Filename',
                'value': ', '.join(suspicious_terms),
                'severity': 'High',
                'description': f'Filename contains malware-related terms: {", ".join(suspicious_terms)}'
            })
        
        # Entropy analysis (skip for safe extensions like images/videos/archives)
        if ext_lower not in self.SAFE_EXTENSIONS:
            try:
                entropy = self._calculate_entropy(filepath)
                if entropy > 7.5:
                    score += 20
                    indicators.append({
                        'type': 'High Entropy Detected',
                        'value': f'{entropy:.2f} (>7.5)',
                        'severity': 'High',
                        'description': 'High entropy suggests file is packed, encrypted or contains compressed code'
                    })
                elif entropy > 7.0:
                    score += 10
                    indicators.append({
                        'type': 'Moderate Entropy',
                        'value': f'{entropy:.2f}',
                        'severity': 'Medium',
                        'description': 'Moderate entropy may indicate compression or obfuscation'
                    })
            except:
                pass
        
        return min(score, 50), indicators
    
    def _calculate_entropy(self, filepath):
        """Calculate Shannon entropy of file"""
        try:
            with open(filepath, 'rb') as f:
                data = f.read(min(1000000, os.path.getsize(filepath)))  # Read first 1MB
            
            entropy = 0
            for i in range(256):
                p_x = data.count(i) / len(data)
                if p_x > 0:
                    entropy += -p_x * math.log2(p_x)
            
            return entropy
        except:
            return 0
    
    def _calculate_hashes(self, filepath):
        """Calculate file hashes"""
        hashes = {}
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            
            hashes['md5'] = hashlib.md5(content).hexdigest()
            hashes['sha1'] = hashlib.sha1(content).hexdigest()
            hashes['sha256'] = hashlib.sha256(content).hexdigest()
        except:
            pass
        
        return hashes

def scan(filepath):
    """Convenience function to scan a file"""
    scanner = FileScanner()
    return scanner.scan(filepath)
