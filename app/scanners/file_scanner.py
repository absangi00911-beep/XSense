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
    
    def __init__(self):
        self.ml_detector = MLDetector()
    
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
            result['threat_score'] += static_score
            
            # ML-based detection
            ml_score = self.ml_detector.detect(filepath)
            result['threat_score'] += ml_score
            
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
            result['threats'].append(f'Scan error: {str(e)}')
        
        return result
    
    def _static_analysis(self, filepath, filename, file_size):
        """Perform static analysis"""
        score = 0
        
        # Check file extension
        _, ext = os.path.splitext(filename)
        if ext.lower() in self.DANGEROUS_EXTENSIONS:
            score += 15
        
        # Check for double extension
        if filename.count('.') > 1:
            parts = filename.split('.')
            if parts[-2].lower() in ['exe', 'dll', 'sys']:
                score += 20
        
        # File size analysis
        if file_size == 0:
            score += 20
        elif file_size > 50 * 1024 * 1024:
            score += 10  # Very large file
        
        # Check for suspicious strings in filename
        lower_filename = filename.lower()
        if any(word in lower_filename for word in ['virus', 'malware', 'trojan', 'backdoor']):
            score += 15
        
        # Entropy analysis
        try:
            entropy = self._calculate_entropy(filepath)
            if entropy > 7.5:
                score += 20  # High entropy - might be packed
        except:
            pass
        
        return min(score, 50)
    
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
