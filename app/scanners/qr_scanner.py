"""
QR Code Scanner Module
Decodes and analyzes QR codes
"""
from PIL import Image
from app.scanners import url_scanner
import os

class QRScanner:
    """Scans QR codes for threats"""
    
    def scan(self, image_path):
        """Scan QR code from image"""
        result = {
            'threat_score': 0,
            'category': 'Safe',
            'threats': [],
            'details': {},
            'decoded_data': None
        }
        
        try:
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
            if decoded_data.startswith('http://') or decoded_data.startswith('https://'):
                # Scan the URL
                url_result = url_scanner.scan(decoded_data)
                result['threat_score'] = url_result['threat_score']
                result['category'] = url_result['category']
                result['threats'] = url_result['threats']
                result['details'].update(url_result['details'])
            else:
                # Non-URL QR code - generally safe
                result['category'] = 'Safe'
            
        except Exception as e:
            result['threats'].append(f'QR scan error: {str(e)}')
        
        return result
    
    def _decode_qr(self, image_path):
        """Decode QR code from image"""
        try:
            # Try using pyzbar
            try:
                from pyzbar.pyzbar import decode
                image = Image.open(image_path)
                results = decode(image)
                if results:
                    return results[0].data.decode('utf-8')
            except ImportError:
                pass
            
            # If pyzbar not available, use basic image analysis
            image = Image.open(image_path)
            # This is a placeholder - in production, use a proper QR library
            return None
            
        except Exception:
            return None

def scan(image_path):
    """Convenience function to scan QR code"""
    scanner = QRScanner()
    return scanner.scan(image_path)
