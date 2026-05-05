"""
Multi-Platform Model Loader
Unified interface for loading models from Kaggle, Hugging Face, and other platforms
Implements intelligent fallback and prioritization strategy
"""

import joblib
from pathlib import Path
from typing import Optional, Dict, Tuple
import logging

logger = logging.getLogger(__name__)


class MultiPlatformModelLoader:
    """
    Load and manage ML models from multiple platforms
    Priority: Hugging Face > Kaggle > Synthetic
    """
    
    # Model priority order (Step 4: Optimized models now have highest priority)
    MODEL_PRIORITY = [
        '_optimized.pkl',      # STEP 4: Hyperparameter-optimized models (NEW - HIGHEST PRIORITY)
        '_multiplatform.pkl',  # STEP 3: Multi-platform datasets (2nd priority)
        '_combined.pkl',       # STEP 2: Combined Kaggle + HF datasets
        '_huggingface.pkl',    # Hugging Face models
        '_kaggle.pkl',         # Kaggle models
        '_ensemble_10k.pkl',   # 10k training
        '_ensemble.pkl',       # Original ensemble
        '.pkl'                 # Fallback
    ]
    
    def __init__(self, models_dir: Optional[str] = None):
        """
        Initialize model loader
        
        Args:
            models_dir: Path to ml_models directory (auto-detected if None)
        """
        if models_dir is None:
            self.models_dir = Path(__file__).parent.parent.parent / 'ml_models'
        else:
            self.models_dir = Path(models_dir)
        
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.loaded_models = {}  # Cache
        self.model_source = {}   # Track which platform each model came from
    
    def find_model(self, model_name: str) -> Optional[Path]:
        """
        Find the best available model for a given name
        Uses priority order: Hugging Face > Kaggle > Synthetic
        
        Args:
            model_name: Base model name (e.g., 'url_scanner', 'email_scanner')
        
        Returns:
            Path to best available model or None
        """
        # Check priority list
        for suffix in self.MODEL_PRIORITY:
            model_path = self.models_dir / f"{model_name}{suffix}"
            if model_path.exists():
                source = self._get_source_name(suffix)
                logger.info(f"Found {model_name} from {source}")
                return model_path, source
        
        logger.warning(f"No model found for {model_name}")
        return None, None
    
    def find_scaler(self, model_name: str) -> Optional[Path]:
        """
        Find corresponding scaler for a model
        Handles multiple naming conventions
        
        Args:
            model_name: Base model name
        
        Returns:
            Path to scaler or None
        """
        for suffix in self.MODEL_PRIORITY:
            # Try standard naming: model_scaler_suffix.pkl
            scaler_path = self.models_dir / f"{model_name}_scaler{suffix}"
            if scaler_path.exists():
                return scaler_path
            
            # Try alternative naming: scaler_name_suffix.pkl (used for phishing, malware)
            # Extract base name (e.g., 'url_scanner' -> 'url')
            base_name = model_name.replace('_scanner', '')
            alt_scaler_path = self.models_dir / f"{base_name}_scaler{suffix}"
            if alt_scaler_path.exists():
                return alt_scaler_path
        
        return None
    
    def load_model(self, model_name: str) -> Optional[Tuple]:
        """
        Load model and scaler together
        
        Args:
            model_name: Base model name
        
        Returns:
            Tuple of (model, scaler, source) or (None, None, None)
        """
        # Check cache
        if model_name in self.loaded_models:
            model, scaler, source = self.loaded_models[model_name]
            logger.info(f"Loaded {model_name} from cache ({source})")
            return model, scaler, source
        
        # Find best model
        model_info = self.find_model(model_name)
        if model_info[0] is None:
            return None, None, None
        
        model_path, source = model_info
        scaler_path = self.find_scaler(model_name)
        
        try:
            model = joblib.load(str(model_path))
            scaler = joblib.load(str(scaler_path)) if scaler_path else None
            
            # Cache it
            self.loaded_models[model_name] = (model, scaler, source)
            self.model_source[model_name] = source
            
            logger.info(f"Successfully loaded {model_name} ({source})")
            return model, scaler, source
        
        except Exception as e:
            logger.error(f"Error loading {model_name}: {e}")
            return None, None, None
    
    def get_model_info(self) -> Dict:
        """
        Get information about all available models
        
        Returns:
            Dict with model names and their sources
        """
        info = {}
        
        model_names = [
            'url_scanner',
            'file_scanner',
            'email_scanner',
            'qr_scanner',
            'phishing_scanner',
            'malware_scanner'
        ]
        
        for model_name in model_names:
            model_path, source = self.find_model(model_name)
            if model_path:
                info[model_name] = {
                    'source': source,
                    'path': str(model_path),
                    'size_mb': model_path.stat().st_size / (1024 * 1024),
                    'exists': True
                }
            else:
                info[model_name] = {
                    'source': 'Not found',
                    'path': None,
                    'size_mb': 0,
                    'exists': False
                }
        
        return info
    
    @staticmethod
    def _get_source_name(suffix: str) -> str:
        """Convert file suffix to source name"""
        mapping = {
            '_huggingface.pkl': 'Hugging Face',
            '_kaggle.pkl': 'Kaggle',
            '_ensemble_10k.pkl': 'Ensemble (10K)',
            '_ensemble.pkl': 'Ensemble',
            '.pkl': 'Fallback'
        }
        return mapping.get(suffix, 'Unknown')


# Global singleton instance
_loader = None


def get_model_loader() -> MultiPlatformModelLoader:
    """Get or create global model loader instance"""
    global _loader
    if _loader is None:
        _loader = MultiPlatformModelLoader()
    return _loader


def load_url_scanner() -> Optional[Tuple]:
    """Load URL scanner model"""
    loader = get_model_loader()
    return loader.load_model('url_scanner')


def load_email_scanner() -> Optional[Tuple]:
    """Load email scanner model"""
    loader = get_model_loader()
    return loader.load_model('email_scanner')


def load_file_scanner() -> Optional[Tuple]:
    """Load file scanner model"""
    loader = get_model_loader()
    return loader.load_model('file_scanner')


def load_qr_scanner() -> Optional[Tuple]:
    """Load QR code scanner model"""
    loader = get_model_loader()
    return loader.load_model('qr_scanner')


def load_phishing_scanner() -> Optional[Tuple]:
    """Load phishing scanner model"""
    loader = get_model_loader()
    return loader.load_model('phishing_scanner')


def load_malware_scanner() -> Optional[Tuple]:
    """Load malware scanner model"""
    loader = get_model_loader()
    return loader.load_model('malware_scanner')


def print_available_models():
    """Print all available models and their sources"""
    loader = get_model_loader()
    info = loader.get_model_info()
    
    print("\n" + "="*70)
    print("AVAILABLE ML MODELS")
    print("="*70)
    
    for model_name, details in info.items():
        status = "[OK]" if details['exists'] else "[NOT FOUND]"
        source = details['source']
        size = f"{details['size_mb']:.1f}MB" if details['size_mb'] > 0 else "N/A"
        print(f"{status} {model_name:25} | {source:15} | {size:8}")
    
    print("="*70 + "\n")


if __name__ == "__main__":
    # Test the loader
    print_available_models()
