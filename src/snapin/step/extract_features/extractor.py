from abc import ABC, abstractmethod
from typing import Dict, Optional


class Extractor(ABC):
    """
    Abstract base class for feature extractors.
    
    All extractors must implement:
    - init(): Initialize the extractor (parsers, models, etc.)
    - extract(input): Parse file and extract features
    """
    
    @abstractmethod
    def init(self) -> None:
        """
        Initialize the extractor.
        
        This method should set up any necessary resources such as:
        - Parsers
        - Models
        - Configuration
        - External dependencies
        
        Should be idempotent (safe to call multiple times).
        """
        pass
    
    @abstractmethod
    def extract(self, input: str) -> Optional[Dict[str, float]]:
        """
        Extract features from a file path.
        
        Args:
            input: File path to parse and extract features from
            
        Returns:
            Dictionary of feature_name: numerical_value pairs, or None if extraction fails
        """
        pass
