from abc import ABC, abstractmethod
from typing import Any, Dict, Optional


class Feature(ABC):
    """
    Abstract base class for feature extraction logic.
    
    Receives parsed data and converts it to numerical features.
    """
    
    @abstractmethod
    def features(self, parsed: Any, identifier: str) -> Optional[Dict[str, float]]:
        """
        Extract numerical features from parsed data.
        
        Args:
            parsed: Parsed data object (type varies by extractor)
            identifier: Identifier for the file (e.g., SHA hash, filename)
            
        Returns:
            Dictionary of feature_name: numerical_value pairs, or None if extraction fails
        """
        pass
