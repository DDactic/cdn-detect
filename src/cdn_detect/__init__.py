"""cdn-detect — identify which CDN, WAF, or bot-management vendor sits in front of a domain."""
from .detector import DetectionResult, detect

__all__ = ["DetectionResult", "detect"]
__version__ = "0.1.0"
