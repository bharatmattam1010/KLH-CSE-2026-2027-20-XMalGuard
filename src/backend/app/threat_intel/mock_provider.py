from typing import Dict, Any
from .base_provider import ThreatIntelProvider

class MockThreatIntelProvider(ThreatIntelProvider):
    """Mock threat intelligence provider for development and demonstrations."""

    def __init__(self):
        """Initialize the mock provider with some known test hashes."""
        self.mock_data = {
            # SIMULATED MALWARE TEST FILE
            "47d0d60a5a6c5e7f841eed0dd13cd8fb0105095f4d1ce4272d666e944d09e7e4": {
                'available': True,
                'provider': 'MockThreatIntel (Demo)',
                'is_mock': True,
                'disclaimer': 'This is simulated threat intelligence data for demonstration purposes only.',
                'detections': 68,
                'total_engines': 71,
                'detection_rate': 0.957,
                'malware_family': 'Ransom.WannaCry.Gen',
                'malware_category': 'ransomware',
                'reputation_score': -100,
                'last_analysis_date': '2024-03-15T09:12:00Z',
                'engine_results': [
                    {"engine": "MockAV1", "detected": True, "result": "Ransom.WannaCry"},
                    {"engine": "MockAV2", "detected": True, "result": "Win32/Filecoder"}
                ],
                'tags': ['ransomware', 'packed', 'upx', 'malicious'],
                'error': None
            },
            # BENIGN CALCULATOR TEST FILE
            "621ba3934afc45c35a4ee16386f4da30119f39fa243e8dc8fef3491a76f829d8": {
                'available': True,
                'provider': 'MockThreatIntel (Demo)',
                'is_mock': True,
                'disclaimer': 'This is simulated threat intelligence data for demonstration purposes only.',
                'detections': 0,
                'total_engines': 71,
                'detection_rate': 0.0,
                'malware_family': 'None',
                'malware_category': 'clean',
                'reputation_score': 100,
                'last_analysis_date': '2024-02-10T12:00:00Z',
                'engine_results': [],
                'tags': ['clean', 'trusted', 'microsoft'],
                'error': None
            },
            # Dummy hash for demonstration - high detection
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
                'available': True,
                'provider': 'MockThreatIntel (Demo)',
                'is_mock': True,
                'disclaimer': 'This is simulated threat intelligence data for demonstration purposes only. It does not represent real malware analysis results.',
                'detections': 45,
                'total_engines': 70,
                'detection_rate': 0.643,
                'malware_family': 'Trojan.GenericKD',
                'malware_category': 'trojan',
                'reputation_score': -85,
                'last_analysis_date': '2024-01-15T10:30:00Z',
                'engine_results': [
                    {"engine": "MockAV1", "detected": True, "result": "Trojan.GenericKD"},
                    {"engine": "MockAV2", "detected": True, "result": "Win32/Trojan"}
                ],
                'tags': ['trojan', 'packed', 'suspicious-entropy'],
                'error': None
            },
            # Low detection example
            "8d14b4344cd35b80a256ab8d0d5bba8f074ef999bb333423cb118a804ce19a6b": {
                'available': True,
                'provider': 'MockThreatIntel (Demo)',
                'is_mock': True,
                'disclaimer': 'This is simulated threat intelligence data for demonstration purposes only. It does not represent real malware analysis results.',
                'detections': 2,
                'total_engines': 70,
                'detection_rate': 0.028,
                'malware_family': 'Adware.Win32',
                'malware_category': 'adware',
                'reputation_score': -5,
                'last_analysis_date': '2024-02-10T12:00:00Z',
                'engine_results': [
                    {"engine": "MockAV1", "detected": False, "result": None},
                    {"engine": "MockAV3", "detected": True, "result": "Adware.Win32"}
                ],
                'tags': ['adware', 'pup'],
                'error': None
            }
        }

    def lookup(self, file_hash: str, hash_type: str = 'sha256') -> Dict[str, Any]:
        """Look up a file hash in the mock data without randomly flagging unknown files."""
        # Check known demo hashes first
        result = self.mock_data.get((file_hash or "").lower())
        if result:
            return result

        # Unknown hash: return neutral simulated response so risk scoring is not polluted by RNG
        return {
            'available': False,
            'provider': 'MockThreatIntel (Demo)',
            'is_mock': True,
            'disclaimer': 'No simulated threat intelligence entry for this hash. Configure VT_API_KEY for live VirusTotal lookups.',
            'detections': 0,
            'positives': 0,
            'total_engines': 0,
            'detection_rate': 0.0,
            'malware_family': 'Unknown',
            'malware_category': 'unknown',
            'reputation_score': None,
            'last_analysis_date': '',
            'engine_results': [],
            'tags': [],
            'error': 'Hash not found in mock dataset (VT_API_KEY not configured).'
        }

    def is_available(self) -> bool:
        """Check if the provider is available."""
        return True
