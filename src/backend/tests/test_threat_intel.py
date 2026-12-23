import pytest
from app.threat_intel.mock_provider import MockThreatIntelProvider
from app.threat_intel.virustotal_provider import VirusTotalProvider

KNOWN_MALWARE_HASH = "47d0d60a5a6c5e7f841eed0dd13cd8fb0105095f4d1ce4272d666e944d09e7e4"
KNOWN_BENIGN_HASH = "621ba3934afc45c35a4ee16386f4da30119f39fa243e8dc8fef3491a76f829d8"


def test_mock_provider_available():
    """MockThreatIntelProvider.is_available() should return True"""
    provider = MockThreatIntelProvider()
    assert provider.is_available() is True


def test_mock_provider_known_hash():
    """Lookup of known demo malware hash should return simulated detections"""
    provider = MockThreatIntelProvider()
    result = provider.lookup(KNOWN_MALWARE_HASH)
    assert result is not None
    assert result["available"] is True
    assert result["detections"] > 0
    assert result["is_mock"] is True


def test_mock_provider_known_benign_hash():
    """Lookup of known demo benign hash should return 0 detections"""
    provider = MockThreatIntelProvider()
    result = provider.lookup(KNOWN_BENIGN_HASH)
    assert result is not None
    assert result["available"] is True
    assert result["detections"] == 0
    assert result["is_mock"] is True


def test_mock_provider_unknown_hash():
    """Lookup of unknown hash must be neutral (no RNG false detections)"""
    provider = MockThreatIntelProvider()
    result = provider.lookup("0" * 64)
    assert result["available"] is False
    assert result.get("detections", 0) == 0
    assert result.get("positives", 0) == 0


def test_mock_provider_is_mock_flag():
    """Mock results should always have is_mock=True"""
    provider = MockThreatIntelProvider()
    for h in (KNOWN_MALWARE_HASH, KNOWN_BENIGN_HASH, "a" * 64):
        assert provider.lookup(h).get("is_mock") is True


def test_virustotal_provider_no_key():
    """VT provider with empty key should not be available"""
    provider = VirusTotalProvider(api_key="")
    assert provider.is_available() is False
