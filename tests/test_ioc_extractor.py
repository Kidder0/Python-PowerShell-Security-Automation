import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "python"))

from ioc_extractor import defang_indicator, extract_iocs_from_text


def test_extracts_common_ioc_types_and_defangs_safely():
    text = (
        "Contact soc@example.org about http://bad.example.com/login "
        "from 203.0.113.5 with hash d41d8cd98f00b204e9800998ecf8427e. "
        "Standalone domain downloads.example.net was also observed."
    )

    iocs = extract_iocs_from_text(text)
    by_type = {ioc.indicator_type for ioc in iocs}

    assert {"email", "url", "ip", "hash", "domain"}.issubset(by_type)
    assert any(ioc.defanged_indicator == "soc[@]example[.]org" for ioc in iocs)
    assert any(ioc.defanged_indicator == "hxxp[:]//bad[.]example[.]com/login" for ioc in iocs)
    assert any(ioc.defanged_indicator == "203[.]0[.]113[.]5" for ioc in iocs)
    assert any(ioc.defanged_indicator == "downloads[.]example[.]net" for ioc in iocs)


def test_defang_indicator_handles_hashes_without_modification():
    file_hash = "44d88612fea8a8f36de82e1278abb02f"

    assert defang_indicator("hash", file_hash) == file_hash
