import os
from pathlib import Path

import pytest

from app.parser import parse_evtx_bytes

FIXTURE = os.environ.get("EVENTLENS_EVTX_FIXTURE")


@pytest.mark.skipif(not FIXTURE, reason="EVENTLENS_EVTX_FIXTURE is only supplied by CI/release qualification")
def test_pinned_real_evtx_fixture_end_to_end():
    data = Path(FIXTURE).read_bytes()
    assert data.startswith(b"ElfFile\x00")
    result = parse_evtx_bytes(data, max_events=100, max_seconds=10.0)
    assert len(result.events) == 7
    assert [event.event_id for event in result.events] == [5152, 4611, 4776, 4625, 5152, 5157, 4673]
    assert all(event.provider == "Microsoft-Windows-Security-Auditing" for event in result.events)
    assert all(event.channel == "Security" for event in result.events)


@pytest.mark.skipif(not FIXTURE, reason="EVENTLENS_EVTX_FIXTURE is only supplied by CI/release qualification")
def test_pinned_fixture_parses_identically_from_a_spooled_upload_file():
    """The API parses straight from Starlette's spooled temp file; it must match the in-memory path."""
    import tempfile

    from app.parser import parse_evtx_source

    data = Path(FIXTURE).read_bytes()
    with tempfile.SpooledTemporaryFile(max_size=1024) as spooled:  # forces a rollover to disk
        spooled.write(data)
        spooled.seek(0)
        streamed = parse_evtx_source(spooled, max_events=100, max_seconds=10.0)
    in_memory = parse_evtx_bytes(data, max_events=100, max_seconds=10.0)
    assert [event.model_dump() for event in streamed.events] == [event.model_dump() for event in in_memory.events]
