import pytest

from app import analysis, main
from app.isolation import AnalysisOutcome

# These suites exercise the real analysis process.
ISOLATED = {"test_isolation"}


@pytest.fixture(autouse=True)
def in_process_analysis(request, monkeypatch):
    """Elsewhere run the analysis inside the test process, so tests can substitute the parser."""
    if request.module.__name__.rpartition(".")[2] in ISOLATED:
        return

    def run(upload, source, compress, *, files=None, cancelled=None):
        try:
            return AnalysisOutcome(200, analysis.analyze_upload(source, upload, compress, files=files))
        except analysis.AnalysisError as exc:
            return AnalysisOutcome(exc.status, detail=exc.detail)

    monkeypatch.setattr(main, "run_analysis", run)
