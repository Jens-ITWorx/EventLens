"""Which logged PowerShell script blocks deserve a look, and why."""

import re

from .models import NormalizedEvent
from .normalize import is_script_block

RUNS_CODE = r"\biex\b|\binvoke-expression\b"
DOWNLOADS = r"downloadstring|downloaddata|net\.webclient|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod"

# A technique is present when all of its patterns occur in the script text.
_TECHNIQUES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("tampers with the antimalware scan interface (AMSI)", (r"amsiutils|amsiinitfailed|amsiscanbuffer",)),
    ("downloads code and runs it directly", (RUNS_CODE, DOWNLOADS)),
    ("decodes hidden code and runs it", (r"frombase64string", rf"{RUNS_CODE}|assembly\]::load")),
    ("calls memory functions that are used to inject code", (r"virtualalloc|writeprocessmemory|createremotethread",)),
    ("refers to tools that read credentials from memory", (r"mimikatz|sekurlsa|minidumpwritedump",)),
    ("changes the protection settings of Defender", (r"\b(set|add)-mppreference\b.*-(disable|exclusion)",)),
)
TECHNIQUES = tuple(
    (description, tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns))
    for description, patterns in _TECHNIQUES
)


def script_techniques(event: NormalizedEvent) -> list[str]:
    """What the script does that attackers often do.  Only the stored part of the text is searched."""
    text = event.fields.get("EventData.ScriptBlockText", "")
    return [name for name, patterns in TECHNIQUES if all(pattern.search(text) for pattern in patterns)]


def marked_by_powershell(event: NormalizedEvent) -> bool:
    """PowerShell logs a script block as a warning when it finds it suspicious itself."""
    return event.level.casefold() == "warning"


def suspicious_script(event: NormalizedEvent) -> bool:
    if not is_script_block(event.provider, event.channel, event.event_id):
        return False
    return marked_by_powershell(event) or bool(script_techniques(event))
