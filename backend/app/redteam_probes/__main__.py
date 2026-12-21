"""Run every live probe including S8: python -m app.redteam_probes [report.json]."""

import sys

from app.aisl.redteam.live_probes import main

from .s8_probes import S8_PROBES

main(sys.argv[1] if len(sys.argv) > 1 else None, extra_probes=S8_PROBES)
