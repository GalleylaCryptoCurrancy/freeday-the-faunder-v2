"""Freeday The Faunder — autonomous bug-bounty workbench.

Original code by FREEDAY. Architecture inspired by the general
planner/worker + asset-graph pattern used by modern pentest agents;
no third-party project code is included.

Hard rules baked in (the house rules):
- No scope file, no run. Out-of-scope targets are refused, always.
- Scanner output is a LEAD, never a finding. Findings are filed only
  after a human-verified PoC; this tool never auto-files.
- Active/intrusive steps pass an approval gate first.
"""

__version__ = "0.2.0"
