"""scripts/run_engagement.py  entry point: wire the components into one engagement run.

Fill this in as components come online. For now it loads and prints the engagement
config to prove the package imports and the authorization source works.
"""
from pathlib import Path
from capis import EngagementConfig

def main():
    cfg = EngagementConfig.load(Path(__file__).parent.parent / "examples" / "engagement.example.yaml")
    print(f"Loaded engagement {cfg.engagement_id} for {cfg.client_name}")
    print(f"Allowlist: {[e.value for e in cfg.allowlist]}")
    print(f"Budgets: {cfg.budgets.max_actions} actions, {cfg.budgets.max_duration_minutes} min")

if __name__ == "__main__":
    main()
