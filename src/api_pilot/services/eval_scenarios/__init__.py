"""多场景黄金评测靶标注册表（支撑 api-pilot eval-llm --scenario）。"""

from api_pilot.services.eval_scenarios.ticketing import (
    TICKETING_DEFECT_CATALOG,
    create_ticketing_app,
    reset_ticketing_state,
)

__all__ = [
    "TICKETING_DEFECT_CATALOG",
    "create_ticketing_app",
    "reset_ticketing_state",
]
