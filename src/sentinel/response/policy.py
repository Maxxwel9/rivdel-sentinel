from sentinel.response.models import ResponseAction
from sentinel.risk.models import RiskLevel


class ResponsePolicy:
    """Maps assessed risk levels to response actions."""

    ACTIONS = {
        RiskLevel.LOW: (ResponseAction.LOG,),
        RiskLevel.MEDIUM: (ResponseAction.REVIEW,),
        RiskLevel.HIGH: (ResponseAction.NOTIFY,),
        RiskLevel.CRITICAL: (
            ResponseAction.NOTIFY,
            ResponseAction.SIMULATED_BLOCK,
        ),
    }

    def get_actions(self, risk_level: RiskLevel) -> tuple[ResponseAction, ...]:
        return self.ACTIONS[risk_level]
