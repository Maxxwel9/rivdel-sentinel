from uuid import uuid4

import pytest
from pydantic import ValidationError

from sentinel.risk import (
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
    RiskLevel,
    RiskScoringConfig,
    calculate_risk,
)


def make_factors(
    available: dict[RiskFactor, float],
) -> list[RiskFactorInput]:
    factors = []

    for factor in RiskFactor:
        if factor in available:
            factors.append(
                RiskFactorInput(
                    factor=factor,
                    score=available[factor],
                    status=RiskFactorStatus.AVAILABLE,
                    explanation="Test evidence available",
                )
            )
        else:
            factors.append(
                RiskFactorInput(
                    factor=factor,
                    score=None,
                    status=RiskFactorStatus.UNKNOWN,
                    explanation="Data source not available",
                )
            )

    return factors


def test_all_factors_available_use_configured_weights():
    result = calculate_risk(
        activity_id=uuid4(),
        factors=make_factors(
            {
                RiskFactor.SURICATA_SEVERITY: 100,
                RiskFactor.THREAT_INTELLIGENCE: 80,
                RiskFactor.ZEEK_BEHAVIOR: 50,
                RiskFactor.REPEAT_EVENTS: 0,
            }
        ),
    )

    assert result.risk_score == 73.0
    assert result.risk_level == RiskLevel.HIGH
    assert result.data_completeness == 1.0


def test_unknown_factors_are_excluded_and_weights_renormalized():
    result = calculate_risk(
        activity_id=uuid4(),
        factors=make_factors(
            {RiskFactor.SURICATA_SEVERITY: 80}
        ),
    )

    assert result.risk_score == 80
    assert result.risk_level == RiskLevel.CRITICAL
    assert result.data_completeness == 0.35

    unknown = [
        factor
        for factor in result.factors
        if factor.status == RiskFactorStatus.UNKNOWN
    ]

    assert len(unknown) == 3
    assert all(factor.normalized_weight == 0 for factor in unknown)


def test_partial_factors_are_renormalized():
    result = calculate_risk(
        activity_id=uuid4(),
        factors=make_factors(
            {
                RiskFactor.SURICATA_SEVERITY: 100,
                RiskFactor.ZEEK_BEHAVIOR: 0,
            }
        ),
    )

    # Available configured weights: 0.35 + 0.20 = 0.55.
    assert result.risk_score == 63.64
    assert result.data_completeness == 0.55
    assert result.risk_level == RiskLevel.HIGH


def test_all_unknown_factors_cannot_produce_assessment():
    with pytest.raises(ValueError, match="without available factors"):
        calculate_risk(
            activity_id=uuid4(),
            factors=make_factors({}),
        )


def test_duplicate_factors_are_rejected():
    factors = make_factors(
        {RiskFactor.SURICATA_SEVERITY: 50}
    )
    factors.append(factors[0])

    with pytest.raises(ValueError, match="Duplicate risk factors"):
        calculate_risk(uuid4(), factors)


def test_invalid_weight_configuration_is_rejected():
    with pytest.raises(ValidationError):
        RiskScoringConfig(
            weights={
                RiskFactor.SURICATA_SEVERITY: 0,
                RiskFactor.THREAT_INTELLIGENCE: 0.35,
                RiskFactor.ZEEK_BEHAVIOR: 0.20,
                RiskFactor.REPEAT_EVENTS: 0.10,
            }
        )


def test_invalid_threshold_order_is_rejected():
    with pytest.raises(ValidationError):
        RiskScoringConfig(
            medium_min=50,
            high_min=25,
            critical_min=75,
        )


def test_available_factor_requires_score():
    with pytest.raises(ValidationError):
        RiskFactorInput(
            factor=RiskFactor.SURICATA_SEVERITY,
            status=RiskFactorStatus.AVAILABLE,
            explanation="Missing score",
        )
