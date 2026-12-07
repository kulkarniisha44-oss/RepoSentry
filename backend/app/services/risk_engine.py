from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_WEIGHTS = {
    "CRITICAL": 10.0,
    "HIGH": 7.0,
    "MEDIUM": 4.0,
    "LOW": 1.5,
}

CONFIDENCE_WEIGHTS = {
    "HIGH": 1.0,
    "MEDIUM": 0.75,
    "LOW": 0.5,
}

RISK_LEVEL_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

MAX_RISK_SCORE = 100.0


@dataclass(frozen=True)
class FindingRisk:
    rule_id: str
    title: str
    severity: str
    confidence: str
    category: str
    file_path: str
    line_number: int
    base_weight: float
    confidence_multiplier: float
    risk_contribution: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RiskAssessment:
    risk_score: float
    risk_level: str
    total_findings: int
    severity_counts: dict[str, int]
    confidence_counts: dict[str, int]
    category_counts: dict[str, int]
    highest_risk_categories: list[str]
    finding_risks: list[FindingRisk]
    score_breakdown: dict[str, Any]
    recommendations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "total_findings": self.total_findings,
            "severity_counts": dict(self.severity_counts),
            "confidence_counts": dict(self.confidence_counts),
            "category_counts": dict(self.category_counts),
            "highest_risk_categories": list(self.highest_risk_categories),
            "finding_risks": [finding.to_dict() for finding in self.finding_risks],
            "score_breakdown": dict(self.score_breakdown),
            "recommendations": list(self.recommendations),
        }


class RiskEngine:
    """
    Calculates a deterministic, explainable repository risk assessment.

    The numeric score is a prioritization heuristic, not a probability
    of exploitation.

    The overall risk level is the more severe of:
    1. The aggregate score classification.
    2. The highest individual finding severity.

    This prevents an individual CRITICAL or HIGH finding from being
    hidden by a low aggregate score.
    """

    def assess(self, findings: Iterable[Any]) -> RiskAssessment:
        finding_list = list(findings)

        severity_counts = Counter()
        confidence_counts = Counter()
        category_counts = Counter()
        finding_risks: list[FindingRisk] = []

        for finding in finding_list:
            severity = self._get_value(finding, "severity").upper()
            confidence = self._get_value(finding, "confidence").upper()

            if severity not in SEVERITY_WEIGHTS:
                raise ValueError(f"Unsupported finding severity: {severity}")

            if confidence not in CONFIDENCE_WEIGHTS:
                raise ValueError(f"Unsupported finding confidence: {confidence}")

            category = self._get_value(finding, "category") or "Uncategorized"

            base_weight = SEVERITY_WEIGHTS[severity]
            confidence_multiplier = CONFIDENCE_WEIGHTS[confidence]
            contribution = base_weight * confidence_multiplier

            severity_counts[severity] += 1
            confidence_counts[confidence] += 1
            category_counts[category] += 1

            finding_risks.append(
                FindingRisk(
                    rule_id=self._get_value(finding, "rule_id"),
                    title=self._get_value(finding, "title"),
                    severity=severity,
                    confidence=confidence,
                    category=category,
                    file_path=self._get_value(finding, "file_path"),
                    line_number=self._get_integer(finding, "line_number"),
                    base_weight=base_weight,
                    confidence_multiplier=confidence_multiplier,
                    risk_contribution=round(contribution, 2),
                )
            )

        raw_score = sum(item.risk_contribution for item in finding_risks)
        risk_score = round(min(raw_score, MAX_RISK_SCORE), 2)

        score_based_level = self._classify_risk(risk_score)
        severity_floor = self._highest_severity_level(severity_counts)

        risk_level = self._apply_severity_floor(
            score_based_level,
            severity_floor,
        )

        highest_risk_categories = self._rank_categories(finding_risks)

        recommendations = self._generate_recommendations(
            severity_counts,
            highest_risk_categories,
        )

        return RiskAssessment(
            risk_score=risk_score,
            risk_level=risk_level,
            total_findings=len(finding_risks),
            severity_counts=self._complete_counts(
                severity_counts,
                SEVERITY_WEIGHTS,
            ),
            confidence_counts=self._complete_counts(
                confidence_counts,
                CONFIDENCE_WEIGHTS,
            ),
            category_counts=dict(sorted(category_counts.items())),
            highest_risk_categories=highest_risk_categories,
            finding_risks=finding_risks,
            score_breakdown={
                "raw_score": round(raw_score, 2),
                "maximum_score": MAX_RISK_SCORE,
                "score_capped": raw_score > MAX_RISK_SCORE,
                "score_based_risk_level": score_based_level,
                "highest_finding_severity": severity_floor,
                "severity_floor_applied": (
                    RISK_LEVEL_ORDER[severity_floor]
                    > RISK_LEVEL_ORDER[score_based_level]
                ),
                "severity_weights": dict(SEVERITY_WEIGHTS),
                "confidence_weights": dict(CONFIDENCE_WEIGHTS),
                "scoring_method": (
                    "Sum of severity weight multiplied by confidence "
                    "multiplier for every finding, capped at 100."
                ),
                "classification_method": (
                    "The overall risk level is the more severe of the "
                    "aggregate score classification and the highest "
                    "individual finding severity."
                ),
            },
            recommendations=recommendations,
        )

    @staticmethod
    def _get_value(finding: Any, field: str) -> str:
        if isinstance(finding, dict):
            value = finding.get(field, "")
        else:
            value = getattr(finding, field, "")

        if value is None:
            return ""

        return str(value)

    @staticmethod
    def _get_integer(finding: Any, field: str) -> int:
        if isinstance(finding, dict):
            value = finding.get(field, 0)
        else:
            value = getattr(finding, field, 0)

        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _complete_counts(
        counts: Counter,
        known_weights: dict[str, float],
    ) -> dict[str, int]:
        return {key: counts.get(key, 0) for key in known_weights}

    @staticmethod
    def _classify_risk(score: float) -> str:
        if score >= 75:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 25:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _highest_severity_level(severity_counts: Counter) -> str:
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if severity_counts.get(severity, 0):
                return severity

        return "LOW"

    @staticmethod
    def _apply_severity_floor(
        score_based_level: str,
        severity_floor: str,
    ) -> str:
        if RISK_LEVEL_ORDER[severity_floor] > RISK_LEVEL_ORDER[score_based_level]:
            return severity_floor

        return score_based_level

    @staticmethod
    def _rank_categories(
        finding_risks: list[FindingRisk],
    ) -> list[str]:
        category_scores: dict[str, float] = {}

        for finding in finding_risks:
            category_scores[finding.category] = (
                category_scores.get(finding.category, 0.0) + finding.risk_contribution
            )

        return [
            category
            for category, _ in sorted(
                category_scores.items(),
                key=lambda item: (-item[1], item[0]),
            )[:5]
        ]

    @staticmethod
    def _generate_recommendations(
        severity_counts: Counter,
        highest_risk_categories: list[str],
    ) -> list[str]:
        recommendations = []

        if severity_counts.get("CRITICAL", 0):
            recommendations.append(
                "Immediately investigate and remediate all CRITICAL findings."
            )

        if severity_counts.get("HIGH", 0):
            recommendations.append(
                "Prioritize HIGH severity findings before lower-risk issues."
            )

        if severity_counts.get("MEDIUM", 0):
            recommendations.append("Schedule remediation of MEDIUM severity findings.")

        if severity_counts.get("LOW", 0):
            recommendations.append(
                "Address LOW severity findings during routine maintenance."
            )

        if highest_risk_categories:
            categories = ", ".join(highest_risk_categories[:3])
            recommendations.append(
                f"Focus security improvements on these risk categories: {categories}."
            )

        if not recommendations:
            recommendations.append(
                "No security findings were detected. Continue routine "
                "security reviews and automated scanning."
            )

        return recommendations
