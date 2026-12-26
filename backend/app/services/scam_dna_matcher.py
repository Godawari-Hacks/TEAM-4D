"""Transparent exact + weighted similarity matching and interactive graph builder."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Transparent, documented weights. These are NOT fraud probabilities.
EXACT_WEIGHTS: dict[str, int] = {
    "phone": 40,
    "domain": 45,
    "email": 35,
    "payment_id": 45,
}

SIMILARITY_WEIGHTS: dict[str, int] = {
    "category": 20,
    "tactic": 10,          # per shared tactic, capped at 30
    "tactic_cap": 30,
    "organization": 20,
    "audience": 15,
    "channel": 6,
    "language": 4,
}

SIMILARITY_EDGE_THRESHOLD = 20

IDENTIFIER_LABELS: dict[str, str] = {
    "phone": "Shared Phone Number",
    "domain": "Shared Domain",
    "email": "Shared Email Address",
    "payment_id": "Shared Payment ID",
}


@dataclass(frozen=True)
class DnaRecord:
    id: str
    code: str
    title: str
    category: str
    platform: str
    district: str
    incident_date: str
    language: str
    target_audience: str
    impersonation_type: str | None
    manipulation_tactics: tuple[str, ...]
    extracted_indicators: dict[str, Any]
    is_demo: bool
    summary: str = ""


def _indicator_set(record: DnaRecord, key: str) -> set[str]:
    values = record.extracted_indicators.get(key, [])
    if not isinstance(values, list):
        return set()
    return {str(v).strip().lower() for v in values if str(v).strip()}


def _human_attr(value: str) -> str:
    return value.replace("_", " ").title()


def compare_dna_pair(source: DnaRecord, candidate: DnaRecord) -> dict[str, Any]:
    """Compare two structured Scam DNA records with exact & similarity breakdowns."""
    exact_matches: list[dict[str, Any]] = []
    exact_score = 0

    for attr, ind_key in (
        ("phone", "phones"),
        ("domain", "domains"),
        ("email", "emails"),
        ("payment_id", "payment_ids"),
    ):
        shared = sorted(_indicator_set(source, ind_key) & _indicator_set(candidate, ind_key))
        for value in shared:
            weight = EXACT_WEIGHTS[attr]
            exact_score += weight
            exact_matches.append({
                "attribute": attr,
                "label": IDENTIFIER_LABELS[attr],
                "value": value,
                "score_contribution": weight,
                "explanation": f"Exact normalized {attr.replace('_', ' ')} match ({value}) appears in both incidents.",
            })

    # Similarity signals (behavioral & contextual, never proof of shared identity)
    sim_matches: list[dict[str, Any]] = []
    similarity_score = 0

    if source.category and candidate.category and source.category.lower() == candidate.category.lower():
        w = SIMILARITY_WEIGHTS["category"]
        similarity_score += w
        sim_matches.append({
            "attribute": "category",
            "label": "Scam Category",
            "value": source.category,
            "score_contribution": w,
            "explanation": f"Both incidents are categorized under {source.category}.",
        })

    shared_tactics = sorted(set(source.manipulation_tactics) & set(candidate.manipulation_tactics))
    if shared_tactics:
        raw_tactic_score = len(shared_tactics) * SIMILARITY_WEIGHTS["tactic"]
        tactic_score = min(raw_tactic_score, SIMILARITY_WEIGHTS["tactic_cap"])
        similarity_score += tactic_score
        formatted = ", ".join(_human_attr(t) for t in shared_tactics)
        sim_matches.append({
            "attribute": "tactics",
            "label": "Manipulation Tactics",
            "value": shared_tactics,
            "score_contribution": tactic_score,
            "explanation": f"Both incidents use similar manipulation tactics: {formatted}.",
        })

    shared_orgs = sorted(_indicator_set(source, "organizations") & _indicator_set(candidate, "organizations"))
    if not shared_orgs and source.impersonation_type and source.impersonation_type == candidate.impersonation_type:
        shared_orgs = [source.impersonation_type]
    if shared_orgs:
        w = SIMILARITY_WEIGHTS["organization"]
        similarity_score += w
        formatted = ", ".join(_human_attr(o) for o in shared_orgs)
        sim_matches.append({
            "attribute": "organization",
            "label": "Impersonated Organization Type",
            "value": shared_orgs,
            "score_contribution": w,
            "explanation": f"Both incidents impersonate the same organization type: {formatted}.",
        })

    shared_audiences = sorted(_indicator_set(source, "audiences") & _indicator_set(candidate, "audiences"))
    if not shared_audiences and source.target_audience and source.target_audience == candidate.target_audience:
        shared_audiences = [source.target_audience]
    meaningful_audiences = [a for a in shared_audiences if a != "general_public"]
    if meaningful_audiences:
        w = SIMILARITY_WEIGHTS["audience"]
        similarity_score += w
        formatted = ", ".join(_human_attr(a) for a in meaningful_audiences)
        sim_matches.append({
            "attribute": "audience",
            "label": "Target Audience",
            "value": meaningful_audiences,
            "score_contribution": w,
            "explanation": f"Both incidents target a similar audience segment: {formatted}.",
        })

    src_channel = str(source.extracted_indicators.get("channel") or "").lower()
    cand_channel = str(candidate.extracted_indicators.get("channel") or "").lower()
    if src_channel and cand_channel and src_channel != "other" and src_channel == cand_channel:
        w = SIMILARITY_WEIGHTS["channel"]
        similarity_score += w
        sim_matches.append({
            "attribute": "channel",
            "label": "Communication Channel",
            "value": src_channel,
            "score_contribution": w,
            "explanation": f"Both incidents occurred via the same channel ({_human_attr(src_channel)}).",
        })

    if source.language and candidate.language and source.language.lower() == candidate.language.lower():
        w = SIMILARITY_WEIGHTS["language"]
        similarity_score += w
        sim_matches.append({
            "attribute": "language",
            "label": "Language Pattern",
            "value": source.language,
            "score_contribution": w,
            "explanation": f"Both incidents use the same language pattern ({source.language}).",
        })

    has_exact = len(exact_matches) > 0
    has_similarity = similarity_score >= SIMILARITY_EDGE_THRESHOLD

    return {
        "candidate_id": candidate.id,
        "candidate_code": candidate.code,
        "candidate_title": candidate.title,
        "candidate_is_demo": candidate.is_demo,
        "exact_matches": exact_matches,
        "exact_score": exact_score,
        "similarity_matches": sim_matches,
        "similarity_score": min(similarity_score, 95),
        "has_exact_match": has_exact,
        "has_similarity_match": has_similarity,
        "connected": has_exact or has_similarity,
        "caveat": (
            "Pattern and identifier matches are signals for review, not proof of "
            "fraud probability or that two incidents share the same perpetrator."
        ),
    }


def _safe_report_node(record: DnaRecord, role: str) -> dict[str, Any]:
    """Serialize report node without exposing private descriptions or reporter identity."""
    return {
        "id": record.id,
        "code": record.code,
        "type": role,  # "new_report" | "historical_report" | "demo_incident"
        "label": record.title,
        "category": record.category,
        "platform": record.platform,
        "district": record.district,
        "date": record.incident_date,
        "language": record.language,
        "target_audience": record.target_audience,
        "impersonation_type": record.impersonation_type,
        "tactics": list(record.manipulation_tactics),
        "is_demo": record.is_demo,
        # Only synthetic fictional demo records include their short summary.
        "summary": record.summary if record.is_demo else "",
    }


def build_dna_graph(
    target: DnaRecord,
    pool: list[DnaRecord],
    *,
    dataset: str,
    include_cross_links: bool = True,
) -> dict[str, Any]:
    """Generate actual nodes and edges from DNA comparison results."""
    nodes_by_id: dict[str, dict[str, Any]] = {
        target.id: _safe_report_node(target, "new_report"),
    }
    edges: list[dict[str, Any]] = []
    seen_edges: set[str] = set()
    comparisons: list[dict[str, Any]] = []
    connected_historical: list[DnaRecord] = []

    def add_identifier_node(attr: str, value: str) -> str:
        node_id = f"id:{attr}:{value}"
        if node_id not in nodes_by_id:
            nodes_by_id[node_id] = {
                "id": node_id,
                "code": IDENTIFIER_LABELS[attr].upper(),
                "type": "identifier",
                "attribute": attr,
                "label": value,
                "display_type": IDENTIFIER_LABELS[attr],
                "is_demo": dataset == "demo",
            }
        return node_id

    def add_edge(edge: dict[str, Any]) -> None:
        if edge["id"] in seen_edges:
            return
        seen_edges.add(edge["id"])
        edges.append(edge)

    # 1. Compare target report against every eligible historical/demo report
    for candidate in pool:
        if candidate.id == target.id:
            continue
        comp = compare_dna_pair(target, candidate)
        comparisons.append(comp)
        if not comp["connected"]:
            continue

        connected_historical.append(candidate)
        role = "demo_incident" if candidate.is_demo else "historical_report"
        nodes_by_id[candidate.id] = _safe_report_node(candidate, role)

        # Exact match links go through shared identifier intermediary nodes:
        # New Report -> Shared Identifier -> Historical Report
        for match in comp["exact_matches"]:
            id_node_id = add_identifier_node(match["attribute"], match["value"])
            add_edge({
                "id": f"exact:{target.id}:{id_node_id}",
                "source": target.id,
                "target": id_node_id,
                "match_type": "exact",
                "match_score": match["score_contribution"],
                "shared_attributes": [f"{match['label']}: {match['value']}"],
                "score_breakdown": [{"label": match["label"], "points": match["score_contribution"]}],
                "explanation": f"{target.code} contains {match['value']} ({match['label']}).",
            })
            add_edge({
                "id": f"exact:{id_node_id}:{candidate.id}",
                "source": id_node_id,
                "target": candidate.id,
                "match_type": "exact",
                "match_score": match["score_contribution"],
                "shared_attributes": [f"{match['label']}: {match['value']}"],
                "score_breakdown": [{"label": match["label"], "points": match["score_contribution"]}],
                "explanation": f"{candidate.code} shares the exact identifier {match['value']} with {target.code}.",
            })

        # Direct similarity edge between target and candidate (only when above threshold)
        if comp["has_similarity_match"]:
            add_edge({
                "id": f"sim:{target.id}:{candidate.id}",
                "source": target.id,
                "target": candidate.id,
                "match_type": "similarity",
                "match_score": comp["similarity_score"],
                "shared_attributes": [m["label"] for m in comp["similarity_matches"]],
                "score_breakdown": [
                    {"label": m["label"], "points": m["score_contribution"]}
                    for m in comp["similarity_matches"]
                ],
                "explanation": " ".join(m["explanation"] for m in comp["similarity_matches"]),
            })

    # 2. Cross-links among matched historical reports via shared identifiers
    if include_cross_links and len(connected_historical) >= 2:
        for idx, left in enumerate(connected_historical):
            for right in connected_historical[idx + 1:]:
                cross = compare_dna_pair(left, right)
                for match in cross["exact_matches"]:
                    id_node_id = add_identifier_node(match["attribute"], match["value"])
                    add_edge({
                        "id": f"exact:{left.id}:{id_node_id}",
                        "source": left.id,
                        "target": id_node_id,
                        "match_type": "exact",
                        "match_score": match["score_contribution"],
                        "shared_attributes": [f"{match['label']}: {match['value']}"],
                        "score_breakdown": [{"label": match["label"], "points": match["score_contribution"]}],
                        "explanation": f"{left.code} also contains {match['value']} ({match['label']}).",
                    })
                    add_edge({
                        "id": f"exact:{id_node_id}:{right.id}",
                        "source": id_node_id,
                        "target": right.id,
                        "match_type": "exact",
                        "match_score": match["score_contribution"],
                        "shared_attributes": [f"{match['label']}: {match['value']}"],
                        "score_breakdown": [{"label": match["label"], "points": match["score_contribution"]}],
                        "explanation": f"{right.code} also contains {match['value']} ({match['label']}).",
                    })

    comparisons.sort(key=lambda c: (c["exact_score"], c["similarity_score"]), reverse=True)
    exact_edge_count = sum(1 for e in edges if e["match_type"] == "exact")
    similarity_edge_count = sum(1 for e in edges if e["match_type"] == "similarity")
    identifier_node_count = sum(1 for n in nodes_by_id.values() if n["type"] == "identifier")

    return {
        "nodes": list(nodes_by_id.values()),
        "edges": edges,
        "comparisons": comparisons,
        "summary": {
            "total_candidates_checked": max(0, len(pool) - (1 if any(p.id == target.id for p in pool) else 0)),
            "connected_reports": len(connected_historical),
            "identifier_nodes": identifier_node_count,
            "exact_edges": exact_edge_count,
            "similarity_edges": similarity_edge_count,
        },
        "weights": {
            "exact": EXACT_WEIGHTS,
            "similarity": SIMILARITY_WEIGHTS,
            "similarity_threshold": SIMILARITY_EDGE_THRESHOLD,
        },
        "disclaimer": (
            "Match scores represent rule-based attribute overlap only — never fraud probabilities. "
            "Connections do not prove that two incidents share the same criminal or organization."
        ),
    }


def assess_match_risk(comparisons: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute transparent, explainable risk level from actual independent DNA matches.

    Rules:
    - No connected incidents -> level 'none'
    - Similarity matches only (no exact identifiers) -> 'low' (category alone never produces 'high')
    - 1 unique exact identifier type matched -> 'high'
    - 2+ unique exact identifier types matched (or 1 exact type across 2+ independent incidents) -> 'critical'
    - Never double-counts the same underlying identifier across comparisons.
    - Never reports a fraud probability or fake numerical score.
    """
    connected = [c for c in comparisons if c.get("connected")]
    if not connected:
        return {
            "level": "none",
            "label": "No Match Found",
            "headline": "No matching incident found in our current scam intelligence database.",
            "explanation": (
                "This does not guarantee that the activity is safe. Our database may not contain every reported scam."
            ),
            "unique_exact_identifiers": [],
            "unique_exact_types": [],
            "matched_incident_count": 0,
            "exact_match_incident_count": 0,
            "similarity_only_incident_count": 0,
            "uses_synthetic_samples": False,
        }

    unique_exact_ids: set[str] = set()
    unique_exact_types: set[str] = set()
    exact_incident_ids: set[str] = set()
    sim_only_incident_ids: set[str] = set()
    uses_synthetic = False
    reasons: list[str] = []

    for comp in connected:
        if comp.get("candidate_is_demo"):
            uses_synthetic = True
        exact_list = comp.get("exact_matches", [])
        if exact_list:
            exact_incident_ids.add(comp["candidate_id"])
            for m in exact_list:
                key = f"{m['attribute']}:{m['value']}"
                if key not in unique_exact_ids:
                    unique_exact_ids.add(key)
                    unique_exact_types.add(m["attribute"])
                    reasons.append(f"{m['label']}: {m['value']}")
        elif comp.get("has_similarity_match"):
            sim_only_incident_ids.add(comp["candidate_id"])

    n_types = len(unique_exact_types)
    n_exact_incidents = len(exact_incident_ids)
    n_sim_only = len(sim_only_incident_ids)

    if n_types >= 2 or (n_types == 1 and n_exact_incidents >= 2):
        level = "critical"
        label = "Critical"
    elif n_types == 1:
        level = "high"
        label = "High"
    elif n_sim_only >= 1:
        # Category/tactics alone can NEVER trigger High or Critical.
        has_strong_sim = any(
            len(comp.get("similarity_matches", [])) >= 3 for comp in connected
        )
        level = "medium" if has_strong_sim else "low"
        label = "Medium" if has_strong_sim else "Low"
    else:
        level = "none"
        label = "No Match Found"

    if n_types >= 1:
        type_names = ", ".join(t.replace("_", " ") for t in sorted(unique_exact_types))
        explanation = (
            f"Exact identifier match found ({type_names}) across {n_exact_incidents} "
            f"previously recorded {'incident' if n_exact_incidents == 1 else 'incidents'}. "
            "Exact matches carry higher weight than general similarity."
        )
    else:
        explanation = (
            f"No exact phone number, domain, email, or payment ID matched, but {n_sim_only} "
            f"earlier {'incident shares' if n_sim_only == 1 else 'incidents share'} similar scam patterns "
            "(such as category, tactics, or target audience). Treat this as supporting context only."
        )

    if uses_synthetic:
        explanation += " Note: At least one matched record is a clearly labelled SYNTHETIC SAMPLE."

    return {
        "level": level,
        "label": label,
        "headline": (
            "Based on our Scam DNA intelligence research, we found similarities with previously "
            "reported scam incidents. This activity may be a scam."
        ),
        "explanation": explanation,
        "reasons": reasons,
        "unique_exact_identifiers": sorted(unique_exact_ids),
        "unique_exact_types": sorted(unique_exact_types),
        "matched_incident_count": len(connected),
        "exact_match_incident_count": n_exact_incidents,
        "similarity_only_incident_count": n_sim_only,
        "uses_synthetic_samples": uses_synthetic,
    }

