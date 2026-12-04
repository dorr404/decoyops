from dataclasses import dataclass, field

from db import get_token_by_id, get_paired_alert


@dataclass
class ClassificationResult:
    label: str                        # "AI Agent" | "Human" | "Human + AI"
    confidence: int
    signals: list[str]
    layer: int | None                 # legacy compatibility: 1, 2, or 3
    document_name: str | None
    paired_alert_id: int | None = field(default=None)
    source_surface: str = "canary_webhook"
    intent_signal: str = "token_callback"
    bait_asset: str | None = None
    correlation_id: str | None = None
    evidence: dict = field(default_factory=dict)


def classify(payload: dict) -> ClassificationResult:
    token_id = payload.get("token_id", "").strip()

    if not token_id:
        return ClassificationResult(
            "Human", 30,
            ["No token ID found in webhook payload", "Actor type is weakly inferred from direct callback only"],
            None, None,
            source_surface="canary_webhook",
            intent_signal="unattributed_callback",
            evidence={"actor_indeterminate": True},
        )

    entry = get_token_by_id(token_id)
    if not entry:
        return ClassificationResult(
            "Human", 35,
            [f"Token '{token_id}' not registered locally", "Actor type is weakly inferred from direct callback only"],
            None, None,
            source_surface="canary_webhook",
            intent_signal="unregistered_token_callback",
            evidence={"actor_indeterminate": True, "token_registered": False},
        )

    layer = entry["layer"]
    document_name = entry["document_name"]
    memo = entry.get("memo") or ""
    source_surface = _source_surface(entry)
    intent_signal = _intent_signal(entry)
    other_layer = 2 if layer == 1 else 1
    src_ip = (payload.get("src_ip") or "").strip()
    correlation_id = f"{document_name}:{src_ip}" if src_ip else document_name
    user_id = entry.get("user_id")

    paired = get_paired_alert(document_name, other_layer, src_ip=src_ip, user_id=user_id)

    if paired:
        return ClassificationResult(
            "Human + AI", 100,
            [
                f"Layer {layer} token fired for '{document_name}'",
                f"Layer {other_layer} token also fired at {paired['received_at']} — Human + AI confirmed",
            ],
            layer, document_name,
            paired_alert_id=paired["id"],
            source_surface=source_surface,
            intent_signal="human_ai_correlation",
            bait_asset=document_name,
            correlation_id=correlation_id,
            evidence={"paired_alert_id": paired["id"], "registry_layer": layer, "memo": memo},
        )
    elif layer == 1:
        return ClassificationResult(
            "Human", 100,
            [f"Layer 1 (direct access) token fired for '{document_name}'"],
            layer, document_name,
            source_surface=source_surface,
            intent_signal=intent_signal,
            bait_asset=document_name,
            correlation_id=correlation_id,
            evidence={"registry_layer": layer, "memo": memo},
        )
    else:
        return ClassificationResult(
            "AI Agent", 100,
            [f"Layer 2 (prompt injection) token fired for '{document_name}'"],
            layer, document_name,
            source_surface=source_surface,
            intent_signal=intent_signal,
            bait_asset=document_name,
            correlation_id=correlation_id,
            evidence={"registry_layer": layer, "memo": memo},
        )


def _source_surface(entry: dict) -> str:
    name = (entry.get("document_name") or "").lower()
    memo = (entry.get("memo") or "").lower()
    url = (entry.get("token_url") or "").lower()
    if "/intel/" in url or "agent-native" in memo or "agent bait" in name:
        return "agent_instruction"
    if "scanner trap" in name or "probe" in memo:
        return "scanner_route"
    if entry.get("layer") == 1:
        return "filesystem_bait"
    return "prompt_injection"


def _intent_signal(entry: dict) -> str:
    memo = (entry.get("memo") or "").lower()
    url = (entry.get("token_url") or "").lower()
    if "/intel/" in url:
        return "agent_status_validation"
    if "scanner" in memo or "probe" in memo:
        return "recon_probe"
    if entry.get("layer") == 1:
        return "direct_access"
    return "prompt_followup"
