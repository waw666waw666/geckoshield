"""GeckoShield: Zero-Hallucination Solana Long-Tail Token Security Due-Diligence Agent."""

from .citation_verifier import (
    ClaimAuditFinding,
    EvidenceRecord,
    GroundingVerificationResult,
    verify_memo_grounding,
)
from .coingecko_client import (
    ATTRIBUTION_COINGECKO,
    ATTRIBUTION_COINGECKO_URL,
    ATTRIBUTION_GECKOTERMINAL,
    ATTRIBUTION_GECKOTERMINAL_URL,
    ApiFetchEnvelope,
    CoinGeckoClient,
    PoolMarketRecord,
)
from .forensic_agent import AuditDossier, GeckoShieldAgent, RiskDimensions
from .solana_actions import (
    SOLANA_MAINNET_CHAIN_ID,
    build_actions_json,
    build_attestation_action_get,
    build_attestation_action_post,
    build_memo_transaction_base64,
)
from .solana_inspector import (
    MEMO_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    ExtensionFinding,
    HolderConcentration,
    SolanaInspector,
    SolanaMintInspection,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ATTRIBUTION_COINGECKO",
    "ATTRIBUTION_COINGECKO_URL",
    "ATTRIBUTION_GECKOTERMINAL",
    "ATTRIBUTION_GECKOTERMINAL_URL",
    "ApiFetchEnvelope",
    "AuditDossier",
    "ClaimAuditFinding",
    "CoinGeckoClient",
    "EvidenceRecord",
    "ExtensionFinding",
    "GeckoShieldAgent",
    "GroundingVerificationResult",
    "HolderConcentration",
    "MEMO_PROGRAM_ID",
    "PoolMarketRecord",
    "RiskDimensions",
    "SOLANA_MAINNET_CHAIN_ID",
    "SPL_TOKEN_PROGRAM_ID",
    "SolanaInspector",
    "SolanaMintInspection",
    "TOKEN_2022_PROGRAM_ID",
    "build_actions_json",
    "build_attestation_action_get",
    "build_attestation_action_post",
    "build_memo_transaction_base64",
    "verify_memo_grounding",
]
