"""archangel_aam — AAM, the Archangel Michael plugin, for Python.

Prompts are judged locally by gate-core (embedded; nothing leaves the machine to be judged);
flagged content is rejected, censored, redacted or obfuscated; placeholders in replies are
restored. Hybrid mode (`remote.url`, §1) then sends the locally cleaned text — never an original —
to the hosted gate, and the stricter verdict wins. Semantics: docs/aam-plugin.md §4–§7.
https://archangelmichael.app
"""

from .config import AamConfig, ConfigError, CustomTerm, RemoteConfig, Secret, load_config
from .engine import Action, Engine, EngineError, Signal, Verdict, judge
from .hosted import HostedError, target_model
from .hybrid import Hybrid
from .hybrid import attach as attach_hybrid
from .pipeline import (
    CACHE_BYTES,
    CONFIG_INVALID,
    ENGINE_ERROR,
    ENTRY_BYTES,
    MAX_SEGMENT_BYTES,
    SEGMENT_TOO_LARGE,
    WITHHELD,
    Emitted,
    Pipeline,
    PipelineStore,
    Prepared,
    Rejection,
    Stats,
    config_rejection,
)
from .restore import (
    AnthropicSSERestorer,
    ChatStreamRestorer,
    restore_anthropic_message,
    restore_chat_completion,
    restore_responses,
    restore_text_completion,
)
from .scan import (
    forward,
    forward_text,
    forward_tracked,
    restore_json,
    restore_text,
    scan_replace,
    scan_replace_tracked,
)
from .segment import split_retrieved_sources, split_system_reminders
from .session import INJECTION_SIGNAL_PREFIXES, TAINT_CATEGORIES, Restorer, Session
from .stream import JsonStreamRestorer, StreamRestorer

__all__ = [
    "CACHE_BYTES",
    "CONFIG_INVALID",
    "ENGINE_ERROR",
    "ENTRY_BYTES",
    "INJECTION_SIGNAL_PREFIXES",
    "MAX_SEGMENT_BYTES",
    "SEGMENT_TOO_LARGE",
    "TAINT_CATEGORIES",
    "WITHHELD",
    "AamConfig",
    "Action",
    "AnthropicSSERestorer",
    "ChatStreamRestorer",
    "ConfigError",
    "CustomTerm",
    "Emitted",
    "Engine",
    "EngineError",
    "HostedError",
    "Hybrid",
    "JsonStreamRestorer",
    "Pipeline",
    "PipelineStore",
    "Prepared",
    "Rejection",
    "RemoteConfig",
    "Restorer",
    "Secret",
    "Session",
    "Signal",
    "Stats",
    "StreamRestorer",
    "Verdict",
    "attach_hybrid",
    "config_rejection",
    "forward",
    "forward_text",
    "forward_tracked",
    "judge",
    "load_config",
    "restore_anthropic_message",
    "restore_chat_completion",
    "restore_json",
    "restore_responses",
    "restore_text",
    "restore_text_completion",
    "scan_replace",
    "scan_replace_tracked",
    "split_retrieved_sources",
    "split_system_reminders",
    "target_model",
]
__version__ = "0.1.0"
