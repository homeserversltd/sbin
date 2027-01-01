"""Read-only model shelf/card and the two fixed model-slot process actions.

Processes are stateless; Command–Query Separation leaves reads trace-free.
Receipts go home. No backing store, outbox, queue or retained model data exists.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import fcntl
from functools import lru_cache
from http.client import HTTPException
from ipaddress import IPv4Address, ip_address
import json
import math
import os
from pathlib import Path
import re
import selectors
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
from urllib.parse import urlsplit
import urllib.request

from agathodaimon._envelope import EnvelopeError, Request, appliance_runtime_path, attach, read
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt_fields import nullable_signal, receipt_signal

GIB = 1024 ** 3
LOCAL_AI_SCHEMA = "appliance.local_ai.v1"
DEFAULT_CTX = {"brain": 24576, "embed": 4096, "ear": 4608, "rerank": 8192, "eye": 4096, "mouth": 4096}
DEFAULT_PORT = {"brain": 8100, "embed": 8101, "ear": 8090, "rerank": 8103, "eye": 8104, "mouth": 8105}
FORMULA = ("blocks(model) = ceil((file_bytes + kv_bytes(ctx)) / GiB); GiB = 1073741824; "
           "file_bytes includes paired mmproj; "
           "kv_bytes = 0 when kv_offload is false; "
           "kv_bytes(ctx) = ceil(ctx * (kv_k_bytes_per_ctx * k + kv_v_bytes_per_ctx * v) / 32); "
           "k/v sixteenths per element: f32 = 64, f16 (default) = 32, bf16 = 32, "
           "q8_0 = 17, q5_1 = 12, q5_0 = 11, q4_1 = 10, q4_0 = 9, iq4_nl = 9")
KV_ESTIMATE = "f16 K+V: 2 * layers * kv_heads * (key_length + value_length) bytes per ctx token; missing dimensions estimated as 32 layers, 8 KV heads, 128 key/value dimensions"
MAX_HEADER = 128 * 1024 * 1024
MAX_SIDECAR = 65_536
_MAX_CONFIG_BYTES = 1024 * 1024
SIDECAR_SCHEMA = "appliance.local_ai.model_sidecar.v1"
_CACHE_SIXTEENTHS = {
    "f32": 64, "f16": 32, "bf16": 32,
    "q8_0": 17, "q5_1": 12, "q5_0": 11,
    "q4_1": 10, "q4_0": 9, "iq4_nl": 9,
}
_QUANTIZED_CACHE_TYPES = frozenset({"q8_0", "q4_0", "q4_1", "iq4_nl", "q5_0", "q5_1"})
_GGUF_POOLING = {0: "none", 1: "mean", 2: "cls", 3: "last", 4: "rank"}
_SWITCH = ("on", "off", "auto")
_REASONING_MARKERS = (b"<think>", b"</think>", b"enable_thinking", b"reasoning_content", b"<|thought|>")
_SCALARS = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}
_METADATA = re.compile(
    r"^(general\.(architecture|type|kind|name|basename|license|size_label|file_type)"
    r"|[^.]+\.(pooling_type|block_count|embedding_length|attention\.(head_count|head_count_kv|key_length|value_length))"
    r"|.+\.context_length|clip\.has_audio_encoder)$"
)
_SHEET_TYPES = {"name": str, "size_label": str, "file_type": int, "context_length": int, "licence": str,
                "embedding_length": int, "pooling_type": (int, str), "reasoning_capable": bool}
_CHAT_TEMPLATES = (
    "bailing", "bailing-think", "bailing2", "chatglm3", "chatglm4", "chatml",
    "command-r", "deepseek", "deepseek-ocr", "deepseek2", "deepseek3",
    "exaone-moe", "exaone3", "exaone4", "falcon3", "gemma", "gigachat",
    "glmedge", "gpt-oss", "granite", "granite-4.0", "granite-4.1", "grok-2",
    "hunyuan-dense", "hunyuan-moe", "hunyuan-vl", "kimi-k2", "llama2",
    "llama2-sys", "llama2-sys-bos", "llama2-sys-strip", "llama3", "llama4",
    "megrez", "minicpm", "mistral-v1", "mistral-v3", "mistral-v3-tekken",
    "mistral-v7", "mistral-v7-tekken", "monarch", "openchat", "orion",
    "pangu-embedded", "phi3", "phi4", "rwkv-world", "seed_oss", "smolvlm",
    "solar-open", "vicuna", "vicuna-orca", "yandex", "zephyr",
)
_REASONING_FORMATS = ("none", "deepseek", "deepseek-legacy")
_ROPE_SCALINGS = ("none", "linear", "yarn")
_ROPE_YARN_KNOBS = (
    "rope_scale", "rope_freq_scale", "yarn_orig_ctx",
    "yarn_ext_factor", "yarn_attn_factor", "yarn_beta_fast", "yarn_beta_slow",
)
_YARN_KNOBS = (
    "yarn_orig_ctx", "yarn_ext_factor", "yarn_attn_factor",
    "yarn_beta_fast", "yarn_beta_slow",
)
_EFFECTIVE_LAUNCHED_KEYS = (
    "model", "alias", "ctx", "parallel", "flash_attn", "cache_type_k", "cache_type_v",
    "batch", "ubatch", "cache_ram", "pooling", "reasoning", "reasoning_budget",
    "host", "port", "no_ui", "gpu_layers", "cpu_moe", "n_cpu_moe", "kv_offload",
    "swa_full", "mmap", "threads", "threads_batch", "temp", "top_p", "top_k",
    "min_p", "repeat_penalty", "repeat_last_n", "presence_penalty",
    "frequency_penalty", "seed", "n_predict", "jinja", "chat_template",
    "reasoning_format", "rope_scaling", "rope_scale", "rope_freq_base",
    "rope_freq_scale", "yarn_orig_ctx", "yarn_ext_factor", "yarn_attn_factor",
    "yarn_beta_fast", "yarn_beta_slow",
)
_UNAVAILABLE_TOKENS = frozenset({
    "service_query_timeout",
    "service_not_found",
    "main_pid_unavailable",
    "cmdline_unreadable",
    "process_changed",
    "non_loopback_bind",
    "endpoint_unverified",
    "props_timeout",
    "props_connection_refused",
    "props_invalid_response",
    "props_auth_required",
})
_LAUNCHED_CONFIG_FLAGS = (
    "gpu_layers", "kv_offload", "mmap", "threads", "threads_batch",
    "cpu_moe", "n_cpu_moe", "swa_full",
    "flash_attn", "cache_type_k", "cache_type_v",
    "batch", "ubatch", "cache_ram", "pooling",
    "reasoning", "reasoning_budget", "reasoning_format",
    "jinja", "chat_template",
    "rope_scaling", "rope_scale", "rope_freq_base", "rope_freq_scale",
    "yarn_orig_ctx", "yarn_ext_factor", "yarn_attn_factor",
    "yarn_beta_fast", "yarn_beta_slow",
    "temp", "top_p", "top_k", "min_p", "repeat_penalty", "repeat_last_n",
    "presence_penalty", "frequency_penalty", "seed", "n_predict",
    "host", "port",
)
_MAX_PROPS_BYTES = 262_144
_SYSTEMCTL_SHOW_TIMEOUT = 0.5
_PROPS_REQUEST_TIMEOUT = 0.8
_PROPS_TOTAL_DEADLINE = 1.2
_DEFAULT_PARAMETERS = {
    "ctx": {"type": "integer", "minimum": 1, "maximum": 16777216, "recommendation_eligible": True},
    "flash_attn": {"type": ["string", "null"], "enum": [*_SWITCH, None], "recommendation_eligible": True},
    "cache_type_k": {"type": ["string", "null"], "enum": [*_CACHE_SIXTEENTHS, None], "recommendation_eligible": True},
    "cache_type_v": {"type": ["string", "null"], "enum": [*_CACHE_SIXTEENTHS, None], "recommendation_eligible": True},
    "batch": {"type": ["integer", "null"], "minimum": 1, "recommendation_eligible": True},
    "ubatch": {"type": ["integer", "null"], "minimum": 1, "recommendation_eligible": True},
    "parallel": {"type": ["integer", "null"], "minimum": 1, "recommendation_eligible": True},
    "alias": {"type": ["string", "null"], "maxLength": 128, "recommendation_eligible": False},
    "pooling": {"type": ["string", "null"], "enum": [*_GGUF_POOLING.values(), None], "recommendation_eligible": True},
    "reasoning": {"type": ["string", "null"], "enum": [*_SWITCH, None], "recommendation_eligible": True},
    "reasoning_budget": {"type": ["integer", "null"], "minimum": -1, "recommendation_eligible": True},
    "cache_ram": {"type": ["integer", "null"], "minimum": 0, "recommendation_eligible": True},
    "ui": {"type": ["boolean", "null"], "recommendation_eligible": False},
    "host": {"type": ["string", "null"], "maxLength": 45, "format": "ipv4", "recommendation_eligible": False},
    "gpu_layers": {"type": ["integer", "null"], "minimum": 0, "maximum": 65535, "recommendation_eligible": False},
    "kv_offload": {"type": ["boolean", "null"], "recommendation_eligible": False},
    "mmap": {"type": ["boolean", "null"], "recommendation_eligible": False},
    "threads": {"type": ["integer", "null"], "minimum": 1, "maximum": 256, "recommendation_eligible": False},
    "threads_batch": {"type": ["integer", "null"], "minimum": 1, "maximum": 256, "recommendation_eligible": False},
    "cpu_moe": {"type": ["boolean", "null"], "recommendation_eligible": False},
    "n_cpu_moe": {"type": ["integer", "null"], "minimum": 0, "maximum": 65535, "recommendation_eligible": False},
    "swa_full": {"type": ["boolean", "null"], "recommendation_eligible": True},
    "temp": {"type": ["number", "null"], "minimum": 0.0, "recommendation_eligible": True},
    "top_p": {"type": ["number", "null"], "minimum": 0.0, "maximum": 1.0, "recommendation_eligible": True},
    "top_k": {"type": ["integer", "null"], "minimum": 0, "recommendation_eligible": True},
    "min_p": {"type": ["number", "null"], "minimum": 0.0, "maximum": 1.0, "recommendation_eligible": True},
    "repeat_penalty": {"type": ["number", "null"], "exclusiveMinimum": 0.0, "recommendation_eligible": True},
    "repeat_last_n": {"type": ["integer", "null"], "minimum": -1, "recommendation_eligible": True},
    "presence_penalty": {"type": ["number", "null"], "minimum": -2.0, "maximum": 2.0, "recommendation_eligible": True},
    "frequency_penalty": {"type": ["number", "null"], "minimum": -2.0, "maximum": 2.0, "recommendation_eligible": True},
    "seed": {"type": ["integer", "null"], "minimum": -1, "maximum": 4294967294, "recommendation_eligible": False},
    "n_predict": {"type": ["integer", "null"], "minimum": -1, "recommendation_eligible": False},
    "jinja": {"type": ["boolean", "null"], "recommendation_eligible": False},
    "chat_template": {"type": ["string", "null"], "enum": [*_CHAT_TEMPLATES, None], "recommendation_eligible": False},
    "reasoning_format": {"type": ["string", "null"], "enum": [*_REASONING_FORMATS, None], "recommendation_eligible": False},
    "rope_scaling": {"type": ["string", "null"], "enum": [*_ROPE_SCALINGS, None], "recommendation_eligible": True},
    "rope_scale": {"type": ["number", "null"], "exclusiveMinimum": 0.0, "recommendation_eligible": True},
    "rope_freq_base": {"type": ["number", "null"], "exclusiveMinimum": 0.0, "recommendation_eligible": True},
    "rope_freq_scale": {"type": ["number", "null"], "exclusiveMinimum": 0.0, "recommendation_eligible": True},
    "yarn_orig_ctx": {"type": ["integer", "null"], "minimum": 0, "recommendation_eligible": True},
    "yarn_ext_factor": {"type": ["number", "null"], "minimum": -1.0, "maximum": 1.0, "recommendation_eligible": True},
    "yarn_attn_factor": {"type": ["number", "null"], "minimum": -1.0, "recommendation_eligible": True},
    "yarn_beta_fast": {"type": ["number", "null"], "minimum": -1.0, "recommendation_eligible": True},
    "yarn_beta_slow": {"type": ["number", "null"], "minimum": -1.0, "recommendation_eligible": True},
}
_DEFAULT_COMMON_PARAMS = (
    "ctx", "flash_attn", "cache_type_k", "cache_type_v", "batch", "ubatch",
    "parallel", "alias", "cache_ram", "ui", "host",
    "gpu_layers", "kv_offload", "mmap", "threads", "threads_batch",
)
_DEFAULT_TEXTUAL_PARAMS = (
    "cpu_moe", "n_cpu_moe", "swa_full",
    "temp", "top_p", "top_k", "min_p", "repeat_penalty", "repeat_last_n",
    "presence_penalty", "frequency_penalty", "seed", "n_predict",
    "jinja", "chat_template",
    "rope_scaling", "rope_scale", "rope_freq_base", "rope_freq_scale",
    "yarn_orig_ctx", "yarn_ext_factor", "yarn_attn_factor",
    "yarn_beta_fast", "yarn_beta_slow",
)
_DEFAULT_MODEL_TYPES = {
    "text-to-text": {
        "slot": "brain", "required_slot": True, "requires_mmproj": False,
        "parameters": (
            "ctx", "flash_attn", "cache_type_k", "cache_type_v", "batch", "ubatch",
            "parallel", "alias", "reasoning", "reasoning_budget", "cache_ram", "ui", "host",
            "gpu_layers", "kv_offload", "mmap", "threads", "threads_batch",
            "cpu_moe", "n_cpu_moe", "swa_full",
            "temp", "top_p", "top_k", "min_p", "repeat_penalty", "repeat_last_n",
            "presence_penalty", "frequency_penalty", "seed", "n_predict",
            "jinja", "chat_template", "reasoning_format",
            "rope_scaling", "rope_scale", "rope_freq_base", "rope_freq_scale",
            "yarn_orig_ctx", "yarn_ext_factor", "yarn_attn_factor",
            "yarn_beta_fast", "yarn_beta_slow",
        ),
    },
    "embedding": {
        "slot": "embed", "required_slot": True, "requires_mmproj": False,
        "parameters": (
            "ctx", "flash_attn", "cache_type_k", "cache_type_v", "batch", "ubatch",
            "parallel", "alias", "pooling", "cache_ram", "ui", "host",
            "gpu_layers", "kv_offload", "mmap", "threads", "threads_batch",
        ),
    },
    "speech-to-text": {
        "slot": "ear", "required_slot": True, "requires_mmproj": True,
        "parameters": _DEFAULT_COMMON_PARAMS,
    },
    "reranking": {
        "slot": "rerank", "required_slot": False, "requires_mmproj": False,
        "parameters": (
            "ctx", "flash_attn", "cache_type_k", "cache_type_v", "batch", "ubatch",
            "parallel", "alias", "pooling", "cache_ram", "ui", "host",
            "gpu_layers", "kv_offload", "mmap", "threads", "threads_batch",
        ),
    },
    "vision": {
        "slot": "eye", "required_slot": False, "requires_mmproj": True,
        "parameters": (*_DEFAULT_COMMON_PARAMS, *_DEFAULT_TEXTUAL_PARAMS),
    },
    "text-to-speech": {
        "slot": "mouth", "required_slot": False, "requires_mmproj": False,
        "parameters": _DEFAULT_COMMON_PARAMS,
    },
}


class LocalAIError(ValueError):
    pass


def _finite_number(value) -> int | float | None:
    if type(value) is int:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    return None


def _compile_seat(raw_parameters: dict, raw_model_types: dict) -> dict:
    parameters = {}
    for key, spec in raw_parameters.items():
        if not isinstance(key, str) or not isinstance(spec, dict):
            continue
        raw_type = spec.get("type")
        if isinstance(raw_type, str):
            types = frozenset({raw_type})
        elif isinstance(raw_type, (list, tuple)):
            types = frozenset(item for item in raw_type if isinstance(item, str))
        else:
            types = frozenset()
        raw_enum = spec.get("enum")
        if isinstance(raw_enum, (list, tuple)):
            nullable = "null" in types or any(item is None for item in raw_enum)
            choices = tuple(item for item in raw_enum if item is not None)
        else:
            nullable = "null" in types
            choices = None
        max_length = spec.get("maxLength")
        fmt = spec.get("format")
        parameters[key] = {
            "types": types,
            "nullable": nullable,
            "choices": choices,
            "min": _finite_number(spec.get("minimum")),
            "max": _finite_number(spec.get("maximum")),
            "exclusive_min": _finite_number(spec.get("exclusiveMinimum")),
            "exclusive_max": _finite_number(spec.get("exclusiveMaximum")),
            "max_length": max_length if type(max_length) is int else None,
            "format": fmt if isinstance(fmt, str) else None,
            "recommendation_eligible": spec.get("recommendation_eligible") is True,
        }
    roles = {}
    role_slots = {}
    optional_slots = set()
    mmproj_roles = set()
    role_parameters = {}
    for role, spec in raw_model_types.items():
        if not isinstance(role, str) or not isinstance(spec, dict):
            continue
        slot_name = spec.get("slot")
        if isinstance(slot_name, str) and slot_name:
            roles[slot_name] = role
            role_slots[role] = slot_name
            if spec.get("required_slot") is False:
                optional_slots.add(slot_name)
        if spec.get("requires_mmproj") is True:
            mmproj_roles.add(role)
        raw_params = spec.get("parameters")
        role_parameters[role] = frozenset(
            item for item in (raw_params if isinstance(raw_params, (list, tuple)) else ())
            if isinstance(item, str)
        )
    return {
        "parameters": parameters,
        "roles": roles,
        "role_slots": role_slots,
        "optional_slots": frozenset(optional_slots),
        "mmproj_roles": frozenset(mmproj_roles),
        "role_parameters": role_parameters,
        "engine_flags": tuple(key for key in parameters if key != "ctx"),
        "recommended_keys": tuple(key for key, item in parameters.items() if item["recommendation_eligible"]),
    }


_DEFAULT_SEAT = _compile_seat(_DEFAULT_PARAMETERS, _DEFAULT_MODEL_TYPES)


@lru_cache(maxsize=4)
def _read_seat_spec(path_text: str, fingerprint: tuple[int, int]) -> dict:
    try:
        seat = json.loads(Path(path_text).read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
    except (OSError, ValueError, RecursionError):
        return _DEFAULT_SEAT
    if not isinstance(seat, dict):
        return _DEFAULT_SEAT
    if "schema" in seat and seat["schema"] != LOCAL_AI_SCHEMA:
        raise LocalAIError("local-ai-foreign-schema")
    raw_parameters = seat.get("parameters")
    raw_model_types = seat.get("model_types")
    has_parameters = isinstance(raw_parameters, dict) and bool(raw_parameters)
    has_model_types = isinstance(raw_model_types, dict) and bool(raw_model_types)
    if not has_parameters and not has_model_types:
        return _DEFAULT_SEAT
    return _compile_seat(
        raw_parameters if has_parameters else _DEFAULT_PARAMETERS,
        raw_model_types if has_model_types else _DEFAULT_MODEL_TYPES,
    )


def _seat_spec() -> dict:
    """Load the canonical appliance.local_ai.v1 seat, falling back cleanly when absent."""
    path = appliance_runtime_path("seats") / (LOCAL_AI_SCHEMA + ".json")
    try:
        info = path.stat()
    except OSError:
        return _DEFAULT_SEAT
    return _read_seat_spec(str(path), (info.st_mtime_ns, info.st_ino))


def slot_parameter_help() -> dict | None:
    """Project parameter help directly from the installed appliance.local_ai.v1 seat."""
    path = appliance_runtime_path("seats") / (LOCAL_AI_SCHEMA + ".json")
    try:
        seat = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None
    if not isinstance(seat, dict) or seat.get("schema") != LOCAL_AI_SCHEMA:
        return None
    return {
        "schema_version": seat.get("schema_version"),
        "change_costs": seat.get("change_costs") if isinstance(seat.get("change_costs"), dict) else {},
        "parameters": seat.get("parameters") if isinstance(seat.get("parameters"), dict) else {},
        "model_types": seat.get("model_types") if isinstance(seat.get("model_types"), dict) else {},
    }


def _cache_sixteenths(value) -> int:
    if value is None:
        return 32
    if type(value) is str and value in _CACHE_SIXTEENTHS:
        return _CACHE_SIXTEENTHS[value]
    raise LocalAIError("local-ai-slot-cache-type-invalid")


def __getattr__(name: str):
    if name == "ROLES":
        return dict(_seat_spec()["roles"])
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _config_from_card() -> dict:
    try:
        base = urlsplit(os.environ.get("CADUCEUS_URL", "http://127.0.0.1:8787").rstrip("/"))
        if (base.scheme not in ("http", "https") or base.username is not None
                or base.query or base.fragment or not ip_address(base.hostname or "").is_loopback):
            raise ValueError("Caduceus card requires a loopback HTTP(S) URL")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
        with opener.open(base.geturl() + "/api/v1/local-ai/card", timeout=5) as response:
            raw = response.read(_MAX_CONFIG_BYTES + 1)
            if response.status != 200 or len(raw) > _MAX_CONFIG_BYTES or response.length not in (None, 0):
                raise ValueError("invalid Caduceus card response")
        receipt = json.loads(raw, parse_constant=_reject_json_constant)
        if not isinstance(receipt, dict) or receipt.get("ok") is not True:
            raise ValueError("Caduceus card read refused")
    except (OSError, HTTPException, ValueError, RecursionError) as error:
        raise LocalAIError("local-ai-config-unreadable") from error

    slots = receipt.get("slots")
    if isinstance(slots, dict):
        fields = ("role", "model", "mmproj", "ctx", "port", "lan", *_seat_spec()["engine_flags"])
        # Do not feed card observations or receipt metadata to the launcher.
        slots = {name: {key: slot[key] for key in fields if key in slot} if isinstance(slot, dict) else slot
                 for name, slot in slots.items()}
    return {"schema": LOCAL_AI_SCHEMA, "shelf": receipt.get("shelf"), "slots": slots}


def _config() -> dict:
    try:
        try:
            source = appliance_runtime_path("config").open("rb")
        except PermissionError:
            source = None
        if source is not None:
            with source:
                raw = source.read(_MAX_CONFIG_BYTES + 1)
            if len(raw) > _MAX_CONFIG_BYTES:
                raise LocalAIError("local-ai-config-size-limit")
            config = json.loads(raw, parse_constant=_reject_json_constant)
            local = config.get("local_ai") if isinstance(config, dict) else None
    except (OSError, UnicodeError, ValueError) as error:
        raise LocalAIError("local-ai-config-unreadable") from error
    if source is None:
        # Caduceus owns the sealed file and normally never takes this path.
        local = _config_from_card()
    if not isinstance(local, dict):
        raise LocalAIError("local-ai-config-unavailable")
    if "schema" not in local:
        raise LocalAIError("local-ai-missing-schema")
    if local["schema"] != LOCAL_AI_SCHEMA:
        raise LocalAIError("local-ai-foreign-schema")
    shelf = local.get("shelf")
    if not isinstance(shelf, str) or not Path(shelf).is_absolute():
        raise LocalAIError("local-ai-shelf-invalid")
    slots = local.get("slots")
    if not isinstance(slots, dict):
        raise LocalAIError("local-ai-slots-invalid")
    return local


def _valid_engine_flag(key: str, value, *, seat: dict | None = None) -> bool:
    seat = seat if seat is not None else _seat_spec()
    spec = seat["parameters"].get(key)
    if spec is None:
        return False
    if key == "alias":
        max_length = spec["max_length"] or 128
        return (type(value) is str
                and re.fullmatch(rf"[A-Za-z0-9._-]{{1,{max_length}}}", value) is not None
                and not value.startswith("-") and value not in {".", ".."})
    if spec["format"] == "ipv4":
        if type(value) is not str or (spec["max_length"] is not None and len(value) > spec["max_length"]):
            return False
        try:
            IPv4Address(value)
        except ValueError:
            return False
        return True
    if spec["choices"] is not None:
        return any(type(value) is type(choice) and value == choice for choice in spec["choices"])
    if "integer" in spec["types"]:
        if type(value) is not int:
            return False
        if spec["min"] is not None and value < spec["min"]:
            return False
        if spec["max"] is not None and value > spec["max"]:
            return False
        if spec["exclusive_min"] is not None and value <= spec["exclusive_min"]:
            return False
        if spec["exclusive_max"] is not None and value >= spec["exclusive_max"]:
            return False
        return True
    if "number" in spec["types"]:
        if type(value) not in (int, float):
            return False
        try:
            f = float(value)
        except OverflowError:
            return False
        if not math.isfinite(f):
            return False
        try:
            if not math.isfinite(struct.unpack("<f", struct.pack("<f", f))[0]):
                return False
        except (OverflowError, struct.error):
            return False
        if spec["min"] is not None and f < spec["min"]:
            return False
        if spec["max"] is not None and f > spec["max"]:
            return False
        if spec["exclusive_min"] is not None and f <= spec["exclusive_min"]:
            return False
        if spec["exclusive_max"] is not None and f >= spec["exclusive_max"]:
            return False
        if key == "yarn_ext_factor":
            if not (f == -1.0 or 0.0 <= f <= 1.0):
                return False
        elif key in ("yarn_attn_factor", "yarn_beta_fast", "yarn_beta_slow"):
            if not (f == -1.0 or f > 0.0):
                return False
        return True
    if "boolean" in spec["types"]:
        return type(value) is bool
    if "string" in spec["types"]:
        return type(value) is str and (spec["max_length"] is None or len(value) <= spec["max_length"])
    return False


def _slot(local: dict, name: str) -> dict:
    seat = _seat_spec()
    roles = seat["roles"]
    if name not in roles:
        raise LocalAIError("local-ai-slot-unknown")
    if name in seat["optional_slots"] and name not in local["slots"]:
        raise LocalAIError("local-ai-slot-undeclared")
    value = local["slots"].get(name, {})
    if not isinstance(value, dict) or value.get("role", roles[name]) != roles[name]:
        raise LocalAIError("local-ai-slot-role-invalid")
    value = dict(value)
    value.setdefault("role", roles[name])
    value.setdefault("model", None)
    value.setdefault("mmproj", None)
    value.setdefault("ctx", DEFAULT_CTX[name])
    value.setdefault("port", DEFAULT_PORT[name])
    value.setdefault("lan", False)
    ctx_spec = seat["parameters"].get("ctx")
    ctx_min = ctx_spec["min"] if ctx_spec and ctx_spec["min"] is not None else 1
    ctx_max = ctx_spec["max"] if ctx_spec and ctx_spec["max"] is not None else 16777216
    if type(value["ctx"]) is not int or not ctx_min <= value["ctx"] <= ctx_max:
        raise LocalAIError("local-ai-slot-ctx-invalid")
    if type(value["port"]) is not int or not 0 < value["port"] < 65536:
        raise LocalAIError("local-ai-slot-port-invalid")
    if type(value["lan"]) is not bool:
        raise LocalAIError("local-ai-slot-lan-invalid")
    for field in ("model", "mmproj"):
        filename = value[field]
        if filename is not None and (not isinstance(filename, str) or not filename
                or filename in {".", ".."} or "/" in filename or "\\" in filename
                or any(ord(char) < 32 for char in filename) or not filename.lower().endswith(".gguf")):
            raise LocalAIError("local-ai-slot-file-invalid")
    for field in seat["engine_flags"]:
        setting = value.setdefault(field, None)
        if setting is not None and not _valid_engine_flag(field, setting, seat=seat):
            raise LocalAIError("local-ai-slot-" + field.replace("_", "-") + "-invalid")
    if value.get("flash_attn") == "off" and value.get("cache_type_v") in _QUANTIZED_CACHE_TYPES:
        raise LocalAIError("local-ai-slot-quantized-v-requires-flash-attn")
    if value.get("cpu_moe") is True and type(value.get("n_cpu_moe")) is int and value["n_cpu_moe"] > 0:
        raise LocalAIError("local-ai-slot-cpu-moe-conflict")
    if value.get("rope_scale") is not None and value.get("rope_freq_scale") is not None:
        raise LocalAIError("local-ai-slot-rope-scale-conflict")
    rope_scaling = value.get("rope_scaling")
    if rope_scaling == "none" and any(value.get(key) is not None for key in _ROPE_YARN_KNOBS):
        raise LocalAIError("local-ai-slot-rope-scaling-conflict")
    if rope_scaling == "linear" and any(value.get(key) is not None for key in _YARN_KNOBS):
        raise LocalAIError("local-ai-slot-rope-scaling-conflict")
    return value


def _model_path(shelf: str, filename: str) -> Path:
    root = Path(shelf).resolve(strict=True)
    path = (root / filename).resolve(strict=True)
    if path.parent != root or not path.is_file():
        raise LocalAIError("local-ai-model-outside-shelf")
    return path


def gguf_metadata(path: Path) -> dict:
    """Read selected metadata and tensor names, never tensor data."""
    with path.open("rb") as source:
        size = os.fstat(source.fileno()).st_size

        def take(count: int) -> bytes:
            if count < 0 or source.tell() + count > min(size, MAX_HEADER):
                raise LocalAIError("local-ai-gguf-header-bounds")
            data = source.read(count)
            if len(data) != count:
                raise LocalAIError("local-ai-gguf-header-truncated")
            return data

        def number(fmt: str):
            return struct.unpack("<" + fmt, take(struct.calcsize(fmt)))[0]

        def skip(count: int) -> None:
            if count < 0 or source.tell() + count > min(size, MAX_HEADER):
                raise LocalAIError("local-ai-gguf-header-bounds")
            source.seek(count, os.SEEK_CUR)

        def string(keep: bool, *, optional: bool = False):
            length = number("Q")
            if keep:
                if length > 4096:
                    if optional:
                        skip(length)
                        return None
                    raise LocalAIError("local-ai-gguf-string-limit")
                data = take(length)
                try:
                    return data.decode("utf-8")
                except UnicodeDecodeError:
                    if not optional:
                        raise
            else:
                skip(length)
            return None

        def template_reasoning() -> bool:
            length = number("Q")
            prefix = take(min(length, 65_536))
            skip(length - len(prefix))
            return any(marker in prefix for marker in _REASONING_MARKERS)

        def value(kind: int, keep: bool = False):
            if kind in _SCALARS:
                fmt = _SCALARS[kind]
                if keep:
                    return number(fmt)
                skip(struct.calcsize(fmt))
            elif kind == 8:
                return string(keep)
            elif kind == 9:
                element, count = number("I"), number("Q")
                if count > 1000000 or element == 9:
                    raise LocalAIError("local-ai-gguf-array-limit")
                if element in _SCALARS:
                    skip(count * struct.calcsize(_SCALARS[element]))
                elif element == 8:
                    for _ in range(count):
                        string(False)
                else:
                    raise LocalAIError("local-ai-gguf-value-type")
            else:
                raise LocalAIError("local-ai-gguf-value-type")
            return None

        if take(4) != b"GGUF" or number("I") not in (2, 3):
            raise LocalAIError("local-ai-gguf-format")
        tensor_count = number("Q")
        count = number("Q")
        if count > 100000:
            raise LocalAIError("local-ai-gguf-metadata-limit")
        metadata = {}
        audio = False
        reasoning_capable = False
        for _ in range(count):
            key = string(True)
            if not isinstance(key, str):
                raise LocalAIError("local-ai-gguf-key-invalid")
            kind = number("I")
            if key == "tokenizer.chat_template" and kind == 8:
                reasoning_capable = template_reasoning() or reasoning_capable
                continue
            selected = bool(_METADATA.fullmatch(key))
            if key in ("general.license", "general.size_label") or (selected and key.endswith(".pooling_type") and kind == 8):
                # Optional sheet text is header-bounded and must not make a readable save fail.
                item = string(True, optional=True) if kind == 8 else value(kind)
            elif key == "general.file_type" or key.endswith((".context_length", ".embedding_length")):
                item = value(kind, selected and kind in (0, 1, 2, 3, 4, 5, 10, 11))
            else:
                item = value(kind, selected)
            if selected and item is not None:
                metadata[key] = item
            audio = audio or key.startswith(("audio.", "whisper.", "granite_speech."))
        classifier = False
        for _ in range(tensor_count):
            name = string(True)
            dimensions = number("I")
            if dimensions > 4:
                raise LocalAIError("local-ai-gguf-tensor-dimensions")
            skip(8 * dimensions + 4 + 8)  # dimensions, type, offset; no tensor data
            classifier = classifier or name == "cls.output.weight"
        return {"values": metadata, "audio": audio, "classifier": classifier,
                "header_bytes": source.tell(), "reasoning_capable": reasoning_capable}


def _role(header: dict) -> str | None:
    if header.get("classifier"):
        return "reranking"
    values = header["values"]
    architecture = str(values.get("general.architecture", "")).lower()
    kind = " ".join(str(values.get("general." + key, "")) for key in ("type", "kind", "name", "basename")).lower()
    if architecture == "clip" or "mmproj" in kind or "projector" in kind:
        return None
    hay = architecture + " " + kind
    if any(part in hay for part in ("outetts", "orpheus", "tts", "text-to-speech")):
        return "text-to-speech"
    if (header["audio"] or any(part in hay for part in
            ("speech", "audio", "whisper", "wavtokenizer", "parakeet"))):
        return "speech-to-text"
    if (any(part in hay for part in ("qwen2vl", "qwen25vl", "vision", "llava", "smolvlm",
                                      "pixtral", "minicpm-v", "internvl"))
            or re.search(r"(?:^|[^a-z0-9])vl(?:[^a-z0-9]|$)", hay)):
        return "vision"
    pooling = values.get(architecture + ".pooling_type", 0)
    if "embed" in kind or architecture in {"bert", "nomic-bert", "jina-bert-v2"} or (type(pooling) is int and pooling > 0):
        return "embedding"
    return "text-to-text"


def _kv_parts(header: dict) -> tuple[int, int]:
    """Return the unscaled f16 (K, V) baselines per context token."""
    values = header["values"]
    prefix = str(values.get("general.architecture", "")) + "."

    def positive(key: str, default: int) -> int:
        value = values.get(prefix + key)
        return value if type(value) is int and value > 0 else default

    heads = positive("attention.head_count", 32)
    dimension = positive("embedding_length", heads * 128) // heads
    scale = 2 * positive("block_count", 32) * positive("attention.head_count_kv", 8)
    return (scale * positive("attention.key_length", dimension),
            scale * positive("attention.value_length", dimension))


def _kv(header: dict) -> int:
    """Return the unscaled f16 K+V baseline per context token."""
    kv_k, kv_v = _kv_parts(header)
    return kv_k + kv_v


def _valid_sheet_field(key: str, value) -> bool:
    expected = _SHEET_TYPES.get(key)
    if type(value) not in (expected if isinstance(expected, tuple) else (expected,)):
        return False
    if key == "embedding_length":
        return value > 0
    if key == "pooling_type" and type(value) is int:
        return value in _GGUF_POOLING
    return type(value) is not str or bool(value)


def _sheet(values: dict, reasoning_capable: bool) -> dict:
    architecture = values.get("general.architecture")
    prefix = architecture + "." if isinstance(architecture, str) and architecture else ""
    pooling = values.get(prefix + "pooling_type") if prefix else None
    fields = {
        "name": values.get("general.name"),
        "size_label": values.get("general.size_label"),
        "file_type": values.get("general.file_type"),
        "context_length": values.get(prefix + "context_length") if prefix else None,
        "licence": values.get("general.license"),
        "embedding_length": values.get(prefix + "embedding_length") if prefix else None,
        "pooling_type": _GGUF_POOLING.get(pooling) if type(pooling) is int else pooling,
        "reasoning_capable": True if reasoning_capable else None,
    }
    return {key: value for key, value in fields.items() if _valid_sheet_field(key, value)}


def _sidecar_text(value, limit: int = MAX_SIDECAR) -> bool:
    # JSON escapes can produce lone surrogates that the Rust reader cannot decode.
    return type(value) is str and len(value) <= limit and not re.search(r"[\ud800-\udfff]", value)


def _sidecar_projection(value) -> dict | None:
    if not isinstance(value, dict) or value.get("schema") != SIDECAR_SCHEMA:
        return None
    result = {"schema": SIDECAR_SCHEMA}
    for key, limit in (("summary", 512), ("notes", 2048)):
        if _sidecar_text(value.get(key), limit):
            result[key] = value[key]
    seat = _seat_spec()
    recommended = value.get("recommended")
    if isinstance(recommended, dict):
        defaults = {}
        for key in seat["recommended_keys"]:
            if key not in recommended:
                continue
            setting = recommended[key]
            param = seat["parameters"][key]
            if setting is None:
                if param["nullable"] or key == "ctx":
                    defaults[key] = None
            elif _valid_engine_flag(key, setting, seat=seat):
                defaults[key] = setting
        result["recommended"] = defaults
    source = value.get("source")
    if isinstance(source, dict):
        result["source"] = {key: source[key] for key in ("repo", "revision", "licence")
                            if _sidecar_text(source.get(key))}
    return result


def _sidecar_fd(shelf: Path, relative: Path) -> int:
    # Walk the already-resolved path from the shelf fd without following a link
    # substituted between resolution and open. NONBLOCK also fences a replaced FIFO.
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(shelf, directory)
    try:
        for part in relative.parts[:-1]:
            child = os.open(part, directory, dir_fd=fd)
            os.close(fd)
            fd = child
        return os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)


def _check_sidecar_file(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise LocalAIError("local-ai-sidecar-not-regular")
    if info.st_size > MAX_SIDECAR:
        raise LocalAIError("local-ai-sidecar-size-limit")


def _reject_json_constant(_value: str):
    raise ValueError("not a JSON constant")


def _sidecar_facts(path: Path, known: dict) -> dict:
    facts = {"sidecar_mtime": None}
    try:
        try:
            path.lstat()  # A dangling link is present but unreadable, not absent.
        except FileNotFoundError:
            return facts
        target = path.resolve(strict=True)
        if not target.is_relative_to(path.parent):
            raise LocalAIError("local-ai-sidecar-outside-shelf")
        info = target.stat(follow_symlinks=False)
        facts["sidecar_mtime"] = info.st_mtime_ns
        _check_sidecar_file(info)
        stamp = known.get("sidecar_mtime")
        if type(stamp) is int and stamp == info.st_mtime_ns:
            cached = known.get("sidecar")
            projection = _sidecar_projection(cached)
            if projection is not None and projection == cached:
                return {**facts, "sidecar": projection}
            signal = known.get("sidecar_signal")
            if cached is None and signal in ("local-ai-sidecar-invalid-json", "local-ai-sidecar-foreign-schema"):
                return {**facts, "sidecar_signal": signal}
        with os.fdopen(_sidecar_fd(path.parent, target.relative_to(path.parent)), "rb") as source:
            info = os.fstat(source.fileno())
            facts["sidecar_mtime"] = info.st_mtime_ns
            _check_sidecar_file(info)
            raw = source.read(MAX_SIDECAR + 1)
        if len(raw) > MAX_SIDECAR:
            raise LocalAIError("local-ai-sidecar-size-limit")
    except LocalAIError as error:
        return {**facts, "sidecar_signal": str(error)}
    except (OSError, RuntimeError):
        return {**facts, "sidecar_signal": "local-ai-sidecar-unreadable"}
    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (ValueError, RecursionError):
        return {**facts, "sidecar_signal": "local-ai-sidecar-invalid-json"}
    projection = _sidecar_projection(value)
    if projection is None:
        return {**facts, "sidecar_signal": "local-ai-sidecar-foreign-schema"}
    return {**facts, "sidecar": projection}


def _header_facts(header: dict) -> dict:
    kv_k, kv_v = _kv_parts(header)
    return {"role": _role(header),
            "kv_bytes_per_ctx": kv_k + kv_v,
            "kv_k_bytes_per_ctx": kv_k,
            "kv_v_bytes_per_ctx": kv_v,
            "architecture": header["values"].get("general.architecture"),
            "header_bytes": header["header_bytes"],
            "sheet": _sheet(header["values"], header["reasoning_capable"])}


def _file_facts(path: Path, known=None, *, sidecar_path: Path | None = None) -> dict:
    info = path.stat()
    known = known if isinstance(known, dict) else {}
    # Old facts have no sidecar stamp or split K/V baselines and re-parse once.
    if ("sidecar_mtime" in known and type(known.get("bytes")) is int
            and known["bytes"] == info.st_size and type(known.get("mtime")) is int
            and known["mtime"] == int(info.st_mtime)
            and "role" in known and (known["role"] is None or isinstance(known["role"], str))
            and type(known.get("kv_bytes_per_ctx")) is int and known["kv_bytes_per_ctx"] > 0
            and type(known.get("kv_k_bytes_per_ctx")) is int and known["kv_k_bytes_per_ctx"] > 0
            and type(known.get("kv_v_bytes_per_ctx")) is int and known["kv_v_bytes_per_ctx"] > 0
            and type(known.get("header_bytes")) is int and "architecture" in known
            and isinstance(known.get("sheet"), dict)
            and all(_valid_sheet_field(key, value) for key, value in known["sheet"].items())):
        header = {key: known[key] for key in ("role", "kv_bytes_per_ctx", "kv_k_bytes_per_ctx",
                                              "kv_v_bytes_per_ctx", "architecture", "header_bytes")}
        sheet = dict(known["sheet"])
        if type(sheet.get("pooling_type")) is int:
            sheet["pooling_type"] = _GGUF_POOLING[sheet["pooling_type"]]
        header["sheet"] = sheet
    else:
        header = _header_facts(gguf_metadata(path))
    sibling = sidecar_path if sidecar_path is not None else path.with_suffix(".json")
    return {"bytes": info.st_size, "mtime": int(info.st_mtime), **header, **_sidecar_facts(sibling, known)}


def _save(local: dict, filename: str, *, slot: dict | None = None, projectors: list[str] | None = None, allow_unpaired: bool = False, facts=None, get_facts=None) -> dict:
    seat = _seat_spec()
    optional_slots = seat["optional_slots"]
    mmproj_roles = seat["mmproj_roles"]
    path = _model_path(local["shelf"], filename)
    if facts is None:
        facts = _header_facts(gguf_metadata(path))
    role = facts["role"]
    if role is None or filename.lower().startswith("mmproj"):
        raise LocalAIError("local-ai-projector-is-not-a-save")
    name = seat["role_slots"].get(role)
    if name is None:
        raise LocalAIError("local-ai-model-role-invalid")
    configured = {"ctx": DEFAULT_CTX[name]} if name in optional_slots and name not in local["slots"] else _slot(local, name)
    effective = slot if slot is not None else configured
    ctx = effective["ctx"]
    mmproj = None
    mmproj_bytes = 0
    if role in mmproj_roles:
        signal_role = "speech" if role == "speech-to-text" else "vision" if role == "vision" else role
        mmproj = slot.get("mmproj") if slot is not None else (
            configured.get("mmproj") if configured.get("model") == filename else None)
        if mmproj is None:
            candidates = projectors if projectors is not None else [
                item.name for item in Path(local["shelf"]).glob("*.gguf")
                if item.name.lower().startswith("mmproj")]
            stem = Path(filename).stem.lower()
            matching = [item for item in candidates if stem in item.lower()]
            if len(matching) != 1:
                base_stem = re.sub(r"-(?:f16|f32|bf16|i?q\d[\w.-]*)$", "", stem)
                matching = [item for item in candidates if base_stem in item.lower()]
            mmproj = matching[0] if len(matching) == 1 else candidates[0] if len(candidates) == 1 else None
        if mmproj is None:
            if not allow_unpaired:
                raise LocalAIError("local-ai-" + signal_role + "-projector-ambiguous-or-missing")
        else:
            projector = _model_path(local["shelf"], mmproj)
            projector_role = get_facts(mmproj)["role"] if get_facts is not None else _role(gguf_metadata(projector))
            if projector_role is not None and not mmproj.lower().startswith("mmproj"):
                raise LocalAIError("local-ai-" + signal_role + "-projector-invalid")
            mmproj_bytes = projector.stat().st_size
    model_bytes = path.stat().st_size
    file_bytes = model_bytes + mmproj_bytes
    per_ctx = facts["kv_bytes_per_ctx"]
    kv_k = facts.get("kv_k_bytes_per_ctx")
    kv_v = facts.get("kv_v_bytes_per_ctx")
    has_split = type(kv_k) is int and kv_k > 0 and type(kv_v) is int and kv_v > 0
    k = _cache_sixteenths(effective.get("cache_type_k"))
    v = _cache_sixteenths(effective.get("cache_type_v"))
    if effective.get("kv_offload") is False:
        kv_bytes = 0
    elif has_split:
        kv_bytes = (ctx * (kv_k * k + kv_v * v) + 31) // 32
    else:
        kv_bytes = (ctx * per_ctx * (k + v) + 63) // 64
    signal_role = "speech" if role == "speech-to-text" else "vision" if role == "vision" else role
    return {"file": filename, "role": role, "bytes": model_bytes,
            "mmproj": mmproj, "mmproj_bytes": mmproj_bytes, "file_bytes": file_bytes,
            "ctx": ctx, "kv_bytes_per_ctx": per_ctx,
            "kv_k_bytes_per_ctx": kv_k if has_split else 0,
            "kv_v_bytes_per_ctx": kv_v if has_split else 0,
            "kv_bytes": kv_bytes,
            "blocks": (file_bytes + kv_bytes + GIB - 1) // GIB,
            "architecture": facts["architecture"], "header_bytes": facts["header_bytes"], "sheet": facts["sheet"],
            **{key: facts[key] for key in ("sidecar", "sidecar_signal") if key in facts},
            "selectable": role not in mmproj_roles or mmproj is not None,
            "first_missing_signal": (nullable_signal("local-ai-" + signal_role + "-projector-ambiguous-or-missing"
                                   if role in mmproj_roles and mmproj is None else "none"))}


def library(local: dict, known=None) -> dict:
    root = Path(local["shelf"])
    if not root.is_dir():
        raise LocalAIError("local-ai-shelf-unavailable")
    files = sorted(item.name for item in root.iterdir() if item.name.lower().endswith(".gguf"))
    projectors, facts, failures = [], {}, {}
    known = known if isinstance(known, dict) else {}

    def get_facts(name):
        if name in failures:
            raise failures[name]
        if name not in facts:
            try:
                path = _model_path(local["shelf"], name)
                # A shelf alias has its own sibling, not the target model's sibling.
                sibling = path.parent / Path(name).with_suffix(".json")
                facts[name] = _file_facts(path, known.get(name), sidecar_path=sibling)
            except (LocalAIError, OSError, ValueError, UnicodeError) as error:
                failures[name] = error
                raise
        return facts[name]

    for name in files:
        if name.lower().startswith("mmproj"):
            projectors.append(name)
        try:
            item = get_facts(name)
            if item["role"] is None and name not in projectors:
                projectors.append(name)
        except (LocalAIError, OSError, ValueError, UnicodeError):
            pass
    saves = []
    for name in files:
        if name in projectors:
            continue
        try:
            if name in failures:
                error = failures[name]
                raise LocalAIError(str(error) if isinstance(error, LocalAIError) else "local-ai-gguf-unreadable")
            save = _save(local, name, projectors=projectors, allow_unpaired=True,
                         facts=facts[name], get_facts=get_facts)
            saves.append(save)
        except (LocalAIError, OSError, ValueError, UnicodeError) as error:
            # A broken save remains visible; never hide the rest of the shelf.
            item = facts.get(name)
            try:
                size = _model_path(local["shelf"], name).stat().st_size
            except (OSError, LocalAIError):
                size = None
            saves.append({"file": name, "role": item["role"] if item else None,
                          "bytes": size, "blocks": None, "selectable": False,
                          "first_missing_signal": nullable_signal(str(error) if isinstance(error, LocalAIError) else "local-ai-save-unreadable")})
    try:
        card_info = card(local, get_facts=get_facts, probe_live=False)
    except (OSError, ValueError):
        card_info = None
    role_slots = _seat_spec()["role_slots"]
    for entry in saves:
        slot_name = role_slots.get(entry.get("role"))
        entry["fits"] = (card_info is not None and slot_name in card_info["slots"]
                         and isinstance(entry.get("blocks"), int)
                         and entry["blocks"] <= card_info["free_blocks"] + card_info["slots"][slot_name]["blocks"])
    return {"ok": True, "shelf": local["shelf"], "saves": saves,
            "unavailable_saves": sum(not save["selectable"] for save in saves),
            "formula": FORMULA, "kv_estimate": KV_ESTIMATE, "mutation_performed": False,
            "facts": facts}


class VkMemoryType(ctypes.Structure):
    _fields_ = [("propertyFlags", ctypes.c_uint32), ("heapIndex", ctypes.c_uint32)]


class VkMemoryHeap(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint64), ("flags", ctypes.c_uint32)]


class VkPhysicalDeviceMemoryProperties(ctypes.Structure):
    _fields_ = [("memoryTypeCount", ctypes.c_uint32), ("memoryTypes", VkMemoryType * 32),
                ("memoryHeapCount", ctypes.c_uint32), ("memoryHeaps", VkMemoryHeap * 16)]


def _vulkan_devices() -> list[dict]:
    """Use the loader, not a software Vulkan/CPU adapter as a GPU witness."""
    class InstanceInfo(ctypes.Structure):
        _fields_ = [("sType", ctypes.c_uint32), ("pNext", ctypes.c_void_p),
                    ("flags", ctypes.c_uint32), ("pApplicationInfo", ctypes.c_void_p),
                    ("enabledLayerCount", ctypes.c_uint32), ("ppEnabledLayerNames", ctypes.c_void_p),
                    ("enabledExtensionCount", ctypes.c_uint32), ("ppEnabledExtensionNames", ctypes.c_void_p)]

    instance = ctypes.c_void_p()
    loader = None
    try:
        loader = ctypes.CDLL(ctypes.util.find_library("vulkan") or "libvulkan.so.1")
        loader.vkCreateInstance.argtypes = [ctypes.POINTER(InstanceInfo), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        loader.vkEnumeratePhysicalDevices.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
        loader.vkGetPhysicalDeviceProperties.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        loader.vkGetPhysicalDeviceMemoryProperties.argtypes = [ctypes.c_void_p, ctypes.POINTER(VkPhysicalDeviceMemoryProperties)]
        loader.vkDestroyInstance.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        if loader.vkCreateInstance(ctypes.byref(InstanceInfo(sType=1)), None, ctypes.byref(instance)) != 0:
            raise LocalAIError("local-ai-vulkan-unavailable")
        count = ctypes.c_uint32()
        if loader.vkEnumeratePhysicalDevices(instance, ctypes.byref(count), None) != 0 or count.value > 32:
            raise LocalAIError("local-ai-vulkan-enumeration-failed")
        handles = (ctypes.c_void_p * count.value)()
        if loader.vkEnumeratePhysicalDevices(instance, ctypes.byref(count), handles) != 0:
            raise LocalAIError("local-ai-vulkan-enumeration-failed")
        devices = []
        for handle in handles[:count.value]:
            properties = ctypes.create_string_buffer(4096)
            loader.vkGetPhysicalDeviceProperties(handle, properties)
            _api, _driver, vendor, device, kind = struct.unpack_from("=5I", properties.raw)
            if kind in (1, 2):  # integrated or discrete GPU; never CPU or virtual/software.
                memory = VkPhysicalDeviceMemoryProperties()
                loader.vkGetPhysicalDeviceMemoryProperties(handle, ctypes.byref(memory))
                device_local_bytes = sum(heap.size for heap in memory.memoryHeaps[:min(memory.memoryHeapCount, 16)]
                                         if heap.flags & 0x1)  # VK_MEMORY_HEAP_DEVICE_LOCAL_BIT
                devices.append({"vendor": vendor, "device": device, "kind": kind,
                                "name": properties.raw[20:276].split(b"\0", 1)[0].decode("utf-8", "replace"),
                                "device_local_bytes": int(device_local_bytes)})
        return devices
    except (OSError, AttributeError) as error:
        raise LocalAIError("local-ai-vulkan-unavailable") from error
    finally:
        if instance.value and loader is not None:
            loader.vkDestroyInstance(instance, None)


def _command(argv: list[str], timeout: float = 15) -> tuple[int, str]:
    """Bound output while streaming; a query creates no file or retained receipt."""
    environment = {key: value for key, value in os.environ.items() if not key.startswith("LLAMA_ARG_")}
    environment.update(LC_ALL="C", LANG="C")
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=environment, close_fds=True) as process:
        output = bytearray()
        assert process.stdout is not None
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + timeout
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise LocalAIError("local-ai-command-timeout")
                    for key, _ in selector.select(remaining):
                        chunk = os.read(key.fd, 4096)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        output.extend(chunk)
                        if len(output) > 65536:
                            raise LocalAIError("local-ai-command-output-limit")
                code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            return code, output.decode("utf-8", "replace")
        except BaseException:
            process.kill()
            process.wait()
            raise


def _amdgpu_integrated(card_path: Path) -> bool | None:
    """Read AMDGPU_INFO_DEV_INFO.ids_flags, independent of the Vulkan loader.

    Linux UAPI drm/amdgpu_drm.h: INFO=0x05, DEV_INFO=0x16,
    IDS_FLAGS_FUSION=1; ids_flags follows the fixed 136-byte device prefix.
    This query neither allocates GPU memory nor changes hardware settings.
    """
    for node in sorted((card_path / "device" / "drm").glob("renderD*")):
        try:
            result = ctypes.create_string_buffer(144)
            query = struct.pack("=QII16x", ctypes.addressof(result), len(result), 0x16)
            operation = (1 << 30) | (len(query) << 16) | (ord("d") << 8) | 0x45
            fd = os.open("/dev/dri/" + node.name, os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.ioctl(fd, operation, query)
            finally:
                os.close(fd)
            return bool(struct.unpack_from("=Q", result.raw, 136)[0] & 1)
        except OSError:
            continue
    return None


def _amdgpu_marketing_name(device: int, revision: int | None) -> str | None:
    if revision is None:
        return None
    for path in (Path("/usr/share/libdrm/amdgpu.ids"),
                 Path(__file__).resolve().parents[2] / "data" / "amdgpu.ids"):
        try:
            with path.open(encoding="utf-8") as source:
                for line in source:
                    # Indented rows identify boards, not device/revision pairs.
                    if not line.strip() or line.lstrip().startswith("#") or line[0].isspace():
                        continue
                    fields = line.strip().split(",", 2)
                    if len(fields) != 3:
                        continue
                    try:
                        if int(fields[0].strip(), 16) == device and int(fields[1].strip(), 16) == revision:
                            return fields[2].strip() or None
                    except ValueError:
                        continue
        except (OSError, UnicodeError):
            continue
    return None


def _pci_marketing_name(vendor: int, device: int) -> str | None:
    try:
        with Path("/usr/share/misc/pci.ids").open(encoding="utf-8") as source:
            in_vendor = False
            for line in source:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                if not line[0].isspace():
                    fields = line.split(None, 1)
                    in_vendor = len(fields) == 2 and fields[0].lower() == f"{vendor:04x}"
                elif in_vendor and line.startswith("\t") and not line.startswith("\t\t"):
                    fields = line.strip().split(None, 1)
                    if len(fields) == 2 and fields[0].lower() == f"{device:04x}":
                        description = fields[1].strip()
                        bracketed = re.search(r"\[([^\]]+)\]", description)
                        name = bracketed.group(1).strip() if bracketed else description
                        if vendor == 0x1002 and name.startswith("RX "):
                            name = "AMD Radeon " + name
                        return name or None
    except (OSError, UnicodeError):
        pass
    return None


def _is_generic_amd_name(name: str | None) -> bool:
    return not name or "(RADV " in name or name.startswith("AMD Radeon Graphics")


def _gpu_memory() -> dict:
    try:
        devices = _vulkan_devices()
    except LocalAIError:
        devices = []
    cards = sorted(Path("/sys/class/drm").glob("card[0-9]*"),
                   key=lambda path: int(path.name[4:]) if path.name[4:].isdigit() else 1000000)
    for card_path in cards:
        path = card_path / "device"
        try:
            vram = int((path / "mem_info_vram_total").read_text())
            vendor = int((path / "vendor").read_text(), 16)
            device = int((path / "device").read_text(), 16)
        except (OSError, ValueError):
            continue
        if vendor != 0x1002:
            continue
        try:
            revision = int((path / "revision").read_text(), 16)
        except (OSError, ValueError):
            revision = None
        matching = next((row for row in devices if row["vendor"] == vendor and row["device"] == device), None)
        source = path / "mem_info_vram_total"
        integrated = _amdgpu_integrated(card_path)
        if integrated is None and matching is not None:
            integrated = matching["kind"] == 1
        if integrated is None:
            raise LocalAIError("local-ai-amd-gpu-type-unavailable")
        if integrated:
            source = path / "mem_info_gtt_total"
            try:
                vram = int(source.read_text())
            except (OSError, ValueError) as error:
                raise LocalAIError("local-ai-apu-gtt-unreadable") from error
        if vram > 0:
            name = matching["name"] if matching else None
            if _is_generic_amd_name(name):
                name = (_amdgpu_marketing_name(device, revision) or _pci_marketing_name(vendor, device)
                        or name or card_path.name)
            return {"bytes": vram, "source": str(source), "name": name}
    try:
        code, output = _command(["/usr/bin/nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"])
        first = output.splitlines()[0] if code == 0 and output.splitlines() else ""
        if "," in first:
            name, memory = first.rsplit(",", 1)
            if re.fullmatch(r"\s*\d+\s*", memory) and int(memory) > 0:
                return {"bytes": int(memory) * 1024 ** 2, "source": "nvidia-smi:memory.total:first-gpu",
                        "name": name.strip() or "NVIDIA GPU 0"}
    except OSError:
        pass
    for device in devices:
        if device.get("device_local_bytes", 0) > 0:
            return {"bytes": device["device_local_bytes"], "source": "vulkan:device-local-heap", "name": device["name"]}
    raise LocalAIError("local-ai-no-gpu")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _parse_int(raw: str) -> int | None:
    try:
        return int(raw)
    except ValueError:
        return None


def _parse_float(raw: str) -> float | None:
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def _same_value(expected, observed) -> bool:
    if type(expected) is bool or type(observed) is bool:
        return type(expected) is type(observed) and expected == observed
    if type(expected) is int and type(observed) is int:
        return expected == observed
    if type(expected) in (int, float) and type(observed) in (int, float):
        return math.isclose(float(expected), float(observed), rel_tol=1e-6, abs_tol=1e-6)
    return type(expected) is type(observed) and expected == observed


def _query_slot_units(slot_names: list[str]) -> tuple[dict[str, dict[str, str]], list[str]]:
    if not slot_names:
        return {}, []
    units = [f"model-slot@{name}.service" for name in slot_names]

    def run_unit(command):
        code, output = _command(list(command), timeout=_SYSTEMCTL_SHOW_TIMEOUT)
        return subprocess.CompletedProcess(command, code, output)

    try:
        observed = systemctl(
            "show", *units, "--property=Id,LoadState,ActiveState,SubState,MainPID",
            runner=run_unit,
        )
    except LocalAIError as error:
        token = "service_query_timeout" if str(error) == "local-ai-command-timeout" else "service_not_found"
        return {}, [token]
    except (OSError, subprocess.TimeoutExpired):
        return {}, ["service_query_timeout"]
    if observed.returncode != 0 and not observed.stdout.strip():
        return {}, ["service_not_found"]
    by_unit: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for line in observed.stdout.splitlines():
        if not line.strip():
            if "Id" in current:
                by_unit[current["Id"]] = current
            current = {}
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            current[key] = value
    if "Id" in current:
        by_unit[current["Id"]] = current
    return {name: by_unit[f"model-slot@{name}.service"]
            for name in slot_names if f"model-slot@{name}.service" in by_unit}, []


def _proc_starttime(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        rparen = raw.rindex(")")
        fields = raw[rparen + 2:].split()
        return int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def _parse_launched_cmdline(raw: bytes) -> dict:
    tokens = [part.decode("utf-8", "replace") for part in raw.rstrip(b"\x00").split(b"\x00") if part]
    launched: dict = {key: None for key in _EFFECTIVE_LAUNCHED_KEYS}
    value_flags = {
        "-m": ("model", "basename"),
        "--model": ("model", "basename"),
        "-a": ("alias", "str"),
        "--alias": ("alias", "str"),
        "-c": ("ctx", "int"),
        "--ctx-size": ("ctx", "int"),
        "-np": ("parallel", "int"),
        "--parallel": ("parallel", "int"),
        "-fa": ("flash_attn", "str"),
        "--flash-attn": ("flash_attn", "str"),
        "-ctk": ("cache_type_k", "str"),
        "--cache-type-k": ("cache_type_k", "str"),
        "-ctv": ("cache_type_v", "str"),
        "--cache-type-v": ("cache_type_v", "str"),
        "-b": ("batch", "int"),
        "--batch-size": ("batch", "int"),
        "-ub": ("ubatch", "int"),
        "--ubatch-size": ("ubatch", "int"),
        "--cache-ram": ("cache_ram", "int"),
        "--pooling": ("pooling", "str"),
        "--reasoning": ("reasoning", "str"),
        "--reasoning-budget": ("reasoning_budget", "int"),
        "--reasoning-format": ("reasoning_format", "str"),
        "--host": ("host", "str"),
        "--port": ("port", "int"),
        "-ngl": ("gpu_layers", "int"),
        "--n-gpu-layers": ("gpu_layers", "int"),
        "--gpu-layers": ("gpu_layers", "int"),
        "--n-cpu-moe": ("n_cpu_moe", "int"),
        "-t": ("threads", "int"),
        "--threads": ("threads", "int"),
        "-tb": ("threads_batch", "int"),
        "--threads-batch": ("threads_batch", "int"),
        "--temp": ("temp", "float"),
        "--top-p": ("top_p", "float"),
        "--top-k": ("top_k", "int"),
        "--min-p": ("min_p", "float"),
        "--repeat-penalty": ("repeat_penalty", "float"),
        "--repeat-last-n": ("repeat_last_n", "int"),
        "--presence-penalty": ("presence_penalty", "float"),
        "--frequency-penalty": ("frequency_penalty", "float"),
        "--seed": ("seed", "int"),
        "-n": ("n_predict", "int"),
        "--n-predict": ("n_predict", "int"),
        "--chat-template": ("chat_template", "str"),
        "--rope-scaling": ("rope_scaling", "str"),
        "--rope-scale": ("rope_scale", "float"),
        "--rope-freq-base": ("rope_freq_base", "float"),
        "--rope-freq-scale": ("rope_freq_scale", "float"),
        "--yarn-orig-ctx": ("yarn_orig_ctx", "int"),
        "--yarn-ext-factor": ("yarn_ext_factor", "float"),
        "--yarn-attn-factor": ("yarn_attn_factor", "float"),
        "--yarn-beta-fast": ("yarn_beta_fast", "float"),
        "--yarn-beta-slow": ("yarn_beta_slow", "float"),
    }
    toggle_flags = {
        "--no-ui": ("no_ui", True),
        "--ui": ("no_ui", False),
        "--jinja": ("jinja", True),
        "--no-jinja": ("jinja", False),
        "--kv-offload": ("kv_offload", True),
        "-kvo": ("kv_offload", True),
        "--no-kv-offload": ("kv_offload", False),
        "-nkvo": ("kv_offload", False),
        "--mmap": ("mmap", True),
        "--no-mmap": ("mmap", False),
        "--cpu-moe": ("cpu_moe", True),
        "--swa-full": ("swa_full", True),
    }
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in toggle_flags:
            key, val = toggle_flags[tok]
            launched[key] = val
            i += 1
            continue
        flag, sep, inline_val = tok.partition("=")
        if flag in value_flags:
            if sep:
                raw_val = inline_val
            elif i + 1 < len(tokens):
                i += 1
                raw_val = tokens[i]
            else:
                i += 1
                continue
            key, kind = value_flags[flag]
            if kind == "basename":
                launched[key] = os.path.basename(raw_val) if raw_val else None
            elif kind == "str":
                launched[key] = raw_val
            elif kind == "int":
                launched[key] = _parse_int(raw_val)
            elif kind == "float":
                launched[key] = _parse_float(raw_val)
        i += 1
    return launched


def _read_proc_cmdline(pid: int) -> tuple[dict | None, str | None]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as source:
            raw = source.read(65536)
    except OSError:
        return None, "cmdline_unreadable"
    if not raw:
        return None, "cmdline_unreadable"
    return _parse_launched_cmdline(raw), None


def _loopback_target(host, port) -> tuple[str | None, str | None]:
    if type(port) is not int or not (1 <= port <= 65535):
        return None, "endpoint_unverified"
    if not isinstance(host, str) or not host:
        return None, "endpoint_unverified"
    if host in ("127.0.0.1", "0.0.0.0"):
        return "127.0.0.1", None
    if host in ("::1", "::"):
        return "[::1]", None
    try:
        address = IPv4Address(host)
    except ValueError:
        return None, "endpoint_unverified"
    if address.is_loopback:
        return str(address), None
    return None, "non_loopback_bind"


def _parse_props(data) -> dict | None:
    if not isinstance(data, dict):
        return None
    model_path = data.get("model_path")
    model = os.path.basename(model_path) if isinstance(model_path, str) and model_path else None
    alias = data.get("model_alias") if isinstance(data.get("model_alias"), str) else None
    dgs = data.get("default_generation_settings")
    raw_n_ctx = dgs.get("n_ctx") if isinstance(dgs, dict) else None
    ctx_per_slot = raw_n_ctx if type(raw_n_ctx) is int and raw_n_ctx > 0 else None
    raw_total_slots = data.get("total_slots")
    parallel = raw_total_slots if type(raw_total_slots) is int and raw_total_slots > 0 else None
    ctx_total = (ctx_per_slot * parallel) if (ctx_per_slot is not None and parallel is not None) else None
    ui = data.get("ui") if type(data.get("ui")) is bool else None
    is_sleeping = data.get("is_sleeping") if type(data.get("is_sleeping")) is bool else None
    build_info = data.get("build_info") if isinstance(data.get("build_info"), str) else None
    return {
        "model": model,
        "alias": alias,
        "ctx_total": ctx_total,
        "ctx_per_slot": ctx_per_slot,
        "parallel": parallel,
        "ui": ui,
        "is_sleeping": is_sleeping,
        "build_info": build_info,
    }


def _fetch_props(url_host: str, port: int, timeout: float) -> tuple[dict | None, str | None, bool]:
    url = f"http://{url_host}:{port}/props"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            body = response.read(_MAX_PROPS_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            return None, "props_auth_required", False
        if error.code == 503:
            try:
                body = error.read(_MAX_PROPS_BYTES + 1)
            except OSError:
                body = b""
            if b"loading" in body.lower():
                return None, None, True
            return None, "props_invalid_response", False
        return None, "props_invalid_response", False
    except (TimeoutError, urllib.error.URLError) as error:
        reason = error.reason if isinstance(error, urllib.error.URLError) else error
        if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
            return None, "props_timeout", False
        return None, "props_connection_refused", False
    except OSError:
        return None, "props_connection_refused", False
    if status in (401, 403):
        return None, "props_auth_required", False
    if status == 503:
        if b"loading" in body.lower():
            return None, None, True
        return None, "props_invalid_response", False
    if status != 200 or len(body) > _MAX_PROPS_BYTES:
        return None, "props_invalid_response", False
    try:
        payload = json.loads(body.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeError, ValueError, RecursionError):
        return None, "props_invalid_response", False
    served = _parse_props(payload)
    if served is None:
        return None, "props_invalid_response", False
    return served, None, False


def _compute_divergences(slot: dict, save: dict | None, served: dict | None, launched: dict | None) -> list[dict]:
    divergences: list[dict] = []

    def add(field: str, expected_source: str, expected, observed_source: str, observed, kind: str = "mismatch") -> None:
        divergences.append({
            "field": field,
            "expected_source": expected_source,
            "expected": expected,
            "observed_source": observed_source,
            "observed": observed,
            "kind": kind,
        })

    served_flagged: set[str] = set()
    if served is not None:
        if served["model"] is not None and (slot["model"] is None or slot["model"] != served["model"]):
            add("model", "configured", slot["model"], "served", served["model"])
            served_flagged.add("model")
        if slot.get("ctx") is not None and served["ctx_total"] is not None and slot["ctx"] != served["ctx_total"]:
            add("ctx", "configured", slot["ctx"], "served", served["ctx_total"])
            served_flagged.add("ctx")
        if slot.get("parallel") is not None and served["parallel"] is not None and slot["parallel"] != served["parallel"]:
            add("parallel", "configured", slot["parallel"], "served", served["parallel"])
            served_flagged.add("parallel")
        if slot.get("alias") is not None and served["alias"] is not None and slot["alias"] != served["alias"]:
            add("alias", "configured", slot["alias"], "served", served["alias"])
            served_flagged.add("alias")
        if slot.get("ui") is not None and served["ui"] is not None and slot["ui"] != served["ui"]:
            add("ui", "configured", slot["ui"], "served", served["ui"])
            served_flagged.add("ui")

    if launched is not None:
        if "model" not in served_flagged and launched["model"] is not None and (slot["model"] is None or slot["model"] != launched["model"]):
            add("model", "configured", slot["model"], "launched", launched["model"])
        if "ctx" not in served_flagged and slot.get("ctx") is not None and launched["ctx"] is not None and slot["ctx"] != launched["ctx"]:
            add("ctx", "configured", slot["ctx"], "launched", launched["ctx"])
        if "parallel" not in served_flagged and slot.get("parallel") is not None and launched["parallel"] is not None and slot["parallel"] != launched["parallel"]:
            add("parallel", "configured", slot["parallel"], "launched", launched["parallel"])
        if "alias" not in served_flagged and slot.get("alias") is not None and launched["alias"] is not None and slot["alias"] != launched["alias"]:
            add("alias", "configured", slot["alias"], "launched", launched["alias"])
        if "ui" not in served_flagged and slot.get("ui") is not None and launched["no_ui"] is not None:
            observed_ui = not launched["no_ui"]
            if observed_ui != slot["ui"]:
                add("ui", "configured", slot["ui"], "launched", observed_ui)
        for key in _LAUNCHED_CONFIG_FLAGS:
            expected = slot.get(key)
            observed = launched.get(key)
            if expected is not None and observed is not None and not _same_value(expected, observed):
                add(key, "configured", expected, "launched", observed)

    running_model = (served or {}).get("model") or (launched or {}).get("model")
    if (save is not None
            and launched is not None
            and running_model == slot["model"]
            and launched.get("pooling") is not None):
        gguf_pooling = save["sheet"].get("pooling_type")
        if type(gguf_pooling) is int:
            gguf_pooling = _GGUF_POOLING.get(gguf_pooling)
        if isinstance(gguf_pooling, str) and launched["pooling"] != gguf_pooling:
            add("pooling", "gguf", gguf_pooling, "launched", launched["pooling"], kind="override")

    return divergences


def _probe_live_slots(slot_entries: dict[str, tuple[dict, dict | None]]) -> dict[str, dict]:
    slot_names = list(slot_entries)
    stanzas, global_unavail = _query_slot_units(slot_names)
    per_slot: dict[str, dict] = {}
    targets: dict[str, tuple[str, int]] = {}
    starttimes: dict[str, tuple[int, int | None]] = {}

    for name in slot_names:
        unavail: list[str] = list(global_unavail)
        stanza = stanzas.get(name)
        active_state = stanza.get("ActiveState") if stanza is not None else None
        load_state = stanza.get("LoadState") if stanza is not None else None
        raw_pid = stanza.get("MainPID", "") if stanza is not None else ""
        main_pid = _parse_int(raw_pid) if raw_pid else None
        launched = None

        if stanza is not None and load_state == "not-found":
            unavail.append("service_not_found")
        elif stanza is None and not global_unavail:
            unavail.append("service_not_found")

        if main_pid is not None and main_pid > 0:
            start_before = _proc_starttime(main_pid)
            starttimes[name] = (main_pid, start_before)
            launched, cmd_unavail = _read_proc_cmdline(main_pid)
            if cmd_unavail is not None:
                unavail.append(cmd_unavail)
            if launched is not None:
                url_host, target_unavail = _loopback_target(launched.get("host"), launched.get("port"))
                if target_unavail is not None:
                    unavail.append(target_unavail)
                elif url_host is not None:
                    targets[name] = (url_host, launched["port"])
            else:
                unavail.append("endpoint_unverified")
        elif stanza is not None and active_state not in ("inactive", "failed", "activating"):
            unavail.append("main_pid_unavailable")

        per_slot[name] = {
            "active_state": active_state,
            "main_pid": main_pid,
            "launched": launched,
            "unavailable": unavail,
        }

    probe_results: dict[str, tuple[dict | None, str | None, bool]] = {}
    if targets:
        probe_lock = threading.Lock()
        threads: list[tuple[str, threading.Thread]] = []
        deadline = time.monotonic() + _PROPS_TOTAL_DEADLINE
        for name, (url_host, port) in targets.items():
            def worker(slot_name=name, h=url_host, p=port):
                remaining = max(0.05, min(_PROPS_REQUEST_TIMEOUT, deadline - time.monotonic()))
                result = _fetch_props(h, p, remaining)
                with probe_lock:
                    probe_results[slot_name] = result

            thread = threading.Thread(target=worker, daemon=True)
            threads.append((name, thread))
            thread.start()
        for _name, thread in threads:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                thread.join(remaining)
        for name in targets:
            with probe_lock:
                if name not in probe_results:
                    probe_results[name] = (None, "props_timeout", False)

    out: dict[str, dict] = {}
    for name, (slot, save) in slot_entries.items():
        state = per_slot[name]
        unavail = list(state["unavailable"])
        launched = state["launched"]
        served = None
        is_loading = False
        if name in probe_results:
            served, probe_unavail, is_loading = probe_results[name]
            if probe_unavail is not None:
                unavail.append(probe_unavail)
            pid, start_before = starttimes[name]
            start_after = _proc_starttime(pid)
            if start_before is not None and start_after != start_before:
                served = None
                is_loading = False
                unavail.append("process_changed")
        if served is not None:
            status = "running"
        elif is_loading or state["active_state"] == "activating":
            status = "loading"
        elif state["active_state"] in ("inactive", "failed") and state["main_pid"] == 0:
            status = "empty" if slot["model"] is None else "stopped"
        else:
            status = "unreachable"
        deduped_unavail: list[str] = []
        for token in unavail:
            if token in _UNAVAILABLE_TOKENS and token not in deduped_unavail:
                deduped_unavail.append(token)
        out[name] = {
            "status": status,
            "served": served,
            "launched": launched,
            "divergences": _compute_divergences(slot, save, served, launched),
            "unavailable": deduped_unavail,
        }
    return out


def card(local: dict, *, get_facts=None, probe_live: bool = True) -> dict:
    gpu = _gpu_memory()
    configured_card = local.get("card")
    if isinstance(configured_card, dict):
        name = configured_card.get("name")
        if isinstance(name, str) and name.strip():
            gpu["name"] = name.strip()
    seat = _seat_spec()
    slots = {}
    slot_entries: dict[str, tuple[dict, dict | None]] = {}
    for name in seat["roles"]:
        if name in seat["optional_slots"] and name not in local["slots"]:
            continue
        slot = _slot(local, name)
        model = slot["model"]
        facts = get_facts(model) if model is not None and get_facts is not None else None
        save = _save(local, model, slot=slot, facts=facts, get_facts=get_facts) if model is not None else None
        if save is not None and save["role"] != slot["role"]:
            raise LocalAIError("local-ai-slot-model-role-mismatch")
        slot_entries[name] = (slot, save)
        slots[name] = {"role": slot["role"], "model": slot["model"], "blocks": save["blocks"] if save else 0,
                       "held_gib": (save["file_bytes"] + save["kv_bytes"]) / GIB if save is not None else None,
                       "ctx": slot["ctx"], "port": slot["port"], "lan": slot["lan"],
                       "kv_bytes_per_ctx": save["kv_bytes_per_ctx"] if save else 0,
                       "kv_k_bytes_per_ctx": save["kv_k_bytes_per_ctx"] if save else 0,
                       "kv_v_bytes_per_ctx": save["kv_v_bytes_per_ctx"] if save else 0,
                       "embedding_length": save["sheet"].get("embedding_length") if save else None,
                       **{key: slot[key] for key in seat["engine_flags"] if slot[key] is not None}}
        if slot["mmproj"] is not None:
            slots[name]["mmproj"] = slot["mmproj"]
    if probe_live:
        try:
            effective_map = _probe_live_slots(slot_entries)
        except Exception:
            effective_map = {
                name: {"status": "unreachable", "served": None, "launched": None,
                       "divergences": [], "unavailable": ["service_query_timeout"]}
                for name in slot_entries
            }
        for name, effective in effective_map.items():
            slots[name]["effective"] = effective
    total = gpu["bytes"] // GIB
    used = sum(slot["blocks"] for slot in slots.values())
    return {"ok": True, "shelf": local["shelf"], "gpu": gpu, "total_blocks": total, "slots": slots,
            "free_blocks": max(0, total - used), "overcommitted_blocks": max(0, used - total),
            "formula": FORMULA, "kv_estimate": KV_ESTIMATE, "mutation_performed": False}


def _worker_drive_mounted() -> bool:
    # mountinfo field 5 is the mountpoint; escaped whitespace cannot match this path.
    with open("/proc/self/mountinfo", encoding="utf-8") as source:
        return any(len(fields := line.split()) > 4 and fields[4] == "/var/opt/hermes/workspace"
                   for line in source)


def _edition_card(local: dict) -> dict:
    value = local.get("card")
    value = value if isinstance(value, dict) else {}
    vram = value.get("vram_gib")
    tier = value.get("tier")
    return {"vram_gib": vram if type(vram) is int else None,
            "tier": tier if isinstance(tier, str) else None}


def memory(local: dict) -> dict:
    edition = local.get("edition")
    card_info = _edition_card(local)
    mounted = _worker_drive_mounted()
    on = edition == "memory" and mounted
    reason = (None if on else "not-chosen" if edition != "memory" else "drive_required")
    return {"ok": True, "edition": edition, "worker_drive_mounted": mounted, "card": card_info,
            "state": "on" if on else "off", "reason": reason}


def edition_check(local: dict, edition: str) -> dict:
    if edition == "none":
        return {"ok": True, "signal": None}
    if not _worker_drive_mounted():
        return {"ok": False, "signal": "drive_required"}
    # Memory Max is offered on any measured VRAM (his word 2026-12-01).
    try:
        _gpu_memory()
    except LocalAIError as error:
        if str(error) != "local-ai-no-gpu":
            raise
        return {"ok": False, "signal": "card-too-small"}
    return {"ok": True, "signal": None}


def apply(local: dict, name: str) -> dict:
    slot = _slot(local, name)
    operation = "stop" if slot["model"] is None else "restart"
    unit = f"model-slot@{name}.service"

    def run_unit(command, *, sudo=False):
        argv = ["/usr/bin/sudo", "-n", *command] if sudo else command
        code, output = _command(argv, timeout=60 if sudo else 15)
        return subprocess.CompletedProcess(argv, code, output)

    changed = systemctl(operation, unit, runner=lambda command: run_unit(command, sudo=True))
    observed = systemctl("show", unit, "--property=LoadState,ActiveState,SubState,MainPID,ExecMainStatus",
                         runner=run_unit)
    state = dict(line.split("=", 1) for line in observed.stdout.splitlines() if "=" in line)
    expected = "inactive" if operation == "stop" else "active"
    ok = changed.returncode == 0 and observed.returncode == 0 and state.get("ActiveState") == expected
    return {"ok": ok, "slot": name, "unit": unit, "operation": operation, "argv": changed.args,
            "state": state, "exit_code": changed.returncode, "state_exit_code": observed.returncode,
            "first_missing_signal": None if ok else "local-ai-slot-apply-state-refused",
            "mutation_performed": True}


def _engine_argv(local: dict, slot: dict, save: dict, selected: str) -> list[str]:
    seat = _seat_spec()
    server = str(appliance_runtime_path("model-engine"))
    host = slot.get("host") or ("0.0.0.0" if slot["lan"] else "127.0.0.1")
    role = slot["role"]
    allowed_params = seat["role_parameters"].get(role, frozenset())
    ngl = slot.get("gpu_layers") if "gpu_layers" in allowed_params else None
    argv = [server, "-m", str(_model_path(local["shelf"], slot["model"])),
            "-c", str(slot["ctx"]), "--port", str(slot["port"]),
            "--host", host, "-ngl", "all" if ngl is None else str(ngl),
            "--device", selected, "--fit", "off"]
    if "parallel" in allowed_params:
        argv.extend(["--parallel", str(slot.get("parallel") or 1)])
    if role in seat["mmproj_roles"]:
        argv.extend(["-mm", str(_model_path(local["shelf"], save["mmproj"]))])
    if role == "embedding":
        argv.append("--embedding")
    if role == "reranking":
        argv.append("--reranking")

    def emit(field: str, flag: str, default=None) -> None:
        if field not in allowed_params:
            return
        setting = slot.get(field)
        if setting is None:
            setting = default
        if setting is not None:
            argv.extend([flag, str(setting)])

    def emit_toggle(field: str, true_flag: str, false_flag: str) -> None:
        if field not in allowed_params:
            return
        setting = slot.get(field)
        if setting is True:
            argv.append(true_flag)
        elif setting is False:
            argv.append(false_flag)

    for field, flag in (("flash_attn", "-fa"), ("cache_type_k", "-ctk"),
                        ("cache_type_v", "-ctv"), ("alias", "-a"),
                        ("pooling", "--pooling"), ("reasoning", "--reasoning"),
                        ("reasoning_budget", "--reasoning-budget"),
                        ("reasoning_format", "--reasoning-format"),
                        ("cache_ram", "--cache-ram")):
        emit(field, flag)
    if "ui" in allowed_params and slot.get("ui") is False:
        argv.append("--no-ui")
    if "cpu_moe" in allowed_params and slot.get("cpu_moe") is True:
        argv.append("--cpu-moe")
    if "n_cpu_moe" in allowed_params:
        n_cpu_moe = slot.get("n_cpu_moe")
        if type(n_cpu_moe) is int and n_cpu_moe > 0:
            argv.extend(["--n-cpu-moe", str(n_cpu_moe)])
    emit_toggle("kv_offload", "--kv-offload", "--no-kv-offload")
    if "swa_full" in allowed_params and slot.get("swa_full") is True:
        argv.append("--swa-full")
    emit_toggle("mmap", "--mmap", "--no-mmap")
    for field, flag in (("threads", "-t"), ("threads_batch", "-tb")):
        if field in allowed_params:
            value = slot.get(field)
            if type(value) is int and value >= 1:
                argv.extend([flag, str(value)])
    # Ordering wall: --jinja/--no-jinja must precede --chat-template.
    emit_toggle("jinja", "--jinja", "--no-jinja")
    emit("chat_template", "--chat-template")
    for field, flag in (("rope_scaling", "--rope-scaling"),
                        ("rope_scale", "--rope-scale"),
                        ("rope_freq_base", "--rope-freq-base"),
                        ("rope_freq_scale", "--rope-freq-scale"),
                        ("yarn_orig_ctx", "--yarn-orig-ctx"),
                        ("yarn_ext_factor", "--yarn-ext-factor"),
                        ("yarn_attn_factor", "--yarn-attn-factor"),
                        ("yarn_beta_fast", "--yarn-beta-fast"),
                        ("yarn_beta_slow", "--yarn-beta-slow")):
        emit(field, flag)
    for field, flag in (("temp", "--temp"),
                        ("top_p", "--top-p"),
                        ("top_k", "--top-k"),
                        ("min_p", "--min-p"),
                        ("repeat_penalty", "--repeat-penalty"),
                        ("repeat_last_n", "--repeat-last-n"),
                        ("presence_penalty", "--presence-penalty"),
                        ("frequency_penalty", "--frequency-penalty"),
                        ("seed", "--seed"),
                        ("n_predict", "--n-predict")):
        emit(field, flag)
    batched = role in {"embedding", "reranking"}
    # One input is one physical batch; the engine's 512 default refuses longer ones.
    default_batch = slot["ctx"] if batched else None
    emit("batch", "-b", default_batch)
    emit("ubatch", "-ub", default_batch)
    return argv


def run(local: dict, name: str) -> dict:
    slot = _slot(local, name)
    if slot["model"] is None:
        return {"ok": True, "slot": name, "state": "empty", "mutation_performed": False}
    save = _save(local, slot["model"], slot=slot)
    if save["role"] != slot["role"]:
        raise LocalAIError("local-ai-slot-model-role-mismatch")
    devices = _vulkan_devices()
    if not devices:
        raise LocalAIError("local-ai-no-vulkan-gpu")
    server = str(appliance_runtime_path("model-engine"))
    code, output = _command([server, "--list-devices"])
    available = re.findall(r"^\s*(Vulkan\d+):\s*(.+)$", output, re.MULTILINE) if code == 0 else []
    selected = next((identifier for identifier, description in available
                     if any(device["name"] in description for device in devices)), None)
    if selected is None:
        raise LocalAIError("local-ai-no-vulkan-gpu")
    argv = _engine_argv(local, slot, save, selected)
    environment = {key: value for key, value in os.environ.items() if not key.startswith("LLAMA_ARG_")}
    # Native engine output streams to the caller; no retained log/receipt or CPU retry.
    os.execve(server, argv, environment)
    raise AssertionError("execve returned")


def _slot_arguments(payload: dict, transition, argv=None) -> list[str]:
    """Share selection between the front door's PIN gate and the stop."""
    arguments = payload.get("args")
    if argv and argv != arguments:
        # Harmonia's model-slot@.service still calls `local-ai slot run %i`.
        # Give that launcher its standing precedence, including over stdin.
        return list(argv) if len(argv) == 2 and argv[0] == "run" else []
    # The front door may pass a copy of payload.args as argv; the request
    # itself, not that copy, supplies the words for envelope calls.
    if arguments is not None:
        return arguments if isinstance(arguments, list) and all(isinstance(item, str) for item in arguments) else []
    parts = [part for part in re.split(r"[./:]", transition) if part] if isinstance(transition, str) else []
    operation = payload.get("action", payload.get("op", parts[-1] if parts else None))
    name = payload.get("slot")
    return [operation, name] if isinstance(operation, str) and isinstance(name, str) else []


def slot_action(*, argv=None, envelope=None) -> str:
    envelope = envelope if isinstance(envelope, dict) else {}
    payload = envelope.get("payload") if "schema" in envelope else envelope
    arguments = _slot_arguments(payload if isinstance(payload, dict) else {}, envelope.get("transition"), argv)
    if len(arguments) != 2 or arguments[0] not in {"apply", "run"} or arguments[1] not in _seat_spec()["roles"]:
        raise LocalAIError("local-ai-slot-arguments-invalid")
    return arguments[0]


def _optional_request(*fields: str) -> Request | None:
    try:
        return read(known_fields=fields, quiet_on_tty=True)
    except EnvelopeError as error:
        cause = error.__cause__
        # The reader refuses blank JSON on a pipe; local-ai treats it as
        # absence, just as before. Do not turn malformed input into absence.
        if isinstance(cause, json.JSONDecodeError) and not cause.doc.strip():
            return None
        if isinstance(cause, (OSError, UnicodeDecodeError)):
            raise cause from None  # preserve the former input observation signal
        raise


def _request(args: list[str]) -> tuple[list[str], Request | None]:
    request = _optional_request("args", "slot", "action", "op")
    if request is None:
        return _slot_arguments({}, None, args), None
    return _slot_arguments(request.payload, request.value.get("transition"), args), request


def main(verb: str, args=None) -> int:
    arguments = list(args or [])
    request = None
    started = time.monotonic()
    attempted = False
    action = verb
    name = None
    try:
        if verb in ("slot", "slot/apply", "slot/run"):
            if verb == "slot":
                arguments, request = _request(arguments)
            else:
                request = _optional_request("slot")
                supplied = request.payload.get("slot") if request else None
                arguments = [verb.rsplit("/", 1)[-1], supplied] if not arguments else []
            if len(arguments) != 2 or arguments[0] not in {"apply", "run"}:
                raise LocalAIError("local-ai-slot-arguments-invalid")
            action, name = arguments
            if not isinstance(name, str):
                raise LocalAIError("local-ai-slot-arguments-invalid")
            if name not in _seat_spec()["roles"]:
                raise LocalAIError("local-ai-slot-unknown")
            local = _config()
            _slot(local, name)
            attempted = action == "apply"
            reply = apply(local, name) if action == "apply" else run(local, name)
        elif verb == "edition":
            request = _optional_request("target", "args")
            payload = request.payload if request else {}
            if "target" in payload:
                arguments = [payload["target"]]
            elif "args" in payload:
                arguments = payload["args"]
            if isinstance(arguments, list) and arguments[:1] == ["check"]:
                arguments = arguments[1:] if len(arguments) == 2 else []
            if not isinstance(arguments, list) or len(arguments) != 1 or arguments[0] not in ("memory", "none"):
                raise LocalAIError("local-ai-edition-arguments-invalid")
            target = arguments[0]
            reply = edition_check({} if target == "none" else _config(), target)
        else:
            if arguments:
                raise LocalAIError("local-ai-read-arguments-invalid")
            request = _optional_request("known") if verb == "library" else _optional_request()
            local = _config()
            reply = card(local) if verb == "card" else memory(local) if verb == "memory" else library(local, request.payload.get("known") if request else None)
    except (LocalAIError, EnvelopeError, OSError, UnicodeError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        signal = str(error) if isinstance(error, (LocalAIError, EnvelopeError)) else "local-ai-observation-failed:" + type(error).__name__
        reply = {"ok": False, "first_missing_signal": nullable_signal(signal), "mutation_performed": attempted}
    if action == "apply":
        # Send the deed only, never config, model bytes or a body.
        try:
            from agathodaimon import _deed

            _deed.send(
                "sbin", "local-ai-slot-apply", reply["ok"],
                target=f"model-slot-{name}" if name in _seat_spec()["roles"] else "model-slot",
                duration_ms=int((time.monotonic() - started) * 1000),
                signal=receipt_signal(reply, "first_missing_signal", "none"),
            )
        except Exception:
            print("caduceus-deed-post-failed", file=sys.stderr)
    print(json.dumps(attach(reply, request) if request is not None else reply, separators=(",", ":")))
    return 0 if reply.get("ok", True) else 1
