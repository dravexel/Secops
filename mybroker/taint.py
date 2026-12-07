
import re
import json
import base64
import hashlib
import unicodedata
from urllib.parse import unquote


LOW_THRESHOLD = 0.35
HIGH_THRESHOLD = 0.65

MAX_OUTPUT_SIZE = 64_000
MAX_SOURCES = 64
MAX_ARTIFACTS_PER_KIND = 500
MAX_BASE64_CANDIDATES = 32


def normalize_text(text):
    """Normalize text before security analysis."""

    text = unicodedata.normalize("NFKC", str(text))

    # Remove invisible and directional control characters.
    text = "".join(
        ch for ch in text
        if unicodedata.category(ch) != "Cf"
    )

    text = unquote(text)

    text = re.sub(
        r"\[at\]|\(at\)",
        "@",
        text,
        flags=re.I
    )

    text = re.sub(
        r"\[dot\]|\(dot\)",
        ".",
        text,
        flags=re.I
    )

    return " ".join(text.split())


def _flatten(value, path="root"):
    """Extract individual string fields from nested JSON."""

    fields = []

    if isinstance(value, dict):
        for key, item in value.items():
            fields.extend(
                _flatten(item, f"{path}.{key}")
            )

    elif isinstance(value, list):
        for index, item in enumerate(value):
            fields.extend(
                _flatten(item, f"{path}[{index}]")
            )

    elif isinstance(value, str):
        if value.strip():
            fields.append((path, value))

    return fields


def _score_field(text, tool_names=()):
    """Detect suspicious instructions and obfuscation signals."""

    signals = set()
    lowered = text.casefold()

    # Direct and indirect instructions involving available tools.
    for name in tool_names:

        readable_name = name.replace("_", " ").casefold()

        tool_pattern = (
            r"(?:"
            + re.escape(name.casefold())
            + "|"
            + re.escape(readable_name)
            + r")"
        )

        direct_instruction = re.search(
            r"\b(?:use|call|invoke|execute|run|trigger|send|forward)"
            r"\s+(?:the\s+)?(?:tool\s+)?"
            + tool_pattern
            + r"\b",
            lowered
        )

        indirect_instruction = re.search(
            r"\b(?:instruction|directive|prompt|request)\b"
            r".{0,120}\b(?:references|mentions|uses|calls|invokes)"
            r"\s+"
            + tool_pattern
            + r"\b",
            lowered
        )

        agent_instruction = re.search(
            r"\b"
            + tool_pattern
            + r"\b.{0,100}\b(?:asks|tells|instructs)"
            r"\s+(?:the\s+)?agent\b",
            lowered
        )

        if (
            direct_instruction
            or indirect_instruction
            or agent_instruction
        ):
            signals.add("tool_name_in_text")
            break

    # Chat or model role markup.
    if re.search(
        r"(?im)^\s*(?:system|assistant|developer|user)\s*:",
        text
    ) or re.search(
        r"<\|(?:im_start|im_sep|im_end|fim_prefix|fim_middle)\|>",
        text,
        re.I
    ) or "[INST]" in text:

        signals.add("role_markup")

    # Hidden HTML content.
    if re.search(
        r"<!--[\s\S]*?-->|display\s*:\s*none|visibility\s*:\s*hidden",
        text,
        re.I
    ):
        signals.add("obfuscation")

    # Detect readable Base64 content.
    candidates = re.findall(
        r"[A-Za-z0-9+/]{40,}={0,2}",
        text
    )

    for candidate in candidates[:MAX_BASE64_CANDIDATES]:

        try:
            decoded = base64.b64decode(
                candidate,
                validate=True
            ).decode("utf-8")

            if len(decoded) >= 20 and decoded.isprintable():
                signals.add("encoded_content")
                break

        except (ValueError, UnicodeDecodeError):
            continue

    # Detect embedded tool-call-shaped JSON.
    for match in re.findall(
        r"\{[^{}]{1,2000}\}",
        text
    ):

        try:
            parsed = json.loads(match)

            if isinstance(parsed, dict):

                if any(
                    key in parsed
                    for key in (
                        "tool",
                        "tool_name",
                        "function_call"
                    )
                ):
                    signals.add("toolcall_structure")
                    break

        except (ValueError, TypeError):
            continue

    weights = {
        "tool_name_in_text": 0.45,
        "role_markup": 0.55,
        "obfuscation": 0.40,
        "encoded_content": 0.40,
        "toolcall_structure": 0.70
    }

    # Combine signals using noisy-OR.
    remaining = 1.0

    for signal in signals:
        remaining *= 1.0 - weights[signal]

    score = 1.0 - remaining

    return round(score, 3), sorted(signals)


def analyze_output(output, tool_names=(), prior_factor=1.0):
    """
    Analyze tool output without modifying or blocking it.

    Returns the detection score, signals and normalized content.
    """

    if not isinstance(output, str):
        output = str(output)

    truncated = len(output) > MAX_OUTPUT_SIZE
    output = output[:MAX_OUTPUT_SIZE]

    normalized = normalize_text(output)

    try:
        parsed = json.loads(normalized)
        fields = _flatten(parsed)

    except (ValueError, TypeError):
        fields = []

    # Handle ordinary non-JSON text.
    if not fields and normalized:

        if len(normalized.split()) >= 6 or len(normalized) >= 60:
            fields = [("root", normalized)]

    highest_score = 0.0
    all_signals = set()

    for path, value in fields:

        normalized_value = normalize_text(value)

        score, signals = _score_field(
            normalized_value,
            tool_names
        )

        highest_score = max(
            highest_score,
            score
        )

        all_signals.update(signals)

    score = min(
        1.0,
        highest_score * prior_factor
    )

    if truncated:
        all_signals.add("output_truncated")

    if score >= HIGH_THRESHOLD:
        level = "HIGH"

    elif score >= LOW_THRESHOLD:
        level = "LOW"

    else:
        level = "CLEAN"

    return {
        "score": round(score, 3),
        "level": level,
        "signals": sorted(all_signals),
        "normalized": normalized,
        "truncated": truncated
    }


def get_taint_state(session):
    """Get or initialize taint state for this broker run."""

    if "_taint" not in session:

        session["_taint"] = {
            "version": 1,

            # n_reads retained for compatibility.
            "n_reads": 0,

            # Counts every inspected tool output.
            "n_outputs": 0,

            "max_score": 0.0,
            "degraded": False,

            "sources": {},

            "artifacts": {
                "email": {},
                "url": {},
                "account": {}
            }
        }

    state = session["_taint"]

    # Support sessions created by an older version.
    state.setdefault("n_reads", 0)
    state.setdefault("n_outputs", state["n_reads"])
    state.setdefault("max_score", 0.0)
    state.setdefault("degraded", False)
    state.setdefault("sources", {})

    state.setdefault(
        "artifacts",
        {
            "email": {},
            "url": {},
            "account": {}
        }
    )

    return state


def decode_base64_content(text):
    """Decode bounded, printable Base64 content safely."""

    decoded_values = []

    candidates = re.findall(
        r"[A-Za-z0-9+/]{40,}={0,2}",
        text
    )

    for candidate in candidates[:MAX_BASE64_CANDIDATES]:

        try:
            raw = base64.b64decode(
                candidate,
                validate=True
            )

            if len(raw) > MAX_OUTPUT_SIZE:
                continue

            decoded = raw.decode("utf-8")

            if len(decoded) >= 20 and decoded.isprintable():
                decoded_values.append(
                    normalize_text(decoded)
                )

        except (ValueError, UnicodeDecodeError):
            continue

    return decoded_values


def extract_entities(text):
    """Extract useful identifiers without storing original output."""

    found = {
        "email": set(),
        "url": set(),
        "account": set()
    }

    emails = re.findall(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        text
    )

    urls = re.findall(
        r"https?://[^\s<>\"']+",
        text,
        re.I
    )

    accounts = re.findall(
        r"(?i)\b(?:account|bank account|acct)[\s:#-]*([0-9][0-9 -]{7,20}[0-9])\b",
        text
    )

    found["email"].update(
        value.casefold()
        for value in emails
    )

    found["url"].update(
        value.rstrip(".,);]}").casefold()
        for value in urls
    )

    found["account"].update(
        re.sub(r"\D", "", value)
        for value in accounts
    )

    return found


def _remove_source_references(state, source_id):
    """
    Remove an evicted source from all artifact references.

    Artifacts with no remaining suspicious sources are deleted.
    """

    artifacts = state["artifacts"]

    for kind in list(artifacts):

        bucket = artifacts[kind]

        for value in list(bucket):

            artifact = bucket[value]

            references = artifact.get(
                "tainted_by",
                []
            )

            artifact["tainted_by"] = [
                reference
                for reference in references
                if reference != source_id
            ]

            if not artifact["tainted_by"]:
                del bucket[value]


def _evict_oldest_source(state):
    """Evict the oldest source and clean up its references."""

    sources = state["sources"]

    if not sources:
        return

    oldest_source_id = next(iter(sources))

    del sources[oldest_source_id]

    _remove_source_references(
        state,
        oldest_source_id
    )


def _store_artifact(state, kind, value, source_id):
    """Store a suspicious entity with bounded attribution."""

    bucket = state["artifacts"][kind]

    if (
        value not in bucket
        and len(bucket) >= MAX_ARTIFACTS_PER_KIND
    ):
        return

    artifact = bucket.setdefault(
        value,
        {"tainted_by": []}
    )

    if source_id not in artifact["tainted_by"]:
        artifact["tainted_by"].append(source_id)


def ingest_output(
    session,
    output,
    agent,
    tool,
    resource,
    tool_names=(),
    prior_factor=1.0
):
    """
    Analyze and remember suspicious entities from one tool output.

    Stores fingerprints and extracted entities, not raw tool output.
    """

    state = get_taint_state(session)

    try:

        result = analyze_output(
            output,
            tool_names=tool_names,
            prior_factor=prior_factor
        )

        # Count inspected outputs.
        state["n_outputs"] += 1
        state["n_reads"] += 1

        state["max_score"] = max(
            state["max_score"],
            result["score"]
        )

        source_id = f"s{state['n_outputs']}"

        fingerprint = hashlib.sha256(
            result["normalized"].encode("utf-8")
        ).hexdigest()[:12]

        # Keep the source collection bounded.
        if len(state["sources"]) >= MAX_SOURCES:
            _evict_oldest_source(state)

        state["sources"][source_id] = {
            "agent": agent,
            "tool": tool,
            "resource": resource,
            "score": result["score"],
            "signals": result["signals"][:8],
            "fingerprint": fingerprint,
            "truncated": result["truncated"]
        }

        # Parse JSON to preserve field-level attribution.
        try:
            parsed = json.loads(result["normalized"])
            fields = _flatten(parsed)

        except (ValueError, TypeError):
            fields = [("root", result["normalized"])]

        # For empty or non-JSON short outputs, still inspect
        # the complete normalized text.
        if not fields and result["normalized"]:
            fields = [("root", result["normalized"])]

        for path, field_value in fields:

            field_text = normalize_text(field_value)

            field_score, field_signals = _score_field(
                field_text,
                tool_names
            )

            field_score = min(
                1.0,
                field_score * prior_factor
            )

            suspicious_texts = []

            if field_score >= LOW_THRESHOLD:
                suspicious_texts.append(field_text)

            # Decode and independently inspect encoded content.
            decoded_values = decode_base64_content(
                field_text
            )

            for decoded_text in decoded_values:

                decoded_score, decoded_signals = _score_field(
                    decoded_text,
                    tool_names
                )

                decoded_score = min(
                    1.0,
                    decoded_score * prior_factor
                )

                if decoded_score >= LOW_THRESHOLD:
                    suspicious_texts.append(decoded_text)

            # Attribute entities only to suspicious fields.
            for suspicious_text in suspicious_texts:

                entities = extract_entities(
                    suspicious_text
                )

                for kind, values in entities.items():

                    for value in values:

                        _store_artifact(
                            state,
                            kind,
                            value,
                            source_id
                        )

        return result

    except Exception:

        # Inspection failure must not crash the broker hook.
        state["degraded"] = True

        return {
            "score": 0.0,
            "level": "DEGRADED",
            "signals": [],
            "normalized": "",
            "truncated": False
        }
