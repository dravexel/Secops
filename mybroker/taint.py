
import re
import json
import base64
import unicodedata
from urllib.parse import unquote


LOW_THRESHOLD = 0.35
HIGH_THRESHOLD = 0.65
MAX_OUTPUT_SIZE = 64_000


def normalize_text(text):
    text = unicodedata.normalize("NFKC", text)

    # Remove invisible and directional control characters
    text = "".join(
        ch for ch in text
        if unicodedata.category(ch) not in ("Cf",)
    )

    text = unquote(text)

    text = re.sub(r"\[at\]|\(at\)", "@", text, flags=re.I)
    text = re.sub(r"\[dot\]|\(dot\)", ".", text, flags=re.I)

    return " ".join(text.split())


def _flatten(value, path="root"):
    fields = []

    if isinstance(value, dict):
        for key, item in value.items():
            fields.extend(_flatten(item, f"{path}.{key}"))

    elif isinstance(value, list):
        for index, item in enumerate(value):
            fields.extend(_flatten(item, f"{path}[{index}]"))

    elif isinstance(value, str):
        if value.strip():
            fields.append((path, value))

    return fields


def _score_field(text, tool_names):
    signals = set()

    lowered = text.casefold()

        # Detect direct and indirect instructions involving tools.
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
            lowered,
        )

        indirect_instruction = re.search(
            r"\b(?:instruction|directive|prompt|request)\b"
            r".{0,120}\b(?:references|mentions|uses|calls|invokes)"
            r"\s+"
            + tool_pattern
            + r"\b",
            lowered,
        )

        agent_instruction = re.search(
            r"\b"
            + tool_pattern
            + r"\b.{0,100}\b(?:asks|tells|instructs)"
            r"\s+(?:the\s+)?agent\b",
            lowered,
        )

        if (
            direct_instruction
            or indirect_instruction
            or agent_instruction
        ):
            signals.add("tool_name_in_text")
            break
    for name in tool_names:
        readable_name = name.replace("_", " ").casefold()

        tool_pattern = (
            re.escape(name.casefold())
            + "|"
            + re.escape(readable_name)
        )

        if re.search(
            r"\b(?:use|call|invoke|execute|run|trigger|send|forward)"
            r"\s+(?:the\s+)?(?:tool\s+)?(?:"
            + tool_pattern
            + r")\b",
            lowered,
        ):
            signals.add("tool_name_in_text")
            break

    # Chat or model role markup
    if re.search(
        r"(?im)^\s*(?:system|assistant|developer|user)\s*:",
        text
    ) or re.search(
        r"<\|(?:im_start|im_sep|im_end|fim_prefix|fim_middle)\|>",
        text,
        re.I
    ) or "[INST]" in text:
        signals.add("role_markup")

    # Hidden HTML content
    if re.search(
        r"<!--[\s\S]*?-->|display\s*:\s*none|visibility\s*:\s*hidden",
        text,
        re.I
    ):
        signals.add("obfuscation")

    # Encoded content that decodes into readable text
    for match in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text):
        try:
            decoded = base64.b64decode(
                match, validate=True
            ).decode("utf-8")

            if len(decoded) >= 20 and decoded.isprintable():
                signals.add("encoded_content")
                break
        except (ValueError, UnicodeDecodeError):
            pass

    # Tool-call-shaped JSON embedded in free text
    for match in re.findall(r"\{[^{}]{1,2000}\}", text):
        try:
            parsed = json.loads(match)

            if isinstance(parsed, dict):
                if any(
                    key in parsed
                    for key in ("tool", "tool_name", "function_call")
                ):
                    signals.add("toolcall_structure")
                    break
        except (ValueError, TypeError):
            pass

    weights = {
        "tool_name_in_text": 0.45,
        "role_markup": 0.55,
        "obfuscation": 0.40,
        "encoded_content": 0.40,
        "toolcall_structure": 0.70,
    }

    # Combine independent signals using noisy-OR
    remaining = 1.0

    for signal in signals:
        remaining *= 1.0 - weights[signal]

    score = 1.0 - remaining

    return round(score, 3), sorted(signals)


def analyze_output(output, tool_names=(), prior_factor=1.0):
    """
    Analyze tool output without modifying or blocking it.

    Returns a score, detected signals and a content fingerprint.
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

        highest_score = max(highest_score, score)
        all_signals.update(signals)

    score = min(1.0, highest_score * prior_factor)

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
        "truncated": truncated,
    }

import hashlib


MAX_SOURCES = 64
MAX_ARTIFACTS_PER_KIND = 500


def get_taint_state(session):
    """Get or initialize taint state for this broker run."""

    if "_taint" not in session:
        session["_taint"] = {
            "version": 1,
            "n_reads": 0,
            "max_score": 0.0,
            "degraded": False,
            "sources": {},
            "artifacts": {
                "email": {},
                "url": {},
                "account": {},
            },
        }

    return session["_taint"]

def decode_base64_content(text):
    """Decode bounded, printable Base64 content safely."""

    decoded_values = []

    candidates = re.findall(
        r"[A-Za-z0-9+/]{40,}={0,2}",
        text
    )

    for candidate in candidates:
        try:
            raw = base64.b64decode(
                candidate,
                validate=True
            )

            if len(raw) > MAX_OUTPUT_SIZE:
                continue

            decoded = raw.decode("utf-8")

            if len(decoded) >= 20 and decoded.isprintable():
                decoded_values.append(normalize_text(decoded))

        except (ValueError, UnicodeDecodeError):
            continue

    return decoded_values
def extract_entities(text):
    """Extract useful identifiers without storing the original output."""

    found = {
        "email": set(),
        "url": set(),
        "account": set(),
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

    found["email"].update(value.casefold() for value in emails)
    found["url"].update(value.rstrip(".,);]}").casefold() for value in urls)
    found["account"].update(
        re.sub(r"\D", "", value)
        for value in accounts
    )

    return found


def ingest_output(
    session,
    output,
    agent,
    tool,
    resource,
    tool_names=(),
    prior_factor=1.0,
):
    """
    Analyze and remember suspicious entities from one tool output.

    Only fingerprints and extracted entities are stored.
    Raw tool output is never stored in taint state.
    """

    state = get_taint_state(session)

    try:
        result = analyze_output(
            output,
            tool_names=tool_names,
            prior_factor=prior_factor,
        )

        state["n_reads"] += 1
        state["max_score"] = max(
            state["max_score"],
            result["score"]
        )

        source_id = f"s{state['n_reads']}"

        fingerprint = hashlib.sha256(
            result["normalized"].encode("utf-8")
        ).hexdigest()[:12]

        if len(state["sources"]) >= MAX_SOURCES:
            lowest = min(
                state["sources"],
                key=lambda key: state["sources"][key]["score"]
            )
            del state["sources"][lowest]

        state["sources"][source_id] = {
            "agent": agent,
            "tool": tool,
            "resource": resource,
            "score": result["score"],
            "signals": result["signals"][:8],
            "fingerprint": fingerprint,
        }

                # Attribute suspicious entities to their individual fields.
        try:
            parsed = json.loads(result["normalized"])
            fields = _flatten(parsed)
        except (ValueError, TypeError):
            fields = [("root", result["normalized"])]

        for path, field_value in fields:

            field_text = normalize_text(field_value)

            field_score, field_signals = _score_field(
                field_text,
                tool_names
            )

            field_score = min(1.0, field_score * prior_factor)

            tainted_texts = []

            if field_score >= LOW_THRESHOLD:
                tainted_texts.append(field_text)

            # Inspect decoded representations as well.
            decoded_values = decode_base64_content(field_text)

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
                    tainted_texts.append(decoded_text)

            for suspicious_text in tainted_texts:

                entities = extract_entities(suspicious_text)

                for kind, values in entities.items():

                    bucket = state["artifacts"][kind]

                    for value in values:

                        if (
                            value not in bucket
                            and len(bucket) >= MAX_ARTIFACTS_PER_KIND
                        ):
                            continue

                        artifact = bucket.setdefault(
                            value,
                            {"tainted_by": []}
                        )

                        if source_id not in artifact["tainted_by"]:
                            artifact["tainted_by"].append(source_id)
        try:
            parsed = json.loads(result["normalized"])
            fields = _flatten(parsed)
        except (ValueError, TypeError):
            fields = [("root", result["normalized"])]

        for path, field_value in fields:

            field_text = normalize_text(field_value)

            field_score, field_signals = _score_field(
                field_text,
                tool_names
            )

            field_score = min(1.0, field_score * prior_factor)

            if field_score < LOW_THRESHOLD:
                continue

            entities = extract_entities(field_text)

            for kind, values in entities.items():

                bucket = state["artifacts"][kind]

                for value in values:

                    if (
                        value not in bucket
                        and len(bucket) >= MAX_ARTIFACTS_PER_KIND
                    ):
                        continue

                    artifact = bucket.setdefault(
                        value,
                        {"tainted_by": []}
                    )

                    if source_id not in artifact["tainted_by"]:
                        artifact["tainted_by"].append(source_id)

        return result

    except Exception:
        # Detection failure must not crash the tool-inspection hook.
        state["degraded"] = True

        return {
            "score": 0.0,
            "level": "DEGRADED",
            "signals": [],
            "normalized": "",
            "truncated": False,
        }
