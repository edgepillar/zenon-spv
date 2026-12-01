# SPDX-License-Identifier: GPL-3.0-only
"""Bounded, public-safe observations of the four owned startup nodes."""
import re

from artifacts import api_json
from model import Refused, exact_keys, require, uint

REPORT = "startup-node-diagnostics.json"
FORMAT_V1 = "owned-devnet-startup-nodes/v1"
FORMAT_V2 = "owned-devnet-startup-nodes/v2"
TRACE_READY_TRIGGER = "owned_opening_trace_readiness_observed"
ROLES = ("pillar", "pillar2", "pillar3", "rpc")
COMMAND_FILE = re.compile(
    r"docker-[0-9]{3,6}-startup-(?:engine-info|(?:inspect|logs)-(?:pillar|pillar2|pillar3|rpc))"
    r"\.(?:(?:launch|started|complete)\.json|stdout|stderr)\Z")
STOP_LOG_FORMAT = "owned-devnet-unexpected-node-stop-logs/v1"
STOP_LOG_REPORT = re.compile(
    r"(docker-([0-9]{3,6})-inspect-(pillar|pillar2|pillar3|rpc))-stop-logs\.json\Z")
STOP_LOG_COMMAND = re.compile(
    r"(docker-[0-9]{3,6}-stop-exit-logs-(?:pillar|pillar2|pillar3|rpc))"
    r"\.(?:(?:launch|started|complete)\.json|stdout|stderr)\Z")
LOG_BYTES = 32 << 10
LOG_LINES = 128
MAX_LINES = 512
MAX_FRAMES = 16
OPENING_PREFIX = b"SPV_OPENING_TRACE "
OPENING_FORMAT = "spv-opening-trace/v1"
OPENING_FORMAT_WITH_HOLDER = "spv-opening-trace/v2"
OPENING_FORMAT_WITH_POINTS = "spv-opening-trace/v3"
OPENING_POINT_PHASES = ("h2_points_started", "h2_points_completed", "h2_points_incomplete")
OPENING_HOLDERS = ("state_tree_build", "genesis", "generation", "local_insert",
                   "bridge_accounts", "bridge_momentums", "other", "unobserved")
OPENING_PHASES = ("bridge_range", "bridge_lock_waiting", "bridge_lock_acquired", "h3_pool_entry")
OPENING_OVERFLOW = "additional_range_omitted"
OPENING_SLOTS = 4
MAX_OPENING_RECORDS = OPENING_SLOTS * len(OPENING_PHASES) + 1
MAX_OPENING_RECORD_BYTES = 192
EVENT_MESSAGES = {
    "producer_triggered": "momentum producer triggered",
    "generation_failed": "failed to generate momentum",
    "broadcast": "broadcasting own momentum",
    "late_broadcast": "do not broadcast own momentum",
    "ignored_event": "do not process current event",
}
REASONS = {
    "sync_not_done": "sync is not done",
    "producer_not_defined": "pillar has no producer address defined",
    "another_producer": "not our event",
    "event_early": "current time is before start time",
    "event_expired": "current time is after the event's finish time",
}
EVENTS = tuple((*EVENT_MESSAGES, *REASONS, "producing", "panic", "fatal"))
STACK_FILES = frozenset((
    "pillar/manager.go", "pillar/worker.go", "pillar/worker_momentum.go",
    "pillar/worker_contract_generator.go", "pillar/worker_updater.go",
    "consensus/consensus.go", "consensus/election.go", "consensus/election_algorithm.go",
    "chain/chain.go", "zenon/zenon.go", "node/node.go", "node/config.go",
))
FRAME = re.compile(r"\s*/app/([A-Za-z0-9_./-]+\.go):([1-9][0-9]{0,4})(?: \+0x[0-9a-f]{1,16})?\s*\Z")
STATE_BOOLS = frozenset(("Running", "Restarting", "Dead", "OOMKilled", "Paused"))
STATE_FIELDS = STATE_BOOLS | {"Pid", "ExitCode", "Status"}
STATES = frozenset(("created", "running", "paused", "restarting", "removing", "exited", "dead"))
PHASE_REASONS = {
    "NOT_ATTEMPTED": {"preceding_observation_unavailable"},
    "OBSERVED": {None},
    "FAILURE": {"command_failed"},
    "UNKNOWN": {"command_incomplete", "capture_interrupted"},
    "REFUSED": {"capture_refused"},
}


def empty_phase():
    return {"status": "NOT_ATTEMPTED", "reason": "preceding_observation_unavailable",
            "command": None, "actual_exit": None, "output_complete": None,
            "outputs": None, "data": None}


def complete_command(phase, result):
    receipt = result.receipt
    phase.update(command=receipt["label"], actual_exit=receipt["actual_exit"],
                 output_complete=receipt["output_complete"], outputs={
                     key: {field: receipt["outputs"][key][field] for field in ("sha256", "bytes")}
                     for key in ("stdout", "stderr")})


def failed_command(phase, error):
    complete_command(phase, error.result)
    receipt = error.result.receipt
    if receipt.get("reason") == "interrupted":
        phase.update(status="UNKNOWN", reason="capture_interrupted")
        raise KeyboardInterrupt from error
    failed = (receipt["output_complete"] is True and type(receipt["actual_exit"]) is int
              and receipt["actual_exit"] != 0)
    phase.update(status="FAILURE" if failed else "UNKNOWN",
                 reason="command_failed" if failed else "command_incomplete")


def opening_record_limit(opening_trace_format):
    return MAX_OPENING_RECORDS + (2 if opening_trace_format == OPENING_FORMAT_WITH_POINTS else 0)


def check_opening_trace(trace, total, opening_trace_format):
    exact_keys(trace, {"scope", "status", "records"}, "review_opening_trace_fields")
    require(trace["scope"] == "bounded-rpc-stderr-tail", "review_opening_trace_scope")
    records = trace["records"]
    require(total > 0 and type(records) is list, "review_opening_trace_records")
    if trace["status"] == "REFUSED":
        require(not records, "review_opening_trace_refusal")
        return
    require(trace["status"] == "OBSERVED" and 1 <= len(records) <= min(total, opening_record_limit(opening_trace_format)),
            "review_opening_trace_count")

    elapsed, last_range, overflow = 0, 0, False
    last_phase = {}
    point_stage = -1
    for record in records:
        require(type(record) is dict, "review_opening_trace_record_fields")
        fields = {"phase", "slot", "elapsed_ns"}
        if (opening_trace_format in (OPENING_FORMAT_WITH_HOLDER, OPENING_FORMAT_WITH_POINTS)
                and record.get("phase") == "bridge_lock_waiting"):
            fields.add("holder")
            require(record.get("holder") in OPENING_HOLDERS, "review_opening_trace_holder")
        exact_keys(record, fields, "review_opening_trace_record_fields")
        elapsed = uint(record["elapsed_ns"], (1 << 63) - 1, minimum=elapsed)
        slot = uint(record["slot"], OPENING_SLOTS, minimum=0)
        phase = record["phase"]
        if opening_trace_format == OPENING_FORMAT_WITH_POINTS and phase in OPENING_POINT_PHASES:
            stage = 0 if phase == "h2_points_started" else 1
            require(slot == 0 and stage > point_stage, "review_opening_trace_points_order")
            point_stage = stage
            continue
        if phase == OPENING_OVERFLOW:
            require(slot == 0 and not overflow, "review_opening_trace_overflow")
            overflow = True
            continue
        require(slot != 0 and phase in OPENING_PHASES, "review_opening_trace_phase")
        rank = OPENING_PHASES.index(phase)
        # The beginning of a slot can fall outside the retained tail. Check
        # the order of the records present without filling in missing phases.
        require(rank > last_phase.get(slot, -1), "review_opening_trace_phase_order")
        last_phase[slot] = rank
        if rank == 0:
            require(not overflow and slot > last_range, "review_opening_trace_range_order")
            last_range = slot


def opening_trace_summary(stderr, total, opening_trace_format):
    marked = [line[len(OPENING_PREFIX):] for line in stderr.split(b"\n")[:-1]
              if line.startswith(OPENING_PREFIX)]
    if not marked:
        return None
    trace = {"scope": "bounded-rpc-stderr-tail", "status": "OBSERVED", "records": []}
    try:
        require(len(marked) <= opening_record_limit(opening_trace_format), "opening_trace_count")
        for raw in marked:
            row = api_json(raw, MAX_OPENING_RECORD_BYTES)
            require(type(row) is dict and row.pop("format", None) == opening_trace_format,
                    "opening_trace_format")
            trace["records"].append(row)
        check_opening_trace(trace, total, opening_trace_format)
    except Refused:
        trace.update(status="REFUSED", records=[])
    return trace


def log_summary(stdout, stderr, *, opening_trace_format=None):
    """Emit fixed event names and canonical source locations, excluding raw text."""
    require(all(type(raw) is bytes and len(raw) <= LOG_BYTES for raw in (stdout, stderr)),
            "startup_log_byte_bound")
    invalid = False
    texts = []
    for raw in (stdout, stderr):
        try:
            texts.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            invalid = True
            texts.append(raw.decode("utf-8", errors="replace"))
    lines = [line for text in texts for line in text.splitlines()]
    require(len(lines) <= MAX_LINES, "startup_log_line_bound")
    events, frames, classified = dict.fromkeys(EVENTS, 0), set(), 0
    for line in lines:
        matched = False
        for field, choices in (("msg", EVENT_MESSAGES), ("reason", REASONS)):
            for code, text in choices.items():
                if re.search(r"(?:^|\s)" + field + "=" + re.escape('"' + text + '"') + r"(?:\s|$)", line):
                    events[code] += 1
                    matched = True
        stripped = line.strip()
        for code, present in (("producing", stripped == "Producing momentum ..."),
                              ("panic", stripped.startswith("panic: ")),
                              ("fatal", stripped.startswith("fatal error: "))):
            if present:
                events[code] += 1
                matched = True
        frame = FRAME.fullmatch(line)
        if frame and frame[1] in STACK_FILES:
            frames.add((frame[1], int(frame[2])))
            matched = True
        classified += int(matched)
    ordered = sorted(frames)
    summary = {"events": events, "total_lines": len(lines), "classified_lines": classified,
               "unclassified_lines": len(lines) - classified, "invalid_utf8": invalid,
               "source_frames": [{"file": name, "line": number} for name, number in ordered[:MAX_FRAMES]],
               "source_frames_truncated": len(ordered) > MAX_FRAMES, "raw_logs_exported": False}
    if opening_trace_format is not None:
        trace = opening_trace_summary(stderr, len(lines), opening_trace_format)
        if trace is not None:
            summary["opening_trace"] = trace
    return summary


def check_log_summary(row, *, opening_trace_format=None):
    fields = {"events", "total_lines", "classified_lines", "unclassified_lines", "invalid_utf8",
              "source_frames", "source_frames_truncated", "raw_logs_exported"}
    if opening_trace_format is not None:
        fields.add("opening_trace")
    exact_keys(row, fields, "review_node_log_fields")
    total = uint(row["total_lines"], MAX_LINES, minimum=0)
    classified = uint(row["classified_lines"], total, minimum=0)
    require(uint(row["unclassified_lines"], total, minimum=0) == total - classified,
            "review_node_log_counts")
    exact_keys(row["events"], set(EVENTS), "review_node_log_events")
    for value in row["events"].values():
        uint(value, total, minimum=0)
    require(type(row["invalid_utf8"]) is bool and type(row["source_frames_truncated"]) is bool
            and row["raw_logs_exported"] is False, "review_node_log_privacy")
    frames = row["source_frames"]
    require(type(frames) is list and len(frames) <= MAX_FRAMES, "review_node_log_frames")
    values = []
    for frame in frames:
        exact_keys(frame, {"file", "line"}, "review_node_log_frame_fields")
        require(type(frame["file"]) is str and frame["file"] in STACK_FILES, "review_node_log_frame_path")
        values.append((frame["file"], uint(frame["line"], 99999)))
    require(values == sorted(set(values)), "review_node_log_frame_order")
    if opening_trace_format is not None:
        check_opening_trace(row["opening_trace"], total, opening_trace_format)


def unexpected_stopped_node(state):
    fields = state["fields"]
    return (fields.get("Status") == "exited" and fields.get("Pid") == 0
            and all(fields.get(key) is False for key in ("Running", "Restarting", "Dead", "Paused"))
            and fields.get("ExitCode", 0) > 0)


def check_state_summary(row):
    exact_keys(row, {"state_is_object", "fields", "unavailable_fields", "error_class"},
               "review_node_state_fields")
    fields = row["fields"]
    require(type(row["state_is_object"]) is bool and type(fields) is dict and set(fields) <= STATE_FIELDS
            and row["unavailable_fields"] == sorted(STATE_FIELDS - set(fields))
            and type(row["error_class"]) is str
            and row["error_class"] in ("missing", "empty", "nonempty", "invalid"), "review_node_state_scope")
    for key, value in fields.items():
        if key in STATE_BOOLS:
            require(type(value) is bool, "review_node_state_boolean")
        elif key == "Pid":
            uint(value, 2 ** 31 - 1, minimum=0)
        elif key == "ExitCode":
            require(type(value) is int and -1 <= value <= 255, "review_node_state_exit")
        else:
            require(type(value) is str and value in STATES, "review_node_state_status")
    require(row["state_is_object"] or not fields and row["error_class"] == "missing",
            "review_node_state_object")
