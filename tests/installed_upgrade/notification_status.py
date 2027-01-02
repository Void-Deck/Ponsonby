# SPDX-License-Identifier: AGPL-3.0-only
"""Assertions for the public status tool in the installed notification journeys."""

from datetime import UTC, datetime
import json
import re
from time import monotonic, sleep

import event_trial as trial
from protocol import RehearsalError, require

TOOL = "get_notification_status"
PAIRING_TOOL = "get_notification_origin"
OMITTED = object()
REGISTRATIONS = ("registered", "unknown", "missing")
RFC3339_UTC = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"


def tool_request(hint=OMITTED, *, arguments=OMITTED):
    parameters = {"name": TOOL}
    if hint is not OMITTED:
        parameters["_meta"] = {"openai/session": hint}
    if arguments is not OMITTED:
        parameters["arguments"] = arguments
    return parameters


def require_tool(client, session, *, offered):
    tools = trial.result(client.rpc(session, "tools/list"), "notification status discovery").get("tools")
    require(isinstance(tools, list), "notification status discovery omitted the tool list")
    matching = [tool for tool in tools if tool.get("name") == TOOL]
    require(len(matching) == int(offered), "status tool discovery did not follow effective alert permission")
    if offered:
        schema = matching[0].get("inputSchema")
        require(isinstance(schema, dict) and schema.get("type") == "object" and
                schema.get("properties", {}) == {} and schema.get("required", []) == [] and
                schema.get("additionalProperties") is False,
                "status discovery did not describe a closed empty object")


def pairing(client, session, hint):
    parameters = {"name": PAIRING_TOOL, "arguments": {}, "_meta": {"openai/session": hint}}
    response = trial.result(client.rpc(session, "tools/call", parameters), "conversation pairing")
    require(not response.get("isError"), "conversation pairing returned a tool error")
    value = client.reader.tool_json(response)
    origin = value.get("origin")
    require(value.get("status") == "available" and isinstance(origin, str) and origin and hint not in origin,
            "conversation pairing did not return a private opaque code")
    return origin


def call(client, session, hint=OMITTED, *, arguments=OMITTED, private=(), allow_bad_request=False):
    reply = client.rpc(session, "tools/call", tool_request(hint, arguments=arguments),
                       allow_bad_request=allow_bad_request)
    rendered = json.dumps(reply, ensure_ascii=False)
    require(not any(marker and marker in rendered for marker in (*private, session.access, session.refresh)),
            "notification status exposed private synthetic data")
    return reply


def require_refused(client, session, hint, *, arguments=OMITTED, private=(), unavailable=True,
                    previous_catalog=False):
    reply = call(client, session, hint, arguments=arguments, private=private, allow_bad_request=previous_catalog)
    if reply is None:
        require(previous_catalog, "current notification status returned no JSON-RPC refusal")
        return
    if "error" in reply:
        trial.require_error(reply, "notification status refusal")
        return
    result = trial.result(reply, "notification status refusal")
    if result.get("isError") is True:
        return
    require(unavailable and client.reader.tool_json(result) == {"status": "unavailable", "events": []},
            "notification status call bypassed the refusal or exposed event status")


def utc_deadline(value):
    require(isinstance(value, str) and re.fullmatch(RFC3339_UTC, value, flags=re.ASCII) is not None,
            "notification status refreshBefore must be UTC with three fractional digits and suffix Z")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise RehearsalError("notification status deadline was not a valid time") from None


def expect(client, session, hint, registrations, *, stage, outcome="available", arguments=OMITTED,
           private=()):
    reply = call(client, session, hint, arguments=arguments, private=private)
    result = trial.result(reply, "notification status")
    require(result.get("isError") is not True, "approved notification status returned a tool error")
    value = client.reader.tool_json(result)
    require(isinstance(value, dict) and set(value) == {"status", "events"} and value["status"] == outcome,
            f"{stage}: expected notification status {outcome} with permitted event rows")
    rows = value["events"]
    require(isinstance(rows, list) and len(rows) == len(registrations), "wrong number of permitted status rows")
    subscriptions = {}
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"name", "registration", "subscriptions"},
                "notification status row omitted or disclosed extra fields")
        name = row["name"]
        require(isinstance(name, str) and name in registrations and name not in subscriptions,
                "notification status included a foreign, trial or duplicate feed")
        registration = row["registration"]
        expected = registrations[name]
        require(expected in REGISTRATIONS, f"{stage}: invalid expected registration state")
        require(registration in REGISTRATIONS, f"{stage}: expected {expected}, observed an invalid registration state")
        require(registration == expected, f"{stage}: expected registration {expected}, observed {registration}")
        entries = row["subscriptions"]
        require(isinstance(entries, list) and bool(entries) == (registration == "registered"),
                f"{stage}: registration {registration} returned an inconsistent subscription list")
        for entry in entries:
            fields = {"monitoring", "delivery", "refreshBefore"}
            if name == "ponsonby.appointment.reminder":
                fields.add("minutesBefore")
            require(isinstance(entry, dict) and set(entry) == fields,
                    "notification status entry omitted or disclosed extra fields")
            require(entry["monitoring"] in ("initializing", "ready", "unknown") and
                    entry["delivery"] in ("acknowledged", "unverified"),
                    "notification status entry misrepresented monitoring or delivery")
            if "minutesBefore" in fields:
                require(type(entry["minutesBefore"]) is int and 1 <= entry["minutesBefore"] <= 1440,
                        "notification status entry lacked a valid reminder lead")
            utc_deadline(entry["refreshBefore"])
        subscriptions[name] = entries
    return subscriptions


def single_subscription(entries, receipt, *, minutes=None):
    require(len(entries) == 1, "status calls repeated a subscription or lost its only registration")
    (entry,) = entries
    expiry = utc_deadline(entry["refreshBefore"])
    require(expiry == utc_deadline(receipt.get("refreshBefore")),
            "notification status changed or misreported the registration deadline")
    require(expiry > datetime.now(UTC), "notification status returned an expired registration")
    require(entry.get("minutesBefore") == minutes, "notification status changed the subscribed reminder lead")
    return entry


def await_observation(read_entry, *, monitoring, delivery, timeout=30):
    deadline = monotonic() + timeout
    while True:
        entry = read_entry()
        if (entry["monitoring"], entry["delivery"]) == (monitoring, delivery):
            return entry
        require(monotonic() < deadline, "notification status did not record the observed readiness and delivery outcome")
        sleep(0.1)
