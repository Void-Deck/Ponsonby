# SPDX-License-Identifier: AGPL-3.0-only
"""Reject duplicate keys while decoding a JSON object."""


def unique_json_fields(fields):
    document = dict(fields)
    if len(document) != len(fields):
        raise ValueError
    return document
