# SPDX-License-Identifier: AGPL-3.0-only

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "setup" / "bundle"), str(ROOT / "deploy")]

from first_install.stack import Sending
from sending import configure_sending, configured_sending, requested_sending
from submission import private_gateway, suggested_host

MAIL_NETWORK_ID = "a" * 64
FOREIGN_NETWORK_ID = "a" * 63 + "b"
SUBMISSION_ALIAS = "postfix-mailcow"
ISSUER = "login.example.test"
STORE_ID = "c" * 64
APPROVED_SENDING = "x-ponsonby-approved-sending"
PRIVATE_GATEWAY = "172.21.94.1"
PRIVATE_SUBNET = "172.21.94.0/24"


def container(identity="1", *, running=True, network_id=MAIL_NETWORK_ID, **names):
    return {
        "Id": identity * 64,
        "State": {"Running": running},
        "NetworkSettings": {
            "Networks": {"mail-client": {"NetworkID": network_id, **names}},
        },
    }



def bridge(*ipam_config):
    return {
        "Id": MAIL_NETWORK_ID,
        "Driver": "bridge",
        "Scope": "local",
        "IPAM": {"Config": list(ipam_config)},
    }


class PrivateGatewayTests(unittest.TestCase):
    def test_accepts_the_shared_canonical_rfc1918_gateway_on_the_observed_bridge(self):
        for subnet, gateway in (
            ("10.79.0.0/24", "10.79.0.1"),
            ("172.21.94.0/24", PRIVATE_GATEWAY),
            ("192.168.43.0/24", "192.168.43.1"),
        ):
            with self.subTest(subnet=subnet):
                network = bridge(
                    {"Subnet": "fd12:ab34::/64", "Gateway": "fd12:ab34::1"},
                    {"Subnet": subnet, "Gateway": gateway},
                )
                original = json.dumps(network)
                self.assertEqual(private_gateway(gateway, gateway, MAIL_NETWORK_ID, network), gateway)
                self.assertEqual(json.dumps(network), original)

    def test_requires_both_existing_connections_to_use_the_gateway(self):
        network = bridge({"Subnet": PRIVATE_SUBNET, "Gateway": PRIVATE_GATEWAY})
        for imaps, https in (
            (PRIVATE_GATEWAY, "webmail.example.invalid"),
            ("imap.example.invalid", PRIVATE_GATEWAY),
            (PRIVATE_GATEWAY, "172.21.94.2"),
            ("172.21.94.2", "172.21.94.2"),
            ("172.021.94.1", "172.021.94.1"),
            ("", ""),
        ):
            with self.subTest(imaps=imaps, https=https):
                self.assertEqual(private_gateway(imaps, https, MAIL_NETWORK_ID, network), "")

    def test_requires_the_exact_local_bridge_and_unambiguous_ipam_evidence(self):
        entry = {"Subnet": PRIVATE_SUBNET, "Gateway": PRIVATE_GATEWAY}
        network = bridge(entry)
        for network_id, evidence in (
            ("", network | {"Id": ""}),
            (MAIL_NETWORK_ID, network | {"Id": FOREIGN_NETWORK_ID}),
            (MAIL_NETWORK_ID, network | {"Id": MAIL_NETWORK_ID[:-1]}),
            (MAIL_NETWORK_ID, network | {"Driver": "macvlan"}),
            (MAIL_NETWORK_ID, network | {"Scope": "swarm"}),
            (MAIL_NETWORK_ID, network | {"IPAM": {"Config": entry}}),
            (MAIL_NETWORK_ID, bridge()),
            (MAIL_NETWORK_ID, bridge({"Gateway": PRIVATE_GATEWAY})),
            (MAIL_NETWORK_ID, bridge({"Subnet": "172.21.95.0/24", "Gateway": PRIVATE_GATEWAY})),
            (MAIL_NETWORK_ID, bridge(entry, {"Subnet": "10.79.0.0/24", "Gateway": "10.79.0.1"})),
        ):
            with self.subTest(network_id=network_id, evidence=evidence):
                self.assertEqual(private_gateway(PRIVATE_GATEWAY, PRIVATE_GATEWAY, network_id, evidence), "")

    def test_refuses_other_address_ranges_even_with_matching_bridge_metadata(self):
        for subnet, gateway in (
            ("127.0.0.0/8", "127.0.0.1"),
            ("100.64.0.0/24", "100.64.0.1"),
            ("169.254.0.0/24", "169.254.0.1"),
            ("192.0.2.0/24", "192.0.2.1"),
            ("fd12:ab34::/64", "fd12:ab34::1"),
        ):
            with self.subTest(subnet=subnet):
                network = bridge({"Subnet": subnet, "Gateway": gateway})
                self.assertEqual(private_gateway(gateway, gateway, MAIL_NETWORK_ID, network), "")


class SubmissionSuggestionTests(unittest.TestCase):
    def test_uses_alias_or_dns_name_on_one_running_endpoint(self):
        for names in (
            {"Aliases": ["another-service", SUBMISSION_ALIAS]},
            {"Aliases": None, "DNSNames": [SUBMISSION_ALIAS]},
            {"Aliases": [SUBMISSION_ALIAS], "DNSNames": [SUBMISSION_ALIAS]},
        ):
            with self.subTest(names=names):
                endpoints = [
                    container("2", running=False, Aliases=[SUBMISSION_ALIAS]),
                    container("3", network_id=FOREIGN_NETWORK_ID, DNSNames=[SUBMISSION_ALIAS]),
                    container("4", Aliases=["imap-mailcow"], DNSNames=None),
                    container(**names),
                ]
                self.assertEqual(suggested_host(MAIL_NETWORK_ID, endpoints), SUBMISSION_ALIAS)

    def test_rejects_alias_on_a_different_network_of_the_same_container(self):
        endpoint = container(Aliases=["imap-mailcow"])
        endpoint["NetworkSettings"]["Networks"]["elsewhere"] = {
            "NetworkID": FOREIGN_NETWORK_ID,
            "Aliases": [SUBMISSION_ALIAS],
        }
        self.assertEqual(suggested_host(MAIL_NETWORK_ID, [endpoint]), "")

    def test_requires_the_full_installed_network_id(self):
        endpoint = container(network_id=MAIL_NETWORK_ID[:-1], Aliases=[SUBMISSION_ALIAS])
        self.assertEqual(suggested_host(MAIL_NETWORK_ID, [endpoint]), "")

    def test_ignores_stopped_endpoints_and_similar_names(self):
        endpoints = [
            container("2", running=False, DNSNames=[SUBMISSION_ALIAS]),
            container(Aliases=["postfix", "team-postfix-mailcow", "postfix-mailcow-backup"]),
        ]
        self.assertEqual(suggested_host(MAIL_NETWORK_ID, endpoints), "")

    def test_rejects_ambiguous_running_postfix_endpoints(self):
        endpoints = [
            container(Aliases=[SUBMISSION_ALIAS]),
            container("2", DNSNames=[SUBMISSION_ALIAS]),
        ]
        self.assertEqual(suggested_host(MAIL_NETWORK_ID, endpoints), "")

    def test_requires_complete_well_formed_evidence(self):
        missing_id = container(Aliases=[SUBMISSION_ALIAS])
        del missing_id["Id"]
        suspect_endpoints = (
            [],
            [{}],
            [missing_id],
            [container(running="true", Aliases=[SUBMISSION_ALIAS])],
            [container(Aliases=SUBMISSION_ALIAS)],
            [container(DNSNames=None)],
        )
        for endpoints in suspect_endpoints:
            with self.subTest(endpoints=endpoints):
                self.assertEqual(suggested_host(MAIL_NETWORK_ID, endpoints), "")
        self.assertEqual(
            suggested_host("", [container(network_id="", Aliases=[SUBMISSION_ALIAS])]), "",
        )


class SubmissionChoiceTests(unittest.TestCase):
    def test_remembers_explicit_off_without_provisioning_stores(self):
        model = {"services": {}, "volumes": {}}
        observed = {"volumes": {}}
        unconfigured = configured_sending(model)
        self.assertEqual(unconfigured, Sending())
        self.assertEqual(requested_sending(unconfigured, {}, observed), unconfigured)

        declined = requested_sending(unconfigured, {"--submission-host": "off"}, observed)
        self.assertEqual(declined, Sending(declined=True))
        self.assertIs(declined.review()["enabled"], False)

        configure_sending(model, ISSUER, declined)
        self.assertEqual(model["volumes"], {})
        self.assertEqual(model["services"], {})
        saved = configured_sending(json.loads(json.dumps(model)))
        self.assertEqual(saved, declined)
        self.assertEqual(requested_sending(saved, {}, observed), declined)

    def test_recovers_a_previously_disabled_legacy_record(self):
        model = {
            APPROVED_SENDING: {
                "store": STORE_ID, "host": "", "providerDoesNotFileSent": False,
            },
        }
        installed = configured_sending(model)
        self.assertEqual(installed, Sending(store_id=STORE_ID))
        self.assertIs(installed.review()["enabled"], False)
        self.assertEqual(requested_sending(installed, {}, {"volumes": {}}), installed)

    def test_a_gateway_choice_preserves_store_identity_and_keeps_sent_explicit(self):
        installed = Sending(store_id=STORE_ID, host=SUBMISSION_ALIAS, file_sent=True)
        observed = {"engine": "fixture-engine", "compose": "e" * 64, "volumes": {}}
        for options, filing in (
            ({"--submission-host": PRIVATE_GATEWAY}, False),
            ({"--submission-host": PRIVATE_GATEWAY, "--provider-does-not-file-sent": "yes"}, True),
        ):
            with self.subTest(filing=filing):
                replacement = requested_sending(installed, options, observed)
                self.assertEqual(replacement, Sending(store_id=STORE_ID, host=PRIVATE_GATEWAY, file_sent=filing))

    def test_preserves_the_store_when_an_existing_route_is_disabled(self):
        model = {
            APPROVED_SENDING: {
                "store": STORE_ID, "host": SUBMISSION_ALIAS, "providerDoesNotFileSent": True,
            },
            "services": {},
            "volumes": {},
        }
        observed = {"volumes": {}}
        installed = configured_sending(model)
        self.assertEqual(installed, Sending(store_id=STORE_ID, host=SUBMISSION_ALIAS, file_sent=True))
        self.assertEqual(requested_sending(installed, {}, observed), installed)

        disabled = requested_sending(installed, {"--submission-host": "off"}, observed)
        self.assertEqual(disabled, Sending(store_id=STORE_ID))
        self.assertIs(disabled.review()["enabled"], False)
        self.assertEqual(requested_sending(disabled, {}, observed), disabled)


if __name__ == "__main__":
    unittest.main()
