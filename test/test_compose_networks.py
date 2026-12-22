import json
import subprocess
from pathlib import Path
from typing import Any
from unittest import TestCase

import yaml
from yaml.events import AliasEvent, NodeEvent
from yaml.nodes import MappingNode, Node, SequenceNode

BASE = "docker-compose.yaml"
TEST = "docker-compose.test.yaml"
E2E = "docker-compose.test-e2e.yaml"
COMPOSE_FILES = (TEST, BASE, E2E)
NETWORKS = {"backend", "egress", "karton-egress", "test_targets"}
NETWORK_PROFILES = {
    "backend": {"backend"},
    "backend-egress": {"backend", "egress"},
    "karton": {"backend", "karton-egress"},
    "karton-test": {"backend", "karton-egress", "test_targets"},
    "test-runner": {"backend", "egress", "test_targets"},
    "test-fixture": {"test_targets"},
}


def compose_config(*files: str) -> dict[str, Any]:
    args = [arg for filename in files for arg in ("-f", filename)]
    config: dict[str, Any] = json.loads(
        subprocess.check_output(
            ["docker", "compose", *args, "--profile", "*", "config", "--no-env-resolution", "--format", "json"]
        )
    )
    return config


def fields(node: Node) -> dict[str, Node]:
    return {key.value: value for key, value in node.value}


def document(filename: str) -> dict[str, Node]:
    # Inspect the source before YAML merges or Compose defaults can hide a missing declaration.
    return fields(next(yaml.compose_all(Path(filename).read_text(), Loader=yaml.SafeLoader)))


def groups(doc: dict[str, Node]) -> list[Node]:
    return [node for key, node in doc.items() if key.startswith("x-net-")]


def network_names(node: Node) -> set[str]:
    if isinstance(node, MappingNode):
        return set(fields(node))
    return {network.value for network in node.value}


class ComposeNetworksTest(TestCase):
    def test_network_definitions(self) -> None:
        self.assertEqual(set(fields(document(BASE)["networks"])), NETWORKS - {"test_targets"})
        for filename in (TEST, E2E):
            with self.subTest(file=filename):
                doc = document(filename)
                if "networks" in doc:
                    self.assertLessEqual(set(fields(doc["networks"])), NETWORKS)

    def aliases(self, options: Node) -> list[str]:
        if options.tag == "tag:yaml.org,2002:null" or (isinstance(options, MappingNode) and not options.value):
            return []
        self.assertIsInstance(options, MappingNode)
        config = fields(options)
        self.assertEqual(set(config), {"aliases"})
        aliases = config["aliases"]
        self.assertIsInstance(aliases, SequenceNode)
        for alias in aliases.value:
            self.assertEqual(alias.tag, "tag:yaml.org,2002:str")
        return [alias.value for alias in aliases.value]

    def network_anchors(self, filename: str) -> dict[str, dict[str, list[str]]]:
        # Composition discards anchor names, so match definitions by source position.
        anchors = {
            event.start_mark.index: event.anchor
            for event in yaml.parse(Path(filename).read_text(), Loader=yaml.SafeLoader)
            if isinstance(event, NodeEvent) and not isinstance(event, AliasEvent) and event.anchor
        }
        doc = document(filename)
        result: dict[str, dict[str, list[str]]] = {}
        for key, group in doc.items():
            if not key.startswith("x-net-"):
                continue
            name = key.removeprefix("x-")
            self.assertEqual(anchors.pop(group.start_mark.index, None), name)
            self.assertIn("depends_on", fields(group), name)
            node = fields(group)["networks"]
            networks = network_names(node)
            self.assertIn(networks, NETWORK_PROFILES.values(), name)
            self.assertEqual(len(networks), len(node.value), name)
            if isinstance(node, MappingNode):
                result[name] = {network: self.aliases(options) for network, options in fields(node).items()}
            else:
                result[name] = {network: [] for network in networks}
        self.assertFalse([name for name in anchors.values() if name.startswith("net-")])
        return result

    def test_shared_network_anchors(self) -> None:
        shared: dict[str, dict[str, list[str]]] = {}
        for filename in COMPOSE_FILES:
            with self.subTest(file=filename):
                for name, networks in self.network_anchors(filename).items():
                    if name in shared:
                        self.assertEqual(networks, shared[name], name)
                    shared[name] = networks

    def service_networks(self, service: Node, anchors: list[Node]) -> Node:
        key, merge = service.value[0]
        self.assertEqual(key.tag, "tag:yaml.org,2002:merge", "Start with <<: [*net-...]")
        self.assertEqual(sum(k.value == "<<" for k, _ in service.value), 1)
        self.assertIsInstance(merge, SequenceNode)
        self.assertTrue(merge.flow_style, "Use a bracketed merge list")
        # PyYAML reuses the anchor node for each alias.
        self.assertIn(merge.value[0], anchors, "Put the network anchor first")
        for extra in merge.value[1:]:
            self.assertNotIn("networks", fields(extra), "Use only one network anchor")
        self.assertNotIn("networks", fields(service), "Do not override the network anchor")
        return fields(merge.value[0])["networks"]

    def test_karton_egress(self) -> None:
        workers: dict[str, set[str]] = {BASE: set(), E2E: set()}
        for filename in (BASE, E2E):
            doc = document(filename)
            for service, node in fields(doc["services"]).items():
                with self.subTest(file=filename, service=service):
                    networks = network_names(self.service_networks(node, groups(doc)))
                    if service in {"karton-system", "karton-dashboard"}:
                        self.assertEqual(networks, {"backend"})
                    elif service.startswith("karton-") or service == "check-karton":
                        workers[filename].add(service)
                        if filename == BASE:
                            self.assertEqual(networks, {"backend", "karton-egress"})
                        else:
                            self.assertEqual(networks, {"backend", "karton-egress", "test_targets"})
                    else:
                        self.assertTrue(networks.isdisjoint({"karton-egress", "test_targets"}))

        self.assertEqual(workers[BASE], workers[E2E])

    def test_explicit_network_groups(self) -> None:
        declared: dict[str, set[str]] = {}
        for filename in COMPOSE_FILES:
            doc = document(filename)
            anchors = groups(doc)
            for service, node in fields(doc["services"]).items():
                with self.subTest(file=filename, service=service):
                    networks = self.service_networks(node, anchors)
                    if filename == E2E and service in declared:
                        self.assertEqual(networks.tag, "!override", "Replace inherited networks explicitly")
                    declared[service] = network_names(networks)
                    if filename == TEST and service in {"test", "test-e2e", "check-test-runner"}:
                        self.assertEqual(declared[service], {"backend", "egress", "test_targets"})
                    elif filename == TEST and "test_targets" in declared[service]:
                        self.assertEqual(declared[service], {"test_targets"})

        resolved = compose_config(*COMPOSE_FILES)
        self.assertEqual(set(resolved["networks"]), NETWORKS)
        self.assertTrue(resolved["networks"]["test_targets"]["internal"])
        self.assertEqual({name: set(service["networks"]) for name, service in resolved["services"].items()}, declared)

    def test_firewall_dependencies(self) -> None:
        for files in ((BASE,), (TEST,), COMPOSE_FILES):
            services = compose_config(*files)["services"]
            for name, service in services.items():
                with self.subTest(files=files, service=name):
                    networks = set(service["networks"])
                    profile = next(key for key, group in NETWORK_PROFILES.items() if group == networks)
                    check = "check-karton" if profile == "karton-test" else f"check-{profile}"
                    if name == check:
                        self.assertEqual(service["entrypoint"], ["python3", "-m", "check_firewall"])
                        self.assertEqual(service["command"], [profile])
                        continue
                    self.assertEqual(set(services[check]["networks"]), networks)
                    dependency = service["depends_on"][check]
                    self.assertEqual(dependency["condition"], "service_completed_successfully")
                    self.assertTrue(dependency["required"])
