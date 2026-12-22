import json
import subprocess
from pathlib import Path
from unittest import TestCase

import yaml
from yaml.events import AliasEvent, NodeEvent
from yaml.nodes import MappingNode, Node, SequenceNode

BASE = "docker-compose.yaml"
TEST = "docker-compose.test.yaml"
E2E = "docker-compose.test-e2e.yaml"
COMPOSE_FILES = (TEST, BASE, E2E)
NETWORKS = {"backend", "egress", "karton-egress", "test_targets"}
ALLOWED_GROUPS = (
    {"backend"},
    {"backend", "egress"},
    {"backend", "karton-egress"},
    {"backend", "karton-egress", "test_targets"},
    {"backend", "egress", "test_targets"},
    {"test_targets"},
)


def fields(node: Node) -> dict[str, Node]:
    return {key.value: value for key, value in node.value}


def document(filename: str) -> dict[str, Node]:
    # Inspect the source before YAML merges or Compose defaults can hide a missing declaration.
    return fields(next(yaml.compose_all(Path(filename).read_text(), Loader=yaml.SafeLoader)))


def groups(doc: dict[str, Node]) -> list[Node]:
    nodes = [node for key, node in doc.items() if key.startswith("x-net-")]
    if "x-test-networks" in doc:
        nodes.extend(doc["x-test-networks"].value)
    return nodes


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
        for key, node in doc.items():
            if key.startswith("x-net-"):
                self.assertEqual(anchors.get(node.start_mark.index), key.removeprefix("x-"))

        result: dict[str, dict[str, list[str]]] = {}
        for node in groups(doc):
            self.assertIn(node.start_mark.index, anchors, "Expected a network anchor")
            name = anchors.pop(node.start_mark.index)
            networks = network_names(node)
            self.assertIn(networks, ALLOWED_GROUPS, name)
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

    def test_karton_egress(self) -> None:
        workers: dict[str, set[str]] = {BASE: set(), E2E: set()}
        for filename in (BASE, E2E):
            doc = document(filename)
            for service, node in fields(doc["services"]).items():
                with self.subTest(file=filename, service=service):
                    networks = network_names(fields(node)["networks"])
                    if service in {"karton-system", "karton-dashboard"}:
                        self.assertEqual(networks, {"backend"})
                    elif service.startswith("karton-"):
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
                    config = fields(node)
                    self.assertEqual(sum(key.value == "networks" for key, _ in node.value), 1, "Declare networks once")
                    networks = config["networks"]
                    # PyYAML reuses the anchor's node only for an alias, even for identical inline lists.
                    self.assertIn(networks, anchors, "Use a network group anchor")
                    self.assertLess(networks.start_mark.index, node.start_mark.index, "Reference an earlier anchor")
                    if service in declared or "extends" in config:
                        self.assertEqual(networks.tag, "!override", "Replace inherited networks explicitly")
                    declared[service] = network_names(networks)
                    if filename == TEST and service in {"test", "test-e2e"}:
                        self.assertEqual(declared[service], {"backend", "egress", "test_targets"})
                    elif filename == TEST and "test_targets" in declared[service]:
                        self.assertEqual(declared[service], {"test_targets"})

        args = [arg for filename in COMPOSE_FILES for arg in ("-f", filename)]
        resolved = json.loads(
            subprocess.check_output(
                ["docker", "compose", *args, "--profile", "*", "config", "--no-env-resolution", "--format", "json"]
            )
        )
        self.assertEqual(set(resolved["networks"]), NETWORKS)
        self.assertTrue(resolved["networks"]["test_targets"]["internal"])
        self.assertEqual({name: set(service["networks"]) for name, service in resolved["services"].items()}, declared)
