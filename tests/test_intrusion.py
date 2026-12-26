"""Boundary regressions for saved intrusion logs; actual MVT runs in Linux tests."""
import importlib.util
import json
import logging
import pathlib
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("mvt_adapter", pathlib.Path(__file__).resolve().parents[1] / "modules/mvt_offline/analyze.py")
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class IntrusionBoundaries(unittest.TestCase):
    def test_upstream_failure_observer_distinguishes_detection_levels(self):
        observer = ADAPTER.MVTFailureObserver()
        for level in (25, 35, 45, 55, 65):
            observer.emit(logging.LogRecord("mvt.test", level, "", 0, "finding", (), None))
        self.assertFalse(observer.failed)
        observer.emit(logging.LogRecord("mvt.test", logging.ERROR, "", 0, "parser failed", (), None))
        self.assertTrue(observer.failed)

    def inspect(self, text, extra=None):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "events.txt").write_text(text, encoding="utf-8")
            inputs = {"events.txt": "original.txt"}
            if extra:
                for name, content in extra.items():
                    (root / name).write_bytes(content)
                    inputs[name] = "preserved-" + name
            return ADAPTER.inspect_intrusion_logs(root, inputs)

    def test_event_budget_never_samples(self):
        lines = [json.dumps({"dns_event": {"event_time": 1746979200000 + i}}) for i in range(10001)]
        with self.assertRaisesRegex(ValueError, "budget"):
            self.inspect("\n".join(lines))

    def test_cross_type_payload_collision_rejected(self):
        with self.assertRaisesRegex(ValueError, "cross-type"):
            self.inspect('{"dns_event":{"event_time":1746979200000},"connect_event":{"event_time":1746979200000}}')

    def test_nonfinite_and_duplicate_keys_rejected(self):
        for text in ('{"dns_event":{"event_time":NaN}}', '{"dns_event":{"event_time":1,"event_time":2}}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.inspect(text)

    def test_unprocessed_files_and_deduplicated_events_are_explicit(self):
        event = '{"dns_event":{"event_time":1746979200000}}\n'
        summary = self.inspect(event + event, {"inert.py": b'raise RuntimeError("must not run")'})
        self.assertEqual((summary["events"], summary["duplicates"]), (2, 1))
        self.assertEqual(summary["files"][1]["status"], "UNPROCESSED")
        with self.assertRaisesRegex(ValueError, "coverage mismatch"):
            ADAPTER.verify_intrusion_outputs(summary, {})
        ADAPTER.verify_intrusion_outputs(summary, {"dns_event.json": '[{}]'})

    def test_nested_zip_and_wrong_event_shape_rejected(self):
        with self.assertRaisesRegex(ValueError, "nested"):
            self.inspect('{"dns_event":{"event_time":1746979200000}}', {"inner.zip": b"not expanded"})
        for text in ('[]', '{}', '{"dns_event":[]}', '{"dns_event":{"event_time":true}}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.inspect(text)

    def test_timeline_keeps_only_a_unique_earlier_candidate(self):
        def event(kind, offset, **fields):
            return json.dumps({kind: {"event_time": 1746979200000 + offset, **fields}}) + "\n"

        def dns(offset, host, address):
            return event("dns_event", offset, package_name="org.example", hostname=host, ip_addresses=[address])

        def connect(offset, address, package="org.example"):
            return event("connect_event", offset, package_name=package, ip_address=address)

        queries = dns(10, "lookup.invalid", "2001:db8:0::1")
        queries += dns(10, "one.invalid", "192.0.2.1") + dns(12, "two.invalid", "192.0.2.1")
        queries += dns(10, "missing.invalid", "malformed")
        connections = connect(120010, "/2001:db8::1") + connect(100, "192.0.2.1")
        connections += connect(2, "2001:db8::1") + connect(10, "2001:db8::1")
        connections += connect(20, "2001:db8::1", "org.other") + connect(120011, "2001:db8::1")
        connections += connect(20, "not-an-ip")
        summary = self.inspect(connections, {"queries.txt": queries.encode()})["network_timeline"]
        self.assertEqual((summary["dns_usable"], summary["dns_unusable"]), (3, 1))
        self.assertEqual((summary["matched"], summary["connection_ambiguous"],
                          summary["connection_unmatched"], summary["connection_unusable"]), (1, 1, 4, 1))
        self.assertEqual(summary["links"], [{"package": "org.example", "hostname": "lookup.invalid", "ip": "2001:db8::1",
                                            "dns": {"artifact": "preserved-queries.txt", "line": 1, "time_ms": 1746979200010},
                                            "connection": {"artifact": "original.txt", "line": 1, "time_ms": 1746979320010}}])

    def test_timeline_accounts_for_links_past_the_output_limit(self):
        query = {"dns_event": {"event_time": 1000, "hostname": "fixture.invalid", "ip_addresses": ["192.0.2.1"],
                               "package_name": "org.example"}}
        events = [query] + [{"connect_event": {"event_time": time, "ip_address": "192.0.2.1", "package_name": "org.example"}}
                            for time in range(1001, 1514)]
        summary = self.inspect("\n".join(map(json.dumps, events)))["network_timeline"]
        self.assertEqual((summary["matched"], len(summary["links"]), summary["links_omitted"]), (513, 512, 1))


if __name__ == "__main__":
    unittest.main()
