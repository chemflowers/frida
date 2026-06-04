#!/usr/bin/env python3
"""
callgraph.py — Build a method call graph using Frida.

Traces Java method calls inside an Android app (or any Java process) and
outputs a JSON file that can be opened with viewer.html.

Usage examples:
    # Spawn an Android app and trace for 10 seconds
    python callgraph.py -t com.example.frida -p com.example.frida -d 10 --spawn

    # Attach to a running process by name
    python callgraph.py -t com.example.frida -p com.example.frida -d 10

    # Trace Android system classes (use with caution — huge volume)
    python callgraph.py -t com.example.frida -p android.widget -d 5

    # Attach by PID
    python callgraph.py -t 12345 -p com.example.frida -d 10
"""

import argparse
import json
import os
import sys
import time
from collections import defaultdict

try:
    import frida
except ImportError:
    print("Frida Python bindings not found. Install with: pip install frida-tools")
    sys.exit(1)


# ── agent script ──────────────────────────────────────────────────────────
def load_agent_script():
    """Load the Frida agent JavaScript from the same directory as this script."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    agent_path = os.path.join(script_dir, 'agent.js')
    with open(agent_path, 'r', encoding='utf-8') as f:
        return f.read()


# ── call graph builder ────────────────────────────────────────────────────
class CallGraphBuilder:
    def __init__(self):
        # node id → { id, label, fullName, className, count }
        self.nodes = {}
        # (caller_id, callee_id) → { source, target, count }
        self.edges = {}

    def add_batch(self, batch):
        """Process a batch of call records from the agent."""
        for item in batch:
            caller = item['caller']
            callee = item['callee']
            count = item.get('count', 1)

            # Ensure nodes exist
            for name in (caller, callee):
                if name not in self.nodes:
                    last_dot = name.rfind('.')
                    class_name = name[:last_dot] if last_dot > 0 else name
                    method_name = name[last_dot + 1:] if last_dot > 0 else name
                    self.nodes[name] = {
                        'id': name,
                        'label': method_name,
                        'fullName': name,
                        'className': class_name,
                        'count': 0,
                    }
                self.nodes[name]['count'] += count

            # Upsert edge
            key = (caller, callee)
            if key not in self.edges:
                self.edges[key] = {
                    'source': caller,
                    'target': callee,
                    'count': 0,
                }
            self.edges[key]['count'] += count

    def to_json_dict(self):
        """Export the graph as a dict suitable for JSON serialization."""
        return {
            'nodes': list(self.nodes.values()),
            'edges': [
                {'source': e['source'], 'target': e['target'], 'count': e['count']}
                for e in self.edges.values()
            ],
            'stats': {
                'nodeCount': len(self.nodes),
                'edgeCount': len(self.edges),
                'totalCalls': sum(e['count'] for e in self.edges.values()),
            }
        }


# ── main ──────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description='Build a Java method call graph with Frida.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        '-t', '--target', required=True,
        help='Target process: package name, process name, or PID'
    )
    parser.add_argument(
        '-p', '--package', default='com.example.frida',
        help='Java package to trace methods from (default: com.example.frida)'
    )
    parser.add_argument(
        '-o', '--output', default='callgraph.json',
        help='Output JSON file path (default: callgraph.json)'
    )
    parser.add_argument(
        '-d', '--duration', type=float, default=10,
        help='Trace duration in seconds (default: 10)'
    )
    parser.add_argument(
        '--spawn', action='store_true',
        help='Spawn the app instead of attaching to a running instance'
    )
    parser.add_argument(
        '--no-constructor', action='store_true',
        help='Do not trace constructors'
    )
    parser.add_argument(
        '--device', default=None,
        help='Frida device ID (default: auto-detect USB then local)'
    )

    args = parser.parse_args()

    # ── connect to device ─────────────────────────────────────────────────
    try:
        if args.device:
            device = frida.get_device(args.device)
            print(f"[*] Connected to device: {device.name}")
        else:
            # Try USB first, then local
            try:
                device = frida.get_usb_device()
                print(f"[*] Connected via USB: {device.name}")
            except frida.ServerNotStartedError:
                device = frida.get_local_device()
                print(f"[*] Connected to local device")
    except Exception as e:
        print(f"[!] Failed to connect to device: {e}")
        sys.exit(1)

    # ── attach or spawn ───────────────────────────────────────────────────
    session = None
    try:
        if args.spawn:
            pid = device.spawn([args.target])
            session = device.attach(pid)
            print(f"[*] Spawned {args.target} (PID: {pid})")
        else:
            # Try as PID first
            try:
                pid = int(args.target)
                session = device.attach(pid)
                print(f"[*] Attached to PID: {pid}")
            except ValueError:
                # Try as process name
                session = device.attach(args.target)
                print(f"[*] Attached to: {args.target}")
    except Exception as e:
        print(f"[!] Failed to attach: {e}")
        sys.exit(1)

    # ── load and run agent ────────────────────────────────────────────────
    builder = CallGraphBuilder()
    agent_script = load_agent_script()

    script = session.create_script(agent_script)
    script.load()

    # Send configuration
    script.post({
        'type': 'config',
        'targetPackage': args.package,
        'traceConstructors': not args.no_constructor,
        'maxDepth': 50,
        'sendIntervalMs': 300,
    })

    ready_event = [False]

    def on_message(message, data):
        if message.get('type') == 'send':
            payload = message.get('payload', {})
            msg_type = payload.get('type')

            if msg_type == 'calls':
                builder.add_batch(payload.get('batch', []))
                total = payload.get('totalEvents', 0)
                nodes = len(builder.nodes)
                edges = len(builder.edges)
                print(f'\r[*] Events: {total} | Nodes: {nodes} | Edges: {edges}  ', end='', flush=True)

            elif msg_type == 'ready':
                pkg = payload.get('package', '?')
                hooked = payload.get('classesHooked', 0)
                print(f'\n[*] Agent ready — tracing {pkg} ({hooked} classes hooked)')
                ready_event[0] = True

            elif msg_type == 'loaded':
                pass  # agent script loaded

        elif message.get('type') == 'error':
            print(f'\n[!] Agent error: {message}')

    script.on('message', on_message)

    # Resume if spawned
    if args.spawn:
        device.resume(pid)

    # ── trace for the specified duration ──────────────────────────────────
    print(f'[*] Tracing for {args.duration:.0f}s... (Ctrl+C to stop early)')
    start = time.time()
    try:
        while time.time() - start < args.duration:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print('\n[*] Interrupted by user')

    # ── save results ──────────────────────────────────────────────────────
    print('\n[*] Saving call graph...')
    result = builder.to_json_dict()

    output_path = os.path.abspath(args.output)
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print(f'[*] Saved to: {output_path}')
    print(f'    Nodes: {result["stats"]["nodeCount"]}')
    print(f'    Edges: {result["stats"]["edgeCount"]}')
    print(f'    Total calls: {result["stats"]["totalCalls"]}')
    print(f'[*] Open viewer.html in a browser to explore the graph')

    # ── detach ────────────────────────────────────────────────────────────
    script.unload()
    session.detach()


if __name__ == '__main__':
    main()
