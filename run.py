"""Convenience launcher running both the analyzer and Flask dashboard."""

from __future__ import annotations

import argparse
import signal
import subprocess
import sys
import time


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start EE-347 Analyzer + Dashboard")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--db", default=None, help="Override SQLite DB path")
    parser.add_argument("--pcap", default=None, help="Replay pcap instead of live capture")
    parser.add_argument("--iface", default=None, help="Override capture interface")
    parser.add_argument("--port", type=int, default=5000, help="Dashboard port")
    args = parser.parse_args(argv)

    dash_cmd = [sys.executable, "-m", "dashboard.app", "--config", args.config, "--port", str(args.port)]
    if args.db:
        dash_cmd.extend(["--db", args.db])

    analyzer_cmd = [sys.executable, "-m", "analyzer.main", "--config", args.config]
    if args.db:
        analyzer_cmd.extend(["--db", args.db])
    if args.pcap:
        analyzer_cmd.extend(["--pcap", args.pcap])
    else:
        analyzer_cmd.append("--live")
        if args.iface:
            analyzer_cmd.extend(["--iface", args.iface])

    dash_proc = subprocess.Popen(dash_cmd)
    time.sleep(0.5)
    analyzer_proc = subprocess.Popen(analyzer_cmd)

    def _shutdown(_sig: int, _frame: object) -> None:
        for p in (analyzer_proc, dash_proc):
            if p.poll() is None:
                p.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        if args.pcap:
            analyzer_proc.wait()
            print(f"PCAP replay finished; dashboard running at http://127.0.0.1:{args.port} (Ctrl+C to stop)")
            dash_proc.wait()
        else:
            while dash_proc.poll() is None and analyzer_proc.poll() is None:
                time.sleep(0.5)
    finally:
        _shutdown(0, None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
