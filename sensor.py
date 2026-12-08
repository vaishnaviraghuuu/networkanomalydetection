
import argparse
import os
import subprocess
import time
from io import StringIO
from pathlib import Path

import joblib
import pandas as pd

from features import extract_features

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

MODEL_FILE = DATA_DIR / "anomaly_model.pkl"
TRAINING_PACKETS = DATA_DIR / "training_packets.csv"
TRAINING_FEATURES = DATA_DIR / "training_features.csv"
RESULTS_FILE = DATA_DIR / "sensor_results.csv"

DEFAULT_TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
TSHARK_PATH = os.environ.get("TSHARK_PATH", DEFAULT_TSHARK)

FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "_ws.col.Protocol",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
]


def choose_interface():
    result = subprocess.run(
        [TSHARK_PATH, "-D"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )

    print("\nAvailable network interfaces:\n")
    print(result.stdout)

    interface = input(
        "Enter the interface number to monitor: "
    ).strip()

    if not interface.isdigit():
        raise ValueError("Enter a valid interface number.")

    return interface


def capture_packets(interface, duration):
    command = [
        TSHARK_PATH,
        "-i", interface,
        "-a", f"duration:{duration}",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=duration + 30,
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or "TShark could not capture packets."
        )

    if not result.stdout.strip():
        return pd.DataFrame()

    packets = pd.read_csv(StringIO(result.stdout))
    packets.columns = [
        str(column).strip().lower()
        for column in packets.columns
    ]

    return packets


def learn_baseline(interface, duration):
    print(
        f"\nCapturing baseline traffic for {duration} seconds."
    )
    print(
        "Use your computer normally during this period. "
        "Avoid deliberately generating attacks."
    )

    packets = capture_packets(interface, duration)

    if packets.empty:
        raise RuntimeError(
            "No packets captured. Check the interface "
            "and packet-capture permissions."
        )

    features = extract_features(packets)

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    packets.to_csv(TRAINING_PACKETS, index=False)
    features.to_csv(TRAINING_FEATURES, index=False)

    print(f"\nCaptured {len(packets)} packets.")
    print(f"Saved training data to {TRAINING_FEATURES}")
    print("\nNext, run: python train_model.py")


def monitor(interface, duration):
    if not MODEL_FILE.exists():
        raise FileNotFoundError(
            "Trained model not found. Run these commands first:\n"
            "python sensor.py --learn\n"
            "python train_model.py"
        )

    model = joblib.load(MODEL_FILE)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    print("\nSensor is running. Press Ctrl+C to stop.")

    while True:
        try:
            packets = capture_packets(interface, duration)

            if packets.empty:
                print("No packets captured in this batch.")
                continue

            features = extract_features(packets)

            predictions = model.predict(features)
            scores = model.decision_function(features)

            results = packets.copy()
            results["anomaly_score"] = scores
            results["status"] = [
                "Unusual" if prediction == -1 else "Normal"
                for prediction in predictions
            ]
            results["observed_at"] = (
                pd.Timestamp.now(tz="UTC").isoformat()
            )

            results.to_csv(
                RESULTS_FILE,
                mode="a",
                header=not RESULTS_FILE.exists(),
                index=False,
            )

            unusual = int(
                (results["status"] == "Unusual").sum()
            )

            print(
                f"Analysed {len(results)} packets; "
                f"{unusual} flagged as unusual."
            )

        except KeyboardInterrupt:
            print("\nSensor stopped.")
            break

        except (
            subprocess.SubprocessError,
            OSError,
            RuntimeError,
            ValueError,
        ) as error:
            print(f"Capture error: {error}")
            time.sleep(3)


def main():
    parser = argparse.ArgumentParser(
        description="Network anomaly detection sensor"
    )

    parser.add_argument(
        "--learn",
        action="store_true",
        help="Capture baseline traffic for model training",
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=300,
        help="Baseline capture duration in seconds",
    )

    parser.add_argument(
        "--batch",
        type=int,
        default=30,
        help="Seconds per monitoring batch",
    )

    args = parser.parse_args()

    if not Path(TSHARK_PATH).is_file():
        raise FileNotFoundError(
            f"TShark not found at {TSHARK_PATH}. "
            "Install Wireshark or set the TSHARK_PATH "
            "environment variable."
        )

    if args.duration < 1 or args.batch < 1:
        raise ValueError("Durations must be positive.")

    interface = choose_interface()

    if args.learn:
        learn_baseline(interface, args.duration)
    else:
        monitor(interface, args.batch)


if __name__ == "__main__":
    main()
