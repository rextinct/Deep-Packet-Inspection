from engine import DPIEngine
from demo_traffic import run_all


def main():
    engine = DPIEngine()
    output = run_all(engine, mode="Prevention", reset=True)
    print("Synthetic Attack Demo")
    print("=" * 92)
    print(f"{'ID':24} {'Status':6} {'Matched signatures':38} {'Severity':10}")
    print("-" * 92)
    for result in output["results"]:
        sigs = ", ".join(result["matched_sig_ids"]) or "None"
        split = f"  {result['split_count']}" if result.get("split_count") else ""
        print(f"{result['id']:24} {result['status']:6} {sigs:38} {result['final_severity']:10}{split}")
    summary = output["summary"]
    print("-" * 92)
    print(f"Passed: {summary['passed']}/{summary['total']}  "
          f"Detection rate: {summary['detection_rate']:.1%}  "
          f"False positives: {summary['false_positive_flows']}  "
          f"Precision: {summary['precision']:.4f}  "
          f"Recall: {summary['recall']:.4f}  F1: {summary['f1']:.4f}")
    for result in output["results"]:
        if result["status"] == "FAIL":
            print(
                f"FAIL {result['id']}: expected {result['expected_sig_ids']}, "
                f"got {result['matched_sig_ids']}. Likely inspect "
                "backend/engine.py, backend/normalizer.py, or backend/flow_tracker.py."
            )


if __name__ == "__main__":
    main()
