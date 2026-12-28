from detection.metrics import calculate_detection_metrics


def test_shared_metrics_include_accuracy_pr_auc_confusion_and_attack_recalls():
    result = calculate_detection_metrics(
        [0, 1, 1, 1],
        [0.1, 0.8, 0.3, 0.9],
        threshold=0.5,
        attack_types=["BENIGN", "DoS", "DoS", "PortScan"],
    )

    assert result["accuracy"] == 0.75
    assert result["confusion_matrix"] == [[1, 0], [1, 2]]
    assert result["recall_by_attack_type"] == {"DoS": 0.5, "PortScan": 1.0}
    assert result["pr_auc_average_precision"] > 0.0
