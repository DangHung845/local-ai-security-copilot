import pandas as pd

from detection.cic_ids import prepare_cic_ids
from detection.unsw_nb15 import prepare_unsw_nb15


def test_unsw_loader_drops_target_columns_and_row_identifier():
    frame = pd.DataFrame(
        {
            "id": [10, 11, 12, 13],
            "feature": [0.1, 0.2, 0.8, 0.9],
            "label": [0, 0, 1, 1],
            "attack_cat": ["Normal", "Normal", "DoS", "DoS"],
        }
    )

    features, labels = prepare_unsw_nb15(frame)

    assert list(features.columns) == ["feature"]
    assert labels.tolist() == [0, 0, 1, 1]


def test_cic_ids_loader_drops_label_and_flow_identifiers():
    frame = pd.DataFrame(
        {
            "Flow ID": ["flow-a", "flow-b", "flow-c", "flow-d"],
            "Source IP": ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"],
            "Destination IP": ["198.51.100.1"] * 4,
            "Timestamp": ["t1", "t2", "t3", "t4"],
            "Bytes/s": [1.0, 2.0, 8.0, 9.0],
            " Label": ["BENIGN", "BENIGN", "DoS", "DoS"],
        }
    )

    features, labels = prepare_cic_ids(frame)

    assert list(features.columns) == ["bytes/s"]
    assert labels.tolist() == [0, 0, 1, 1]
