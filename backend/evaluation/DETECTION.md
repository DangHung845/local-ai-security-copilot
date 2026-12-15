# Detection evaluation: network flows and UEBA logs

The evaluation script supports three binary detection datasets with the same
class-weighted logistic regression baseline. It imputes missing values, scales
numeric fields, one-hot encodes categorical fields, and reports attack as the
positive class.

The repository does not include real network datasets. Use labeled CSV exports
with headers. UNSW-NB15 accepts numeric `label` (`0` normal, nonzero attack) or
`attack_cat` (`Normal` vs. attack). CIC-IDS accepts its flow CSV `Label` column
(`BENIGN` vs. any attack label), and drops flow ID, IP addresses, timestamp,
and label fields from model inputs. Both loaders support one-file stratified
splits and separate train/test CSVs.

Install `backend/requirements.txt`, then run these commands from `backend/`:

```bash
# Official train and test exports
python evaluation/eval_detection.py \
  --train data/UNSW_NB15_training-set.csv \
  --test data/UNSW_NB15_testing-set.csv \
  --output evaluation/reports/unsw_nb15_baseline.json

# CIC-IDS2017 combined labeled flow CSV; or provide --train and --test
python evaluation/eval_detection.py --dataset cic_ids \
  --data data/cicids2017_all.csv \
  --output evaluation/reports/cic_ids_baseline.json

# Or use one UNSW-NB15 CSV with a reproducible stratified split
python evaluation/eval_detection.py --data data/UNSW_NB15_training-set.csv --seed 42
```

## Synthetic CERT/UEBA-inspired activity logs

Generate simulated user activity records locally. These are not actual CERT
Insider Threat Dataset records and should only be used to exercise the pipeline
or illustrate evaluation mechanics.

```bash
python detection/generate_synthetic_ueba.py \
  --output data/synthetic_ueba.csv --rows 5000 --attack-rate 0.08 --seed 42
python evaluation/eval_detection.py --dataset synthetic_ueba \
  --data data/synthetic_ueba.csv \
  --output evaluation/reports/synthetic_ueba_baseline.json
```

The report includes F1 at threshold 0.5 and PR-AUC as average precision. Keep
the split, threshold, and attack prevalence with reported results. The
synthetic score is not evidence of real-world detection quality; report it
separately from public benchmark results.
