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

# Hold out the latest 20% of CIC-IDS days by Timestamp
python evaluation/eval_detection.py --dataset cic_ids \
  --data data/cicids2017_all.csv --split time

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

Reports include accuracy, precision, recall, F1, PR-AUC as average precision,
and a confusion matrix at threshold 0.5. CIC-IDS reports recall per attack type.
For `--split time`, the latest 20% of calendar days by `Timestamp` are held out; random
stratified splitting remains the default. Keep the split, threshold, and attack
prevalence with reported results. The synthetic score is not evidence of
real-world detection quality; report it separately from public benchmark
results.

The detection API accepts `sample_rows` (2–250,000) to take a seeded, stratified
sample by target label from CSVs larger than 250,000 rows. Without this field,
the 250,000-row limit applies. Uploads remain subject to the 256 MiB request
limit.
