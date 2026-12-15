# Minimal network detection evaluation

This starter benchmark uses UNSW-NB15 and a class-weighted logistic regression
baseline. It imputes missing values, scales numeric fields, one-hot encodes
categorical fields, and excludes `id`, `label`, and `attack_cat` from model
inputs. Attack is the positive class.

The repository does not include the dataset. Use the labeled UNSW-NB15 CSV
exports with headers, which must contain either a numeric `label` column
(`0` normal, nonzero attack) or an `attack_cat` column (`Normal` vs. attack).

Install `backend/requirements.txt`, then run from `backend/`:

```bash
# Official train and test exports
python evaluation/eval_detection.py \
  --train data/UNSW_NB15_training-set.csv \
  --test data/UNSW_NB15_testing-set.csv \
  --output evaluation/reports/unsw_nb15_baseline.json

# Or use one labeled CSV with a reproducible stratified split
python evaluation/eval_detection.py --data data/UNSW_NB15_training-set.csv --seed 42
```

The report includes F1 at a fixed 0.5 threshold and PR-AUC as average precision.
Keep the split, threshold, and attack prevalence with reported results. This
baseline is a reproducible starting point, not a deployment detector or a
claim of representative performance.
