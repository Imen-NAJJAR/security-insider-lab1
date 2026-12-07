# Security Insider Lab I, Group 9

Imen Najjar (121962) · Mithulram Gunasekaran (116787) · University of Passau, Winter Semester 2026/27

DDoS detection with machine learning (CIC-IDS2017) and DDoS filtering with eBPF/XDP.

| Folder | Lab | Contents |
|---|---|---|
| (none) | Lab 1 | Theory and monitoring tools; no code was required. |
| [`lab2_lab3/`](lab2_lab3/) | Labs 2 and 3 | Preprocessing and training (`train_ddos.py`), live detection on CICFlowMeter output (`realtime_detect.py`), 5 classical models (`lab3_task1.py`), MLP/LSTM/CNN (`lab3_task2.py`), comparison and ROC (`lab3_task3.py`), first XDP filter (`xdp_ddos_filter.c`) |
| [`lab4/`](lab4/) | Lab 4 | xdp-tools examples, real-time cycle CICFlowMeter → Decision Tree → XDP blocklist, web dashboard, Docker/Compose. **Step-by-step reproduction: [`lab4/README.md`](lab4/README.md)** |

## Dataset

Download `MachineLearningCSV.zip` from <https://www.unb.ca/cic/datasets/ids-2017.html> and extract
`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`. The dataset, pcaps and flow CSVs are not committed (see `.gitignore`).

## Labs 2 and 3: quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install pandas numpy scikit-learn joblib matplotlib tensorflow
cd lab2_lab3
python3 train_ddos.py   /path/to/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv   # -> ddos_model.joblib, best_features.csv
python3 lab3_task1.py   /path/to/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | tee lab3_task1_output.txt
python3 lab3_task2.py   /path/to/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | tee lab3_task2_output.txt
python3 lab3_task3.py   /path/to/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | tee lab3_task3_output.txt
```

Lab 4 reuses `ddos_model.joblib` (a copy is in `lab4/`).

The model comparison cited in Reports 3 and 4 comes from the Report 3 run (same split and features, other machine).
The scripts above, run again, give slightly different error counts (for example KNN 10 FP / 22 FN in
`lab2_lab3/lab3_task3_comparison.csv`). The cited values are:

| Model | F1 (%) | FP | FN | µs per flow |
|---|---|---|---|---|
| Decision Tree | 99.96 | 8 | 22 | 0.19 |
| Gradient Boosting | 99.96 | 9 | 22 | 1.61 |
| 1D-CNN | 99.95 | 8 | 33 | 31.1 |
| KNN | 99.94 | 14 | 35 | 98.9 |
| Logistic Regression | 97.31 | 2107 | 14 | 0.16 |
