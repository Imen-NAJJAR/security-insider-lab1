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
