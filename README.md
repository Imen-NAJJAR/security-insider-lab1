# Security Insider Lab

Labs on DDoS detection with machine learning and eBPF/XDP.

- `lab2/`: CIC-IDS2017 preprocessing, Decision Tree and Logistic Regression (`train_ddos.py`), live detection script
- `lab3/`: 5 classical classifiers, MLP/LSTM/CNN, comparison table and ROC curves
- `lab4/`: real-time cycle (CICFlowMeter -> classifier -> XDP filter), test-bed script, Docker part

## Dataset
Download `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` from
https://www.unb.ca/cic/datasets/ids-2017.html

## Quick start
1. `python3 lab2/train_ddos.py <dataset.csv>`
2. `lab4/start_lab.sh` (needs Linux, root, bpftool)
3. `python3 lab4/realtime_xdp.py <CICFlowMeter daily folder> --bundle ddos_model.joblib --model decision_tree`
