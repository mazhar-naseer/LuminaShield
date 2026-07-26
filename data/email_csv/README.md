# Training data

`Phishing_Email.csv` (18,650 labeled emails, ~52MB) has been intentionally
excluded from this refactored package to keep the delivered zip a
reasonable size.

A 52MB CSV committed directly into a git repo is a repo-hygiene smell —
every clone pulls it, every `git blame` gets slower, and most git hosts
start warning past 50MB. Options going forward:

- **Git LFS** — if it must live in the repo, track it there instead of as
  a normal blob.
- **External storage** — host it in cloud storage (S3/GCS/HF Datasets) and
  fetch it in a small `scripts/download_training_data.py` at setup time.
- **Regenerate the RAG index once** — since it's only used to build the
  TF-IDF index at startup, consider committing the *pre-built* index
  (a few hundred KB) instead of the raw CSV, and rebuild only when the
  training set changes.

Put your original `Phishing_Email.csv` back in this folder to run the
email phishing scanner locally.
