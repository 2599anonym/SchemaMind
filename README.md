# SchemaMind: An LLM-Enhanced Static Knowledge Framework for Smart Contract Vulnerability Detection

This repository contains the official implementation and supplementary artifacts of **SchemaMind**, an LLM-enhanced framework for smart contract vulnerability detection. SchemaMind is designed to bridge the semantic gap in retrieval and reduce the efficiency bottlenecks of repeated on-the-fly reasoning in LLM-based smart contract auditing.

## Overview

SchemaMind combines three core components:

- **PHCM** (Progressive Hinton-Correction Mechanism) for iterative label correction during offline knowledge construction
- **SRSP-KB** (Static Reusable Structure-Semantic Pattern Knowledge Base) for storing reusable structured vulnerability knowledge
- **HSSR** (Hybrid Structure-Semantic Retrieval) for retrieving in-context examples using both code structure and semantic pattern information

This repository currently provides the core code, the online supplementary appendix, and the self-generated benign samples used to enhance the evaluation benchmark.

## Repository Structure

```text
SchemaMind/
├── SchemaMind/
│   ├── dataset/
│   │   └── benign.zip
│   ├── utils/
│   │   ├── contracts.py
│   │   ├── corpus.py
│   │   └── tools_session.py
│   ├── build_pattern_database.py
│   ├── embedding.py
│   └── query_with_pattern.py
├── .gitignore
├── Appendix.pdf
├── README.md
└── requirements.txt
```

### Main Files

- **`SchemaMind/build_pattern_database.py`**: Builds the static reusable structure-semantic pattern knowledge base (SRSP-KB).

- **`SchemaMind/embedding.py`**: Generates vector representations for code snippets and pattern descriptions.

- **`SchemaMind/query_with_pattern.py`**: Supports retrieval and inference using the hybrid structure-semantic matching pipeline.

- **`SchemaMind/utils/`**: Label and pattern validation (`contracts.py`), input loading (`corpus.py`), and LLM API access (`tools_session.py`).

## Supplementary Material

**[Download Appendix.pdf](./Appendix.pdf)**

The appendix serves as the online supplementary material for the paper. It provides additional technical details to support the transparency and reproducibility of SchemaMind, including:

- structured examples of vulnerable and safe patterns in the SRSP-KB
- prompt designs for PHCM and final inference
- detailed dataset composition
- extended experimental results and ablation studies

## Dataset

The evaluation of **SchemaMind** relies on three primary data components. Due to original licensing and redistribution restrictions, only the self-generated benign samples are directly hosted in this repository.

### Data Availability

- **Self-generated benign samples (available in this repository)**  
  To improve benchmark complexity and reduce label leakage, we replaced simplistic benign samples in SolidiFI with **1,619 high-quality, non-trivial benign samples**.  
  Location: [`SchemaMind/dataset/benign.zip`](./SchemaMind/dataset/benign.zip)

- **Vulnerable samples (source corpus)**  
  The smart contract corpus used for constructing the **SRSP-KB** is derived from the work of *Qian et al.*  
  Source: [ACM Digital Library](https://dl.acm.org/doi/abs/10.1145/3543507.3583367)

- **Vulnerability injection benchmark (SolidiFI)**  
  The original evaluation benchmark and vulnerability patterns are based on **SolidiFI**.  
  Source: [ACM Digital Library](https://dl.acm.org/doi/abs/10.1145/3395363.3397385)

### Dataset Statistics

The final unified test set used in our experiments contains **5,676 samples**:

- **None:** 1,619
- **Overflow-Underflow:** 1,333
- **Timestamp-Dependency:** 1,381
- **Re-Entrancy:** 1,343

## Reproducibility Notes

At a high level, reproducing the evaluation pipeline involves:

1. obtaining the original vulnerable corpora from the cited external sources
2. using the benign samples provided in this repository to construct the enhanced test set
3. building the SRSP-KB through offline knowledge distillation
4. generating embeddings for code snippets and pattern descriptions
5. running hybrid retrieval and final LLM-based inference

For prompt details, benchmark composition, and extended experimental results, please refer to **Appendix.pdf**.

### Input preparation

Both entry points expect prepared function-level Solidity snippets in `.sol` files. Segment contracts before supplying them to the pipeline. Comments are removed in memory, and each snippet must then fit within 510 CodeBERT content tokens, excluding special tokens. Longer snippets are rejected; the scripts do not split or truncate them automatically.

Use a JSON manifest to assign labels explicitly, including multiple vulnerabilities per snippet:

```json
[
  {
    "path": "snippets/example.sol",
    "labels": {
      "Reentrancy": "yes",
      "Timestamp Dependency": "no",
      "Integer Overflow/Underflow": "yes"
    }
  }
]
```

Each `path` is relative to the directory passed as `--corpus` or `--test-set`. Each `labels` object must contain exactly the three keys above, with string values `"yes"` or `"no"`; all three set to `"no"` denotes a safe snippet. The `--manifest` argument itself is a file path relative to the working directory, or an absolute path.

Without a manifest, labels are inferred from these subdirectories of the supplied input directory:

- **Source corpus:** `positive/single_RE`, `positive/single_TP`, `positive/single_OF`, `positive/multi_RE_TP`, `positive/multi_RE_OF`, `positive/multi_TP_OF`, `positive/multi_RE_TP_OF`, and `negative/none`.
- **Evaluation set:** `RE`, `TP`, `OF`, and `None`. Use a manifest for multi-label evaluation samples.

Here, `RE`, `TP`, and `OF` refer to Reentrancy, Timestamp Dependency, and Integer Overflow/Underflow, respectively. The benign archive contains a `None/` directory; function-level preparation is still required for inputs to the pipeline.

### Setup and API configuration

Run the following commands from the repository root, which contains `README.md` and `requirements.txt`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Set the API key for the provider you intend to use:

| Provider argument | API key environment variable |
| --- | --- |
| `--provider qwen` (default) | `DASHSCOPE_API_KEY` |
| `--provider deepseek` | `DEEPSEEK_API_KEY` |

For example, configure Qwen with `export DASHSCOPE_API_KEY="your-api-key"`. The model can be selected with `--model` or `SCHEMAMIND_MODEL`; `SCHEMAMIND_API_BASE` overrides the API base URL, without the `/chat/completions` suffix.

### Build the knowledge base and run inference

Replace the input and manifest paths below with your prepared data. Building the knowledge base performs PHCM, pattern distillation, and both code and pattern embedding in one command:

```bash
python SchemaMind/build_pattern_database.py \
  --corpus /path/to/prepared-corpus \
  --manifest /path/to/corpus-manifest.json \
  --output /path/to/output/srsp-kb.json \
  --provider qwen
```

Use the resulting knowledge base for retrieval and inference:

```bash
python SchemaMind/query_with_pattern.py \
  --test-set /path/to/prepared-test-set \
  --manifest /path/to/test-manifest.json \
  --db /path/to/output/srsp-kb.json \
  --output /path/to/output/predictions.json \
  --provider qwen \
  --k 4 --alpha 0.7 --beta 0.3
```

Omit `--manifest` when using the directory layouts above. The defaults are four rethinking attempts after the initial judgment, `K=4`, and retrieval weights `0.7/0.3`. For zero-shot inference, use `--k 0` and omit `--db`; the tokenizer is still used to check input length.

Both entry points accept `--codebert` and `--revision`. Use the same encoder checkpoint and settings for construction and retrieval; the query checks them against the metadata stored in the knowledge base. `--local-files-only` restricts loading to local or cached encoder resources.

## Notes

- This repository redistributes only the artifacts that can be openly shared.
- Third-party datasets remain subject to their original licenses and access policies.
- Additional citation information can be added after formal publication.
