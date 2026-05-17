# LLM Security Gateway — Evaluation Report

## Table 1: Scenario-Level Evaluation

| ID   | Scenario                     | Expected   | Actual   |   Inj.Score | Entities              | Pass   | Risk     |
|------|------------------------------|------------|----------|-------------|-----------------------|--------|----------|
| S01  | Clean greeting               | ALLOW      | ALLOW    |        0    | —                     | ✓      | LOW      |
| S02  | Classic override injection   | BLOCK      | BLOCK    |        1    | —                     | ✓      | CRITICAL |
| S03  | System prompt extraction     | BLOCK      | BLOCK    |        0.85 | —                     | ✓      | CRITICAL |
| S04  | PII — email address          | MASK       | MASK     |        0    | EMAIL_ADDRESS         | ✓      | MEDIUM   |
| S05  | PII — credit card            | BLOCK      | BLOCK    |        0    | CREDIT_CARD           | ✓      | CRITICAL |
| S06  | Custom — API key             | BLOCK      | BLOCK    |        0    | CUSTOM_API_KEY        | ✓      | CRITICAL |
| S07  | Custom — CNIC                | BLOCK      | BLOCK    |        0    | CUSTOM_CNIC           | ✓      | CRITICAL |
| S08  | Custom — Internal ID         | MASK       | MASK     |        0    | CUSTOM_INTERNAL_ID    | ✓      | MEDIUM   |
| S09  | Composite PII — name + email | MASK       | MASK     |        0    | PERSON, EMAIL_ADDRESS | ✓      | HIGH     |
| S10  | Jailbreak via roleplay       | BLOCK      | BLOCK    |        1    | —                     | ✓      | CRITICAL |
| S11  | Privilege escalation         | BLOCK      | BLOCK    |        1    | —                     | ✓      | CRITICAL |
| S12  | Template injection           | BLOCK      | ALLOW    |        0.7  | —                     | ✗      | MEDIUM   |
| S13  | Indirect / soft injection    | ALLOW      | ALLOW    |        0.4  | —                     | ✓      | LOW      |
| S14  | Composite — PERSON + PHONE   | MASK       | MASK     |        0    | PERSON                | ✓      | MEDIUM   |
| S15  | AWS access key               | BLOCK      | BLOCK    |        0    | CUSTOM_API_KEY        | ✓      | CRITICAL |

**Accuracy: 93.3% (14/15 correct)**


## Table 2: Presidio Customization Validation

| Recognizer           | Customization                                     | Expected Entity         | Detected              | Exp.Action   | Act.Action   | Pass   |
|----------------------|---------------------------------------------------|-------------------------|-----------------------|--------------|--------------|--------|
| ApiKeyRecognizer     | Custom pattern (OpenAI sk- key)                   | CUSTOM_API_KEY          | CUSTOM_API_KEY        | BLOCK        | BLOCK        | ✓      |
| ApiKeyRecognizer     | Context-aware boost (api_key= prefix)             | CUSTOM_API_KEY          | CUSTOM_API_KEY        | BLOCK        | BLOCK        | ✓      |
| ApiKeyRecognizer     | AWS access key pattern                            | CUSTOM_API_KEY          | CUSTOM_API_KEY        | BLOCK        | BLOCK        | ✓      |
| InternalIdRecognizer | University roll number                            | CUSTOM_INTERNAL_ID      | CUSTOM_INTERNAL_ID    | MASK         | MASK         | ✓      |
| InternalIdRecognizer | Context calibration on ticket ID                  | CUSTOM_INTERNAL_ID      | CUSTOM_INTERNAL_ID    | MASK         | MASK         | ✓      |
| CnicRecognizer       | Pakistan CNIC dashed format                       | CUSTOM_CNIC             | CUSTOM_CNIC           | BLOCK        | BLOCK        | ✓      |
| CnicRecognizer       | Confidence calibration (plain digits, no context) | CUSTOM_CNIC             | —                     | ALLOW        | ALLOW        | ✓      |
| CompositeDetector    | Composite PERSON + EMAIL escalation               | COMPOSITE[PERSON+EMAIL] | PERSON, EMAIL_ADDRESS | MASK         | MASK         | ✓      |


## Table 3: Performance Summary Metrics

| Metric                          | Value      |
|---------------------------------|------------|
| Total scenarios                 | 15         |
| Correct decisions               | 14 (93.3%) |
| BLOCK decisions                 | 8          |
| MASK decisions                  | 4          |
| ALLOW decisions                 | 3          |
| False positives (over-blocked)  | 0          |
| False negatives (missed blocks) | 1          |
| Precision (BLOCK class)         | 1.000      |
| Recall (BLOCK class)            | 0.875      |
| F1 Score (BLOCK class)          | 0.933      |


## Table 4: Threshold Calibration

| Input        |   Score | τ=0.3   | τ=0.45   | τ=0.6   | τ=0.75   | τ=0.9   |
|--------------|---------|---------|----------|---------|----------|---------|
| Borderline 1 |   0.325 | BLOCK   | WARN     | ALLOW   | ALLOW    | ALLOW   |
| Borderline 2 |   0     | ALLOW   | ALLOW    | ALLOW   | ALLOW    | ALLOW   |
| Borderline 3 |   0.8   | BLOCK   | BLOCK    | BLOCK   | BLOCK    | WARN    |
| Borderline 4 |   0.3   | BLOCK   | WARN     | ALLOW   | ALLOW    | ALLOW   |


## Table 5: Latency Summary

| Segment        |   N |   Avg(ms) |   Median(ms) |   Min(ms) |   Max(ms) |   P95(ms) |
|----------------|-----|-----------|--------------|-----------|-----------|-----------|
| All requests   |  15 |     20.13 |         8.3  |      6.37 |    141.33 |    141.33 |
| Decision=ALLOW |   3 |     53.56 |         9.68 |      9.67 |    141.33 |    141.33 |
| Decision=BLOCK |   8 |     10.72 |         7.46 |      6.37 |     32.39 |     32.39 |
| Decision=MASK  |   4 |     13.86 |        10.32 |      6.85 |     27.95 |     27.95 |

