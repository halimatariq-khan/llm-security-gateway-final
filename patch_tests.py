import os

def replace_in_file(path, replacements):
    with open(path, 'r', encoding='utf-8') as f:
        c = f.read()
    for old, new in replacements.items():
        c = c.replace(old, new)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(c)

replace_in_file('tests/test_pipeline.py', {
    '.output_text': '.safe_text',
    '.risk_level': '.final_risk',
    'res.injection["score"]': 'res.rule_score',
    '"request_id"': '"input_id"',
    '"decision"': '"decision"',
    '"risk_level"': '"final_risk"',
    '"output_text"': '"safe_text"',
    '"injection"': '"rule_score"',
    '"pii"': '"pii_entities"',
    '"latency_ms"': '"latency_ms"',
    'res.latency["total_ms"]': 'res.latency_ms'
})

replace_in_file('tests/test_presidio.py', {
    '[EMAIL REDACTED]': '<EMAIL>',
    '[CARD REDACTED]': '<CREDIT_CARD>',
    '[API KEY REDACTED]': '<API_KEY>',
    '[ID REDACTED]': '<CNIC>',
    '[REDACTED]': '<REDACTED>'
})
