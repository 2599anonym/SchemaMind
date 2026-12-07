"""Shared label, pattern and knowledge-base contracts derived from paper §3-4."""
import hashlib
import math

LABELS = ('Reentrancy', 'Timestamp Dependency', 'Integer Overflow/Underflow')
EMBEDDING_SIZE = 768
MAX_CODE_TOKENS = 510  # Content tokens; RoBERTa adds two special tokens.
MAX_PATTERN_WORDS = 80
SCHEMA_VERSION = 2


def validate_labels(value):
    if not isinstance(value, dict) or set(value) != set(LABELS):
        raise ValueError('Expected exactly the three vulnerability keys')
    if any(type(value[k]) is not str or value[k] not in ('yes', 'no') for k in LABELS):
        raise ValueError('Each vulnerability value must be "yes" or "no"')
    return {k: value[k] for k in LABELS}


def labels_for(*positive):
    if not set(positive).issubset(LABELS):
        raise ValueError('Unknown vulnerability label')
    return {label: 'yes' if label in positive else 'no' for label in LABELS}


def pattern_description(knowledge, expected_label):
    if not isinstance(knowledge, dict):
        raise ValueError('Pattern must be a JSON object')
    safe = expected_label == 'none'
    if expected_label not in (*LABELS, 'none'):
        raise ValueError('Unknown pattern label')
    description = 'safety_pattern_description' if safe else 'vulnerability_pattern_description'
    fields = ('mitigation_factor', 'guideline') if safe else ('trigger_condition', 'fix_pattern')
    required = {'vulnerability_name', 'pattern_type', description, *fields}
    if set(knowledge) != required:
        raise ValueError(f'Pattern requires exactly these fields: {sorted(required)}')
    if knowledge['vulnerability_name'] != expected_label:
        raise ValueError('Distilled vulnerability name contradicts the validated label')
    if knowledge['pattern_type'] != ('safe' if safe else 'vulnerable'):
        raise ValueError('Distilled pattern type contradicts the validated label')
    if any(not isinstance(knowledge[k], str) or not knowledge[k].strip() for k in required):
        raise ValueError('All pattern fields must be nonempty strings')
    text = knowledge[description]
    if len(text.split()) > MAX_PATTERN_WORDS:
        raise ValueError('Pattern description must be at most 80 whitespace-delimited words')
    return text


def validate_vector(value, dimension=EMBEDDING_SIZE):
    if not isinstance(value, (list, tuple)) or len(value) != dimension:
        raise ValueError(f'Expected a {dimension}-dimensional vector')
    if any(type(x) not in (float, int) or not math.isfinite(x) for x in value):
        raise ValueError('Vector components must be finite numbers')
    if not any(value):
        raise ValueError('Zero embeddings cannot be used for cosine retrieval')
    return list(value)


def source_hash(code):
    return hashlib.sha256(code.encode('utf-8')).hexdigest()


def strip_comments(code):
    """Remove comments in memory, preserving quoted strings and token boundaries."""
    if not isinstance(code, str) or not code.strip():
        raise ValueError('Code must be nonempty text')
    out, i = [], 0
    while i < len(code):
        if code[i] in ('"', "'"):
            quote = code[i]
            out.append(quote)
            i += 1
            while i < len(code):
                c = code[i]
                out.append(c)
                i += 1
                if c == '\\' and i < len(code):
                    out.append(code[i]); i += 1
                elif c == quote:
                    break
        elif code.startswith('//', i):
            end = code.find('\n', i + 2)
            i = len(code) if end < 0 else end
            out.append(' ')
        elif code.startswith('/*', i):
            end = code.find('*/', i + 2)
            if end < 0:
                raise ValueError('Unterminated block comment')
            out.append(' ' + '\n' * code[i:end + 2].count('\n'))
            i = end + 2
        else:
            out.append(code[i]); i += 1
    cleaned = ''.join(out).strip()
    if not cleaned:
        raise ValueError('Code is empty after comment removal')
    return cleaned
