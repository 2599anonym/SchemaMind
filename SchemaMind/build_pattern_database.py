"""Offline PHCM correction, validated pattern distillation and static SRSP-KB construction."""
import argparse
from pathlib import Path

from embedding import CodeBERTEncoder
from utils.contracts import (LABELS, SCHEMA_VERSION, validate_labels,
                             pattern_description, source_hash, validate_vector)
from utils.corpus import read_samples, write_json
from utils.tools_session import Detector

RETHINK_LIMIT = 4  # Initial judgment is separate: one soft + up to three hard rethinks.

MULTI_LABEL_DETECTION_PROMPT = """
You are a smart contract vulnerability detector. For the following code, please determine if it contains EACH of the listed vulnerabilities: "Reentrancy", "Timestamp Dependency", "Integer Overflow/Underflow".
Your response MUST be a JSON object where each key is a vulnerability type and its value is either "yes" or "no". Example format: {{"Reentrancy": "no", "Timestamp Dependency": "yes", "Integer Overflow/Underflow": "no"}}
--- CODE TO ANALYZE ---
{code_snippet}
-----------------------
Your JSON response:
"""


SOFT_RETHINK_FN_TEMPLATE = """
Your previous analysis may have been incorrect, potentially missing a vulnerability. Let's think step by step.
Hint: {specific_hint_str}
IMPORTANT: Your response MUST strictly follow the original JSON format with three keys: "Reentrancy", "Timestamp Dependency", and "Integer Overflow/Underflow", and their values must be "yes" or "no". Do NOT add any other keys or nesting.
--- CODE TO ANALYZE ---
{code_snippet}
-----------------------
Your new JSON response:
"""
HARD_RETHINK_FN_TEMPLATE = """
Your previous analysis was incorrect. You failed to identify the vulnerability/vulnerabilities in the code.
The provided code snippet may only have vulnerabilities related to: **{possible_labels_str}**.
Hint: {specific_hint_str}
IMPORTANT: Your response MUST strictly follow the original JSON format with three keys: "Reentrancy", "Timestamp Dependency", and "Integer Overflow/Underflow", and their values must be "yes" or "no". Do NOT add any other keys or nesting.
--- CODE TO ANALYZE ---
{code_snippet}
-----------------------
Your new JSON response:
"""

SOFT_RETHINK_FP_TEMPLATE = """
Your previous analysis may have been incorrect, potentially identifying a vulnerability where none exists. Let's think step by step.
Hint: {specific_hint_str}
IMPORTANT: Your response MUST strictly follow the original JSON format with three keys: "Reentrancy", "Timestamp Dependency", and "Integer Overflow/Underflow", and their values must be "yes" or "no". Do NOT add any other keys or nesting.
--- CODE TO ANALYZE ---
{code_snippet}
-----------------------
Your new JSON response:
"""
HARD_RETHINK_FP_TEMPLATE = """
Your previous analysis was incorrect. You incorrectly identified {possible_labels_str}. Reassess these labels; other vulnerabilities may still be present.
The code may be actually SAFE from the vulnerability you identified.
Hint: {specific_hint_str}
IMPORTANT: Your response MUST strictly follow the original JSON format with three keys: "Reentrancy", "Timestamp Dependency", and "Integer Overflow/Underflow", and their values must be "yes" or "no". Re-evaluate each vulnerability independently.
--- CODE TO ANALYZE ---
{code_snippet}
-----------------------
Your new JSON response:
"""

FORCED_VULNERABLE_DISTILLATION_TEMPLATE = """
You are a world-class smart contract security expert. The following Solidity code snippet IS VULNERABLE to **{vulnerability_name}**.
Your task is to distill the core FLAW into a structured "Vulnerability Pattern". IMPORTANT: Your "vulnerability_pattern_description" MUST be concise, at most 80 words.
Please respond ONLY with a JSON object in the format: {{"vulnerability_name": "{vulnerability_name}", "pattern_type": "vulnerable", "vulnerability_pattern_description": "...", "trigger_condition": "...", "fix_pattern": "..."}}
--- VULNERABLE CODE TO ANALYZE ({vulnerability_name}) ---
{code_snippet}
"""
FORCED_SAFE_DISTILLATION_PROMPT = """
You are a world-class smart contract security expert. The following Solidity code snippet IS SAFE from Reentrancy, Timestamp Dependency, and Integer Overflow/Underflow.
Your task is to distill the core SAFE PRACTICE into a structured "Safety Pattern". IMPORTANT: Your "safety_pattern_description" MUST be concise, at most 80 words.
Please respond ONLY with a JSON object in the format: {{"vulnerability_name": "none", "pattern_type": "safe", "safety_pattern_description": "...", "mitigation_factor": "...", "guideline": "..."}}
--- SAFE CODE TO ANALYZE ---
{code_snippet}
"""

HINT_MAPPING_V6 = {
    "Reentrancy": {
        "fn_soft": "Let's re-examine the sequence of operations. Does the contract interact with an external address? If so, carefully check what happens to the contract's state *before* and *after* that interaction.",
        "fn_hard": "Look for an external call (like `.call.value()`) that happens BEFORE a state update (like `balance -= amount`). Specifically, does the code follow the Checks-Effects-Interactions pattern?",
        "fp_soft": "Let's re-evaluate the external call. Are there any security mechanisms or patterns in place (like a reentrancy guard or state updates happening first) that would prevent a recursive call from causing harm?",
        "fp_hard": "Re-examine the external call. Is there a `nonReentrant` modifier being used? Or is the state update correctly performed *before* the external call, strictly following the Checks-Effects-Interactions pattern?"
    },
    "Timestamp Dependency": {
        "fn_soft": "Let's re-examine how the contract handles time-sensitive logic. Could the timing be influenced externally in a critical way?",
        "fn_hard": "Look for the use of 'block.timestamp' or 'now' to control critical logic, like fund transfers or determining a winner. Consider how a miner could manipulate this value.",
        "fp_soft": "Let's re-evaluate the use of time-related variables. Is their usage truly critical for security, or are they used for non-critical purposes like logging or within a safe time range?",
        "fp_hard": "Re-examine the use of 'block.timestamp'. Is it used for non-critical purposes (like logging) or are there other conditions that prevent miner manipulation? Does it only provide a loose time bound rather than controlling a specific transaction?"
    },
    "Integer Overflow/Underflow": {
        "fn_soft": "Let's re-examine the arithmetic operations. Could any calculation produce an unexpected result due to the nature of integer types in Solidity?",
        "fn_hard": "Look for arithmetic operations (+, -, *) on integer types that lack checks for upper or lower bounds. Does the code use a SafeMath library or a Solidity version >=0.8.0?",
        "fp_soft": "Let's re-evaluate the arithmetic operations. Are there any protective mechanisms or contextual factors (like `require` checks before the operation) that might prevent this potential vulnerability?",
        "fp_hard": "Re-examine the arithmetic operation. Is a SafeMath library being used, or is the Solidity compiler version 0.8.0 or higher? These provide default overflow/underflow protection. Are there explicit `require` checks before the operation?"
    }
}


def is_prediction_correct(prediction_json, ground_truth_dict):
    try:
        return validate_labels(prediction_json) == validate_labels(ground_truth_dict)
    except ValueError:
        return False


def determine_error_and_generate_hints(ground_truth, prediction, hint_level='soft'):
    ground_truth = validate_labels(ground_truth)
    prediction = validate_labels(prediction)
    missed = [k for k in LABELS if ground_truth[k] == 'yes' and prediction[k] == 'no']
    false_alarms = [k for k in LABELS if ground_truth[k] == 'no' and prediction[k] == 'yes']
    # Include both kinds of error when a multi-label prediction has FP and FN together.
    hints = [HINT_MAPPING_V6[k][f'fp_{hint_level}'] for k in false_alarms]
    hints += [HINT_MAPPING_V6[k][f'fn_{hint_level}'] for k in missed]
    if false_alarms:
        return 'FP', ' and '.join(false_alarms), ' '.join(hints)
    positive = [k for k in LABELS if ground_truth[k] == 'yes']
    return 'FN', ' and '.join(positive), ' '.join(hints)


class SampleBuildError(RuntimeError):
    def __init__(self, message, audit):
        super().__init__(message)
        self.audit = audit


def process_snippet(detector, code_snippet, file_name, ground_truth, *, encoder=None,
                    rethink_limit=RETHINK_LIMIT):
    """Return all patterns for a sample, or fail atomically (never a partial label set)."""
    ground_truth = validate_labels(ground_truth)
    if type(rethink_limit) is not int or rethink_limit < 0:
        raise ValueError('Rethink limit must be a nonnegative integer')
    encoder = encoder or CodeBERTEncoder()
    code = encoder.prepare_code(code_snippet)
    audit = {'sample_id': file_name, 'judgments': [], 'forced_alignment': False,
             'ground_truth': ground_truth, 'distillation_completed': []}
    history = []

    def judge(prompt, stage):
        result, message = detector.detect(prompt, conversation_history=history,
                                          validator=validate_labels)
        result = validate_labels(result)
        history.extend([{'role': 'user', 'content': prompt}, message])
        audit['judgments'].append({'stage': stage, 'prediction': result})
        return result

    try:
        result = judge(MULTI_LABEL_DETECTION_PROMPT.format(code_snippet=code), 'initial')
        for index in range(rethink_limit):
            if result == ground_truth:
                break
            level = 'soft' if index == 0 else 'hard'
            error, labels, hints = determine_error_and_generate_hints(ground_truth, result, level)
            template = globals()[f'{level.upper()}_RETHINK_{error}_TEMPLATE']
            result = judge(template.format(code_snippet=code, possible_labels_str=labels,
                                            specific_hint_str=hints), level)
        audit['forced_alignment'] = result != ground_truth
        targets = [k for k in LABELS if ground_truth[k] == 'yes'] or ['none']
        knowledge_items = []
        for target in targets:
            prompt = (FORCED_SAFE_DISTILLATION_PROMPT if target == 'none'
                      else FORCED_VULNERABLE_DISTILLATION_TEMPLATE)
            knowledge, _ = detector.detect(prompt.format(code_snippet=code, vulnerability_name=target),
                                           validator=lambda value: pattern_description(value, target))
            description = pattern_description(knowledge, target)
            knowledge_items.append((target, knowledge, description))
            audit['distillation_completed'].append(target)
        code_vector = validate_vector(encoder.embed(code))
        entries = []
        for target, knowledge, description in knowledge_items:
            entries.append({'sample_id': file_name, 'source_file': file_name,
                            'source_code': code, 'source_sha256': source_hash(code),
                            'labels': ground_truth.copy(), 'ground_truth': target,
                            'quality_tag': 'low_quality' if audit['forced_alignment'] else 'high_quality',
                            'distilled_knowledge': knowledge,
                            'code_embedding': code_vector,
                            'pattern_embedding': validate_vector(encoder.embed(description))})
        return {'entries': entries, 'audit': audit}
    except Exception as error:
        raise SampleBuildError(str(error), audit) from error


def build_database(samples, detector, encoder, output, rethink_limit=RETHINK_LIMIT):
    # A checkpoint is explicitly incomplete until every source sample succeeds.
    database = {'schema_version': SCHEMA_VERSION, 'status': 'building',
                'metadata': {'rethink_limit': rethink_limit, 'labels': list(LABELS)},
                'entries': [], 'audits': [], 'failures': []}
    for sample in samples:
        try:
            result = process_snippet(detector, sample['path'].read_text(encoding='utf-8'),
                                     sample['sample_id'], sample['ground_truth'], encoder=encoder,
                                     rethink_limit=rethink_limit)
            database['entries'].extend(result['entries'])
            database['audits'].append(result['audit'])
        except Exception as error:
            failure = {'sample_id': sample['sample_id'], 'error': str(error)}
            if isinstance(error, SampleBuildError):
                failure['audit'] = error.audit
            database['failures'].append(failure)
        database['metadata']['llm'] = detector.metadata
        write_json(output, database)
    if database['entries']:
        database['metadata']['embedding'] = encoder.identity
    forced = sum(a['forced_alignment'] for a in database['audits'])
    database['summary'] = {'requested_samples': len(samples),
                           'complete_samples': len(database['audits']),
                           'failed_samples': len(database['failures']),
                           'forced_alignment_complete_samples': forced,
                           'forced_alignment_rate_complete_samples':
                           forced / len(database['audits']) if database['audits'] else None}
    database['status'] = 'incomplete' if database['failures'] or not database['entries'] else 'complete'
    write_json(output, database)
    return database


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', required=True, help='Directory of prepared function-level snippets')
    parser.add_argument('--manifest', help='JSON list of relative path and three-label objects')
    parser.add_argument('--output', required=True, help='Output SRSP-KB JSON path')
    parser.add_argument('--rethink-limit', type=int, default=RETHINK_LIMIT)
    parser.add_argument('--provider', choices=['qwen', 'deepseek'])
    parser.add_argument('--model')
    parser.add_argument('--codebert')
    parser.add_argument('--revision')
    parser.add_argument('--local-files-only', action='store_true')
    args = parser.parse_args(argv)
    if args.rethink_limit < 0:
        parser.error('--rethink-limit must be nonnegative')
    samples = read_samples(args.corpus, args.manifest)
    forbidden = {s['path'] for s in samples}
    if args.manifest:
        forbidden.add(Path(args.manifest).resolve())
    if Path(args.output).resolve() in forbidden:
        parser.error('Output must not overwrite an input file')
    detector = Detector(provider=args.provider, model=args.model)
    encoder = CodeBERTEncoder(args.codebert, args.revision, args.local_files_only)
    database = build_database(samples, detector, encoder, args.output, args.rethink_limit)
    print(database['summary'])
    return 0 if database['status'] == 'complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
