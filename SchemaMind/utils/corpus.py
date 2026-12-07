"""Read prepared function-level snippets without modifying source datasets."""
import json
import os
from pathlib import Path
import tempfile
from .contracts import LABELS, labels_for, validate_labels

CORPUS_CONFIG = {
    'positive/single_RE': labels_for(LABELS[0]),
    'positive/single_TP': labels_for(LABELS[1]),
    'positive/single_OF': labels_for(LABELS[2]),
    'positive/multi_RE_TP': labels_for(*LABELS[:2]),
    'positive/multi_RE_OF': labels_for(LABELS[0], LABELS[2]),
    'positive/multi_TP_OF': labels_for(*LABELS[1:]),
    'positive/multi_RE_TP_OF': labels_for(*LABELS),
    'negative/none': labels_for(),
}
TEST_CONFIG = {'RE': labels_for(LABELS[0]), 'TP': labels_for(LABELS[1]),
               'OF': labels_for(LABELS[2]), 'None': labels_for()}


def read_samples(root, manifest=None, layout='corpus'):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError(f'Snippet directory does not exist: {root}')
    if manifest:
        rows = json.loads(Path(manifest).read_text(encoding='utf-8'))
        if not isinstance(rows, list):
            raise ValueError('Manifest must be a list of {path, labels} objects')
    else:
        mapping = CORPUS_CONFIG if layout == 'corpus' else TEST_CONFIG
        rows = [{'path': p.relative_to(root).as_posix(), 'labels': labels}
                for directory, labels in mapping.items()
                for p in sorted((root / directory).rglob('*.sol'))]
    if not rows:
        raise ValueError('No prepared Solidity snippets found')
    samples, seen = [], set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('path'), str):
            raise ValueError('Each sample requires a relative path and three labels')
        relative = Path(row['path'])
        path = (root / relative).resolve()
        if relative.is_absolute() or not path.is_relative_to(root) or not path.is_file():
            raise ValueError(f'Invalid sample path: {relative}')
        sample_id = path.relative_to(root).as_posix()
        if sample_id in seen:
            raise ValueError(f'Duplicate sample path: {sample_id}')
        seen.add(sample_id)
        samples.append({'sample_id': sample_id, 'path': path,
                        'ground_truth': validate_labels(row.get('labels'))})
    return samples


def write_json(path, value):
    """Atomic report/checkpoint write; interrupted runs cannot truncate the old file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.' + path.name, delete=False) as stream:
            temporary = stream.name
            json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
