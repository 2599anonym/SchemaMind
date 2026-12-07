"""Lazy CodeBERT encoder shared by offline construction and online retrieval."""
import os
from utils.contracts import EMBEDDING_SIZE, MAX_CODE_TOKENS, strip_comments, validate_vector


class CodeBERTEncoder:
    def __init__(self, model_name=None, revision=None, local_files_only=False):
        self.model_name = model_name or os.getenv('SCHEMAMIND_CODEBERT', 'microsoft/codebert-base')
        self.revision = revision or os.getenv('SCHEMAMIND_CODEBERT_REVISION', 'main')
        self.local_files_only = local_files_only
        self._tokenizer = self._model = self._torch = self._device = None

    def _load_tokenizer(self):
        if self._tokenizer is None:
            from transformers import RobertaTokenizer
            self._tokenizer = RobertaTokenizer.from_pretrained(
                self.model_name, revision=self.revision, local_files_only=self.local_files_only)
        return self._tokenizer

    def _check_length(self, text):
        if not isinstance(text, str) or not text.strip():
            raise ValueError('Cannot encode empty text')
        ids = self._load_tokenizer().encode(text, add_special_tokens=False, truncation=False)
        if len(ids) > MAX_CODE_TOKENS:
            raise ValueError(f'Snippet/text has {len(ids)} content tokens; limit is 510. '
                             'Supply a prepared function-level snippet; code is never silently truncated.')

    def prepare_code(self, code):
        cleaned = strip_comments(code)
        self._check_length(cleaned)
        return cleaned

    def _load_model(self):
        if self._model is None:
            import torch
            from transformers import RobertaModel
            self._torch = torch
            self._device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
            self._model = RobertaModel.from_pretrained(
                self.model_name, revision=self.revision, local_files_only=self.local_files_only)
            if self._model.config.hidden_size != EMBEDDING_SIZE:
                raise ValueError('The paper requires a 768-dimensional CodeBERT model')
            self._model.to(self._device)
            self._model.eval()

    @property
    def identity(self):
        self._load_model()
        return {'model': self.model_name,
                'revision': getattr(self._model.config, '_commit_hash', None) or self.revision,
                'dimension': EMBEDDING_SIZE, 'pooling': 'attention-mask-mean-last-hidden-state',
                'content_token_limit': MAX_CODE_TOKENS, 'special_tokens': 2,
                'preprocessing': 'strip-comments-preserve-strings-v1'}

    def embed(self, text):
        self._check_length(text)
        self._load_model()
        inputs = self._tokenizer(text, return_tensors='pt', truncation=False).to(self._device)
        with self._torch.no_grad():
            hidden = self._model(**inputs).last_hidden_state
            mask = inputs['attention_mask'].unsqueeze(-1).to(hidden.dtype)
            vector = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1)
        return validate_vector(vector[0].cpu().tolist())


_default_encoder = None


def get_embedding_for_single_text(text):
    """Compatibility helper; returns a 768-dimensional list, without eager loading."""
    global _default_encoder
    if _default_encoder is None:
        _default_encoder = CodeBERTEncoder()
    return _default_encoder.embed(text)
